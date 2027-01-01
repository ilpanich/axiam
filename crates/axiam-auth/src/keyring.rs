//! The keys AXIAM's tokens are signed and verified with (#1104).
//!
//! One **active** key signs. Around a key change the operator adds the public
//! half of the *next* key (pending: published and accepted, never signs) or of
//! the *previous* one (retired: published and accepted, until an optional end),
//! so that replicas on both sides of the change accept each other's tokens.
//! Without those settings the ring holds the active key alone.
//!
//! A key is Ed25519 and signs EdDSA, or is P-384 and signs ES384 (#1109). The
//! algorithm always comes from the key, never from a token's header;
//! [`JwtPublicKey`] is where another kind is added. Beside the active key there
//! may be one **second** key of the other algorithm. It signs the ID and logout
//! tokens of clients that registered for its algorithm.

use std::sync::Arc;

use axiam_core::error::AxiamResult;
use axiam_core::models::oauth2_client::TokenSigningAlg;
use axiam_core::secrets as keys;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chrono::{DateTime, Utc};
use jsonwebtoken::errors::{Error as JwtError, ErrorKind};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, TokenData, Validation};
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};

use crate::config::AuthConfig;
use crate::error::AuthError;

/// The configuration variable of [`AuthConfig::jwt_previous_keys_until`]. Not a
/// secret, so it is no name of the secret port.
const PREVIOUS_KEYS_UNTIL_VAR: &str = "AXIAM__AUTH__JWT_PREVIOUS_KEYS_UNTIL";

/// The DER of an Ed25519 `SubjectPublicKeyInfo` up to the raw key (RFC 8410 §4).
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// The DER of a P-384 `SubjectPublicKeyInfo` up to the uncompressed point
/// (RFC 5480 §2): `id-ecPublicKey` with the curve `secp384r1`.
const P384_SPKI_PREFIX: [u8; 23] = [
    0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b,
    0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00,
];

/// What a key of the ring is used for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwtKeyState {
    /// The next signing key: published and accepted, does not sign yet.
    Pending,
    /// The signing key. Exactly one per ring.
    Active,
    /// Signs for the clients that registered its algorithm. At most one per
    /// ring, and never of the active key's algorithm.
    Second,
    /// A former signing key: published and accepted until the configured end.
    Retired,
}

/// A public verification key, by kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwtPublicKey {
    /// The raw 32 bytes of an Ed25519 key.
    Ed25519([u8; 32]),
    /// A P-384 key: the uncompressed point, `0x04 || x || y`.
    P384([u8; 97]),
}

impl JwtPublicKey {
    /// The key in the DER of a `SubjectPublicKeyInfo`, if it is one of the kinds
    /// AXIAM signs with and a point of its curve.
    fn from_spki(der: &[u8]) -> Option<Self> {
        let key = if let Some(raw) = der.strip_prefix(&ED25519_SPKI_PREFIX) {
            Self::Ed25519(raw.try_into().ok()?)
        } else {
            let point: [u8; 97] = der.strip_prefix(&P384_SPKI_PREFIX)?.try_into().ok()?;
            // 0x04: uncompressed. The point has both coordinates for the JWKS.
            (point[0] == 4).then_some(Self::P384(point))?
        };
        // Not every byte string of the right length is a point of the curve. The
        // verifier says so (`Err`), where a wrong signature is `Ok(false)`.
        jsonwebtoken::crypto::verify("", b"", &key.decoding_key(), key.algorithm()).ok()?;
        Some(key)
    }

    /// [`Self::algorithm`] under the name a client registers.
    #[must_use]
    pub fn signing_alg(&self) -> TokenSigningAlg {
        match self {
            Self::Ed25519(_) => TokenSigningAlg::EdDsa,
            Self::P384(_) => TokenSigningAlg::Es384,
        }
    }

    /// The one algorithm this key signs and verifies with.
    #[must_use]
    pub fn algorithm(&self) -> Algorithm {
        match self {
            Self::Ed25519(_) => Algorithm::EdDSA,
            Self::P384(_) => Algorithm::ES384,
        }
    }

    /// The key's name in a JWKS and in a token header: the first 16 hex
    /// characters (64 bits) of SHA-256 over the raw key. The two kinds differ in
    /// length, so keys of different kinds never hash the same input; a ring with
    /// two equal names is refused.
    ///
    /// **The single definition of AXIAM's `kid`**, for the header a token is
    /// signed with and for the published key set, so the two cannot differ.
    #[must_use]
    pub fn kid(&self) -> String {
        match self {
            Self::Ed25519(raw) => hex::encode(&Sha256::digest(raw)[..8]),
            Self::P384(point) => hex::encode(&Sha256::digest(point)[..8]),
        }
    }

    fn decoding_key(&self) -> DecodingKey {
        match self {
            // The library's "DER" of an Ed25519 key is the raw key.
            Self::Ed25519(raw) => DecodingKey::from_ed_der(raw),
            // And of an EC key, the point.
            Self::P384(point) => DecodingKey::from_ec_der(point),
        }
    }
}

/// One verification key of the ring.
pub struct JwtKey {
    kid: String,
    public: JwtPublicKey,
    state: JwtKeyState,
    decoding: DecodingKey,
}

impl JwtKey {
    fn new(public: JwtPublicKey, state: JwtKeyState) -> Self {
        Self {
            kid: public.kid(),
            decoding: public.decoding_key(),
            public,
            state,
        }
    }

    /// The key's name, see [`JwtPublicKey::kid`].
    #[must_use]
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// The public key itself.
    #[must_use]
    pub fn public(&self) -> &JwtPublicKey {
        &self.public
    }

    /// What the key is used for.
    #[must_use]
    pub fn state(&self) -> JwtKeyState {
        self.state
    }
}

/// The deployment's JWT keys. Built by [`AuthConfig::resolve_keys`].
pub struct JwtKeyring {
    /// The active key first, then the second, pending and retired ones. Distinct
    /// `kid`s.
    keys: Vec<JwtKey>,
    /// The private half of `keys[0]`, once proven to match it. `None` only in a
    /// ring built on demand from a configuration that cannot sign.
    signing: Option<EncodingKey>,
    /// The private half of the [`JwtKeyState::Second`] key, if there is one.
    second: Option<EncodingKey>,
    /// When retired keys stop being accepted and published.
    retired_until: Option<DateTime<Utc>>,
}

/// Names and states only.
impl std::fmt::Debug for JwtKeyring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JwtKeyring")
            .field(
                "keys",
                &self
                    .keys
                    .iter()
                    .map(|k| (k.kid.as_str(), k.state))
                    .collect::<Vec<_>>(),
            )
            .field("retired_until", &self.retired_until)
            .finish_non_exhaustive()
    }
}

impl JwtKeyring {
    /// The ring `config` describes, and what the operator should be told about
    /// it. An error names the variable at fault and never its content.
    pub(crate) fn load(
        config: &AuthConfig,
        now: DateTime<Utc>,
    ) -> Result<(Self, Vec<String>), String> {
        let (mut ring, warnings) = Self::verification_only(config, now)?;
        ring.signing = Some(ring.active_private_key(config)?);
        ring.second = ring.second_private_key(config)?;
        Ok((ring, warnings))
    }

    /// The ring of a configuration that was never resolved, as tests and
    /// embedders use one: it verifies even when its private key is unusable,
    /// and then does not sign.
    pub(crate) fn on_demand(config: &AuthConfig) -> Result<Self, String> {
        let (mut ring, _) = Self::verification_only(config, Utc::now())?;
        ring.signing = ring.active_private_key(config).ok();
        ring.second = ring.second_private_key(config)?;
        Ok(ring)
    }

    fn verification_only(
        config: &AuthConfig,
        now: DateTime<Utc>,
    ) -> Result<(Self, Vec<String>), String> {
        let next_var = keys::env_var_name(keys::JWT_NEXT_PUBLIC_KEYS_PEM);
        let previous_var = keys::env_var_name(keys::JWT_PREVIOUS_PUBLIC_KEYS_PEM);
        let mut warnings = Vec::new();

        let active = one_public_key(
            &keys::env_var_name(keys::JWT_PUBLIC_KEY_PEM),
            &config.jwt_public_key_pem,
        )?;
        let second = second_public_key(config, &active)?;
        let mut next = parse_public_keys(&next_var, &config.jwt_next_public_keys_pem)?;
        let mut previous = parse_public_keys(&previous_var, &config.jwt_previous_public_keys_pem)?;
        let retired_until = parse_until(&config.jwt_previous_keys_until)?;

        for (variable, listed) in [(&next_var, &mut next), (&previous_var, &mut previous)] {
            for (signs, what) in [
                (Some(active), "the active JWT key"),
                (second, "the second JWT key"),
            ] {
                let before = listed.len();
                listed.retain(|key| Some(*key) != signs);
                if listed.len() != before {
                    warnings.push(format!(
                        "{variable} also lists {what}; the entry is ignored"
                    ));
                }
            }
        }
        // A key about to sign has no end date, whatever it was before.
        let before = previous.len();
        previous.retain(|key| !next.contains(key));
        if previous.len() != before {
            warnings.push(format!(
                "a key is listed in both {next_var} and {previous_var}; it is treated as a next \
                 key, which has no end date"
            ));
        }

        if previous.is_empty() {
            match retired_until {
                None => {}
                Some(until) if until <= now => warnings.push(format!(
                    "{PREVIOUS_KEYS_UNTIL_VAR} has passed and no previous key is configured: \
                     clear it. Left in place, a key moved to {previous_var} at the next change is \
                     refused at once, and so is every token it signed"
                )),
                Some(_) => warnings.push(format!(
                    "{PREVIOUS_KEYS_UNTIL_VAR} is set and no previous key is configured: clear it, \
                     or renew it before the next change, at which the previous key is accepted only \
                     until then"
                )),
            }
        } else {
            match retired_until {
                None => warnings.push(format!(
                    "{previous_var} is set without {PREVIOUS_KEYS_UNTIL_VAR}: tokens signed with \
                     the previous key are accepted until it is removed"
                )),
                Some(until) if until <= now => warnings.push(format!(
                    "{PREVIOUS_KEYS_UNTIL_VAR} has passed: the keys in {previous_var} are neither \
                     accepted nor published and can be removed. Remove the date too: left in \
                     place, it refuses the old key at once at the next change"
                )),
                Some(_) => {}
            }
        }

        let entries = std::iter::once(JwtKey::new(active, JwtKeyState::Active))
            .chain(second.map(|k| JwtKey::new(k, JwtKeyState::Second)))
            .chain(next.iter().map(|k| JwtKey::new(*k, JwtKeyState::Pending)))
            .chain(
                previous
                    .iter()
                    .map(|k| JwtKey::new(*k, JwtKeyState::Retired)),
            )
            .collect();
        Ok((Self::assemble(entries, retired_until)?, warnings))
    }

    /// `keys` holds the active key first. Refuses two keys of one name: a token
    /// could then not say which of them signed it.
    fn assemble(keys: Vec<JwtKey>, retired_until: Option<DateTime<Utc>>) -> Result<Self, String> {
        for (i, key) in keys.iter().enumerate() {
            if keys[..i].iter().any(|other| other.kid == key.kid) {
                return Err(format!(
                    "two different JWT keys have the same key id {}; generate another key",
                    key.kid
                ));
            }
        }
        Ok(Self {
            keys,
            signing: None,
            second: None,
            retired_until,
        })
    }

    fn active_private_key(&self, config: &AuthConfig) -> Result<EncodingKey, String> {
        matching_private_key(
            self.active(),
            &config.jwt_private_key_pem,
            keys::JWT_PRIVATE_KEY_PEM,
            keys::JWT_PUBLIC_KEY_PEM,
        )
    }

    fn second_private_key(&self, config: &AuthConfig) -> Result<Option<EncodingKey>, String> {
        self.second_key()
            .map(|key| {
                matching_private_key(
                    key,
                    &config.jwt_second_private_key_pem,
                    keys::JWT_SECOND_PRIVATE_KEY_PEM,
                    keys::JWT_SECOND_PUBLIC_KEY_PEM,
                )
            })
            .transpose()
    }

    fn second_key(&self) -> Option<&JwtKey> {
        self.keys.iter().find(|k| k.state == JwtKeyState::Second)
    }

    /// The key that signs.
    #[must_use]
    pub fn active(&self) -> &JwtKey {
        &self.keys[0]
    }

    /// The algorithms this deployment signs with, the active key's first. What
    /// discovery publishes and a client may register.
    #[must_use]
    pub fn signing_algs(&self) -> Vec<TokenSigningAlg> {
        std::iter::once(self.active())
            .chain(self.second_key())
            .map(|key| key.public.signing_alg())
            .collect()
    }

    /// The key that signs `alg`, and its private half: the active key for
    /// `None`. An algorithm that no key signs is an error and not replaced by
    /// another one.
    pub(crate) fn signer(
        &self,
        alg: Option<TokenSigningAlg>,
    ) -> Result<(&JwtKey, &EncodingKey), AuthError> {
        let signs = |key: &JwtKey| alg.is_none_or(|alg| key.public.signing_alg() == alg);
        if signs(self.active()) {
            return self
                .signing
                .as_ref()
                .map(|private| (self.active(), private))
                .ok_or_else(|| {
                    AuthError::Crypto(
                        "the JWT private key is unusable or does not match the public key".into(),
                    )
                });
        }
        self.second_key()
            .filter(|key| signs(key))
            .zip(self.second.as_ref())
            .ok_or_else(|| {
                AuthError::Crypto(format!(
                    "no configured JWT key signs {}",
                    alg.map_or("", TokenSigningAlg::as_str)
                ))
            })
    }

    fn is_usable(&self, key: &JwtKey, now: DateTime<Utc>) -> bool {
        key.state != JwtKeyState::Retired || self.retired_until.is_none_or(|until| now < until)
    }

    /// The keys to publish at `now`, the active one first. The same keys whose
    /// tokens are accepted.
    pub fn published(&self, now: DateTime<Utc>) -> impl Iterator<Item = &JwtKey> {
        self.keys.iter().filter(move |key| self.is_usable(key, now))
    }

    /// When the set [`Self::published`] returns at `now` shrinks, if it does.
    #[must_use]
    pub fn publication_ends_at(&self, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
        self.retired_until.filter(|until| {
            now < *until && self.keys.iter().any(|k| k.state == JwtKeyState::Retired)
        })
    }

    /// Verify `token` under the keys usable at `now`, and check its claims with
    /// `validation`, whose algorithm list is replaced by the key's own. A token
    /// of a retired key that says it was issued after the key's end date is
    /// refused: the key signed nothing then. That stops a late honest signer,
    /// not a holder of the private key, who chooses `iat`.
    ///
    /// A token that names a key (`kid`) is verified with that key or refused:
    /// no other key is tried, neither for an unknown name nor for a signature
    /// that does not fit. Only a token without a name, as the purpose tokens
    /// are, is tried with each key.
    ///
    /// # Errors
    ///
    /// The library's error, for the caller to map.
    pub fn decode<T: DeserializeOwned>(
        &self,
        token: &str,
        validation: &Validation,
        now: DateTime<Utc>,
    ) -> Result<TokenData<T>, JwtError> {
        let kid = jsonwebtoken::decode_header(token)?.kid;
        let mut validation = validation.clone();
        let mut refusal: JwtError = ErrorKind::InvalidSignature.into();
        for key in self
            .published(now)
            .filter(|key| kid.as_deref().is_none_or(|kid| kid == key.kid))
        {
            validation.algorithms = vec![key.public.algorithm()];
            match jsonwebtoken::decode(token, &key.decoding, &validation) {
                // Not this key's token. With a `kid` there is no other candidate.
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::InvalidSignature | ErrorKind::InvalidAlgorithm
                    ) =>
                {
                    refusal = e;
                }
                Ok(_) if self.issued_after_end(key, token)? => {
                    return Err(ErrorKind::InvalidToken.into());
                }
                decided => return decided,
            }
        }
        Err(refusal)
    }

    /// Whether `token`, already verified with `key`, claims an `iat` past the
    /// end date of a retired `key`.
    fn issued_after_end(&self, key: &JwtKey, token: &str) -> Result<bool, JwtError> {
        #[derive(serde::Deserialize)]
        struct IssuedAt {
            iat: Option<i64>,
        }
        let Some(until) = self
            .retired_until
            .filter(|_| key.state == JwtKeyState::Retired)
        else {
            return Ok(false);
        };
        let claims = jsonwebtoken::dangerous::insecure_decode::<IssuedAt>(token)?.claims;
        Ok(claims.iat.is_some_and(|iat| iat > until.timestamp()))
    }
}

impl AuthConfig {
    /// Take the second pair and the next and previous public keys from
    /// `provider`, where it has them. They come from the store that holds the active pair, so that a key
    /// change is one write. A blank entry means unset, as a blank variable does.
    ///
    /// A setting the provider has no entry for keeps the value of the
    /// environment, with a warning: the active pair may then change in the store
    /// while the keys around it stay behind.
    ///
    /// # Errors
    ///
    /// The provider's, when an entry exists and cannot be read.
    pub fn read_rollover_keys(&mut self, provider: &dyn keys::SecretProvider) -> AxiamResult<()> {
        for field in self.take_rollover_keys(provider)? {
            tracing::warn!(
                provider = provider.describe(),
                field,
                variable = keys::env_var_name(field),
                "this setting was not read from the configured secret provider, which has no \
                 entry for it, but from the environment; put it where the JWT key pair is"
            );
        }
        Ok(())
    }

    /// [`Self::read_rollover_keys`]; the fields that another provider than the
    /// environment lacks and the environment sets.
    fn take_rollover_keys(
        &mut self,
        provider: &dyn keys::SecretProvider,
    ) -> AxiamResult<Vec<&'static str>> {
        let mut from_environment = Vec::new();
        for (field, target) in [
            (
                keys::JWT_SECOND_PRIVATE_KEY_PEM,
                &mut self.jwt_second_private_key_pem,
            ),
            (
                keys::JWT_SECOND_PUBLIC_KEY_PEM,
                &mut self.jwt_second_public_key_pem,
            ),
            (
                keys::JWT_NEXT_PUBLIC_KEYS_PEM,
                &mut self.jwt_next_public_keys_pem,
            ),
            (
                keys::JWT_PREVIOUS_PUBLIC_KEYS_PEM,
                &mut self.jwt_previous_public_keys_pem,
            ),
        ] {
            match provider.get_secret(field)? {
                Some(pem) => *target = (*pem).clone(),
                None if provider.describe() != "env" && !target.trim().is_empty() => {
                    from_environment.push(field);
                }
                None => {}
            }
        }
        Ok(from_environment)
    }

    /// The deployment's JWT keys: the ring [`Self::resolve_keys`] built, or one
    /// built now for a configuration that was never resolved.
    ///
    /// # Errors
    ///
    /// [`AuthError::Crypto`] when the configured public keys are unusable. The
    /// message names the variable, never its content.
    pub fn keyring(&self) -> Result<Arc<JwtKeyring>, AuthError> {
        match &self.jwt_keyring {
            Some(ring) => Ok(ring.clone()),
            None => JwtKeyring::on_demand(self)
                .map(Arc::new)
                .map_err(AuthError::Crypto),
        }
    }
}

/// `pem` as the private half of `key`: it must sign what `key` verifies.
fn matching_private_key(
    key: &JwtKey,
    pem: &str,
    private_field: &str,
    public_field: &str,
) -> Result<EncodingKey, String> {
    let private_var = keys::env_var_name(private_field);
    let unusable = || {
        format!(
            "{private_var}: the JWT private key is not {} in PEM (PKCS#8), which its public \
             key asks for",
            match key.public {
                JwtPublicKey::Ed25519(_) => "an Ed25519 private key",
                JwtPublicKey::P384(_) => "a P-384 private key",
            }
        )
    };
    let read = match key.public {
        JwtPublicKey::Ed25519(_) => EncodingKey::from_ed_pem,
        JwtPublicKey::P384(_) => EncodingKey::from_ec_pem,
    };
    // The library's own message is dropped: it may quote what it read.
    let private = read(pem.as_bytes()).map_err(|_| unusable())?;

    let algorithm = key.public.algorithm();
    let probe = b"axiam/jwt-key-pair-check/v1";
    let signature =
        jsonwebtoken::crypto::sign(probe, &private, algorithm).map_err(|_| unusable())?;
    match jsonwebtoken::crypto::verify(&signature, probe, &key.decoding, algorithm) {
        Ok(true) => Ok(private),
        _ => Err(format!(
            "{private_var} and {} are not two halves of one JWT key pair: every token signed \
             with this private key would be refused",
            keys::env_var_name(public_field)
        )),
    }
}

/// The public half of a signing pair. An Ed25519 key is read by the same parser
/// as in 1.8, which is more lenient about what surrounds the block.
fn one_public_key(variable: &str, pem: &str) -> Result<JwtPublicKey, String> {
    if let Some(raw) = DecodingKey::from_ed_pem(pem.as_bytes())
        .ok()
        .and_then(|key| <[u8; 32]>::try_from(key.try_get_as_bytes().ok()?).ok())
    {
        return Ok(JwtPublicKey::Ed25519(raw));
    }
    match parse_public_keys(variable, pem)?.as_slice() {
        [key] => Ok(*key),
        _ => Err(format!("{variable}: expected one JWT public key in PEM")),
    }
}

/// The public half of the second pair; `None` when neither half is set.
fn second_public_key(
    config: &AuthConfig,
    active: &JwtPublicKey,
) -> Result<Option<JwtPublicKey>, String> {
    let private_var = keys::env_var_name(keys::JWT_SECOND_PRIVATE_KEY_PEM);
    let public_var = keys::env_var_name(keys::JWT_SECOND_PUBLIC_KEY_PEM);
    let is_set = |pem: &str| !pem.trim().is_empty();
    match (
        is_set(&config.jwt_second_private_key_pem),
        is_set(&config.jwt_second_public_key_pem),
    ) {
        (false, false) => return Ok(None),
        (true, true) => {}
        _ => {
            return Err(format!(
                "set both of {private_var} and {public_var}, or neither"
            ));
        }
    }
    let second = one_public_key(&public_var, &config.jwt_second_public_key_pem)?;
    if second.algorithm() == active.algorithm() {
        return Err(format!(
            "{public_var}: the second JWT key signs {}, as the first one does; it must be of the \
             other algorithm. To replace a key by one of the same algorithm, see \"Rotating the \
             JWT signing key\" in docs/deployment/README.md",
            second.signing_alg()
        ));
    }
    Ok(Some(second))
}

/// Every key in `pem`, which holds `PUBLIC KEY` blocks and white space only.
/// Empty for an empty value; a key listed twice counts once.
pub(crate) fn parse_public_keys(variable: &str, pem: &str) -> Result<Vec<JwtPublicKey>, String> {
    if pem.contains("PRIVATE KEY-----") {
        return Err(format!(
            "{variable} holds a private key; it takes public keys only. Remove it, and replace \
             that key if others could read this setting"
        ));
    }
    let malformed =
        || format!("{variable}: expected Ed25519 or P-384 public keys in PEM (`PUBLIC KEY`)");
    let mut found: Vec<JwtPublicKey> = Vec::new();
    let mut rest = pem.trim();
    while !rest.is_empty() {
        let (body, tail) = rest
            .strip_prefix("-----BEGIN PUBLIC KEY-----")
            .and_then(|r| r.split_once("-----END PUBLIC KEY-----"))
            .ok_or_else(malformed)?;
        let body: String = body.split_ascii_whitespace().collect();
        let key = STANDARD
            .decode(body)
            .ok()
            .and_then(|der| JwtPublicKey::from_spki(&der))
            .ok_or_else(malformed)?;
        if !found.contains(&key) {
            found.push(key);
        }
        rest = tail.trim_start();
    }
    Ok(found)
}

fn parse_until(value: &str) -> Result<Option<DateTime<Utc>>, String> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    DateTime::parse_from_rfc3339(value)
        .map(|until| Some(until.with_timezone(&Utc)))
        .map_err(|_| {
            format!(
                "{PREVIOUS_KEYS_UNTIL_VAR} is not an RFC 3339 date and time, for example \
                 2027-01-31T12:00:00Z"
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;
    use serde_json::{Value, json};

    /// A fresh Ed25519 pair: `(private PEM, public PEM)`.
    fn pair() -> (String, String) {
        let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("an Ed25519 key");
        (pair.serialize_pem(), pair.public_key_pem())
    }

    fn config(active: &(String, String), next: &str, previous: &str, until: &str) -> AuthConfig {
        AuthConfig {
            jwt_private_key_pem: active.0.clone(),
            jwt_public_key_pem: active.1.clone(),
            jwt_next_public_keys_pem: next.into(),
            jwt_previous_public_keys_pem: previous.into(),
            jwt_previous_keys_until: until.into(),
            ..Default::default()
        }
    }

    fn load(config: &AuthConfig) -> Result<(JwtKeyring, Vec<String>), String> {
        JwtKeyring::load(config, Utc::now())
    }

    fn states(ring: &JwtKeyring) -> Vec<JwtKeyState> {
        ring.keys.iter().map(JwtKey::state).collect()
    }

    fn token(signer: &(String, String), kid: Option<String>) -> String {
        let mut header = jsonwebtoken::Header::new(Algorithm::EdDSA);
        header.kid = kid;
        let key = EncodingKey::from_ed_pem(signer.0.as_bytes()).unwrap();
        jsonwebtoken::encode(&header, &json!({"sub": "s"}), &key).unwrap()
    }

    fn kid_of(pair: &(String, String)) -> String {
        one_public_key("V", &pair.1).unwrap().kid()
    }

    fn accepts(ring: &JwtKeyring, token: &str, now: DateTime<Utc>) -> bool {
        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.required_spec_claims.clear();
        ring.decode::<Value>(token, &validation, now).is_ok()
    }

    /// The name of the key every 1.8 deployment publishes must not move with
    /// the upgrade: the value is what 1.8 computes for this public key.
    #[test]
    fn the_kid_is_that_of_1_8() {
        let pem = "-----BEGIN PUBLIC KEY-----\n\
                   MCowBQYDK2VwAyEAcweT2rPwpUxadO56wIhW1XBoMF63aWOE2UMAVsRudhs=\n\
                   -----END PUBLIC KEY-----";
        assert_eq!(one_public_key("V", pem).unwrap().kid(), "2f3403f5b7be848d");
        assert_eq!(
            parse_public_keys("V", pem).unwrap(),
            [one_public_key("V", pem).unwrap()],
            "both parsers read the same key"
        );
    }

    /// A P-384 pair: `(private PEM, public PEM)`.
    fn p384_pair() -> (String, String) {
        let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).expect("a key");
        (pair.serialize_pem(), pair.public_key_pem())
    }

    /// #1109 — a deployment can sign with P-384, and then with ES384 only.
    #[test]
    fn a_p384_pair_signs_es384() {
        let (mut cfg, claims) = (config(&p384_pair(), "", "", ""), json!({"sub": "s"}));
        cfg.resolve_keys().expect("a P-384 pair is a signing key");
        let token = crate::token::sign_logout_token(&claims, None, &cfg).unwrap();
        let header = jsonwebtoken::decode_header(&token).unwrap();
        assert_eq!(header.alg, Algorithm::ES384);
        assert!(accepts(&cfg.keyring().unwrap(), &token, Utc::now()));
    }

    fn with_second(mut config: AuthConfig, second: &(String, String)) -> AuthConfig {
        config.jwt_second_private_key_pem = second.0.clone();
        config.jwt_second_public_key_pem = second.1.clone();
        config
    }

    /// #1109 — the second key is published behind the active one and signs its
    /// own algorithm. The other settings may still list it: it is dropped there.
    #[test]
    fn a_second_key_signs_the_other_algorithm() {
        use JwtKeyState::{Active, Retired, Second};
        let (ed, ec, old) = (pair(), p384_pair(), pair());
        for (active, second) in [(&ed, &ec), (&ec, &ed)] {
            let previous = format!("{}\n{}", second.1, old.1);
            let cfg = with_second(config(active, &second.1, &previous, ""), second);
            let (ring, warnings) = load(&cfg).unwrap();
            assert_eq!(states(&ring), [Active, Second, Retired]);
            let dropped = warnings.iter().filter(|w| w.contains("the second JWT key"));
            assert_eq!(dropped.count(), 2);
            let own = ring.active().public().signing_alg();
            let other = ring.keys[1].public().signing_alg();
            assert_eq!(ring.signing_algs(), [own, other]);
            assert_eq!(ring.signer(None).unwrap().0.kid(), kid_of(active));
            assert_eq!(ring.signer(Some(own)).unwrap().0.kid(), kid_of(active));
            assert_eq!(ring.signer(Some(other)).unwrap().0.kid(), kid_of(second));
        }
    }

    /// A second pair that is half set, unusable, not a pair, or of the first
    /// one's algorithm refuses the start and names its variable.
    #[test]
    fn a_bad_second_pair_is_refused() {
        let (ed, ec, p256) = (pair(), p384_pair(), {
            let p = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
            (p.serialize_pem(), p.public_key_pem())
        });
        let blank = String::new();
        for (private, public, says) in [
            (&ec.0, &blank, "or neither"),
            (&blank, &ec.1, "or neither"),
            (&ec.0, &p256.1, "JWT_SECOND_PUBLIC_KEY_PEM"),
            (&p256.0, &ec.1, "JWT_SECOND_PRIVATE_KEY_PEM"),
            (&ed.0, &ec.1, "JWT_SECOND_PRIVATE_KEY_PEM"),
            (&p384_pair().0, &ec.1, "not two halves"),
            (&pair().0, &pair().1, "other algorithm"),
            (&ec.0, &ec.0, "private key"),
        ] {
            let cfg = with_second(config(&ed, "", "", ""), &(private.clone(), public.clone()));
            let err = load(&cfg).expect_err(says);
            assert!(err.contains(says), "{err}");
            assert!(!err.contains(ec.0.lines().nth(1).unwrap()));
        }
    }

    /// P-384 keys are read like Ed25519 ones in the lists, and a point off the
    /// curve or a compressed one is refused.
    #[test]
    fn a_p384_public_key_is_read_strictly() {
        let pem = p384_pair().1;
        let key = parse_public_keys("V", &pem).unwrap()[0];
        let JwtPublicKey::P384(point) = key else {
            panic!("a P-384 key")
        };
        assert_eq!(key.kid(), hex::encode(&Sha256::digest(point)[..8]));
        for (at, value) in [(0, 3), (96, point[96] ^ 1)] {
            let mut der = [P384_SPKI_PREFIX.as_slice(), &point].concat();
            der[P384_SPKI_PREFIX.len() + at] = value;
            assert_eq!(JwtPublicKey::from_spki(&der), None);
        }
        let (ring, _) = load(&config(&pair(), &pem, "", "")).unwrap();
        assert_eq!(states(&ring), [JwtKeyState::Active, JwtKeyState::Pending]);
        assert_eq!(ring.signing_algs(), [TokenSigningAlg::EdDsa]);
    }

    /// Unset and empty settings are the same: the active key alone, no warning.
    #[test]
    fn without_the_new_settings_the_ring_is_the_active_key() {
        for blank in ["", " \n"] {
            let (ring, warnings) = load(&config(&pair(), blank, blank, blank)).unwrap();
            assert_eq!(states(&ring), [JwtKeyState::Active]);
            assert!(warnings.is_empty());
            assert_eq!(ring.publication_ends_at(Utc::now()), None);
        }
    }

    /// The deployment files pass every setting, blank when unused. A blank file
    /// or Vault field is unset too, and an absent one leaves the variable alone.
    #[test]
    fn blank_entries_of_the_secret_stores_are_unset() {
        use crate::secrets::{FileSecretProvider, VaultSecretProvider};
        let next = pair().1;
        for (content, state) in [
            (Some(""), None),
            (Some(" \n\n"), None),
            (Some(next.as_str()), Some(JwtKeyState::Pending)),
            (None, None),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let mut fields = std::collections::HashMap::new();
            if let Some(content) = content {
                std::fs::write(dir.path().join(keys::JWT_NEXT_PUBLIC_KEYS_PEM), content).unwrap();
                std::fs::write(dir.path().join(keys::JWT_PREVIOUS_PUBLIC_KEYS_PEM), " ").unwrap();
                fields.insert(
                    keys::JWT_NEXT_PUBLIC_KEYS_PEM.to_owned(),
                    content.to_owned(),
                );
                fields.insert(
                    keys::JWT_PREVIOUS_PUBLIC_KEYS_PEM.to_owned(),
                    " ".to_owned(),
                );
            }
            let providers: [Box<dyn keys::SecretProvider>; 2] = [
                Box::new(FileSecretProvider::new(dir.path())),
                Box::new(VaultSecretProvider::from_values(Default::default(), fields)),
            ];
            for provider in &providers {
                let mut cfg = config(&pair(), "", "", " ");
                cfg.read_rollover_keys(provider.as_ref()).unwrap();
                let (ring, warnings) = load(&cfg).expect("blank is unset");
                let expected: Vec<_> = [JwtKeyState::Active].into_iter().chain(state).collect();
                assert_eq!(states(&ring), expected, "{}", provider.describe());
                assert!(warnings.is_empty());
            }
        }
    }

    /// A field that only the environment sets is used, and named: the store
    /// holds the pair, and a key change there would not carry it along.
    #[test]
    fn a_rollover_key_the_store_lacks_is_named() {
        use crate::secrets::{EnvSecretProvider, FileSecretProvider};
        let (next, previous) = (pair().1, pair().1);
        let read = |provider: &dyn keys::SecretProvider| {
            let mut cfg = config(&pair(), &next, &previous, "");
            let named = cfg.take_rollover_keys(provider).unwrap();
            assert!(cfg.jwt_previous_public_keys_pem.trim() == previous.trim());
            named
        };
        let dir = tempfile::tempdir().unwrap();
        let file = FileSecretProvider::new(dir.path());
        assert_eq!(
            read(&file),
            [
                keys::JWT_NEXT_PUBLIC_KEYS_PEM,
                keys::JWT_PREVIOUS_PUBLIC_KEYS_PEM
            ]
        );
        let stored = dir.path().join(keys::JWT_PREVIOUS_PUBLIC_KEYS_PEM);
        std::fs::write(stored, &previous).unwrap();
        assert_eq!(read(&file), [keys::JWT_NEXT_PUBLIC_KEYS_PEM]);
        assert!(read(&EnvSecretProvider).is_empty());

        let mut unset = config(&pair(), "", " ", "");
        std::fs::remove_file(dir.path().join(keys::JWT_PREVIOUS_PUBLIC_KEYS_PEM)).unwrap();
        assert!(unset.take_rollover_keys(&file).unwrap().is_empty());
    }

    #[test]
    fn several_blocks_per_setting_and_the_active_key_first() {
        let next = format!("{}\r\n{}", pair().1.replace('\n', "\r\n"), pair().1);
        let previous = format!("{}{}", pair().1, pair().1);
        let until = (Utc::now() + Duration::hours(1)).to_rfc3339();
        let active = pair();
        let (ring, warnings) = load(&config(&active, &next, &previous, &until)).unwrap();
        use JwtKeyState::{Active, Pending, Retired};
        assert_eq!(states(&ring), [Active, Pending, Pending, Retired, Retired]);
        assert_eq!(ring.active().kid(), kid_of(&active));
        assert!(warnings.is_empty());
    }

    /// Every malformed value refuses the start, names its variable and shows
    /// nothing of the content.
    #[test]
    fn a_bad_key_names_the_variable_and_not_the_content() {
        let good = pair();
        let ec = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let body = good.1.lines().nth(1).unwrap().to_owned();
        // X25519 has an SPKI of the same length and another OID.
        let x25519 = {
            let mut der = STANDARD.decode(&body).unwrap();
            der[8] = 0x6e;
            STANDARD.encode(der)
        };
        let truncated = &body[..body.len() - 8];
        let block = |b: &str| format!("-----BEGIN PUBLIC KEY-----\n{b}\n-----END PUBLIC KEY-----");
        let bad = [
            "nonsense".to_owned(),
            block(truncated),
            block("%%%"),
            block(&x25519),
            ec.public_key_pem(),
            // A good key does not excuse what follows it.
            format!("{}\nnonsense", good.1),
            format!("{}\n-----BEGIN PUBLIC KEY-----\n{body}", good.1),
        ];
        let active = pair();
        for value in &bad {
            for (cfg, variable) in [
                (config(&active, value, "", ""), "JWT_NEXT_PUBLIC_KEYS_PEM"),
                (
                    config(&active, "", value, ""),
                    "JWT_PREVIOUS_PUBLIC_KEYS_PEM",
                ),
            ] {
                let err = load(&cfg).expect_err("a malformed value must refuse the start");
                assert!(err.contains(&format!("AXIAM__AUTH__{variable}")));
                assert!(!err.contains(truncated) && !err.contains("nonsense"));
            }
        }
        for value in &bad[..5] {
            let cfg = config(&(active.0.clone(), value.clone()), "", "", "");
            let err = load(&cfg).expect_err("a malformed active key must refuse the start");
            assert!(err.contains("AXIAM__AUTH__JWT_PUBLIC_KEY_PEM"));
            let cfg = config(&(value.clone(), active.1.clone()), "", "", "");
            let err = load(&cfg).expect_err("a malformed private key must refuse the start");
            assert!(err.contains("AXIAM__AUTH__JWT_PRIVATE_KEY_PEM"));
        }
    }

    /// 32 bytes that are no point of the curve could never verify anything.
    #[test]
    fn a_key_that_is_no_curve_point_is_refused() {
        // y = 2 has no x on edwards25519.
        let mut der = ED25519_SPKI_PREFIX.to_vec();
        der.extend([2u8]);
        der.extend([0u8; 31]);
        let pem = format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----",
            STANDARD.encode(der)
        );
        assert!(load(&config(&pair(), &pem, "", "")).is_err());
    }

    /// The private half in a public setting refuses the start, also beside a
    /// public key and in the PKCS#1/SEC1 spellings.
    #[test]
    fn a_private_key_in_a_public_setting_is_refused() {
        let (private, public) = pair();
        for value in [
            private.clone(),
            format!("{public}\n{private}"),
            private.replace("PRIVATE KEY", "EC PRIVATE KEY"),
        ] {
            for (cfg, variable) in [
                (config(&pair(), &value, "", ""), "JWT_NEXT_PUBLIC_KEYS_PEM"),
                (
                    config(&pair(), "", &value, ""),
                    "JWT_PREVIOUS_PUBLIC_KEYS_PEM",
                ),
            ] {
                let err = load(&cfg).expect_err("a private key must be refused");
                assert!(err.contains(variable) && err.contains("private key"));
                assert!(!err.contains(private.lines().nth(1).unwrap()));
            }
        }
        let cfg = config(&(private.clone(), private), "", "", "");
        assert!(load(&cfg).is_err(), "nor as the active public key");
    }

    #[test]
    fn the_active_key_listed_again_is_dropped_with_a_warning() {
        let (active, other) = (pair(), pair());
        let both = format!("{}\n{}", active.1, other.1);
        let until = (Utc::now() + Duration::hours(1)).to_rfc3339();
        for (next, previous, until, kept) in [
            (both.as_str(), "", "", JwtKeyState::Pending),
            ("", both.as_str(), until.as_str(), JwtKeyState::Retired),
        ] {
            let (ring, warnings) = load(&config(&active, next, previous, until)).unwrap();
            assert_eq!(states(&ring), [JwtKeyState::Active, kept]);
            assert_eq!(warnings.len(), 1);
            assert!(warnings[0].contains("the active JWT key"));
        }
    }

    /// Going back to the old key: it is the next one again, and must not end in
    /// the middle of the change.
    #[test]
    fn a_key_both_next_and_previous_is_next_with_a_warning() {
        let other = pair().1;
        let (ring, warnings) = load(&config(&pair(), &other, &other, "")).unwrap();
        assert_eq!(states(&ring), [JwtKeyState::Active, JwtKeyState::Pending]);
        assert_eq!(warnings.len(), 1);
    }

    #[test]
    fn two_keys_of_one_kid_are_refused() {
        // A 64-bit collision cannot be made on purpose here, so forge the name.
        let mut keys: Vec<JwtKey> = [JwtKeyState::Active, JwtKeyState::Pending]
            .into_iter()
            .map(|state| JwtKey::new(one_public_key("V", &pair().1).unwrap(), state))
            .collect();
        keys[1].kid = keys[0].kid.clone();
        let err = JwtKeyring::assemble(keys, None).expect_err("one name for two keys");
        assert!(err.contains("same key id"));
    }

    #[test]
    fn the_end_date_is_checked_even_without_a_previous_key() {
        for bad in [
            "tomorrow",
            "2027-01-31",
            "2027-01-31T12:00:00",
            "1801396800",
        ] {
            let err = load(&config(&pair(), "", "", bad)).expect_err("not RFC 3339");
            assert!(err.contains(PREVIOUS_KEYS_UNTIL_VAR));
        }
        assert!(load(&config(&pair(), "", "", "2027-01-31T12:00:00+01:00")).is_ok());
    }

    /// No end date, and one that has passed, are legal; the operator is told.
    #[test]
    fn a_missing_and_a_passed_end_date_are_warnings() {
        let old = pair();
        for (until, says) in [
            (String::new(), "until it is removed"),
            (
                (Utc::now() - Duration::seconds(1)).to_rfc3339(),
                "has passed",
            ),
        ] {
            let (_, warnings) = load(&config(&pair(), "", &old.1, &until)).unwrap();
            assert_eq!(warnings.len(), 1);
            assert!(warnings[0].contains(says));
            assert_eq!(warnings[0].contains("next change"), !until.is_empty());
        }
    }

    /// A date left over from an earlier change would end every old token at the
    /// next one, so the operator hears of it while nothing depends on it yet.
    #[test]
    fn an_end_date_without_a_previous_key_is_a_warning() {
        for (until, says) in [
            (Utc::now() - Duration::seconds(1), "has passed"),
            (Utc::now() + Duration::hours(1), "before the next change"),
        ] {
            let (_, warnings) = load(&config(&pair(), "", "", &until.to_rfc3339())).unwrap();
            assert_eq!(warnings.len(), 1, "{says}");
            assert!(warnings[0].contains(PREVIOUS_KEYS_UNTIL_VAR));
            assert!(warnings[0].contains("no previous key") && warnings[0].contains(says));
        }
    }

    /// A retired key counts up to its end date and not at or after it, for
    /// tokens and in the published set alike.
    #[test]
    fn a_retired_key_ends_at_its_date() {
        let (new, old) = (pair(), pair());
        let until = Utc::now() + Duration::hours(1);
        let (ring, _) = load(&config(&new, "", &old.1, &until.to_rfc3339())).unwrap();
        let published = |now| {
            ring.published(now)
                .map(|k| k.kid().to_owned())
                .collect::<Vec<_>>()
        };
        let before = until - Duration::milliseconds(1);
        assert_eq!(published(before), [kid_of(&new), kid_of(&old)]);
        assert_eq!(ring.publication_ends_at(before), Some(until));

        let named = token(&old, Some(kid_of(&old)));
        let unnamed = token(&old, None);
        for t in [&named, &unnamed] {
            assert!(accepts(&ring, t, before));
        }
        for after in [until, until + Duration::days(1)] {
            assert_eq!(published(after), [kid_of(&new)]);
            assert_eq!(ring.publication_ends_at(after), None);
            for t in [&named, &unnamed] {
                assert!(!accepts(&ring, t, after));
            }
            assert!(accepts(&ring, &token(&new, Some(kid_of(&new))), after));
        }
    }

    /// A named key is the only one tried; an unnamed token is tried with all.
    #[test]
    fn the_kid_selects_the_key_without_a_second_try() {
        let (active, next, stranger) = (pair(), pair(), pair());
        let (ring, _) = load(&config(&active, &next.1, "", "")).unwrap();
        let now = Utc::now();
        for signer in [&active, &next] {
            assert!(accepts(&ring, &token(signer, Some(kid_of(signer))), now));
            assert!(accepts(&ring, &token(signer, None), now));
        }
        assert!(
            !accepts(&ring, &token(&next, Some(kid_of(&active))), now),
            "the named key did not sign it"
        );
        for unknown in [kid_of(&stranger), String::new(), "x".into()] {
            assert!(
                !accepts(&ring, &token(&active, Some(unknown)), now),
                "an unknown key name is not replaced by a key that fits"
            );
        }
        assert!(!accepts(&ring, &token(&stranger, None), now));
    }

    /// The algorithm is the key's: a token that asks for another is refused,
    /// whatever list the caller's `Validation` was made with.
    #[test]
    fn the_token_header_does_not_choose_the_algorithm() {
        let active = pair();
        let (ring, _) = load(&config(&active, "", "", "")).unwrap();
        let JwtPublicKey::Ed25519(raw) = *ring.active().public() else {
            panic!("an Ed25519 key")
        };
        let claims = json!({"sub": "s"});
        for secret in [raw.as_slice(), active.1.as_bytes()] {
            for kid in [Some(kid_of(&active)), None] {
                let mut header = jsonwebtoken::Header::new(Algorithm::HS256);
                header.kid = kid;
                let forged = jsonwebtoken::encode(
                    &header,
                    &claims,
                    &EncodingKey::from_secret(secret).unwrap(),
                )
                .unwrap();
                let mut validation = Validation::new(Algorithm::HS256);
                validation.required_spec_claims.clear();
                let refused = ring
                    .decode::<Value>(&forged, &validation, Utc::now())
                    .expect_err("the public key is no HMAC secret");
                assert!(matches!(refused.kind(), ErrorKind::InvalidAlgorithm));
            }
        }
    }

    /// A configuration that was never resolved behaves like a resolved one, and
    /// never signs with a key its own verification would refuse.
    #[test]
    fn an_unresolved_configuration_does_not_sign_with_a_foreign_key() {
        let active = pair();
        assert!(
            config(&active, "", "", "")
                .keyring()
                .unwrap()
                .signer(None)
                .is_ok()
        );
        for private in [pair().0, "unusable".into()] {
            let ring = config(&(private, active.1.clone()), "", "", "")
                .keyring()
                .expect("the public half is good, so tokens can be verified");
            assert!(accepts(
                &ring,
                &token(&active, Some(kid_of(&active))),
                Utc::now()
            ));
            assert!(ring.signer(None).is_err());
        }
        assert!(
            config(&(active.0, "unusable".into()), "", "", "")
                .keyring()
                .is_err()
        );
    }

    #[test]
    fn debug_shows_names_and_no_key() {
        let active = pair();
        let (ring, _) = load(&config(&active, "", "", "")).unwrap();
        let shown = format!("{ring:?}");
        assert!(shown.contains(&kid_of(&active)));
        assert!(!shown.contains("content"));
    }

    /// The deployment's keys are read here and nowhere else: a second reader
    /// would sign without the pair check, or verify with the active key alone.
    /// The other files that make a key or verify a token are listed: none of them
    /// handles AXIAM's own keys. Test modules, which forge tokens, are left out.
    #[test]
    fn no_other_code_reads_a_jwt_key() {
        const OTHERS_KEYS: [&str; 8] = [
            // The key of the audit evidence.
            "axiam-auth/src/audit_keys.rs",
            // An identity provider's ID token, a partner's token (JWKS).
            "axiam-federation/src/oidc.rs",
            "axiam-federation/src/token_exchange.rs",
            // A client's own key: DPoP proofs, signed requests, assertions.
            "axiam-oauth2/src/ciba_signed_request.rs",
            "axiam-oauth2/src/dpop.rs",
            "axiam-oauth2/src/jose.rs",
            "axiam-oauth2/src/private_key_jwt.rs",
            // The FIDO metadata statement.
            "axiam-pki/src/mds/blob.rs",
        ];
        fn handles_keys(shipped: &str) -> bool {
            let code: String = shipped
                .lines()
                .filter(|line| !line.trim_start().starts_with("//"))
                .flat_map(|line| [line, "\n"])
                .collect();
            let imports_decode = code.split("use jsonwebtoken::").skip(1).any(|import| {
                let names = import.split(';').next().unwrap();
                names
                    .split(|c: char| !c.is_alphanumeric() && c != '_')
                    .any(|name| name == "decode")
            });
            // `from_ed_pem`, `from_ed_der`, `from_jwk` and all the others.
            code.contains("codingKey::from_")
                || code.contains("jsonwebtoken::decode(")
                || code.contains("jsonwebtoken::decode::<")
                || code.contains("jsonwebtoken::crypto::")
                || imports_decode
        }
        for reader in [
            "let k = DecodingKey::from_ed_der(raw);",
            "let k = jsonwebtoken::DecodingKey::from_jwk(&jwk)?;",
            "jsonwebtoken::decode::<Claims>(token, &key, &v)",
            "use jsonwebtoken::{\n    Algorithm, decode,\n};",
        ] {
            assert!(handles_keys(reader), "{reader}");
        }
        assert!(!handles_keys("use jsonwebtoken::{Header, decode_header};"));

        fn walk(dir: &std::path::Path, found: &mut Vec<String>, seen: &mut usize) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    walk(&path, found, seen);
                } else if path.extension().is_some_and(|e| e == "rs")
                    && !path.ends_with("tests.rs")
                    && !path.ends_with("axiam-auth/src/keyring.rs")
                {
                    *seen += 1;
                    let text = std::fs::read_to_string(&path).unwrap();
                    let shipped = text.split("#[cfg(test)]\nmod ").next().unwrap();
                    if handles_keys(shipped) {
                        found.push(path.display().to_string());
                    }
                }
            }
        }
        let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap();
        let (mut found, mut seen) = (Vec::new(), 0);
        for krate in std::fs::read_dir(crates).unwrap() {
            let src = krate.unwrap().path().join("src");
            if src.is_dir() {
                walk(&src, &mut found, &mut seen);
            }
        }
        assert!(seen > 100, "the scan must reach the other crates");
        found.retain(|path| !OTHERS_KEYS.iter().any(|known| path.ends_with(known)));
        assert!(found.is_empty(), "{found:?}");
    }
}

/// This file and the registry agree (CA-05).
#[cfg(test)]
mod crypto_policy_tests {
    use super::*;
    use axiam_core::crypto_policy::{Alg, find};

    #[test]
    fn a_token_is_signed_and_named_as_the_registry_says() {
        let signing = find("jwt-signing").unwrap();
        assert_eq!(signing.allowed, [Alg::Ed25519, Alg::EcdsaP384Sha384]);
        assert_eq!(signing.current, Alg::Ed25519);
        let names = TokenSigningAlg::ALL.map(|alg| Some(alg.as_str()));
        assert_eq!(
            signing
                .allowed
                .iter()
                .map(|a| a.jose_name())
                .collect::<Vec<_>>(),
            names
        );
        for (kind, alg) in [
            (&rcgen::PKCS_ED25519, signing.allowed[0]),
            (&rcgen::PKCS_ECDSA_P384_SHA384, signing.allowed[1]),
        ] {
            signed_and_named(kind, alg);
        }
    }

    fn signed_and_named(kind: &'static rcgen::SignatureAlgorithm, alg: Alg) {
        let pair = rcgen::KeyPair::generate_for(kind).unwrap();
        let config = AuthConfig {
            jwt_private_key_pem: pair.serialize_pem(),
            jwt_public_key_pem: pair.public_key_pem(),
            ..Default::default()
        };
        let claims = serde_json::json!({ "sub": "s" });
        let token = crate::token::sign_logout_token(&claims, None, &config).unwrap();
        let header = jsonwebtoken::decode_header(&token).unwrap();

        assert_eq!(Some(format!("{:?}", header.alg).as_str()), alg.jose_name());

        let naming = find("jwt-key-id").unwrap();
        let digest = match naming.current {
            Alg::Sha256 => Sha256::digest(pair.public_key_raw()),
            other => panic!("{other:?}"),
        };
        let len = naming.parameter("output_bytes").unwrap() as usize;
        assert_eq!(header.kid, Some(hex::encode(&digest[..len])));
    }
}
