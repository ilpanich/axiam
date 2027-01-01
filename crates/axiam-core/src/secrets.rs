//! Where AXIAM's long-lived symmetric keys come from.
//!
//! This is a **port**: layer 0 declares what the rest of the system needs from
//! a key source, and layer 1 supplies the implementations. Nothing here knows
//! about environment variables, files or HTTP.
//!
//! # Why this exists
//!
//! AXIAM's OPAQUE setup key encrypts every tenant's OPRF seed at rest. Losing
//! it makes every registration record in every tenant unopenable; leaking it
//! turns a stolen credential database back into an offline-crackable one, which
//! is the single property the migration from SRP was for.
//!
//! A key that important should not be limited to one delivery mechanism.
//! Environment variables are convenient and also appear in container specs,
//! `/proc/<pid>/environ`, crash dumps and orchestrator APIs. A mounted file is
//! what Docker secrets and Kubernetes `Secret` volumes actually hand you. A KMS
//! is what an operator who cares reaches for, because access there is
//! authenticated, audited and revocable rather than being a string that was
//! copied somewhere once.
//!
//! Inverting the dependency lets a deployment choose, and lets a new source be
//! added without touching a line of authentication code.
//!
//! # Why this trait is synchronous
//!
//! Keys are resolved **once, during composition** — never on a request path.
//! A provider that needs to talk to the network does so while it is being
//! *built* (see `axiam_auth::secrets::VaultSecretProvider::fetch`) and then
//! answers from memory.
//!
//! That is not a shortcut, it is the behaviour worth having: it keeps a KMS off
//! the login hot path entirely, and it makes a KMS outage fail at startup —
//! loudly, before any traffic — rather than turning into intermittent login
//! failures an hour later. It also keeps the trait object-safe without a
//! proc-macro, which matters because the composition root picks an
//! implementation at runtime.
//!
//! # What a provider is not responsible for
//!
//! Deciding whether a missing key is fatal. A provider reports `Ok(None)` for
//! "this key is not configured" and reserves `Err` for "it is configured and I
//! could not get it" — a distinction the caller needs, because the first means
//! *fall back to password login* and the second means *fail closed*. Collapsing
//! them would let a Vault outage look like a deliberate decision to run without
//! OPAQUE.

use zeroize::Zeroizing;

use crate::error::AxiamResult;

/// The OPAQUE session-sealing key. Rotating it invalidates in-flight exchanges
/// and nothing else.
pub const OPAQUE_SESSION_KEY: &str = "opaque_session_key";

/// The OPAQUE setup key, which encrypts every tenant's OPRF seed at rest.
///
/// **Losing it requires a password reset for every user in every tenant.**
pub const OPAQUE_SETUP_KEY: &str = "opaque_setup_key";

/// Encrypts TOTP/MFA secrets at rest.
pub const MFA_ENCRYPTION_KEY: &str = "mfa_encryption_key";

/// Encrypts federated identity-provider client secrets at rest.
pub const FEDERATION_ENCRYPTION_KEY: &str = "federation_encryption_key";

/// Encrypts stored email addresses at rest.
pub const EMAIL_ENCRYPTION_KEY: &str = "email_encryption_key";

/// Encrypts each tenant's directory (LDAP / Active Directory) bind secret at
/// rest (G-3, decision D-15).
///
/// **Optional.** Without it the directory feature is unavailable: creating or
/// updating a directory configuration fails closed with an error naming this
/// key, exactly as OPAQUE does without its keys. It is never refused at boot,
/// because a deployment that does not use a directory has no reason to hold one.
///
/// Losing it makes every stored bind secret unopenable; the remedy is to
/// re-enter each one (the directory itself is untouched). Leaking it is
/// worth little without the database, but together they yield a service
/// account with read access to the tenant's directory.
pub const DIRECTORY_ENCRYPTION_KEY: &str = "directory_encryption_key";

/// Encrypts CA private keys at rest.
///
/// Ranks with the token signing key for blast radius: a leaked CA key means an
/// attacker can mint certificates every mTLS client in the tenant will trust.
pub const PKI_ENCRYPTION_KEY: &str = "pki_encryption_key";

/// HMAC-SHA256 master key authenticating AMQP message payloads.
///
/// Signing is mandatory and there is no unsigned code path, so an absent key is
/// a startup failure in a release build. It is a 256-bit key here and a hex
/// string in `AmqpConfig::signing_key`; the composition root encodes it, which
/// is the right place for that adaptation — the port describes what the secret
/// *is*, not how one consumer spells it.
pub const AMQP_SIGNING_KEY: &str = "amqp_signing_key";

/// HMAC-SHA256 pepper for GDPR audit pseudonymisation.
///
/// Losing it makes existing audit pseudonyms unlinkable to any future one,
/// which breaks the audit trail rather than any login.
pub const GDPR_PSEUDONYM_PEPPER: &str = "gdpr_pseudonym_pepper";

/// HMAC-SHA256 key deriving the SAML identity provider's persistent pairwise
/// `NameID` (G-2, decision D-22).
///
/// **Optional**, and only for a deployment that issues SAML assertions with the
/// persistent `NameID` policy (the default per service provider). Without it
/// such a sign-in is refused, never answered with a weaker identifier.
///
/// **It must never rotate.** Every service provider keys its accounts on the
/// identifiers it derives; a new key gives every user a new, unknown account at
/// every SP. Losing it is the same outage with no way back. Leaking it lets the
/// holder compute which identifier a known user has at a known SP (linking
/// accounts across SPs), but signs nothing: forging an assertion still needs
/// the tenant's signing key.
pub const SAML_PAIRWISE_KEY: &str = "saml_pairwise_key";

/// The previous [`MFA_ENCRYPTION_KEY`], which still opens stored values while the
/// key is being changed (#1105). As for every key in [`PREVIOUS_KEYS`]: optional,
/// absent outside a key change, and blank means absent.
pub const MFA_ENCRYPTION_KEY_PREVIOUS: &str = "mfa_encryption_key_previous";

/// The previous [`FEDERATION_ENCRYPTION_KEY`].
pub const FEDERATION_ENCRYPTION_KEY_PREVIOUS: &str = "federation_encryption_key_previous";

/// The previous [`EMAIL_ENCRYPTION_KEY`].
pub const EMAIL_ENCRYPTION_KEY_PREVIOUS: &str = "email_encryption_key_previous";

/// The previous [`DIRECTORY_ENCRYPTION_KEY`].
pub const DIRECTORY_ENCRYPTION_KEY_PREVIOUS: &str = "directory_encryption_key_previous";

/// The previous [`PKI_ENCRYPTION_KEY`].
pub const PKI_ENCRYPTION_KEY_PREVIOUS: &str = "pki_encryption_key_previous";

/// The previous [`OPAQUE_SETUP_KEY`]. **Losing the setup key before every tenant's
/// setup is rewritten under the new one is still a password reset for everyone.**
pub const OPAQUE_SETUP_KEY_PREVIOUS: &str = "opaque_setup_key_previous";

/// The previous [`OPAQUE_SESSION_KEY`], so that exchanges under way survive a
/// change of it. Nothing under this key is stored.
pub const OPAQUE_SESSION_KEY_PREVIOUS: &str = "opaque_session_key_previous";

/// The keys that exist only while another one is being changed. A provider answers
/// `None` for a blank one: outside a change, the template of a Secret has nothing
/// to put there. A blank value of any other key stays an error.
pub const PREVIOUS_KEYS: &[&str] = &[
    MFA_ENCRYPTION_KEY_PREVIOUS,
    FEDERATION_ENCRYPTION_KEY_PREVIOUS,
    EMAIL_ENCRYPTION_KEY_PREVIOUS,
    DIRECTORY_ENCRYPTION_KEY_PREVIOUS,
    PKI_ENCRYPTION_KEY_PREVIOUS,
    OPAQUE_SETUP_KEY_PREVIOUS,
    OPAQUE_SESSION_KEY_PREVIOUS,
];

/// Every 256-bit key this port defines, for providers that preload.
pub const ALL_KEYS: &[&str] = &[
    OPAQUE_SESSION_KEY,
    OPAQUE_SETUP_KEY,
    MFA_ENCRYPTION_KEY,
    FEDERATION_ENCRYPTION_KEY,
    EMAIL_ENCRYPTION_KEY,
    DIRECTORY_ENCRYPTION_KEY,
    GDPR_PSEUDONYM_PEPPER,
    PKI_ENCRYPTION_KEY,
    AMQP_SIGNING_KEY,
    SAML_PAIRWISE_KEY,
    MFA_ENCRYPTION_KEY_PREVIOUS,
    FEDERATION_ENCRYPTION_KEY_PREVIOUS,
    EMAIL_ENCRYPTION_KEY_PREVIOUS,
    DIRECTORY_ENCRYPTION_KEY_PREVIOUS,
    PKI_ENCRYPTION_KEY_PREVIOUS,
    OPAQUE_SETUP_KEY_PREVIOUS,
    OPAQUE_SESSION_KEY_PREVIOUS,
];

/// The password pepper, Argon2id's `secret` input.
///
/// Text rather than 32 bytes, and deliberately so: hashes made up to 1.7 have
/// it in front of the password. **Changing it without
/// [`AUTH_PEPPER_PREVIOUS`] invalidates every stored password hash.**
pub const AUTH_PEPPER: &str = "auth_pepper";

/// The other pepper that passwords and client secrets still verify under
/// during a rotation of [`AUTH_PEPPER`] (CA-02). Optional, and absent outside
/// a rotation.
pub const AUTH_PEPPER_PREVIOUS: &str = "auth_pepper_previous";

/// The Ed25519 private key AXIAM signs tokens with, PEM-encoded.
///
/// The single most valuable secret in the system: holding it means being able
/// to mint a token for any principal in any tenant.
pub const JWT_PRIVATE_KEY_PEM: &str = "jwt_private_key_pem";

/// The matching public key, PEM-encoded. Not secret, but it travels with the
/// private key and a mismatched pair is a confusing outage.
pub const JWT_PUBLIC_KEY_PEM: &str = "jwt_public_key_pem";

/// The public half of the **next** JWT signing key, one or more PEM blocks
/// (#1104). Optional, and absent outside a key change. Not secret; it is here so
/// that a key change is one write to the store that holds the active pair.
pub const JWT_NEXT_PUBLIC_KEYS_PEM: &str = "jwt_next_public_keys_pem";

/// The public half of the **previous** JWT signing key, one or more PEM blocks
/// (#1104). Optional, as [`JWT_NEXT_PUBLIC_KEYS_PEM`]. Never the private half,
/// which can be destroyed as soon as nothing signs with it.
pub const JWT_PREVIOUS_PUBLIC_KEYS_PEM: &str = "jwt_previous_public_keys_pem";

/// The private half of a **second** JWT signing key, PEM-encoded (#1109).
/// Optional. It is of the other algorithm than [`JWT_PRIVATE_KEY_PEM`] and signs
/// the ID and logout tokens of clients that registered for that algorithm.
pub const JWT_SECOND_PRIVATE_KEY_PEM: &str = "jwt_second_private_key_pem";

/// The public half of [`JWT_SECOND_PRIVATE_KEY_PEM`]. Set both or neither.
pub const JWT_SECOND_PUBLIC_KEY_PEM: &str = "jwt_second_public_key_pem";

/// The P-384 private key that signs batches of the audit log, PEM-encoded
/// (TA-25). Optional; the log is signed once it is set.
///
/// Its own key and not the JWT key: a token key is exchanged often and its old
/// public half may go after minutes, while this one's must verify for as long as
/// the log is kept. Nor is every holder of the one to hold the other.
pub const AUDIT_SIGNING_KEY_PEM: &str = "audit_signing_key_pem";

/// The public halves of earlier [`AUDIT_SIGNING_KEY_PEM`]s, one or more PEM
/// blocks. **Keep each for as long as the audit log is**: without it what that
/// key signed cannot be verified.
pub const AUDIT_PREVIOUS_PUBLIC_KEYS_PEM: &str = "audit_previous_public_keys_pem";

/// The SurrealDB username AXIAM signs in with.
///
/// Not a key and not a password, but it travels with one and belongs in the
/// same place: a deployment that keeps its datastore password in Vault and its
/// username in a ConfigMap has told an attacker half of a credential for no
/// gain (T-132's follow-up).
pub const DB_USERNAME: &str = "db_username";

/// The SurrealDB password AXIAM signs in with.
///
/// Read-write access to every tenant's data. Ranks with the token signing key
/// for blast radius, and until this port carried it, it was the one secret
/// still required to be in the container spec.
pub const DB_PASSWORD: &str = "db_password";

/// The AMQP broker URL, credentials included.
///
/// The whole URL rather than a username and a password, because that is the
/// shape `AmqpConfig` takes and splitting it here would mean reassembling it at
/// the composition root against a format the broker defines. It carries the
/// credential inline, which is exactly why its `Debug` redacts.
pub const AMQP_URL: &str = "amqp_url";

/// Every text secret this port defines, for providers that preload.
pub const ALL_SECRETS: &[&str] = &[
    AUTH_PEPPER,
    AUTH_PEPPER_PREVIOUS,
    JWT_PRIVATE_KEY_PEM,
    JWT_PUBLIC_KEY_PEM,
    JWT_SECOND_PRIVATE_KEY_PEM,
    JWT_SECOND_PUBLIC_KEY_PEM,
    JWT_NEXT_PUBLIC_KEYS_PEM,
    JWT_PREVIOUS_PUBLIC_KEYS_PEM,
    AUDIT_SIGNING_KEY_PEM,
    AUDIT_PREVIOUS_PUBLIC_KEYS_PEM,
    DB_USERNAME,
    DB_PASSWORD,
    AMQP_URL,
];

/// The environment variable each of the three datastore and broker credentials
/// is read from when the provider does not supply it (T-132's follow-up).
///
/// These are the **existing, shipped** variable names, and they keep their
/// existing spellings — `AXIAM__DB__USERNAME`, not `AXIAM__AUTH__DB_USERNAME`.
/// Renaming a variable every deployment already sets, to tidy a namespace, is a
/// breaking change dressed as housekeeping.
///
/// Declared here rather than in the `env` provider because two places consult
/// it: the provider, which resolves a logical name to a variable, and the
/// composition root, which reports at `WARN` that a value arrived from the
/// environment on a deployment that configured a different provider. Two copies
/// of that table is how the warning ends up naming a variable nobody reads.
#[must_use]
pub fn env_var_override(name: &str) -> Option<&'static str> {
    match name {
        DB_USERNAME => Some("AXIAM__DB__USERNAME"),
        DB_PASSWORD => Some("AXIAM__DB__PASSWORD"),
        AMQP_URL => Some("AXIAM__AMQP__URL"),
        _ => None,
    }
}

/// The environment variable the `env` provider reads a logical key from.
///
/// The single definition of that mapping. It lives here, beside the override
/// table it consults, so that a crate which only has to *name* the variable in
/// a message does not have to depend on the provider that reads it — and, more
/// to the point, so there is exactly one answer to "which variable is this?".
/// A message that names a variable nobody reads is worse than no message: the
/// operator sets it, nothing changes, and the fault looks like the feature.
#[must_use]
pub fn env_var_name(name: &str) -> String {
    env_var_override(name)
        .map(str::to_owned)
        .unwrap_or_else(|| format!("AXIAM__AUTH__{}", name.to_uppercase()))
}

/// A source of 256-bit symmetric keys, addressed by a stable logical name.
///
/// Names are logical (`opaque_setup_key`), not physical: translating one into
/// an environment variable, a path or a KMS secret is the provider's job. That
/// is what lets a deployment change where its keys live without any caller
/// learning about it.
pub trait SecretProvider: Send + Sync {
    /// Fetch the 256-bit key registered under `name`.
    ///
    /// Returns `Ok(None)` when the key is genuinely not configured, and `Err`
    /// when it is configured but could not be retrieved or is malformed. See
    /// the module docs for why those must not be collapsed.
    fn get_key(&self, name: &str) -> AxiamResult<Option<[u8; 32]>>;

    /// Fetch the text secret registered under `name`.
    ///
    /// Separate from [`Self::get_key`] because not every secret is 32 bytes:
    /// the password pepper is free text, and the token signing key is a PEM
    /// document. Forcing them through a `[u8; 32]` would mean hex-encoding a
    /// PEM, which is the kind of indirection that gets an operator's key
    /// rejected for a reason no error message explains.
    ///
    /// The value is returned in a [`Zeroizing`] wrapper so a caller that drops
    /// it does not leave it in a freed heap page. That is a small control, not
    /// a strong one — the secret is about to live in the process anyway.
    fn get_secret(&self, name: &str) -> AxiamResult<Option<Zeroizing<String>>>;

    /// A short label for logs and startup diagnostics, e.g. `"env"`.
    ///
    /// Present so an operator reading a log line can tell *which* source
    /// answered — the commonest OPAQUE misconfiguration is believing a key came
    /// from somewhere it did not.
    fn describe(&self) -> &'static str;
}

#[cfg(test)]
mod credential_tests {
    use super::*;

    /// The three datastore and broker credentials keep the variable names
    /// every shipped deployment already sets. Renaming one to tidy the
    /// namespace would break every `docker-compose.yml`, k8s manifest and CI
    /// job in the field, for no security gain.
    #[test]
    fn the_three_credentials_keep_their_shipped_variable_names() {
        assert_eq!(env_var_override(DB_USERNAME), Some("AXIAM__DB__USERNAME"));
        assert_eq!(env_var_override(DB_PASSWORD), Some("AXIAM__DB__PASSWORD"));
        assert_eq!(env_var_override(AMQP_URL), Some("AXIAM__AMQP__URL"));
    }

    /// And nothing else gets an override. A key that quietly acquired one
    /// would be read from a variable nobody documented, and the composition
    /// root's warning would name a different one from the provider's read.
    #[test]
    fn no_other_secret_has_an_environment_override() {
        for name in ALL_KEYS
            .iter()
            .chain(&[AUTH_PEPPER, JWT_PRIVATE_KEY_PEM, JWT_PUBLIC_KEY_PEM])
        {
            assert_eq!(
                env_var_override(name),
                None,
                "{name} must use the default AXIAM__AUTH__ spelling"
            );
        }
    }

    /// Absent from `ALL_KEYS`, a previous key would never be fetched from Vault,
    /// and a key change there would lose every value of the old key.
    #[test]
    fn every_previous_key_belongs_to_a_key_and_is_preloaded() {
        for name in PREVIOUS_KEYS {
            let current = name.strip_suffix("_previous").unwrap();
            assert!(ALL_KEYS.contains(&current), "{name}");
            assert!(ALL_KEYS.contains(name), "{name}");
        }
        // The five that encrypt stored values, and the two of OPAQUE.
        assert_eq!(PREVIOUS_KEYS.len(), 7);
        assert_eq!(
            env_var_name(MFA_ENCRYPTION_KEY_PREVIOUS),
            "AXIAM__AUTH__MFA_ENCRYPTION_KEY_PREVIOUS"
        );
    }

    /// The three are in `ALL_SECRETS`, which is what makes a preloading
    /// provider fetch them in the round trip it already makes. Absent from
    /// that list, a Vault deployment would answer `None` for all three and
    /// silently fall back to the environment — passing every test that only
    /// checks the mapping.
    #[test]
    fn the_three_credentials_are_preloaded_with_everything_else() {
        for name in [DB_USERNAME, DB_PASSWORD, AMQP_URL] {
            assert!(
                ALL_SECRETS.contains(&name),
                "{name} must be in ALL_SECRETS or no preloading provider fetches it"
            );
        }
        // And the originals are still there — this list grew, it did not move.
        for name in [
            AUTH_PEPPER,
            AUTH_PEPPER_PREVIOUS,
            JWT_PRIVATE_KEY_PEM,
            JWT_PUBLIC_KEY_PEM,
            JWT_SECOND_PRIVATE_KEY_PEM,
            JWT_SECOND_PUBLIC_KEY_PEM,
            JWT_NEXT_PUBLIC_KEYS_PEM,
            JWT_PREVIOUS_PUBLIC_KEYS_PEM,
            AUDIT_SIGNING_KEY_PEM,
            AUDIT_PREVIOUS_PUBLIC_KEYS_PEM,
        ] {
            assert!(ALL_SECRETS.contains(&name));
        }
    }
}

#[cfg(test)]
mod env_name_tests {
    use super::*;

    /// The three shipped spellings are the exception, and stay the exception.
    #[test]
    fn the_overridden_three_keep_their_shipped_spellings() {
        assert_eq!(env_var_name(DB_USERNAME), "AXIAM__DB__USERNAME");
        assert_eq!(env_var_name(DB_PASSWORD), "AXIAM__DB__PASSWORD");
        assert_eq!(env_var_name(AMQP_URL), "AXIAM__AMQP__URL");
    }

    /// Everything else is `AXIAM__AUTH__<KEY>`, uppercased — the rule the
    /// deployment documentation now states in one sentence.
    #[test]
    fn every_other_key_is_auth_prefixed() {
        for name in ALL_KEYS.iter().chain(ALL_SECRETS.iter()) {
            if env_var_override(name).is_some() {
                continue;
            }
            assert_eq!(
                env_var_name(name),
                format!("AXIAM__AUTH__{}", name.to_uppercase()),
                "`{name}` does not follow the documented rule"
            );
        }
    }

    /// The directory key (G-3, D-15) is a 256-bit key like the others, read
    /// from the documented variable, and in `ALL_KEYS` so that a preloading
    /// provider fetches it in the round trip it already makes. Absent from
    /// that list a Vault deployment would answer `None` and the feature would
    /// be silently unavailable.
    /// The SAML pairwise-identifier key (G-2, D-22): the same shape, for the
    /// same reason — absent from `ALL_KEYS`, a Vault deployment would answer
    /// `None` and every persistent-`NameID` sign-on would be refused.
    #[test]
    fn the_saml_pairwise_key_is_a_preloaded_auth_prefixed_key() {
        assert_eq!(SAML_PAIRWISE_KEY, "saml_pairwise_key");
        assert!(ALL_KEYS.contains(&SAML_PAIRWISE_KEY));
        assert_eq!(
            env_var_name(SAML_PAIRWISE_KEY),
            "AXIAM__AUTH__SAML_PAIRWISE_KEY"
        );
    }

    #[test]
    fn the_directory_key_is_a_preloaded_auth_prefixed_key() {
        assert_eq!(DIRECTORY_ENCRYPTION_KEY, "directory_encryption_key");
        assert!(ALL_KEYS.contains(&DIRECTORY_ENCRYPTION_KEY));
        assert_eq!(
            env_var_name(DIRECTORY_ENCRYPTION_KEY),
            "AXIAM__AUTH__DIRECTORY_ENCRYPTION_KEY"
        );
    }
}
