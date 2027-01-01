//! Password hashing and verification with Argon2id, and the server pepper.
//!
//! # Stored formats
//!
//! | Written by | Stored string | Argon2 input |
//! |---|---|---|
//! | 1.8 and later, with a pepper | `v2.<pepper version>$argon2id$v=19$…` | the password; the pepper is Argon2's `secret` |
//! | up to 1.7, with a pepper | `$argon2id$v=19$…` | pepper and password concatenated |
//! | any version, without a pepper | `$argon2id$v=19$…` | the password |
//!
//! The first form is only written with a pepper, so a deployment without one
//! stores what it always did. Every form keeps verifying, and
//! [`upgrade_after_sign_in`] rewrites what is not in the current form.
//!
//! 1.7 cannot read the first form. A deployment that may have to go back keeps
//! the second one as its current form for a while
//! ([`AuthConfig::password_hash_1_7_compat`](crate::config::AuthConfig::password_hash_1_7_compat)).
//! That is why every hash that is stored comes from [`Peppers::hash`] on
//! `AuthConfig::peppers()`; a test looks for any other way.
//!
//! The pepper version is for people and for counting what a rotation has left
//! to do: verification tries every configured pepper whatever the tag says, so
//! a wrong tag can neither refuse a right password nor accept a wrong one.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use argon2::{Argon2, PasswordHasher, PasswordVerifier};
use axiam_core::repository::UserRepository;
use secrecy::{ExposeSecret, SecretString};
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::AuthError;

/// What a stored hash whose pepper is Argon2's `secret` input starts with,
/// before the pepper version.
const TAG_PREFIX: &str = "v2.";

/// The least a stored hash may ask for. Every version of AXIAM wrote exactly
/// these costs; a weaker hash was not written by AXIAM and is refused. Raising
/// [`production_params`] must not raise this: old hashes have to verify once
/// more to be upgraded.
const FLOOR_M_COST: u32 = 19456;
const FLOOR_T_COST: u32 = 2;
const FLOOR_OUTPUT_LEN: usize = 32;

/// Argon2id runs of this process, for the tests that hold the cost of an
/// attempt equal for every account.
static ARGON2_RUNS: AtomicU64 = AtomicU64::new(0);

/// See [`ARGON2_RUNS`].
#[doc(hidden)]
pub fn argon2_runs() -> u64 {
    ARGON2_RUNS.load(Ordering::SeqCst)
}

/// Argon2id hash used for timing equalization on user-not-found /
/// unknown-account branches (SEC-026). Generated once per process by
/// [`hash_password`] on a random value, so it carries exactly
/// [`production_params`] and cannot drift from the hashes AXIAM stores
/// (SA-07 / C3). Shared by `AuthService` and `PasswordResetService`.
///
/// The plaintext is irrelevant: the verify's result is always discarded, and
/// its cost depends only on the Argon2 parameters encoded in the hash and on
/// how many peppers are configured. Use [`equalising_dummy_verify`] rather
/// than verifying against it.
///
/// Initialisation cannot fail for the static, valid parameters and a random
/// UUID input (`Params::new(19456, 2, 1)` is in range; hashing a short
/// password with an OS-RNG salt has no failure path), so `expect` documents an
/// invariant rather than a runtime risk. It also runs on first use, which
/// [`warm_up_equalisation`] pre-empts at server start; it never takes request
/// input.
///
/// The dummy is hashed without a pepper while the equalising verify uses the
/// configured ones (Q-12). That does not change the cost: Argon2's cost is
/// fixed by the parameters (`m`, `t`, `p`) encoded in the hash, not by the
/// length of its input or secret, and [`Peppers::verify`] runs once for each
/// configured pepper in every stored form. The verify simply fails, as
/// intended, and its result is discarded.
fn dummy_hash() -> &'static str {
    dummy_hash_cell().get_or_init(|| {
        hash_password(&Uuid::new_v4().simple().to_string(), None)
            .expect("hashing a random value with the static production Argon2 params cannot fail")
    })
}

fn dummy_hash_cell() -> &'static OnceLock<String> {
    static HASH: OnceLock<String> = OnceLock::new();
    &HASH
}

/// Force the timing-equalisation dummy hash and probe, and the versions of the
/// configured peppers, to be computed now (Q-11 / S-12). Without this, the
/// first unknown-user / locked-account / `ValidateCredentials` refusal after a
/// process start pays an extra hash, a one-shot timing oracle per restart.
/// Call once at server start.
pub fn warm_up_equalisation(peppers: &Peppers) {
    let _ = dummy_hash();
    let _ = dummy_probe();
    for pepper in peppers.configured().into_iter().flatten() {
        let _ = pepper_tag(pepper);
    }
}

/// Whether the dummy hash has been built (test probe for the warm-up).
#[cfg(test)]
pub(crate) fn dummy_hash_initialised() -> bool {
    dummy_hash_cell().get().is_some()
}

/// The probe the timing-equalising verify feeds to Argon2: random per
/// process, stable within one, so no literal flows into the password sink.
fn dummy_probe() -> &'static str {
    static PROBE: OnceLock<String> = OnceLock::new();
    PROBE.get_or_init(|| Uuid::new_v4().simple().to_string())
}

/// One full verify against [`dummy_hash`], result discarded.
///
/// Called on branches that would otherwise skip the hash (unknown user,
/// unknown address, an account serving a lockout, every refusal of gRPC
/// `ValidateCredentials`), so they cost what the real branch costs: one
/// Argon2id run, two while a previous pepper is configured. The cost
/// is fixed by the parameters baked into the dummy hash, not by the probe, so the
/// probe is a runtime value rather than a literal. This is CPU-bound and
/// blocking: callers run it under `spawn_blocking` and a crypto permit — the
/// same permit, acquired the same way, as the verify it stands in for, or the
/// `503` it answers under saturation becomes the oracle (T-469).
pub fn equalising_dummy_verify(peppers: &Peppers) {
    let _ = peppers.verify(dummy_probe(), dummy_hash());
}

/// The single source of the Argon2id cost parameters for every hash AXIAM
/// writes, and for the timing-equalising dummy hash (SA-07): they cannot drift.
///
/// OWASP ASVS recommended: m=19456 (19 MiB), t=2, p=1.
fn production_params() -> Result<argon2::Params, AuthError> {
    argon2::Params::new(19456, 2, 1, None)
        .map_err(|e| AuthError::Crypto(format!("argon2 params: {e}")))
}

fn argon2id(secret: Option<&str>, params: argon2::Params) -> Result<Argon2<'_>, AuthError> {
    Argon2::new_with_secret(
        secret.unwrap_or_default().as_bytes(),
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        params,
    )
    .map_err(|e| AuthError::Crypto(format!("argon2 setup: {e}")))
}

/// The tag of a hash whose secret is `pepper`: [`TAG_PREFIX`] and the pepper
/// version, eight hex digits computed from the pepper, so that nobody has to
/// number the peppers and a rotation cannot forget to.
///
/// The version is stored beside the hashes and lets a reader of the database
/// test guesses of the pepper. It is therefore itself an Argon2id output, at
/// twice the cost of a password hash: a guess is never cheaper to test than
/// against a hash whose password the reader knows, their own for instance. A
/// pepper from a random generator is out of reach either way.
///
/// Computed once per pepper and process: the cache is keyed by the pepper
/// itself, which the configuration keeps in memory for as long, so no other
/// digest of it is ever taken. Changing how the version is computed changes
/// every version and rewrites every hash at its owner's next sign-in.
fn pepper_tag(pepper: &str) -> Result<String, AuthError> {
    static TAGS: Mutex<Vec<(SecretString, String)>> = Mutex::new(Vec::new());

    let mut tags = TAGS.lock().unwrap_or_else(PoisonError::into_inner);
    let is_this = |known: &SecretString| -> bool {
        known
            .expose_secret()
            .as_bytes()
            .ct_eq(pepper.as_bytes())
            .into()
    };
    if let Some((_, tag)) = tags.iter().find(|(known, _)| is_this(known)) {
        return Ok(tag.clone());
    }
    let params = argon2::Params::new(19456, 4, 1, None)
        .map_err(|e| AuthError::Crypto(format!("argon2 params: {e}")))?;
    let mut version = [0u8; 4];
    argon2id(None, params)?
        .hash_password_into(
            pepper.as_bytes(),
            b"axiam password pepper version",
            &mut version,
        )
        .map_err(|e| AuthError::Crypto(format!("pepper version: {e}")))?;
    let tag = format!("{TAG_PREFIX}{}", hex::encode(version));
    tags.push((SecretString::from(pepper.to_owned()), tag.clone()));
    Ok(tag)
}

/// Hash a password with Argon2id using OWASP-recommended parameters.
///
/// `pepper`, when there is one, is Argon2's `secret` input, and the result
/// names its version (see the module documentation). An empty pepper is no
/// pepper. A fresh 16-byte salt is drawn from the OS RNG for each call by
/// `PasswordHasher::hash_password` itself.
///
/// For tests and tools. Code that stores a password uses [`Peppers::hash`],
/// which knows the configured form.
pub fn hash_password(password: &str, pepper: Option<&str>) -> Result<String, AuthError> {
    let pepper = pepper.filter(|p| !p.is_empty());
    let hash = argon2_hash(password, pepper)?;
    match pepper {
        Some(p) => Ok(format!("{}{hash}", pepper_tag(p)?)),
        None => Ok(hash),
    }
}

/// One Argon2id run with a fresh salt, as a PHC string.
fn argon2_hash(input: &str, secret: Option<&str>) -> Result<String, AuthError> {
    ARGON2_RUNS.fetch_add(1, Ordering::SeqCst);
    argon2id(secret, production_params()?)?
        .hash_password(input.as_bytes())
        .map(|hash| hash.to_string())
        .map_err(|e| AuthError::Crypto(format!("hash error: {e}")))
}

/// What Argon2 hashes in the form of 1.7: the pepper in front of the password.
fn concatenated(pepper: &str, password: &str) -> Zeroizing<String> {
    Zeroizing::new(format!("{pepper}{password}"))
}

/// What [`Peppers::verify`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordVerdict {
    /// Not the password of this hash.
    Mismatch,
    /// The password, and the hash is what [`Peppers::hash`] writes today.
    Match,
    /// The password, but the hash has another pepper, form or cost than
    /// [`Peppers::hash`] writes today: see [`upgrade_after_sign_in`].
    MatchNeedsUpgrade,
}

impl PasswordVerdict {
    /// Whether the password verified.
    #[must_use]
    pub fn is_match(self) -> bool {
        self != Self::Mismatch
    }
}

/// The pepper passwords are hashed with, and during a rotation the other one
/// they may still be stored under
/// ([`AuthConfig::peppers`](crate::config::AuthConfig::peppers)).
///
/// `Debug` redacts both.
#[derive(Debug, Clone, Default)]
pub struct Peppers {
    current: Option<SecretString>,
    previous: Option<SecretString>,
    form_of_1_7: bool,
}

impl Peppers {
    /// An empty value is no pepper.
    #[must_use]
    pub fn new(current: Option<SecretString>, previous: Option<SecretString>) -> Self {
        let set = |p: &SecretString| !p.expose_secret().is_empty();
        Self {
            current: current.filter(set),
            previous: previous.filter(set),
            form_of_1_7: false,
        }
    }

    /// With `on`, [`Self::hash`] writes the form that 1.7 and earlier read, and
    /// [`Self::verify`] takes that form for the current one
    /// ([`AuthConfig::password_hash_1_7_compat`](crate::config::AuthConfig::password_hash_1_7_compat)).
    #[must_use]
    pub fn in_the_form_of_1_7(mut self, on: bool) -> Self {
        self.form_of_1_7 = on;
        self
    }

    /// What one verify tries: the current pepper, which may be "none", and the
    /// previous one if there is one.
    fn configured(&self) -> Vec<Option<&str>> {
        let current = self.current.as_ref().map(|p| p.expose_secret());
        let previous = self.previous.as_ref().map(|p| p.expose_secret());
        std::iter::once(current).chain(previous.map(Some)).collect()
    }

    /// The hash to store for a password: under the current pepper, in the
    /// configured form. Everything that stores a password calls this.
    pub fn hash(&self, password: &str) -> Result<String, AuthError> {
        match self.current.as_ref().map(|p| p.expose_secret()) {
            Some(pepper) if self.form_of_1_7 => argon2_hash(&concatenated(pepper, password), None),
            pepper => hash_password(password, pepper),
        }
    }

    /// Verify a plaintext password against a stored hash in any form AXIAM
    /// has written.
    ///
    /// Costs one Argon2id run for each configured pepper, whatever the hash
    /// looks like and whichever pepper matches: stopping early, or trusting
    /// the tag, would let the response time tell an account that has not been
    /// upgraded from one that has, and either from an unknown name.
    ///
    /// A hash weaker than the floor is a mismatch, at the same cost. `Err` is
    /// for a stored value that is no Argon2 hash at all.
    pub fn verify(&self, password: &str, stored: &str) -> Result<PasswordVerdict, AuthError> {
        let (tag, phc) = split_tag(stored);
        let mut hash = argon2::PasswordHash::new(phc)
            .map_err(|e| AuthError::Crypto(format!("invalid hash format: {e}")))?;
        let acceptable = meets_floor(&hash);
        if !acceptable {
            tracing::warn!("a stored password hash is weaker than the policy floor: refused");
            hash = argon2::PasswordHash::new(dummy_hash())
                .map_err(|e| AuthError::Crypto(format!("invalid hash format: {e}")))?;
        }

        let mut verified_by = None;
        let mut known_version = tag.is_none();
        let mut current_tag = None;
        for (slot, pepper) in self.configured().into_iter().enumerate() {
            let slot_tag = pepper.map(pepper_tag).transpose()?;
            known_version |= slot_tag.as_deref() == tag;
            if argon2_verify(password, pepper, tag.is_some(), &hash)? && acceptable {
                verified_by.get_or_insert(slot);
            }
            if slot == 0 {
                current_tag = slot_tag.filter(|_| !self.form_of_1_7);
            }
        }
        if !known_version {
            tracing::warn!(
                pepper_version = tag,
                "a stored password hash names a pepper version that is neither the current nor \
                 the previous pepper of this server: its password cannot verify"
            );
        }

        Ok(match verified_by {
            None => PasswordVerdict::Mismatch,
            Some(0) if current_tag.as_deref() == tag && has_production_params(&hash)? => {
                PasswordVerdict::Match
            }
            Some(_) => PasswordVerdict::MatchNeedsUpgrade,
        })
    }
}

/// The tag of a stored hash, if it has one, and the PHC string after it.
fn split_tag(stored: &str) -> (Option<&str>, &str) {
    match stored.find('$') {
        Some(end) if stored.starts_with(TAG_PREFIX) => (Some(&stored[..end]), &stored[end..]),
        _ => (None, stored),
    }
}

/// One Argon2id run of `password` against `hash`, at the cost `hash` names.
/// `secret_input` says how the pepper goes in: as Argon2's secret, or in front
/// of the password as up to 1.7.
fn argon2_verify(
    password: &str,
    pepper: Option<&str>,
    secret_input: bool,
    hash: &argon2::PasswordHash,
) -> Result<bool, AuthError> {
    let input = match pepper {
        Some(p) if !secret_input => concatenated(p, password),
        _ => Zeroizing::new(password.to_owned()),
    };
    let secret = pepper.filter(|_| secret_input);

    ARGON2_RUNS.fetch_add(1, Ordering::SeqCst);
    // The costs, salt and version come from `hash`, not from this instance.
    match argon2id(secret, production_params()?)?.verify_password(input.as_bytes(), hash) {
        Ok(()) => Ok(true),
        Err(argon2::password_hash::Error::PasswordInvalid) => Ok(false),
        Err(e) => Err(AuthError::Crypto(format!("verify error: {e}"))),
    }
}

/// Whether a stored hash is at least as strong as the weakest AXIAM has ever
/// written: Argon2id (not `i` or `d`) version 0x13, the floor's costs, a full
/// digest.
fn meets_floor(hash: &argon2::PasswordHash) -> bool {
    hash.algorithm.as_str() == argon2::Algorithm::Argon2id.as_str()
        && hash.version == Some(argon2::Version::V0x13.into())
        && hash.hash.is_some_and(|h| h.len() >= FLOOR_OUTPUT_LEN)
        && argon2::Params::try_from(hash)
            .is_ok_and(|p| p.m_cost() >= FLOOR_M_COST && p.t_cost() >= FLOOR_T_COST)
}

fn has_production_params(hash: &argon2::PasswordHash) -> Result<bool, AuthError> {
    let want = production_params()?;
    Ok(argon2::Params::try_from(hash).is_ok_and(|got| {
        (got.m_cost(), got.t_cost(), got.p_cost()) == (want.m_cost(), want.t_cost(), want.p_cost())
    }))
}

/// Whether `password` is the one `hash` was made from, under one pepper.
///
/// For tests and tools. Code that answers a request uses [`Peppers::verify`]
/// on the configured peppers, or it refuses right passwords during a rotation.
pub fn verify_password(
    password: &str,
    hash: &str,
    pepper: Option<&str>,
) -> Result<bool, AuthError> {
    Peppers::new(pepper.map(SecretString::from), None)
        .verify(password, hash)
        .map(PasswordVerdict::is_match)
}

/// Rewrite the hash of a password that has just been accepted
/// ([`PasswordVerdict::MatchNeedsUpgrade`]) as [`Peppers::hash`] writes it
/// today, so that a pepper rotation or a change of cost completes as people
/// sign in.
///
/// `verified_hash` is the stored value the password verified against. The write
/// happens only while the account still has it
/// ([`UserRepository::upgrade_password_hash`]): a password set meanwhile wins.
///
/// Call it only once the answer is a success. The extra run on a refusal would
/// tell the right password of an account that may not sign in from a wrong one.
///
/// Never fails and never waits for a hash permit: the sign-in has succeeded
/// and the old hash still works, so what is missed here is done at the next one.
pub async fn upgrade_after_sign_in<U: UserRepository>(
    users: &U,
    crypto_semaphore: &Arc<Semaphore>,
    peppers: Peppers,
    tenant_id: Uuid,
    user_id: Uuid,
    password: String,
    verified_hash: &str,
) {
    let Ok(permit) = Arc::clone(crypto_semaphore).try_acquire_owned() else {
        // Every attempt reaches this under load, so no account is named.
        tracing::debug!("password hash upgrade skipped: every hash permit is in use");
        return;
    };
    // The permit goes with the work: a dropped request does not free it early.
    let hashed = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        peppers.hash(&password)
    })
    .await;
    let upgraded = match hashed {
        Ok(Ok(hash)) => hash,
        Ok(Err(error)) => {
            tracing::warn!(%tenant_id, %user_id, %error, "password hash upgrade failed");
            return;
        }
        Err(error) => {
            tracing::warn!(%tenant_id, %user_id, %error, "password hash upgrade failed");
            return;
        }
    };
    match users
        .upgrade_password_hash(tenant_id, user_id, verified_hash, &upgraded)
        .await
    {
        Ok(true) => tracing::debug!(%tenant_id, %user_id, "password hash upgraded"),
        Ok(false) => {
            tracing::debug!(%tenant_id, %user_id, "password hash not upgraded: it has changed")
        }
        Err(error) => {
            tracing::warn!(%tenant_id, %user_id, %error, "password hash upgrade failed")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Q-11 / S-12: the warm-up builds the dummy hash up front, so no request
    /// pays for it. (The cell is process-global, so this asserts the
    /// post-condition; the pre-change failure is a compile error, the function
    /// not existing.)
    #[test]
    fn warm_up_equalisation_initialises_the_dummy_hash() {
        warm_up_equalisation(&Peppers::default());
        assert!(dummy_hash_initialised());
        assert!(dummy_hash().starts_with("$argon2id$"));
    }

    /// The password the hashes of the released versions below were made from. A
    /// known-answer value, so it is test data and not a literal here (CodeQL).
    fn released_password() -> &'static str {
        static VALUE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        VALUE.get_or_init(|| {
            let path = concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/testdata/released-hash-password.txt"
            );
            std::fs::read_to_string(path).expect("the released-hash password")
        })
    }
    /// The peppers the hashes below were made with: known-answer values, so
    /// test data and not literals here (CodeQL).
    fn pepper_vector(cell: &'static std::sync::OnceLock<String>, file: &str) -> &'static str {
        cell.get_or_init(|| {
            let path = format!("{}/testdata/{file}", env!("CARGO_MANIFEST_DIR"));
            std::fs::read_to_string(path).expect("a released-hash pepper")
        })
    }

    fn old_pepper() -> &'static str {
        static VALUE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        pepper_vector(&VALUE, "released-hash-pepper-old.txt")
    }

    fn new_pepper() -> &'static str {
        static VALUE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        pepper_vector(&VALUE, "released-hash-pepper-new.txt")
    }

    /// Written by `hash_password` as it was in every release up to 1.7:
    /// without a pepper, and with OLD and NEW in front of the password.
    const LEGACY_PLAIN: &str = "$argon2id$v=19$m=19456,t=2,p=1$W7hxZnd2ofz5KfZpG9DgSw$KCF65Pi+vtgABU4p4hRCDqZrwvbc5eziGb+hPdT1eT0";
    const LEGACY_OLD: &str = "$argon2id$v=19$m=19456,t=2,p=1$zLQBCY2KORE6Dx5IVi6bVg$1XPyLyxNsxjD/+f7grEGLI0VQSH2CYAnU6v/8guyJUo";
    const LEGACY_NEW: &str = "$argon2id$v=19$m=19456,t=2,p=1$asAkqJXrD6kBwWL1bithBg$PyoBxVzipB8+PrTbR+zbBgdZdOYdpAf6xWb/aQOEYP0";

    fn peppers(current: Option<&str>, previous: Option<&str>) -> Peppers {
        Peppers::new(
            current.map(SecretString::from),
            previous.map(SecretString::from),
        )
    }

    fn verdict(p: &Peppers, stored: &str) -> PasswordVerdict {
        assert_eq!(
            p.verify(&axiam_test_support::other_password(), stored)
                .unwrap(),
            PasswordVerdict::Mismatch
        );
        p.verify(released_password(), stored).unwrap()
    }

    /// CA-02: every hash a released version wrote still verifies, and the
    /// peppered ones are due for an upgrade.
    #[test]
    fn hashes_of_released_versions_keep_verifying() {
        use PasswordVerdict::{Match, MatchNeedsUpgrade, Mismatch};
        let none = peppers(None, None);
        assert_eq!(verdict(&none, LEGACY_PLAIN), Match, "no pepper, as ever");
        assert_eq!(verdict(&none, LEGACY_OLD), Mismatch);

        let old = peppers(Some(old_pepper()), None);
        assert_eq!(verdict(&old, LEGACY_OLD), MatchNeedsUpgrade);
        assert_eq!(verdict(&old, LEGACY_NEW), Mismatch);
        assert_eq!(verdict(&old, LEGACY_PLAIN), Mismatch, "a pepper just added");

        let rotating = peppers(Some(new_pepper()), Some(old_pepper()));
        assert_eq!(verdict(&rotating, LEGACY_OLD), MatchNeedsUpgrade);
        assert_eq!(verdict(&rotating, LEGACY_NEW), MatchNeedsUpgrade);
        assert_eq!(verdict(&rotating, LEGACY_PLAIN), Mismatch);
    }

    /// The new form is pinned: a change here makes stored hashes unreadable.
    /// The string also verifies with the reference C implementation.
    #[test]
    fn the_tagged_format_is_stable() {
        const TAGGED_NEW: &str = "v2.3c0f36f3$argon2id$v=19$m=19456,t=2,p=1$Q6hOO8HNHrzygmpNb88FyQ$SN1YjH8oMghMoX+XYVdiD8FkUYpt/cOGex/Oh2h49gI";
        assert_eq!(
            verdict(&peppers(Some(new_pepper()), None), TAGGED_NEW),
            PasswordVerdict::Match
        );
        let written = hash_password(released_password(), Some(new_pepper())).unwrap();
        let (tag, phc) = split_tag(&written);
        assert_eq!(tag, split_tag(TAGGED_NEW).0, "{written}");
        assert!(phc.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
        // What makes an older server say "error" and not "wrong password",
        // which would count towards a lockout.
        assert!(argon2::PasswordHash::new(&written).is_err());
    }

    /// The pepper is the secret input and not a prefix of the password.
    #[test]
    fn a_new_hash_does_not_concatenate() {
        let written = hash_password(released_password(), Some(new_pepper())).unwrap();
        let (_, phc) = split_tag(&written);
        assert!(!verify_password(released_password(), phc, Some(new_pepper())).unwrap());
        assert!(!verify_password(released_password(), phc, None).unwrap());
        assert!(
            !verify_password(
                &format!("{}{}", new_pepper(), released_password()),
                phc,
                None
            )
            .unwrap()
        );
    }

    #[test]
    fn a_rotation_verifies_under_both_peppers_and_upgrades_to_the_current() {
        use PasswordVerdict::{Match, MatchNeedsUpgrade, Mismatch};
        let by_old = hash_password(released_password(), Some(old_pepper())).unwrap();
        let by_new = hash_password(released_password(), Some(new_pepper())).unwrap();
        assert_ne!(split_tag(&by_old).0, split_tag(&by_new).0);

        let rotating = peppers(Some(new_pepper()), Some(old_pepper()));
        assert_eq!(verdict(&rotating, &by_old), MatchNeedsUpgrade);
        assert_eq!(verdict(&rotating, &by_new), Match);
        assert_eq!(
            verdict(&rotating, &rotating.hash(released_password()).unwrap()),
            Match,
            "an upgraded hash is current"
        );
        assert_eq!(
            verdict(&peppers(Some(new_pepper()), None), &by_old),
            Mismatch
        );
        // A replica that has not been given the new pepper as current yet.
        assert_eq!(
            verdict(&peppers(Some(old_pepper()), Some(new_pepper())), &by_new),
            MatchNeedsUpgrade
        );
    }

    /// A pepper that is taken away: the hashes made with it verify while it is
    /// the previous one, and go back to the form without a pepper.
    #[test]
    fn a_removed_pepper_can_be_the_previous_one() {
        let by_old = hash_password(released_password(), Some(old_pepper())).unwrap();
        let removing = peppers(None, Some(old_pepper()));
        assert_eq!(
            verdict(&removing, &by_old),
            PasswordVerdict::MatchNeedsUpgrade
        );
        assert!(
            removing
                .hash(released_password())
                .unwrap()
                .starts_with("$argon2id$v=19$")
        );
        assert_eq!(
            verdict(&peppers(None, None), &by_old),
            PasswordVerdict::Mismatch
        );
    }

    #[test]
    fn an_empty_pepper_is_no_pepper() {
        assert!(
            hash_password(released_password(), Some(""))
                .unwrap()
                .starts_with("$argon2id$")
        );
        let empty = peppers(Some(""), Some(""));
        assert_eq!(empty.configured(), [None]);
        assert_eq!(verdict(&empty, LEGACY_PLAIN), PasswordVerdict::Match);
    }

    /// The tag informs; it neither admits nor refuses.
    #[test]
    fn a_wrong_pepper_version_does_not_decide_the_password() {
        let written = hash_password(released_password(), Some(new_pepper())).unwrap();
        let renamed = format!("v2.00000000{}", split_tag(&written).1);
        assert_eq!(
            verdict(&peppers(Some(new_pepper()), None), &renamed),
            PasswordVerdict::MatchNeedsUpgrade
        );
        assert_eq!(
            verdict(&peppers(Some(old_pepper()), None), &renamed),
            PasswordVerdict::Mismatch
        );
    }

    /// Right password, wrong strength: refused. The costs one step above the
    /// floor are accepted and brought to the current ones.
    #[test]
    fn hashes_below_the_floor_are_refused_and_other_costs_upgraded() {
        use argon2::{Algorithm, Params, Version};
        let make = |algorithm, version, m, t, len| {
            Argon2::new(algorithm, version, Params::new(m, t, 1, len).unwrap())
                .hash_password(released_password().as_bytes())
                .unwrap()
                .to_string()
        };
        let none = peppers(None, None);
        for (what, weak) in [
            (
                "argon2i",
                make(Algorithm::Argon2i, Version::V0x13, 19456, 2, None),
            ),
            (
                "argon2d",
                make(Algorithm::Argon2d, Version::V0x13, 19456, 2, None),
            ),
            (
                "version 1.0",
                make(Algorithm::Argon2id, Version::V0x10, 19456, 2, None),
            ),
            (
                "memory",
                make(Algorithm::Argon2id, Version::V0x13, 19455, 2, None),
            ),
            (
                "time",
                make(Algorithm::Argon2id, Version::V0x13, 19456, 1, None),
            ),
            (
                "digest",
                make(Algorithm::Argon2id, Version::V0x13, 19456, 2, Some(16)),
            ),
        ] {
            assert!(
                Argon2::default()
                    .verify_password(
                        released_password().as_bytes(),
                        &argon2::PasswordHash::new(&weak).unwrap()
                    )
                    .is_ok(),
                "{what}: the fixture is right"
            );
            assert_eq!(verdict(&none, &weak), PasswordVerdict::Mismatch, "{what}");
        }
        let stronger = make(Algorithm::Argon2id, Version::V0x13, 19456, 3, None);
        assert_eq!(
            verdict(&none, &stronger),
            PasswordVerdict::MatchNeedsUpgrade
        );
    }

    #[test]
    fn neither_debug_nor_errors_show_a_pepper() {
        let p = peppers(Some(new_pepper()), Some(old_pepper()));
        let shown = format!(
            "{p:?} {:?}",
            p.verify(released_password(), "not-a-hash").unwrap_err()
        );
        assert!(!shown.contains("pepper-0123456789"), "a pepper is shown");
        assert!(
            !hash_password(released_password(), Some(new_pepper()))
                .unwrap()
                .contains(new_pepper())
        );
    }

    #[test]
    fn correct_password_matches() {
        let hash = hash_password(&axiam_test_support::test_password(), None).unwrap();
        assert!(verify_password(&axiam_test_support::test_password(), &hash, None).unwrap());
    }

    #[test]
    fn wrong_password_does_not_match() {
        let hash = hash_password(&axiam_test_support::test_password(), None).unwrap();
        assert!(!verify_password(&axiam_test_support::other_password(), &hash, None).unwrap());
    }

    #[test]
    fn pepper_is_applied() {
        let pepper = axiam_test_support::other_password();
        let hash = hash_password(&axiam_test_support::test_password(), Some(&pepper)).unwrap();
        assert!(
            verify_password(&axiam_test_support::test_password(), &hash, Some(&pepper)).unwrap()
        );
        // Without pepper should fail.
        assert!(!verify_password(&axiam_test_support::test_password(), &hash, None).unwrap());
    }

    #[test]
    fn malformed_hash_returns_error() {
        let result = verify_password(&axiam_test_support::test_password(), "not-a-hash", None);
        assert!(result.is_err());
    }

    #[test]
    fn the_dummy_probe_is_stable_within_a_process_and_never_empty() {
        assert_eq!(dummy_probe(), dummy_probe());
        assert!(!dummy_probe().is_empty());
    }

    #[test]
    fn the_equalising_verify_completes_with_and_without_a_pepper() {
        // Completes and returns; no panic on either pepper shape. The result
        // is discarded by design, so there is nothing else to assert, and a
        // wall-clock bound would only make this flaky.
        equalising_dummy_verify(&Peppers::default());
        equalising_dummy_verify(&peppers(Some(&Uuid::new_v4().to_string()), None));
    }

    #[test]
    fn the_dummy_hash_is_a_parseable_argon2_phc_string() {
        // What makes the equalising verify do real work: a hash that did not
        // parse would fail fast and equalise nothing.
        let parsed = argon2::PasswordHash::new(dummy_hash()).expect("a valid PHC string");
        assert_eq!(parsed.algorithm.as_str(), "argon2id");
    }

    #[test]
    fn the_dummy_hash_uses_the_production_argon2_parameters() {
        let parsed = argon2::PasswordHash::new(dummy_hash()).expect("a valid PHC string");
        let got = argon2::Params::try_from(&parsed).expect("argon2 params in PHC string");
        let want = production_params().expect("production params");
        assert_eq!(got.m_cost(), want.m_cost(), "memory cost");
        assert_eq!(got.t_cost(), want.t_cost(), "time cost");
        assert_eq!(got.p_cost(), want.p_cost(), "parallelism");
        // `production_params()` leaves the output length unset (default 32);
        // the PHC string records it, so compare against a real hash instead.
        let real = hash_password(&axiam_test_support::test_password(), None).expect("real hash");
        let real = argon2::PasswordHash::new(&real).expect("a valid PHC string");
        assert_eq!(
            parsed.hash.map(|h| h.len()),
            real.hash.map(|h| h.len()),
            "output length"
        );
        assert_eq!(parsed.version, real.version, "version");
        assert_eq!(parsed.algorithm.as_str(), "argon2id");
        assert_eq!(parsed.version, Some(0x13));
    }
}

/// This file and the registry agree (CA-05).
#[cfg(test)]
mod crypto_policy_tests {
    use super::*;
    use axiam_core::crypto_policy::{Alg, find};

    fn params(id: &str) -> argon2::Params {
        let entry = find(id).unwrap();
        assert_eq!(entry.allowed, [Alg::Argon2id]);
        let value = |name| entry.parameter(name).unwrap();
        argon2::Params::new(
            value("memory_kib"),
            value("iterations"),
            value("parallelism"),
            Some(value("output_bytes") as usize),
        )
        .unwrap()
    }

    #[test]
    fn a_password_is_hashed_as_the_registry_says() {
        let hash = hash_password(&Uuid::new_v4().to_string(), None).unwrap();
        let parsed = argon2::PasswordHash::new(&hash).unwrap();
        assert_eq!(parsed.algorithm.as_str(), "argon2id");
        let listed = params("password-hash");
        let used = argon2::Params::try_from(&parsed).unwrap();
        assert_eq!(
            (used.m_cost(), used.t_cost(), used.p_cost()),
            (listed.m_cost(), listed.t_cost(), listed.p_cost())
        );
        assert_eq!(parsed.hash.map(|output| output.len()), listed.output_len());
    }

    #[test]
    fn a_pepper_is_named_as_the_registry_says() {
        let pepper = Uuid::new_v4().to_string();
        let listed = params("password-pepper-version");
        let mut version = vec![0u8; listed.output_len().unwrap()];
        argon2id(None, listed)
            .unwrap()
            .hash_password_into(
                pepper.as_bytes(),
                b"axiam password pepper version",
                &mut version,
            )
            .unwrap();
        assert!(pepper_tag(&pepper).unwrap() == format!("{TAG_PREFIX}{}", hex::encode(version)));
    }
}
