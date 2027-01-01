//! User domain model.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::account_lock_report::UnlockOutcome;

use super::email_address::{EmailProvenance, EmailSource, fold_email};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, utoipa::ToSchema)]
pub enum UserStatus {
    Active,
    Inactive,
    Locked,
    PendingVerification,
    /// User has been anonymized in-place following Art. 17 erasure (D-05).
    Anonymized,
    /// Removed by an administrator through `DELETE /api/v1/users/{id}`.
    ///
    /// An anonymised tombstone, not a row deletion. The audit trail is
    /// append-only and references actors by id, so hard-deleting the row would
    /// leave every entry the user ever produced pointing at nothing — and an
    /// audit log you cannot resolve to a person is not an audit log.
    ///
    /// What the row keeps is its id. `username` and `email` are overwritten
    /// with values derived from that id, `metadata` is emptied, every
    /// credential is cleared, and (since W7) [`User::phone_number`] and
    /// [`User::address`] are cleared too, so the tombstone holds no personal
    /// data: keeping someone's address on it indefinitely would be retention
    /// with the UI hidden, not erasure. That last clause was written before
    /// there was an address column to keep; there is one now, and it is
    /// cleared here and in the Art. 17 pipeline both. Overwriting rather than hiding is also what frees
    /// the identifiers from their unique indexes, so the person can register
    /// again — which erasure has to leave them able to do.
    ///
    /// Distinct from [`Self::Inactive`], the reversible "suspended" state an
    /// administrator sets from the edit dialog. Reusing that for deletion is
    /// what made `DELETE` look like it did nothing: the user stayed in the
    /// list, in their groups, holding their roles, with live sessions.
    ///
    /// Distinct from [`Self::Anonymized`] in evidence rather than in effect.
    /// That is the scheduled Art. 17 pipeline, which does everything this does
    /// AND pseudonymises the audit log's actor references with a keyed HMAC
    /// before writing a signed erasure proof. This is the immediate operational
    /// removal an administrator performs; that is the certified one a data
    /// subject requests.
    Deleted,
}

/// The OIDC Core §5.1.1 `address` claim, stored as a typed record (X7 G8).
///
/// Every member is optional, exactly as §5.1.1 defines them, and the set is
/// **closed**: the six members below are the whole of the claim, and the
/// database column is SCHEMAFULL with one sub-field each. That is the data
/// minimisation argument made structural rather than written down — there is
/// no shape in which an integration could park a passport number, a date of
/// birth or a free-form note on the user row and have it released under the
/// `address` scope.
///
/// `formatted` is the multi-line rendering §5.1.1 says a display surface should
/// use; the other five are its components. AXIAM never derives one from the
/// other: what a provisioning client wrote is what a relying party is released,
/// because inventing a `formatted` from components would put words AXIAM chose
/// into a claim the user consented to release.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct Address {
    /// Full mailing address, formatted for display or use on a mailing label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub formatted: Option<String>,
    /// House number, street name and unit, possibly on multiple lines.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub street_address: Option<String>,
    /// City or locality.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locality: Option<String>,
    /// State, province, prefecture or region.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    /// Zip or postal code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub postal_code: Option<String>,
    /// Country name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
}

impl Address {
    /// Whether every member is absent.
    ///
    /// An address with nothing in it is not an address: the write paths store
    /// `None` rather than an empty record, so "the user has an address" and
    /// "the address has content" cannot disagree, and the userinfo release
    /// omits the claim rather than emitting `{}`.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// The domain of the address a federated sign-in makes up for an account whose
/// provider reported none (`<subject>.<provider id>@federated.local`).
pub const PLACEHOLDER_EMAIL_DOMAIN: &str = "federated.local";

/// The number of consecutive failed password attempts that disables a password
/// until it is replaced or an administrator unlocks the account (NIST SP
/// 800-63B-4 §3.2.2).
pub const PASSWORD_FAILURE_LIMIT: u32 = 100;

#[derive(Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct User {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub username: String,
    pub email: String,
    pub password_hash: String,
    pub status: UserStatus,
    pub mfa_enabled: bool,
    /// AES-256-GCM encrypted TOTP secret (if MFA is enrolled).
    pub mfa_secret: Option<String>,
    /// The TOTP time-step counter value last successfully verified.
    ///
    /// Used to prevent replay attacks: a code whose step ≤ this value is
    /// rejected even if the HMAC is correct (SEC-008).
    pub totp_last_used_step: Option<u64>,
    pub failed_login_attempts: u32,
    pub last_failed_login_at: Option<DateTime<Utc>>,
    pub locked_until: Option<DateTime<Utc>>,
    /// Consecutive failed password attempts, across lockouts (schema v171).
    /// Cleared by a sign-in with the password and by a write of a new one.
    /// Server-internal, never serialised.
    #[serde(default, skip_serializing)]
    #[schema(ignore = true)]
    pub password_failures: u32,
    pub email_verified_at: Option<DateTime<Utc>>,
    /// Who [`Self::email`] comes from (M-1), written in the same statement as
    /// the address. `None` when nobody said: a federated sign-in, whose
    /// address is what the provider reported. Read it through
    /// [`Self::email_is_vouched_for`]. Never serialised or documented as API.
    #[serde(skip)]
    #[schema(ignore = true)]
    pub email_provenance: Option<EmailProvenance>,
    /// GDPR Art. 17 — set when user requests account deletion (D-08).
    pub deletion_pending: bool,
    /// Scheduled purge date when `deletion_pending` is true (D-08).
    pub scheduled_purge_at: Option<DateTime<Utc>>,
    /// E.164 telephone number, released under the OIDC `phone` scope (X7 G8).
    ///
    /// Personal data with no operational use inside AXIAM: nothing
    /// authenticates against it, no notification is sent to it, and no lookup
    /// is keyed by it. It exists so that a relying party the user has
    /// consented to can be told it, which is why it is written only by the
    /// admin API and by SCIM and read only by the UserInfo endpoint.
    #[serde(default)]
    pub phone_number: Option<String>,
    /// When this number was verified, feeding the `phone_number_verified`
    /// claim (OIDC Core §5.1).
    ///
    /// AXIAM ships no telephone verification ceremony, so this is written only
    /// by an administrator asserting an out-of-band check. `None` means the
    /// claim is released as `false` — never omitted and never assumed true:
    /// §5.1 makes `phone_number_verified` a statement the OP is answerable
    /// for, and the honest default for a verification that never happened is
    /// "no".
    #[serde(default)]
    pub phone_number_verified_at: Option<DateTime<Utc>>,
    /// Postal address, released under the OIDC `address` scope (X7 G8).
    ///
    /// Same posture as [`Self::phone_number`]: stored to be released under
    /// consent, read by nothing else.
    #[serde(default)]
    pub address: Option<Address>,
    /// The directory marker (G-3, T23.3.2): the immutable identifier of the
    /// LDAP / Active Directory entry this account belongs to — `entryUUID`, or
    /// the decoded `objectGUID` — or `None` for every other account.
    ///
    /// `Some` means **the tenant's directory is the only authority for this
    /// account's password**: sign-in binds to the directory and never verifies
    /// a local hash (the stored `password_hash` is an unusable random one), and
    /// every local password path — change, reset, an administrator's or SCIM's
    /// password write, OPAQUE registration and login — refuses the account. It
    /// is also what the login path matches the directory's answer against, so
    /// a login name that resolves to a different entry is refused.
    ///
    /// Written only by `UserRepository::mark_directory_account`, the directory
    /// path's own method. `CreateUser` and `UpdateUser` have no such field, so
    /// neither the admin user API nor SCIM — both of which write through them —
    /// can set or clear it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directory_external_id: Option<String>,
    /// The credential epoch (SA-06, N7; S-1 and S-6): when a credential that
    /// proves who is signing in last changed — the Argon2 hash or the OPAQUE
    /// record, written or deleted. A short-lived artefact of the *old*
    /// credential (an MFA challenge or setup token, an in-flight OPAQUE login)
    /// issued before this instant is refused.
    ///
    /// `None` for a user whose credential has not changed since the column was
    /// added (schema v117, no backfill): such a user behaves exactly as before.
    /// Server-internal bookkeeping, never serialised or documented as API.
    #[serde(default, skip_serializing)]
    #[schema(ignore = true)]
    pub credential_changed_at: Option<DateTime<Utc>>,
    /// The credential version (SA-06, N7; review SR3-1): a per-user counter
    /// bumped **in the same transaction** as every write that stamps
    /// [`Self::credential_changed_at`]. It is read with the credential (the
    /// same user row as the Argon2 hash) and embedded in the short-lived
    /// artefacts a login issues; they are refused when it no longer equals the
    /// user's current value. Unlike the timestamp it does not depend on
    /// ordering two clocks, so an artefact built from a credential read that
    /// raced a reset's transaction cannot slip past it.
    ///
    /// `0` for a user whose credential has not changed since schema v118 (the
    /// column is absent and not backfilled). Server-internal bookkeeping, never
    /// serialised or documented as API.
    #[serde(default, skip_serializing)]
    #[schema(ignore = true)]
    pub credential_version: i64,
    pub metadata: serde_json::Value,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl User {
    /// Whether [`PASSWORD_FAILURE_LIMIT`] failures have disabled the password.
    /// Only the password: a passkey, a provider sign-in and a reset keep
    /// working. A directory account's password is the directory's business.
    pub fn password_disabled(&self) -> bool {
        !self.is_directory_account() && self.password_failures >= PASSWORD_FAILURE_LIMIT
    }

    /// Whether a short-lived artefact issued at `issued_at` (to the
    /// nanosecond) predates the last credential change. The comparison is
    /// inclusive: issued *at* the epoch is refused.
    #[must_use]
    pub fn credential_changed_since(&self, issued_at: DateTime<Utc>) -> bool {
        self.credential_changed_at
            .is_some_and(|epoch| issued_at <= epoch)
    }

    /// As [`Self::credential_changed_since`], for an artefact whose issue time
    /// is whole seconds (a JWT `iat`). The epoch is truncated to its second, so
    /// a token minted in the same second as a later change is refused; the
    /// price is that one minted in that second *after* the change is too, and
    /// the user signs in again. Only a fallback now, for a token that carries
    /// no sub-second issue time: see [`Self::credential_changed_since_claims`].
    #[must_use]
    pub fn credential_changed_since_secs(&self, iat_secs: i64) -> bool {
        self.credential_changed_at
            .is_some_and(|epoch| iat_secs <= epoch.timestamp())
    }

    /// Whether a short-lived artefact whose claims carry `iat` (whole seconds)
    /// and, if it was minted with it, `iat_ns` (the issue time in nanoseconds
    /// since the Unix epoch) predates the last credential change.
    ///
    /// With `iat_ns` the comparison is [`Self::credential_changed_since`], at
    /// full precision, so an artefact minted after the change in the same
    /// second is accepted. A token minted without it (before the claim
    /// existed: a rolling upgrade) falls back to the whole-second
    /// [`Self::credential_changed_since_secs`].
    #[must_use]
    pub fn credential_changed_since_claims(&self, iat_secs: i64, iat_ns: Option<i64>) -> bool {
        match iat_ns {
            Some(ns) => self.credential_changed_since(DateTime::from_timestamp_nanos(ns)),
            None => self.credential_changed_since_secs(iat_secs),
        }
    }

    /// Whether a short-lived artefact is stale against the credential.
    ///
    /// An artefact that carries a credential `version` (the counter it was
    /// built from) is judged by the version alone: it is superseded exactly
    /// when the version differs from the user's current
    /// [`Self::credential_version`] ([`Self::credential_version_stale`]). The
    /// counter is bumped in the same transaction as every credential write, so
    /// nothing is lost by ignoring the clocks, and an artefact of the current
    /// version is never refused because its `iat` (an application clock) reads
    /// at or before the epoch (the datastore's clock).
    ///
    /// An artefact with no version (minted by a release that predates the
    /// counter) falls back to the timestamp check alone
    /// ([`Self::credential_changed_since_claims`], ties refused), so an
    /// in-flight artefact survives a rolling upgrade.
    #[must_use]
    pub fn credential_superseded(
        &self,
        iat_secs: i64,
        iat_ns: Option<i64>,
        version: Option<i64>,
    ) -> bool {
        self.superseded_by_version_or(version, || {
            self.credential_changed_since_claims(iat_secs, iat_ns)
        })
    }

    /// As [`Self::credential_superseded`], for an artefact whose issue time is
    /// a full-precision `DateTime` (an OPAQUE sealed login) rather than
    /// `iat`/`iat_ns` claims: the version alone when present, otherwise the
    /// timestamp with ties refused ([`Self::credential_changed_since`]).
    #[must_use]
    pub fn credential_superseded_at(&self, issued_at: DateTime<Utc>, version: Option<i64>) -> bool {
        self.superseded_by_version_or(version, || self.credential_changed_since(issued_at))
    }

    /// The one rule behind [`Self::credential_superseded`] and
    /// [`Self::credential_superseded_at`]: a present `version` decides alone;
    /// only an unversioned artefact runs `by_timestamp`.
    fn superseded_by_version_or(
        &self,
        version: Option<i64>,
        by_timestamp: impl FnOnce() -> bool,
    ) -> bool {
        match version {
            Some(_) => self.credential_version_stale(version),
            None => by_timestamp(),
        }
    }

    /// Whether an artefact built from credential version `version` is stale:
    /// it carries one and it is not the user's current
    /// [`Self::credential_version`]. `None` (a release that predates the
    /// counter minted it) is never stale by this check.
    #[must_use]
    pub fn credential_version_stale(&self, version: Option<i64>) -> bool {
        version.is_some_and(|v| v != self.credential_version)
    }

    /// Whether somebody other than the account's holder stands behind the
    /// address (D-25 as amended by M-1). The one rule for everything that tells
    /// a third party the address is this person's, or finds or mails the person
    /// by it on a third party's word: the SAML `NameID` and attribute, the
    /// subject of a security event, the CIBA `login_hint` and mail.
    ///
    /// Either the address is verified, or whoever wrote it vouches for it. The
    /// status says nothing in its favour, because the holder of an `Active`
    /// account can change the address; an account still `PendingVerification`
    /// waits for the verification or an administrator, whoever wrote it.
    #[must_use]
    pub fn email_is_vouched_for(&self) -> bool {
        let assigned = self.status != UserStatus::PendingVerification
            && self
                .email_provenance
                .as_ref()
                .is_some_and(|p| p.source.vouches() && p.address == self.email);
        // An earlier release stored what it was given: with whitespace around
        // it, the value reads as somebody else's address once it is trimmed.
        self.email == self.email.trim() && (self.email_verified_at.is_some() || assigned)
    }

    /// The username as a connected service may be told it (TA-64, R-13), or
    /// `None`. One that reads as an address is passed on only where it is the
    /// account's own vouched address, or a directory or SCIM manages the
    /// account: somebody can choose a name that reads as another person's
    /// address. Nothing records that an administrator set a username, so one
    /// an administrator set is held to the same rule.
    #[must_use]
    pub fn username_for_relying_parties(&self) -> Option<&str> {
        let managed = self.directory_external_id.is_some()
            || self.metadata.get(SCIM_METADATA_KEY).is_some()
            || self
                .email_provenance
                .as_ref()
                .is_some_and(|p| p.source == EmailSource::Scim);
        let own_address =
            self.email_is_vouched_for() && fold_email(&self.username) == fold_email(&self.email);
        (managed || own_address || !self.username.contains('@')).then_some(self.username.as_str())
    }

    /// Whether the address is known to be nothing but the holder's own claim:
    /// changed by the holder, or by a writer that left no record, and not
    /// verified since. Narrower than "not vouched for": an address a federated
    /// sign-in reported is not one.
    #[must_use]
    pub fn email_is_unproven_claim(&self) -> bool {
        self.email_verified_at.is_none()
            && self
                .email_provenance
                .as_ref()
                .is_some_and(|p| !p.source.vouches() || p.address != self.email)
    }

    /// Whether the address is the placeholder a federated sign-in makes up for
    /// a provider that reported none ([`PLACEHOLDER_EMAIL_DOMAIN`]). No mail
    /// can arrive there.
    #[must_use]
    pub fn has_placeholder_email(&self) -> bool {
        self.email
            .rsplit_once('@')
            .is_some_and(|(_, domain)| domain.eq_ignore_ascii_case(PLACEHOLDER_EMAIL_DOMAIN))
    }

    /// Whether the tenant's directory, not AXIAM, holds this account's
    /// password (see [`Self::directory_external_id`]).
    #[must_use]
    pub fn is_directory_account(&self) -> bool {
        self.directory_external_id.is_some()
    }
}

#[derive(Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct CreateUser {
    pub tenant_id: Uuid,
    pub username: String,
    pub email: String,
    /// Raw password (will be hashed with Argon2id before storage).
    pub password: String,
    pub metadata: Option<serde_json::Value>,
}
crate::redacted_debug!(CreateUser);

/// What just-in-time provisioning (G-3, T23.3.3) creates: a directory account,
/// in one write.
///
/// Not a [`CreateUser`]: there is no password (the directory holds it; the
/// stored hash is an unusable random one), the status is not the repository's
/// `PendingVerification` default (the directory vouches for the account, D-18),
/// and there is a marker. Not serialisable and not on the wire — only the
/// directory path constructs one, which is what keeps the marker unreachable
/// from the admin API and SCIM.
#[derive(Clone)]
pub struct CreateDirectoryAccount {
    /// The account's id, chosen by the caller: the `login.post_auth` reactor is
    /// told it before the account exists (PC-1).
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub username: String,
    pub email: String,
    /// The entry's `entryUUID` / decoded `objectGUID` — the marker.
    pub external_id: String,
    /// Profile data the directory supplied, stored in the same bucket an
    /// administrator-written profile uses (`metadata.oidc`).
    pub metadata: serde_json::Value,
}

impl std::fmt::Debug for CreateDirectoryAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreateDirectoryAccount")
            .field("id", &self.id)
            .field("tenant_id", &self.tenant_id)
            .field("username", &"<redacted>")
            .field("email", &"<redacted>")
            .field("external_id", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// Which attribute of an existing account a prospective one would collide
/// with, and whose account it is (G-3, T23.3.3, D-28).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdentityCollision {
    /// The account that already holds the name.
    pub user_id: Uuid,
    /// Whether the clash is with its username or its email.
    pub attribute: CollisionAttribute,
}

/// The column an [`IdentityCollision`] is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CollisionAttribute {
    Username,
    Email,
}

impl CollisionAttribute {
    /// The spelling an audit row uses.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Username => "username",
            Self::Email => "email",
        }
    }
}

impl UserStatus {
    /// Whether this status shuts the account out: nothing it is signed in with
    /// is kept, and no password-reset link is issued for it or honoured.
    ///
    /// `PendingVerification` does not (`axiam_auth::service::account_may_act`),
    /// and a failed-login lockout is `locked_until`, not a status.
    #[must_use]
    pub const fn shuts_out(&self) -> bool {
        match self {
            Self::Locked | Self::Inactive | Self::Deleted | Self::Anonymized => true,
            Self::Active | Self::PendingVerification => false,
        }
    }
}

/// A reviewer's decision on an account-lock report, written together with the
/// account change it decides ([`UpdateUser::resolves_lock_report`]).
#[derive(Debug, Clone)]
pub struct LockReportResolution {
    /// The report, which must be open and about the account written.
    pub report_id: Uuid,
    /// The reviewer.
    pub resolved_by: Uuid,
    /// The reviewer's note.
    pub note: Option<String>,
    /// Where the reviewer sends the password reset.
    pub outcome: UnlockOutcome,
}

#[derive(Clone, Serialize, Deserialize, Default, utoipa::ToSchema)]
pub struct UpdateUser {
    pub username: Option<String>,
    pub email: Option<String>,
    /// Internal-only field set programmatically after Argon2id hashing.
    /// Never accepted from or exposed to API consumers.
    #[serde(skip)]
    #[schema(ignore = true)]
    pub password_hash: Option<String>,
    /// SA-06 (N7, SR4-2): the OPAQUE record for the password in
    /// `password_hash`. Written in the *same transaction* as the hash, the
    /// credential epoch and the credential version, replacing any record the
    /// user had; with no record here a hash write deletes the existing one.
    /// Only meaningful alongside `password_hash` (the repository refuses it
    /// otherwise), and its `tenant_id`/`user_id` must match the row updated.
    /// Internal-only, like `password_hash`.
    #[serde(skip)]
    #[schema(ignore = true)]
    pub opaque_record: Option<crate::models::opaque::CreateOpaqueCredential>,
    pub status: Option<UserStatus>,
    /// A **merge patch** (RFC 7386), applied inside the write: an absent key
    /// keeps the stored value, `null` removes it, objects merge key by key and
    /// any other value replaces. It must be an object. Concurrent writers
    /// therefore keep each other's keys (TA-02).
    pub metadata: Option<serde_json::Value>,
    pub mfa_enabled: Option<bool>,
    /// `Some(Some(val))` = set, `Some(None)` = clear, `None` = no change.
    pub mfa_secret: Option<Option<String>>,
    /// `Some(Some(val))` = set, `Some(None)` = clear, `None` = no change.
    pub totp_last_used_step: Option<Option<u64>>,
    pub failed_login_attempts: Option<u32>,
    pub last_failed_login_at: Option<Option<DateTime<Utc>>>,
    pub locked_until: Option<Option<DateTime<Utc>>>,
    /// `Some(Some(val))` = set, `Some(None)` = clear, `None` = no change.
    pub email_verified_at: Option<Option<DateTime<Utc>>>,
    /// X7 G8. `Some(Some(val))` = set, `Some(None)` = clear, `None` = no change.
    pub phone_number: Option<Option<String>>,
    /// X7 G8. `Some(Some(val))` = set, `Some(None)` = clear, `None` = no change.
    pub phone_number_verified_at: Option<Option<DateTime<Utc>>>,
    /// X7 G8. `Some(Some(val))` = set, `Some(None)` = clear, `None` = no change.
    pub address: Option<Option<Address>>,
    /// O-7c (wave-4 review, L4): set only by the reviewed unlock of an
    /// account-lock report (`POST /api/v1/account-lock-reports/{id}/unlock`),
    /// the one write that may set a `status` an account can act under (`Active`,
    /// `PendingVerification`) while the account has an open report. Every other
    /// writer leaves it `None`, and the repository refuses that write `409`
    /// inside its own transaction.
    ///
    /// The repository resolves the report in the same transaction as the write,
    /// and refuses the whole write (`409`) unless that report of this account is
    /// still open, so of two reviewers only one changes anything. Internal-only.
    #[serde(skip)]
    #[schema(ignore = true)]
    pub resolves_lock_report: Option<LockReportResolution>,
    /// Set by a write whose `password_hash` is of a random value nobody holds
    /// (the lock and the unlock of an account-lock report). An account that had
    /// no password of its own still has none after it; one that had one is
    /// treated as before. Read only alongside `password_hash`. Internal-only.
    #[serde(skip)]
    #[schema(ignore = true)]
    pub password_unusable: bool,
    /// Set by an administrator's unlock: a password that
    /// [`PASSWORD_FAILURE_LIMIT`] failures disabled is accepted again, and the
    /// count starts at zero. Internal-only.
    #[serde(skip)]
    #[schema(ignore = true)]
    pub reenable_password: bool,
    /// Set only by the password reset's hash write: the repository refuses the
    /// write (`AuthenticationFailed`), inside its own transaction, when the
    /// stored status shuts the account out ([`UserStatus::shuts_out`]). Read
    /// only alongside `password_hash`. Internal-only.
    #[serde(skip)]
    #[schema(ignore = true)]
    pub refuse_if_shut_out: bool,
    /// Set by the directory sync on a write of `username` or `email` (H-144):
    /// the repository refuses the whole write (`AuthenticationFailed`), inside
    /// its own transaction, when the stored status shuts the account out
    /// ([`UserStatus::shuts_out`]) or the account has an open account-lock
    /// report. Internal-only.
    #[serde(skip)]
    #[schema(ignore = true)]
    pub refuse_identity_if_locked: bool,
    /// Set by SCIM, which never unlocks (S2-R2, H-144 follow-up): the
    /// repository refuses the whole write (`409`), inside its own transaction,
    /// when it would reactivate an account that is `Locked` or has an open
    /// account-lock report, set its password, or change its stored `username`
    /// or `email` (a `PUT` repeats those). A status of `Inactive` leaves a
    /// `Locked` account `Locked`. A deactivated account is no lock.
    /// Internal-only.
    #[serde(skip)]
    #[schema(ignore = true)]
    pub hold_while_locked: bool,
    /// Set by SCIM (H-085), the directory sync and `PUT /api/v1/users/{id}` on
    /// a write of `email`: when it differs from the
    /// address the repository's own transaction reads, that write clears
    /// `email_verified_at`. Decided there and not on what the caller read
    /// earlier, so a change in between cannot leave the wrong address
    /// verified. An `email_verified_at` in the same write wins. Internal-only.
    #[serde(skip)]
    #[schema(ignore = true)]
    pub unverify_changed_email: bool,
    /// Who writes this update and vouches for its address (M-1). `None` for a
    /// change of one's own account, and for a writer that says nothing: a
    /// changed address is then the holder's claim. An unchanged address keeps
    /// the provenance it has, except that activating the account (`status`
    /// `Active`) vouches for an address nobody spoke for. An
    /// `email_verified_at` in the same write vouches by itself. Internal-only.
    #[serde(skip)]
    #[schema(ignore = true)]
    pub email_vouched_by: Option<EmailSource>,
}
crate::redacted_debug!(UpdateUser);

/// The address an account had until a write replaced it, as the write's own
/// transaction read it (`UserRepository::update_with_replaced_address`).
///
/// No `Debug`: a log line must not carry the address.
#[derive(Clone, PartialEq, Eq)]
pub struct ReplacedAddress {
    pub email: String,
    /// Whether the address was verified.
    pub verified: bool,
}

/// Told by a job of the platform that it changed an account's address
/// (SCIM-NOTICE): the directory sync, which cannot mail anybody itself.
///
/// The implementation tells the previous address, if it was verified, and mails
/// the new one its verification link. Best effort: it returns nothing and logs
/// what it cannot do.
pub trait AddressChangeSink: Send + Sync {
    /// `after` is the account as the write left it, `replaced` the address that
    /// write replaced. Called after the write, once per change. It must return
    /// at once: a run may change thousands of addresses.
    fn address_changed(&self, replaced: ReplacedAddress, after: &User);
}

// ---------------------------------------------------------------------------
// Debug — the two X7 G8 columns are redacted
// ---------------------------------------------------------------------------

/// `User` prints its GDPR-sensitive columns as markers, never as values.
///
/// A manual impl rather than `#[derive(Debug)]` for the reason
/// `axiam_db`'s `UserRow` has one (SEC-043): the most natural diagnostic line
/// anybody writes is `?user`, and a telephone number or a postal address that
/// reaches a log has been disclosed to whoever can read logs — a population
/// that is not the population the data subject consented to.
///
/// What is printed instead is *presence*: `Some(<redacted>)` or `None`. That
/// is what a person debugging "why did userinfo omit the claim" needs, and it
/// is all they need.
///
/// Only the two new columns are redacted. `password_hash` and `mfa_secret`
/// print as they did before this wave; widening the redaction would be a
/// change to output every existing operator's tooling reads, and it is not
/// what this wave was asked to decide.
impl std::fmt::Debug for User {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("User")
            .field("id", &self.id)
            .field("tenant_id", &self.tenant_id)
            .field("username", &self.username)
            .field("email", &self.email)
            .field("password_hash", &self.password_hash)
            .field("status", &self.status)
            .field("mfa_enabled", &self.mfa_enabled)
            .field("mfa_secret", &self.mfa_secret)
            .field("totp_last_used_step", &self.totp_last_used_step)
            .field("failed_login_attempts", &self.failed_login_attempts)
            .field("last_failed_login_at", &self.last_failed_login_at)
            .field("locked_until", &self.locked_until)
            .field("email_verified_at", &self.email_verified_at)
            .field("email_provenance", &self.email_provenance)
            .field("deletion_pending", &self.deletion_pending)
            .field("scheduled_purge_at", &self.scheduled_purge_at)
            .field(
                "phone_number",
                &self.phone_number.as_ref().map(|_| "<redacted>"),
            )
            .field("phone_number_verified_at", &self.phone_number_verified_at)
            .field("address", &self.address.as_ref().map(|_| "<redacted>"))
            .field(
                "directory_external_id",
                &self.directory_external_id.as_ref().map(|_| "<redacted>"),
            )
            .field("metadata", &self.metadata)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

// ---------------------------------------------------------------------------
// The names a provisioning client stores, read where a token is answered
// ---------------------------------------------------------------------------

/// The single `metadata` key everything SCIM writes lives under.
///
/// SCIM stores `externalId` and `name.*` inside the generic `metadata` column
/// rather than in new schema, all under one top-level key so it can never
/// collide with what another feature writes there.
///
/// The constant lives in `axiam-core` (layer 0) rather than in `axiam-scim`
/// because it has two readers on opposite sides of the crate graph: the SCIM
/// surface writes it (layer 7) and the OIDC UserInfo endpoint reads it (layer
/// 6). A layer-6 crate cannot depend on a layer-7 one —
/// `scripts/check-crate-layering.py` fails CI on it — so a second copy of the
/// string was the only alternative, and a second copy of a storage key is the
/// kind of duplicate that stops being equal quietly.
pub const SCIM_METADATA_KEY: &str = "scim";

/// Read `metadata.scim.<field>` as a string.
///
/// `None` when the key is absent, when `metadata` is not an object, or when
/// the value is not a string — a provisioning client that wrote a number where
/// a name belongs has written no name.
#[must_use]
pub fn scim_metadata_str(metadata: &serde_json::Value, field: &str) -> Option<String> {
    metadata
        .get(SCIM_METADATA_KEY)?
        .get(field)?
        .as_str()
        .map(str::to_owned)
}

/// The key `metadata` sub-object holding OIDC standard claims SCIM has no
/// field for.
///
/// SCIM 2.0's core `User` schema covers most of OIDC Core §5.1 — `nickName`,
/// `profileUrl`, `photos`, `locale`, `timezone`, `name.middleName` all have
/// homes — but defines nothing for `website`, `gender` or `birthdate`.
/// Rather than bend SCIM attributes into meaning something they do not, those
/// live here, under a bucket named for the specification that defines them.
pub const OIDC_METADATA_KEY: &str = "oidc";

/// Read `metadata.oidc.<field>` as a string.
#[must_use]
pub fn oidc_metadata_str(metadata: &serde_json::Value, field: &str) -> Option<String> {
    metadata
        .get(OIDC_METADATA_KEY)?
        .get(field)?
        .as_str()
        .map(str::to_owned)
}

/// SCIM `photos` — multi-valued, so the first entry's `value` — falling back
/// to a plain string for a provisioning client that wrote one.
fn scim_photo(metadata: &serde_json::Value) -> Option<String> {
    let photos = metadata.get(SCIM_METADATA_KEY)?.get("photos")?;
    if let Some(s) = photos.as_str() {
        return Some(s.to_owned());
    }
    photos
        .as_array()?
        .first()?
        .get("value")?
        .as_str()
        .map(str::to_owned)
}

/// The top-level `metadata` keys a provisioning source writes, which a person
/// therefore does not write on the own account (TA-02, V-07): SCIM matches on
/// `scim.externalId`, `scim` and `oidc` are the profile asserted to relying
/// parties (directory sync writes `oidc.name`), and the last four record
/// where a federated sign-in created the account.
pub const PROVISIONED_METADATA_KEYS: [&str; 6] = [
    SCIM_METADATA_KEY,
    OIDC_METADATA_KEY,
    "federation_config_id",
    "external_subject",
    "provisioned_by",
    SUBJECT_CLAIM_METADATA_KEY,
];

/// The claim that the provider's mapping took the account's subject from, on an
/// account made for a subject other than the provider's `sub` (TA-24). Accounts
/// from before 1.10.0 have none.
pub const SUBJECT_CLAIM_METADATA_KEY: &str = "external_subject_claim";

/// Remove [`PROVISIONED_METADATA_KEYS`] from a `metadata` patch
/// ([`UpdateUser::metadata`]), so that the stored values stay.
pub fn drop_provisioned_metadata(patch: &mut serde_json::Value) {
    if let Some(object) = patch.as_object_mut() {
        for key in PROVISIONED_METADATA_KEYS {
            object.remove(key);
        }
    }
}

/// The OIDC Core §5.1 claims the `profile` scope promises, as AXIAM holds them.
///
/// # Where each one comes from
///
/// SCIM is the system of record wherever SCIM defines a field, because SCIM is
/// how users are provisioned and a second source would be a second answer:
///
/// | claim         | source                        |
/// |---------------|-------------------------------|
/// | `name`        | SCIM `name.formatted`         |
/// | `given_name`  | SCIM `name.givenName`         |
/// | `family_name` | SCIM `name.familyName`        |
/// | `middle_name` | SCIM `name.middleName`        |
/// | `nickname`    | SCIM `nickName`               |
/// | `profile`     | SCIM `profileUrl`             |
/// | `picture`     | SCIM `photos[0].value`        |
/// | `zoneinfo`    | SCIM `timezone`               |
/// | `locale`      | SCIM `locale`                 |
/// | `website`     | `metadata.oidc.website`       |
/// | `gender`      | `metadata.oidc.gender`        |
/// | `birthdate`   | `metadata.oidc.birthdate`     |
///
/// The last three have no SCIM equivalent — see [`OIDC_METADATA_KEY`].
/// `updated_at` is deliberately absent: it is `User::updated_at`, a column,
/// and reading it from metadata would let a provisioning client assert when
/// AXIAM last changed its own row.
///
/// # SCIM wins, `metadata.oidc` fills in
///
/// Every claim above also reads from `metadata.oidc.<claim>` when SCIM has
/// nothing, so a deployment that does not run SCIM at all can still hold a
/// complete profile through the admin API. The precedence is one way round and
/// stays that way: where SCIM defines the attribute SCIM is the system of
/// record, because SCIM is what a directory synchronises and a value it
/// overwrote must not be shadowed by an older one somebody wrote by hand.
///
/// # Absent, never invented
///
/// Every field is `Option` and an absent one is omitted from UserInfo rather
/// than emitted as `null`. OIDC Core §5.3.2 is explicit that a claim the OP
/// cannot assert is simply not there, and a `null` would be AXIAM asserting it
/// knows the subject has no name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProfileClaims {
    /// OIDC `name` — SCIM `name.formatted`.
    pub name: Option<String>,
    /// OIDC `given_name` — SCIM `name.givenName`.
    pub given_name: Option<String>,
    /// OIDC `family_name` — SCIM `name.familyName`.
    pub family_name: Option<String>,
    /// OIDC `middle_name` — SCIM `name.middleName`.
    pub middle_name: Option<String>,
    /// OIDC `nickname` — SCIM `nickName`.
    pub nickname: Option<String>,
    /// OIDC `profile` — SCIM `profileUrl`.
    pub profile: Option<String>,
    /// OIDC `picture` — SCIM `photos`.
    pub picture: Option<String>,
    /// OIDC `website` — `metadata.oidc.website`.
    pub website: Option<String>,
    /// OIDC `gender` — `metadata.oidc.gender`.
    pub gender: Option<String>,
    /// OIDC `birthdate` — `metadata.oidc.birthdate`, an ISO 8601 `YYYY-MM-DD`.
    pub birthdate: Option<String>,
    /// OIDC `zoneinfo` — SCIM `timezone`, an IANA zone such as `Europe/Rome`.
    pub zoneinfo: Option<String>,
    /// OIDC `locale` — SCIM `locale`, a BCP 47 tag such as `en-GB`.
    pub locale: Option<String>,
}

impl ProfileClaims {
    /// Read them out of a user's `metadata`.
    ///
    /// `name` falls back to "given family" when SCIM stored the parts without
    /// a formatted whole. A provisioning client is not obliged to send
    /// `name.formatted`, and a relying party asking for `name` should not be
    /// told AXIAM knows nothing about a subject whose first and last names it
    /// is holding. Composed only when at least one part exists, so a user with
    /// no name at all still yields `None` rather than an empty string.
    #[must_use]
    pub fn from_metadata(metadata: &serde_json::Value) -> Self {
        let given_name = scim_metadata_str(metadata, "givenName");
        let family_name = scim_metadata_str(metadata, "familyName");
        let name = scim_metadata_str(metadata, "formatted").or_else(|| {
            let joined = [given_name.as_deref(), family_name.as_deref()]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join(" ");
            (!joined.is_empty()).then_some(joined)
        });
        Self {
            name: name.or_else(|| oidc_metadata_str(metadata, "name")),
            given_name: given_name.or_else(|| oidc_metadata_str(metadata, "given_name")),
            family_name: family_name.or_else(|| oidc_metadata_str(metadata, "family_name")),
            middle_name: scim_metadata_str(metadata, "middleName")
                .or_else(|| oidc_metadata_str(metadata, "middle_name")),
            nickname: scim_metadata_str(metadata, "nickName")
                .or_else(|| oidc_metadata_str(metadata, "nickname")),
            profile: scim_metadata_str(metadata, "profileUrl")
                .or_else(|| oidc_metadata_str(metadata, "profile")),
            picture: scim_photo(metadata).or_else(|| oidc_metadata_str(metadata, "picture")),
            // No SCIM equivalent at all — see `OIDC_METADATA_KEY`.
            website: oidc_metadata_str(metadata, "website"),
            gender: oidc_metadata_str(metadata, "gender"),
            birthdate: oidc_metadata_str(metadata, "birthdate"),
            zoneinfo: scim_metadata_str(metadata, "timezone")
                .or_else(|| oidc_metadata_str(metadata, "zoneinfo")),
            locale: scim_metadata_str(metadata, "locale")
                .or_else(|| oidc_metadata_str(metadata, "locale")),
        }
    }

    /// Whether nothing at all was stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

#[cfg(test)]
mod tests {
    use super::{OIDC_METADATA_KEY, ProfileClaims, SCIM_METADATA_KEY};
    use serde_json::json;

    /// All twelve, from the two buckets, in one go — because the failure this
    /// guards against is a claim silently not wired, and a test per claim is a
    /// test somebody forgets to add the thirteenth time.
    #[test]
    fn every_profile_claim_is_read_from_the_bucket_that_holds_it() {
        let metadata = json!({
            SCIM_METADATA_KEY: {
                "formatted": "Ada Lovelace",
                "givenName": "Ada",
                "familyName": "Lovelace",
                "middleName": "Byron",
                "nickName": "Ada",
                "profileUrl": "https://example.test/ada",
                "photos": [{ "value": "https://example.test/ada.png", "type": "photo" }],
                "timezone": "Europe/London",
                "locale": "en-GB",
            },
            OIDC_METADATA_KEY: {
                "website": "https://example.test/",
                "gender": "female",
                "birthdate": "1815-12-10",
            },
        });
        let c = ProfileClaims::from_metadata(&metadata);
        assert_eq!(c.name.as_deref(), Some("Ada Lovelace"));
        assert_eq!(c.given_name.as_deref(), Some("Ada"));
        assert_eq!(c.family_name.as_deref(), Some("Lovelace"));
        assert_eq!(c.middle_name.as_deref(), Some("Byron"));
        assert_eq!(c.nickname.as_deref(), Some("Ada"));
        assert_eq!(c.profile.as_deref(), Some("https://example.test/ada"));
        assert_eq!(c.picture.as_deref(), Some("https://example.test/ada.png"));
        assert_eq!(c.website.as_deref(), Some("https://example.test/"));
        assert_eq!(c.gender.as_deref(), Some("female"));
        assert_eq!(c.birthdate.as_deref(), Some("1815-12-10"));
        assert_eq!(c.zoneinfo.as_deref(), Some("Europe/London"));
        assert_eq!(c.locale.as_deref(), Some("en-GB"));
        assert!(!c.is_empty());
    }

    /// A deployment that does not run SCIM can still hold a complete profile.
    #[test]
    fn the_oidc_bucket_alone_fills_every_claim_scim_would_have() {
        let metadata = json!({
            OIDC_METADATA_KEY: {
                "name": "Ada Lovelace",
                "given_name": "Ada",
                "family_name": "Lovelace",
                "middle_name": "Byron",
                "nickname": "Ada",
                "profile": "https://example.test/ada",
                "picture": "https://example.test/ada.png",
                "zoneinfo": "Europe/London",
                "locale": "en-GB",
            },
        });
        let c = ProfileClaims::from_metadata(&metadata);
        for (claim, got) in [
            ("name", c.name.as_deref()),
            ("given_name", c.given_name.as_deref()),
            ("family_name", c.family_name.as_deref()),
            ("middle_name", c.middle_name.as_deref()),
            ("nickname", c.nickname.as_deref()),
            ("profile", c.profile.as_deref()),
            ("picture", c.picture.as_deref()),
            ("zoneinfo", c.zoneinfo.as_deref()),
            ("locale", c.locale.as_deref()),
        ] {
            assert!(got.is_some(), "{claim} must fall back to the oidc bucket");
        }
    }

    /// The precedence is one way round and must stay that way: SCIM is what a
    /// directory synchronises, so a value it overwrote must not be shadowed by
    /// an older one somebody wrote by hand.
    #[test]
    fn scim_wins_over_the_oidc_bucket_where_both_hold_a_claim() {
        let metadata = json!({
            SCIM_METADATA_KEY: { "nickName": "from-scim", "locale": "en-GB" },
            OIDC_METADATA_KEY: { "nickname": "from-oidc", "locale": "it-IT" },
        });
        let c = ProfileClaims::from_metadata(&metadata);
        assert_eq!(c.nickname.as_deref(), Some("from-scim"));
        assert_eq!(c.locale.as_deref(), Some("en-GB"));
    }

    /// A subject AXIAM knows nothing about yields nothing — not empty strings,
    /// which UserInfo would then emit as claims it cannot assert.
    #[test]
    fn an_unprovisioned_subject_yields_no_claims_at_all() {
        assert!(ProfileClaims::from_metadata(&json!({})).is_empty());
        assert!(ProfileClaims::from_metadata(&json!(null)).is_empty());
        assert!(ProfileClaims::from_metadata(&json!({"scim": {}})).is_empty());
    }

    /// `photos` is multi-valued in SCIM; a client that wrote a bare string is
    /// still understood, because refusing it would drop a picture AXIAM holds.
    #[test]
    fn a_picture_is_read_from_either_shape_scim_allows() {
        let array = json!({ SCIM_METADATA_KEY: { "photos": [{"value": "https://a.test/p"}] } });
        let flat = json!({ SCIM_METADATA_KEY: { "photos": "https://a.test/p" } });
        assert_eq!(
            ProfileClaims::from_metadata(&array).picture.as_deref(),
            Some("https://a.test/p")
        );
        assert_eq!(
            ProfileClaims::from_metadata(&flat).picture.as_deref(),
            Some("https://a.test/p")
        );
    }

    /// The composed fallback, kept from `ProfileNames`: a provisioning client
    /// is not obliged to send `name.formatted`.
    #[test]
    fn name_is_composed_from_the_parts_when_no_formatted_whole_was_stored() {
        let m = json!({ SCIM_METADATA_KEY: { "givenName": "Ada", "familyName": "Lovelace" } });
        assert_eq!(
            ProfileClaims::from_metadata(&m).name.as_deref(),
            Some("Ada Lovelace")
        );
    }

    use super::*;

    fn a_user() -> User {
        User {
            id: uuid::Uuid::nil(),
            tenant_id: uuid::Uuid::nil(),
            username: "u".into(),
            email: "u@example.test".into(),
            password_hash: String::new(),
            status: UserStatus::Active,
            mfa_enabled: false,
            mfa_secret: None,
            totp_last_used_step: None,
            failed_login_attempts: 0,
            last_failed_login_at: None,
            locked_until: None,
            password_failures: 0,
            email_verified_at: None,
            email_provenance: None,
            deletion_pending: false,
            scheduled_purge_at: None,
            phone_number: Some("+390212345678".into()),
            phone_number_verified_at: None,
            address: Some(Address {
                street_address: Some("Via Roma 1".into()),
                locality: Some("Milano".into()),
                ..Address::default()
            }),
            metadata: serde_json::Value::Null,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            directory_external_id: None,
            credential_changed_at: None,
            credential_version: 0,
        }
    }

    /// M-1: the source decides, for the address it names; the status and a
    /// padded value only withhold.
    #[test]
    fn an_address_is_vouched_for_by_who_wrote_it() {
        let user = |email: &str, status: UserStatus, by: Option<(EmailSource, &str)>| User {
            email: email.into(),
            status,
            email_provenance: by.map(|(source, address)| EmailProvenance {
                source,
                at: Utc::now(),
                address: address.into(),
            }),
            ..a_user()
        };
        for source in EmailSource::ALL {
            let active = user("u@a.test", UserStatus::Active, Some((source, "u@a.test")));
            assert_eq!(active.email_is_vouched_for(), source != EmailSource::Owner);
            assert_eq!(
                active.email_is_unproven_claim(),
                source == EmailSource::Owner
            );
            let mut pending = User {
                status: UserStatus::PendingVerification,
                ..active.clone()
            };
            assert!(!pending.email_is_vouched_for(), "{source:?}");
            pending.email_verified_at = Some(Utc::now());
            assert!(pending.email_is_vouched_for(), "{source:?}");
        }
        // Nobody said.
        let silent = user("u@a.test", UserStatus::Active, None);
        assert!(!silent.email_is_vouched_for() && !silent.email_is_unproven_claim());
        // The address moved and its record did not.
        let moved = user(
            "v@a.test",
            UserStatus::Active,
            Some((EmailSource::Administrator, "u@a.test")),
        );
        assert!(!moved.email_is_vouched_for() && moved.email_is_unproven_claim());
        // Stored with whitespace by an earlier release.
        let padded = user(
            " u@a.test",
            UserStatus::Active,
            Some((EmailSource::Upgrade, " u@a.test")),
        );
        assert!(!padded.email_is_vouched_for());
    }

    /// X7 G8 — neither value reaches `Debug`, and presence still does.
    #[test]
    fn debug_redacts_the_sensitive_columns_but_still_shows_presence() {
        let printed = format!("{:?}", a_user());
        assert!(
            !printed.contains("+390212345678"),
            "the telephone number must not appear in Debug output: {printed}"
        );
        assert!(
            !printed.contains("Via Roma"),
            "the postal address must not appear in Debug output: {printed}"
        );
        assert!(
            printed.contains("phone_number: Some(\"<redacted>\")"),
            "presence must still be visible: {printed}"
        );
        assert!(
            printed.contains("address: Some(\"<redacted>\")"),
            "presence must still be visible: {printed}"
        );
    }

    /// An absent value prints as absent — the diagnostic the redaction exists
    /// to preserve is "was there anything there at all".
    #[test]
    fn debug_distinguishes_absent_from_redacted() {
        let mut user = a_user();
        user.phone_number = None;
        user.address = None;
        let printed = format!("{:?}", user);
        assert!(printed.contains("phone_number: None"), "{printed}");
        assert!(printed.contains("address: None"), "{printed}");
    }

    /// The `address` claim serialises with absent members omitted, so a
    /// UserInfo response never carries `"region": null` — OIDC Core §5.1
    /// asks for absent claims to be omitted, not nulled.
    #[test]
    fn address_omits_absent_members() {
        let addr = Address {
            locality: Some("Milano".into()),
            ..Address::default()
        };
        let json = serde_json::to_string(&addr).unwrap();
        assert_eq!(json, r#"{"locality":"Milano"}"#);
    }

    /// An address with no members is empty, which is what makes "store `None`
    /// rather than an empty record" checkable at the write paths.
    #[test]
    fn an_address_with_no_members_is_empty() {
        assert!(Address::default().is_empty());
        assert!(
            !Address {
                country: Some("IT".into()),
                ..Address::default()
            }
            .is_empty()
        );
    }

    fn user_with_epoch(changed_at: Option<DateTime<Utc>>, version: i64) -> User {
        User {
            credential_changed_at: changed_at,
            credential_version: version,
            ..a_user()
        }
    }

    /// QR21-1: an artefact that carries a version is judged by the version
    /// alone. A current version is accepted even when its `iat` is at or before
    /// the epoch (clock skew between the application and the datastore).
    #[test]
    fn versioned_artefact_ignores_the_timestamp() {
        let epoch = Utc::now();
        let user = user_with_epoch(Some(epoch), 3);
        let earlier = epoch.timestamp() - 60;
        let earlier_ns = (epoch - chrono::Duration::seconds(60))
            .timestamp_nanos_opt()
            .unwrap();
        // Earlier than the epoch, with and without sub-second precision.
        assert!(!user.credential_superseded(earlier, Some(earlier_ns), Some(3)));
        assert!(!user.credential_superseded(earlier, None, Some(3)));
        // Exactly at the epoch.
        let at_ns = epoch.timestamp_nanos_opt().unwrap();
        assert!(!user.credential_superseded(epoch.timestamp(), Some(at_ns), Some(3)));
        // A stale version is refused, however recent the artefact is.
        let later = epoch.timestamp() + 60;
        assert!(user.credential_superseded(later, None, Some(2)));
        assert!(user.credential_superseded(later, None, Some(4)));
    }

    /// An artefact without a version keeps the timestamp rule, ties refused.
    #[test]
    fn versionless_artefact_uses_the_timestamp_rule() {
        let epoch = Utc::now();
        let user = user_with_epoch(Some(epoch), 3);
        let epoch_ns = epoch.timestamp_nanos_opt().unwrap();
        assert!(user.credential_superseded(epoch.timestamp() - 60, None, None));
        // Tie at full precision is refused.
        assert!(user.credential_superseded(epoch.timestamp(), Some(epoch_ns), None));
        // Strictly after, at full precision, is accepted.
        assert!(!user.credential_superseded(epoch.timestamp(), Some(epoch_ns + 1), None));
        // #872: same whole second as the epoch, after it, with a sub-second
        // claim: accepted. A whole-second comparison would refuse it.
        let second_start = DateTime::from_timestamp(epoch.timestamp(), 0).unwrap();
        let user_at_second_start = user_with_epoch(Some(second_start), 3);
        let start_ns = second_start.timestamp_nanos_opt().unwrap();
        assert!(!user_at_second_start.credential_superseded(
            second_start.timestamp(),
            Some(start_ns + 500_000_000),
            None
        ));
        // Without the sub-second claim the same second is refused (fallback).
        assert!(user_at_second_start.credential_superseded(second_start.timestamp(), None, None));
        // No stored epoch: nothing refused.
        let never = user_with_epoch(None, 0);
        assert!(!never.credential_superseded(0, None, None));
    }
}
