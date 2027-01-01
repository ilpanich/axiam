//! SurrealDB implementation of [`UserRepository`].
//!
//! Password hashing is delegated entirely to `axiam_auth::password::Peppers::hash`
//! (Argon2id, OWASP-recommended parameters). An optional pepper (server-side
//! secret) can be provided at construction time via `with_pepper`.

use axiam_auth::crypto_gate::HashGate;
use axiam_auth::password::Peppers;
use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::id::new_id;
use axiam_core::models::account_lockout::{AccountLockout, AccountLockoutSink};
use axiam_core::models::email_address::{EmailProvenance, EmailSource, fold_email};
use axiam_core::models::email_verification::EmailVerificationRedemption;
use axiam_core::models::mfa_method::{MfaActivation, MfaFactor, MfaFactorRemoval, MfaMethodType};
use axiam_core::models::user::{
    Address, CollisionAttribute, CreateDirectoryAccount, CreateUser, IdentityCollision,
    PASSWORD_FAILURE_LIMIT, ReplacedAddress, UpdateUser, User, UserStatus,
};
use axiam_core::provisioning::ProvisioningSink;
use axiam_core::repository::{PaginatedResult, Pagination, UserRepository};
use chrono::{DateTime, Utc};
use std::sync::Arc;
use std::time::Duration;
use surrealdb::Connection;
use surrealdb_types::SurrealValue;
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::error::DbError;
use crate::handle::DbHandle;
use crate::helpers::{
    CountRow, TxFail, classify_write_error, parse_uuid, search_bind, search_filter, thrown,
};
use crate::record_cache::RecordCaches;

/// What both erasure paths remove besides the user row: the SAML single-logout
/// state that names the person (T23.2.4, schema v76, D-37, T-381) — the
/// participant rows (the `NameID` and `SessionIndex` each SP was given) and the
/// logout runs (whose sessions ended) — and the SSF step-up record (T23.5.3,
/// schema v78, D-53 (1)) that names the user and the session they held, and the
/// CIBA requests (T23.7.1, schema v80) that name the user, their binding
/// messages and the approval's evidence, and the email-change notices and
/// account-lock reports (O-7, schema v124) that name the person's addresses.
///
/// SB-14 (audit leads N12, N13): and the two credentials keyed on the user id
/// that no other statement of either path removed — the OPAQUE registration
/// record (a password equivalent: a status written back on the row would have
/// let it authenticate the deleted person's password again) and the SCIM
/// provisioning tokens that authenticate *as* the account. The callers end
/// every credential before this transaction
/// (`axiam_core::subject_credentials`); these two are repeated here so that a
/// record or token written in between does not outlive the tombstone.
///
/// Wave-4 review of SB-14 (M2 c, L3): and, for the same reason, the mailed
/// links (unconsumed password-reset and email-verification tokens: a reset
/// mailed before the delete must not set a password on the tombstone), and
/// what a sign-in that landed between the credential routine and this
/// transaction would have left: its session, its refresh tokens (revoked, as
/// the tenant tombstone revokes them), its SSO handoff code, and a passkey or
/// federation link it enrolled.
/// H-072: and the account's data-export jobs, with the encrypted export a
/// ready one holds. H-074: and the record of which clients took part in the
/// account's sessions, which goes with the sessions it describes.
///
/// CONSENT-IP: the consent records stay (Art. 7(1) proof), without the IP
/// address and user agent of the moment they were given.
///
/// Keyed on `$tenant_id` and `$id`, the user's record id, which every statement
/// binds.
const SAML_ERASURE_STATEMENTS: &str = "\
    DELETE saml_sp_session WHERE tenant_id = $tenant_id AND user_id = $id; \
    DELETE saml_logout_run WHERE tenant_id = $tenant_id AND user_id = $id; \
    DELETE ssf_step_up WHERE tenant_id = $tenant_id AND user_id = $id; \
    DELETE ciba_request WHERE tenant_id = $tenant_id AND user_id = $id; \
    DELETE email_change_notice WHERE tenant_id = $tenant_id AND user_id = $id; \
    DELETE account_lock_report WHERE tenant_id = $tenant_id AND user_id = $id; \
    DELETE opaque_credential WHERE tenant_id = $tenant_id AND user_id = $id; \
    DELETE scim_token WHERE tenant_id = $tenant_id AND user_id = $id; \
    DELETE password_reset_token WHERE tenant_id = $tenant_id AND user_id = $id; \
    DELETE email_verification_token WHERE tenant_id = $tenant_id AND user_id = $id; \
    DELETE export_job WHERE tenant_id = $tenant_id AND user_id = $id; \
    UPDATE consent SET ip_address = NONE, user_agent = NONE \
        WHERE tenant_id = $tenant_id AND user_id = $id; \
    DELETE session_client WHERE tenant_id = $tenant_id AND user_id = $id; \
    DELETE session WHERE tenant_id = $tenant_id AND user_id = $id; \
    UPDATE oauth2_refresh_token SET revoked = true \
        WHERE tenant_id = $tenant_id AND user_id = $id AND revoked = false; \
    DELETE sso_handoff_code WHERE tenant_id = $tenant_id AND user_id = $id; \
    DELETE webauthn_credential WHERE tenant_id = $tenant_id AND user_id = $id; \
    DELETE federation_link WHERE tenant_id = $tenant_id AND user_id = $id; \
    DELETE federation_link_invitation WHERE tenant_id = $tenant_id AND user_id = $id; \
    DELETE federation_link_step_up WHERE tenant_id = $tenant_id AND user_id = $id; \
    DELETE federation_link_offer WHERE tenant_id = $tenant_id AND target_user_id = $id; ";

/// DB-side row struct for queries where the UUID is already known.
///
/// NOTE: `Debug` is manually implemented below to redact `mfa_secret` and
/// `totp_last_used_step` (SEC-043 — AES-256-GCM ciphertext must not leak into
/// logs or debug output).
#[derive(SurrealValue)]
pub(crate) struct UserRow {
    tenant_id: String,
    username: String,
    email: String,
    password_hash: String,
    status: String,
    mfa_enabled: bool,
    mfa_secret: Option<String>,
    /// Last TOTP step that was successfully verified (SEC-008/REQ-14 AC-5).
    totp_last_used_step: Option<u64>,
    failed_login_attempts: u32,
    last_failed_login_at: Option<DateTime<Utc>>,
    locked_until: Option<DateTime<Utc>>,
    email_verified_at: Option<DateTime<Utc>>,
    /// M-1 (schema v153).
    email_provenance: Option<EmailProvenanceRow>,
    /// GDPR Art. 17 — set when user requests account deletion (D-08).
    deletion_pending: Option<bool>,
    /// Scheduled purge date when deletion_pending is true (D-08).
    scheduled_purge_at: Option<DateTime<Utc>>,
    /// X7 G8. `Option` for the reason the OPAQUE settings columns are: a row
    /// written before v57 has no such column and must still deserialize.
    phone_number: Option<String>,
    phone_number_verified_at: Option<DateTime<Utc>>,
    address: Option<AddressRow>,
    /// G-3 marker (schema v71). `Option` because a row written before v71 has
    /// no such column.
    directory_external_id: Option<String>,
    /// SA-06 credential epoch (schema v117). `Option` because a row written
    /// before v117 — or never touched since — has no such column.
    credential_changed_at: Option<DateTime<Utc>>,
    /// SA-06 credential version (schema v118), read in the same row as the
    /// hash. `Option` because a row never touched since has no such column.
    credential_version: Option<i64>,
    /// Schema v128: a federated sign-in created the account. Read only to tell
    /// whether the account has a password of its own ([`lockout_state`]).
    federation_provisioned_at: Option<DateTime<Utc>>,
    /// Schema v145, read for the same.
    no_password_version: Option<i64>,
    /// Schema v171: consecutive failed password attempts.
    password_failures: Option<u32>,
    metadata: serde_json::Value,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl std::fmt::Debug for UserRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserRow")
            .field("tenant_id", &self.tenant_id)
            .field("username", &self.username)
            .field("email", &self.email)
            .field("status", &self.status)
            .field("mfa_enabled", &self.mfa_enabled)
            // SEC-043: never log the AES-256-GCM-encrypted MFA secret.
            .field(
                "mfa_secret",
                &self.mfa_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "totp_last_used_step",
                &self.totp_last_used_step.as_ref().map(|_| "[REDACTED]"),
            )
            .field("failed_login_attempts", &self.failed_login_attempts)
            .field("last_failed_login_at", &self.last_failed_login_at)
            .field("locked_until", &self.locked_until)
            .field("email_verified_at", &self.email_verified_at)
            .field("deletion_pending", &self.deletion_pending)
            .field("scheduled_purge_at", &self.scheduled_purge_at)
            // W7: the same argument as SEC-043's, for personal data rather
            // than for ciphertext. Presence is diagnostic; the value is not.
            .field(
                "phone_number",
                &self.phone_number.as_ref().map(|_| "[REDACTED]"),
            )
            .field("phone_number_verified_at", &self.phone_number_verified_at)
            .field("address", &self.address.as_ref().map(|_| "[REDACTED]"))
            .field(
                "directory_external_id",
                &self.directory_external_id.as_ref().map(|_| "[REDACTED]"),
            )
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish_non_exhaustive()
    }
}

/// The address a write is about to replace, read in its transaction.
#[derive(SurrealValue)]
struct PreviousAddressRow {
    email: String,
    verified: bool,
}

/// One row of [`UserRepository::list_missing_directory_accounts`].
#[derive(Debug, SurrealValue)]
struct MissingRow {
    record_id: String,
    directory_missing_since: DateTime<Utc>,
}

/// DB-side row struct that includes the record ID via `meta::id(id)`.
///
/// Used by the list path only — `mfa_secret` and `totp_last_used_step` are
/// intentionally absent (SEC-043: explicit column projection in the list query
/// excludes these fields so they are never hydrated into list responses).
/// NOTE: `Debug` is manually implemented below to prevent future accidental
/// re-addition of those fields from leaking ciphertext into logs.
#[derive(SurrealValue)]
struct UserRowWithId {
    record_id: String,
    tenant_id: String,
    username: String,
    email: String,
    password_hash: String,
    status: String,
    mfa_enabled: bool,
    failed_login_attempts: u32,
    last_failed_login_at: Option<DateTime<Utc>>,
    locked_until: Option<DateTime<Utc>>,
    email_verified_at: Option<DateTime<Utc>>,
    /// M-1 (schema v153).
    email_provenance: Option<EmailProvenanceRow>,
    /// GDPR Art. 17 — set when user requests account deletion (D-08).
    deletion_pending: Option<bool>,
    /// Scheduled purge date when deletion_pending is true (D-08).
    scheduled_purge_at: Option<DateTime<Utc>>,
    /// X7 G8. Hydrated on this path, unlike `mfa_secret`.
    phone_number: Option<String>,
    phone_number_verified_at: Option<DateTime<Utc>>,
    address: Option<AddressRow>,
    /// G-3 marker (schema v71). `Option` because a row written before v71 has
    /// no such column.
    directory_external_id: Option<String>,
    /// SA-06 credential epoch (schema v117). `Option` because a row written
    /// before v117 — or never touched since — has no such column.
    credential_changed_at: Option<DateTime<Utc>>,
    /// SA-06 credential version (schema v118), read in the same row as the
    /// hash. `Option` because a row never touched since has no such column.
    credential_version: Option<i64>,
    /// Schema v128: a federated sign-in created the account. Read only to tell
    /// whether the account has a password of its own ([`lockout_state`]).
    federation_provisioned_at: Option<DateTime<Utc>>,
    /// Schema v145, read for the same.
    no_password_version: Option<i64>,
    /// Schema v171: consecutive failed password attempts.
    password_failures: Option<u32>,
    metadata: serde_json::Value,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl std::fmt::Debug for UserRowWithId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // W7: `phone_number` and `address` are hydrated on this path but never
        // printed. Being in the projection and being in a log line are
        // different decisions and this type makes both explicitly.
        f.debug_struct("UserRowWithId")
            .field("record_id", &self.record_id)
            .field("tenant_id", &self.tenant_id)
            .field("username", &self.username)
            .field("email", &self.email)
            .field("status", &self.status)
            .field("mfa_enabled", &self.mfa_enabled)
            // SEC-043: mfa_secret and totp_last_used_step are excluded from
            // the list projection entirely; note their absence explicitly.
            .field("mfa_secret", &"[REDACTED — excluded from list projection]")
            .field(
                "totp_last_used_step",
                &"[REDACTED — excluded from list projection]",
            )
            .field("failed_login_attempts", &self.failed_login_attempts)
            .field("last_failed_login_at", &self.last_failed_login_at)
            .field("locked_until", &self.locked_until)
            .field("email_verified_at", &self.email_verified_at)
            .field("deletion_pending", &self.deletion_pending)
            .field("scheduled_purge_at", &self.scheduled_purge_at)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish_non_exhaustive()
    }
}

/// Minimal row shape for the `update_totp_step` CAS query — only the record
/// ID is projected since the caller only needs to know whether the guarded
/// UPDATE affected a row (CAS won) or not (CAS lost).
#[derive(Debug, SurrealValue)]
struct TotpStepCasRow {
    #[allow(dead_code)]
    record_id: String,
}

/// One row of the identity-collision probe.
#[derive(Debug, SurrealValue)]
struct CollisionRow {
    record_id: String,
    by_username: bool,
}

/// What `update`'s credential transaction `THROW`s when the account is a
/// directory account (QR6-1): its password belongs to the tenant's directory,
/// so no local hash or OPAQUE record may be written for it. Read back as
/// [`axiam_auth::error::AuthError::DirectoryAccountPassword`], the answer every
/// caller that refuses first already gives.
const DIRECTORY_ACCOUNT_CREDENTIAL: &str = "axiam:directory_account_credential";

/// What `update`'s credential transaction `THROW`s when no user `id` exists in
/// the tenant (QR6-4), so the OPAQUE DELETE/CREATE after it never run. Read
/// back as `NotFound`, the answer a write to a missing user already gave.
const CREDENTIAL_TARGET_MISSING: &str = "axiam:credential_target_missing";

/// What `update`'s transaction `THROW`s when it would write a `Deleted` or
/// `Anonymized` row (SB-14, audit leads N12, N13). A tombstone holds no
/// credential and no personal data, and the erasure proof of an anonymized
/// account certifies it is gone; writing `Active` back would turn it into an
/// account again, under names nobody chose. The wave-4 review (M2 a) widened
/// it from status writes to every write: a password, an address or a name
/// written onto a tombstone is the first half of the same revival. The
/// tombstone, the anonymization and the purge write the row through their own
/// statements, never through `update`. Read back as `409 conflict`.
const TOMBSTONE_WRITE: &str = "axiam:tombstone_write";

/// The `THROW`s of [`UserRepository::remove_mfa_factor`] and
/// [`UserRepository::enable_mfa`].
const LAST_FACTOR: &str = "axiam:last_mfa_factor";
const NO_SUCH_FACTOR: &str = "axiam:no_such_mfa_factor";
const NO_SUCH_ACCOUNT: &str = "axiam:no_such_account";
const MFA_ALREADY_ON: &str = "axiam:mfa_already_on";

/// The reason of [`TOMBSTONE_WRITE`]'s `409`.
const TOMBSTONE_WRITE_REASON: &str =
    "the account was deleted; a deleted or anonymized account cannot be changed or reactivated";

/// What `update`'s transaction `THROW`s when it would set `Active` on an
/// account that has an open account-lock report (O-7c, wave-4 review L4).
/// Decided on the rows the transaction reads, so a lock that lands after a
/// caller's own check still refuses the write. Only the reviewed unlock
/// (`UpdateUser::resolves_lock_report`) passes. Read back as `409 conflict`.
const OPEN_LOCK_REPORT: &str = "axiam:open_lock_report";

/// What `update`'s transaction `THROW`s when it was to resolve an account-lock
/// report (`UpdateUser::resolves_lock_report`) that is not an open report of
/// this account: another reviewer got there first. Read back as `409 conflict`.
const REPORT_NOT_OPEN: &str = "axiam:lock_report_not_open";

/// What `update`'s transaction `THROW`s when another account of the tenant
/// holds the new address, in any letter case (TA-01). Read back as the
/// `AlreadyExists` the unique indexes give.
const ADDRESS_TAKEN: &str = "axiam:address_taken";

/// The statuses of a tombstone, as SurrealQL.
pub(crate) const TOMBSTONE_STATUSES: &str = "['Deleted', 'Anonymized']";

/// The statuses of [`UserStatus::shuts_out`], as the store spells them.
pub(crate) const SHUT_OUT_STATUSES: &str = "['Locked', 'Inactive', 'Deleted', 'Anonymized']";

/// What `update`'s transaction `THROW`s when `refuse_if_shut_out` meets such a
/// status (S1 gate D), or `refuse_identity_if_locked` meets one or an open
/// account-lock report (H-144).
const SHUT_OUT_WRITE: &str = "axiam:shut_out_write";

/// What `update`'s transaction `THROW`s when `hold_while_locked` meets a write
/// that reactivates a locked account, sets its password or changes its identity
/// (S2-R2, H-144 follow-up).
const LOCKED_ACCOUNT: &str = "axiam:locked_account";

/// Whether the account of `$tenant_id` and `$id` has an open account-lock
/// report, as a condition of `update`'s transaction.
const HAS_OPEN_LOCK_REPORT: &str = "array::len((SELECT VALUE meta::id(id) \
     FROM account_lock_report WHERE tenant_id = $tenant_id \
     AND user_id = $id AND status = 'open' LIMIT 1)) > 0";

/// Whether a `user` row is an account without a password of its own (S2-R1): a
/// federated sign-in created it (schema v128) and no credential was set since
/// (v117), nor has a password of it ever verified (`note_own_password` clears
/// the marker). The random hash that the lock and the unlock of an account-lock
/// report write is no credential (S5g-M2): `no_password_version` (v145) names
/// the `credential_version` of that write, and any later credential moves the
/// version past it. Its hash is of a random value nobody holds, so a wrong
/// password says nothing about it. A directory account's password is its directory's and is
/// guessed there, so it is not one of these. The same rule as
/// [`has_no_own_password`], for a row already read.
pub(crate) const NO_OWN_PASSWORD: &str = "(federation_provisioned_at != NONE \
     AND directory_external_id = NONE \
     AND (credential_changed_at = NONE \
          OR (no_password_version != NONE AND no_password_version = credential_version)))";

/// Whether an administrator's lock stands on the account of `$tenant_id` and
/// `$id`, whose status the transaction has read as `$standing`: `Locked`, or
/// parked as `Inactive` by an erasure request that found it `Locked` and whose
/// cancel restores that.
const IS_LOCKED: &str = "($standing = 'Locked' OR array::len((SELECT VALUE meta::id(id) \
     FROM account_deletion WHERE tenant_id = $tenant_id AND user_id = $id \
     AND status = 'pending' AND prior_status = 'Locked' LIMIT 1)) > 0)";

/// SR3-1 (N11): the statement every writer of a user's `status` runs in the
/// same transaction as its write. It records the new status (`$status`) as the
/// `prior_status` of the account's pending erasure request, if it has one, so
/// the request's cancel restores the latest administrative decision — an
/// administrator's or SCIM's deactivation, the directory sync's — rather than
/// the status the account had when the request was filed. Matches nothing when
/// no request is pending.
const PENDING_ERASURE_RECORDS_STATUS: &str = "UPDATE account_deletion SET prior_status = $status \
     WHERE tenant_id = $tenant_id AND user_id = $id AND status = 'pending'; ";

/// The text of a transaction's failed statements, for `classify_write_error`.
///
/// Every slot is read, not `check()`'s first: the statement that failed (a
/// UNIQUE violation, a malformed statement) reports its own error while every
/// other slot reports "not executed due to a cancelled (or failed)
/// transaction" and the COMMIT "aborted due to a prior error". Those sibling reports are dropped when a real
/// one is present, so a constraint is not retried as if it were contention; a
/// commit-time conflict, which every slot reports alike, is kept and retried.
pub(crate) fn tx_error_text(
    errors: std::collections::HashMap<usize, surrealdb::Error>,
) -> Option<String> {
    if errors.is_empty() {
        return None;
    }
    let all: Vec<String> = errors.into_values().map(|e| e.to_string()).collect();
    let own: Vec<&str> = all
        .iter()
        .map(String::as_str)
        .filter(|m| {
            !m.contains("was not executed due to a")
                && !m.contains("transaction was aborted due to a prior error")
        })
        .collect();
    Some(if own.is_empty() {
        all.join("; ")
    } else {
        own.join("; ")
    })
}

/// The outcome row of [`UserRepository::redeem_email_verification`]'s
/// transaction.
#[derive(Debug, SurrealValue)]
struct RedemptionRow {
    /// A live token matched, and is now consumed.
    found: bool,
    user_id: String,
    /// The token names an address (minted at v102 or later).
    bound: bool,
    /// The address was verified by this redemption.
    verified: bool,
    /// The account was `PendingVerification` and is now `Active`.
    was_pending: bool,
    /// The account's address is the one the token names.
    same_address: bool,
    /// The account's address is verified (read after this transaction's own
    /// write, so meaningful only when `verified` is false).
    already_verified: bool,
}

pub(crate) fn parse_status(s: &str) -> Result<UserStatus, DbError> {
    match s {
        "Active" => Ok(UserStatus::Active),
        "Inactive" => Ok(UserStatus::Inactive),
        "Locked" => Ok(UserStatus::Locked),
        "PendingVerification" => Ok(UserStatus::PendingVerification),
        "Anonymized" => Ok(UserStatus::Anonymized),
        "Deleted" => Ok(UserStatus::Deleted),
        other => Err(DbError::Migration(format!("unknown user status: {other}"))),
    }
}

fn status_to_string(s: &UserStatus) -> &'static str {
    match s {
        UserStatus::Active => "Active",
        UserStatus::Inactive => "Inactive",
        UserStatus::Locked => "Locked",
        UserStatus::PendingVerification => "PendingVerification",
        UserStatus::Anonymized => "Anonymized",
        UserStatus::Deleted => "Deleted",
    }
}

/// The `user.address` object, as SurrealDB stores it (W7, X7 G8).
///
/// A local row type rather than a `SurrealValue` derive on
/// [`axiam_core::models::user::Address`] because the crate layering points
/// inward: `axiam-core` is layer 0 and knows nothing about SurrealDB. Every
/// other row struct in this file exists for the same reason.
///
/// The six members are the whole of OIDC Core §5.1.1, matching the schema's
/// six sub-fields exactly. A member added on one side and not the other is a
/// compile error here and a rejected write there.
#[derive(Debug, Default, SurrealValue)]
struct AddressRow {
    formatted: Option<String>,
    street_address: Option<String>,
    locality: Option<String>,
    region: Option<String>,
    postal_code: Option<String>,
    country: Option<String>,
}

impl From<AddressRow> for Address {
    fn from(row: AddressRow) -> Self {
        Self {
            formatted: row.formatted,
            street_address: row.street_address,
            locality: row.locality,
            region: row.region,
            postal_code: row.postal_code,
            country: row.country,
        }
    }
}

impl From<&Address> for AddressRow {
    fn from(a: &Address) -> Self {
        Self {
            formatted: a.formatted.clone(),
            street_address: a.street_address.clone(),
            locality: a.locality.clone(),
            region: a.region.clone(),
            postal_code: a.postal_code.clone(),
            country: a.country.clone(),
        }
    }
}

/// The `user.email_provenance` object, as SurrealDB stores it (M-1).
#[derive(Debug, SurrealValue)]
pub(crate) struct EmailProvenanceRow {
    source: Option<String>,
    at: Option<DateTime<Utc>>,
    address: Option<String>,
}

/// Decode who an address comes from. A record that is incomplete, or names a
/// source this release does not know, speaks for no address.
pub(crate) fn decode_email_provenance(row: Option<EmailProvenanceRow>) -> Option<EmailProvenance> {
    let row = row?;
    Some(EmailProvenance {
        source: EmailSource::parse(&row.source?)?,
        at: row.at?,
        address: row.address?,
    })
}

/// Decode a stored address, dropping one that has no members.
///
/// "Stored but empty" and "not stored" are the same state to every reader, and
/// letting them differ would mean a UserInfo response could carry `"address":
/// {}` — a claim asserting nothing, which OIDC Core §5.1 asks to be omitted
/// rather than emitted hollow.
fn decode_address(row: Option<AddressRow>) -> Option<Address> {
    row.map(Address::from).filter(|a| !a.is_empty())
}

/// [`NO_OWN_PASSWORD`], for the columns of a row already read.
pub(crate) fn has_no_own_password(
    federation_provisioned_at: Option<DateTime<Utc>>,
    directory_external_id: Option<&str>,
    credential_changed_at: Option<DateTime<Utc>>,
    credential_version: Option<i64>,
    no_password_version: Option<i64>,
) -> bool {
    federation_provisioned_at.is_some()
        && directory_external_id.is_none()
        && (credential_changed_at.is_none()
            || (no_password_version.is_some() && no_password_version == credential_version))
}

/// The failure counter and the lock an account is read with (S2-R1): what the
/// row stores, and nothing for an account without a password of its own
/// ([`has_no_own_password`]). Nothing is counted for such an account any more, and
/// what an earlier version counted must not keep its owner out.
pub(crate) fn lockout_state(
    no_own_password: bool,
    failed_login_attempts: u32,
    locked_until: Option<DateTime<Utc>>,
) -> (u32, Option<DateTime<Utc>>) {
    if no_own_password {
        (0, None)
    } else {
        (failed_login_attempts, locked_until)
    }
}

impl UserRow {
    fn into_user(self, id: Uuid) -> Result<User, DbError> {
        let tenant_id = parse_uuid(&self.tenant_id, "tenant_id")?;
        let no_own_password = has_no_own_password(
            self.federation_provisioned_at,
            self.directory_external_id.as_deref(),
            self.credential_changed_at,
            self.credential_version,
            self.no_password_version,
        );
        let (failed_login_attempts, locked_until) = lockout_state(
            no_own_password,
            self.failed_login_attempts,
            self.locked_until,
        );
        let password_failures = if no_own_password {
            0
        } else {
            self.password_failures.unwrap_or(0)
        };
        Ok(User {
            id,
            tenant_id,
            username: self.username,
            email: self.email,
            password_hash: self.password_hash,
            status: parse_status(&self.status)?,
            mfa_enabled: self.mfa_enabled,
            mfa_secret: self.mfa_secret,
            totp_last_used_step: self.totp_last_used_step,
            failed_login_attempts,
            last_failed_login_at: self.last_failed_login_at,
            locked_until,
            password_failures,
            email_verified_at: self.email_verified_at,
            email_provenance: decode_email_provenance(self.email_provenance),
            deletion_pending: self.deletion_pending.unwrap_or(false),
            scheduled_purge_at: self.scheduled_purge_at,
            phone_number: self.phone_number,
            phone_number_verified_at: self.phone_number_verified_at,
            address: decode_address(self.address),
            directory_external_id: self.directory_external_id,
            credential_changed_at: self.credential_changed_at,
            credential_version: self.credential_version.unwrap_or(0),
            metadata: self.metadata,
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }
}

impl UserRowWithId {
    fn try_into_user(self) -> Result<User, DbError> {
        let id = parse_uuid(&self.record_id, "record_id")?;
        let tenant_id = parse_uuid(&self.tenant_id, "tenant_id")?;
        let no_own_password = has_no_own_password(
            self.federation_provisioned_at,
            self.directory_external_id.as_deref(),
            self.credential_changed_at,
            self.credential_version,
            self.no_password_version,
        );
        let (failed_login_attempts, locked_until) = lockout_state(
            no_own_password,
            self.failed_login_attempts,
            self.locked_until,
        );
        let password_failures = if no_own_password {
            0
        } else {
            self.password_failures.unwrap_or(0)
        };
        Ok(User {
            id,
            tenant_id,
            username: self.username,
            email: self.email,
            password_hash: self.password_hash,
            status: parse_status(&self.status)?,
            mfa_enabled: self.mfa_enabled,
            // SEC-043: mfa_secret and totp_last_used_step are excluded from
            // the list projection — always None on this path.
            mfa_secret: None,
            totp_last_used_step: None,
            failed_login_attempts,
            last_failed_login_at: self.last_failed_login_at,
            locked_until,
            password_failures,
            email_verified_at: self.email_verified_at,
            email_provenance: decode_email_provenance(self.email_provenance),
            deletion_pending: self.deletion_pending.unwrap_or(false),
            scheduled_purge_at: self.scheduled_purge_at,
            // W7 — hydrated here, unlike `mfa_secret` above, and the
            // difference is worth stating because the two look alike.
            // `mfa_secret` is a credential: a list response that carries it
            // puts ciphertext where nothing needs it (SEC-043). A telephone
            // number is profile data of the same kind as the `email` two
            // fields up, and the projection was never the privacy boundary —
            // `users:list` and `users:get` are held by the same operators, so
            // omitting it here would protect nothing.
            //
            // It would, on the other hand, break SCIM: `GET /scim/v2/Users`
            // reads this projection, and a resource that carries
            // `phoneNumbers` when fetched by id and not when listed is a
            // resource whose representation depends on how it was reached.
            phone_number: self.phone_number,
            phone_number_verified_at: self.phone_number_verified_at,
            address: decode_address(self.address),
            directory_external_id: self.directory_external_id,
            credential_changed_at: self.credential_changed_at,
            credential_version: self.credential_version.unwrap_or(0),
            metadata: self.metadata,
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }
}

/// When a failed attempt locks an account, and for how long.
#[derive(Clone, Copy)]
struct LockoutTerms {
    threshold: u32,
    base_secs: i64,
    multiplier: f64,
    max_secs: i64,
}

/// What the write that counted a failed attempt says about the lock.
#[derive(Debug, SurrealValue)]
struct CountedLoginRow {
    locked_until: Option<DateTime<Utc>>,
    newly_locked: bool,
    newly_disabled: bool,
}

/// SurrealDB implementation of the User repository.
pub struct SurrealUserRepository<C: Connection> {
    db: DbHandle<C>,
    /// How this repository hashes the passwords it stores.
    peppers: Peppers,
    /// The process-wide hash semaphore and how long to wait for it. `None` only
    /// in tests and tools.
    hash_gate: Option<(Arc<Semaphore>, Duration)>,
    /// Told of every committed change to a provisioned field (G-6, D-57).
    /// `None` is a repository nobody provisions from; an unbound `Late` handle
    /// is the same thing until the composition root binds it.
    provisioning_sink: Option<Arc<dyn ProvisioningSink>>,
    /// Told of every lockout a failed attempt causes.
    lockout_sink: Option<Arc<dyn AccountLockoutSink>>,
    /// Serves `get_by_id_cached`; every user write here drops its entry.
    record_caches: Option<Arc<RecordCaches>>,
}

impl<C: Connection> Clone for SurrealUserRepository<C> {
    fn clone(&self) -> Self {
        Self {
            db: self.db.clone(),
            peppers: self.peppers.clone(),
            hash_gate: self.hash_gate.clone(),
            provisioning_sink: self.provisioning_sink.clone(),
            lockout_sink: self.lockout_sink.clone(),
            record_caches: self.record_caches.clone(),
        }
    }
}

impl<C: Connection> SurrealUserRepository<C> {
    pub fn new(db: impl Into<DbHandle<C>>) -> Self {
        let db = db.into();
        Self {
            db,
            peppers: Peppers::default(),
            hash_gate: None,
            provisioning_sink: None,
            lockout_sink: None,
            record_caches: None,
        }
    }

    /// A repository that hashes with the server's configured peppers
    /// (`AuthConfig::peppers`).
    pub fn with_peppers(db: impl Into<DbHandle<C>>, peppers: Peppers) -> Self {
        let db = db.into();
        Self {
            db,
            peppers,
            hash_gate: None,
            provisioning_sink: None,
            lockout_sink: None,
            record_caches: None,
        }
    }

    /// Report committed changes to `sink` (G-6, D-57): every mutating method
    /// that can change what a downstream SCIM service provider is told calls
    /// [`ProvisioningSink::user_changed`] **after** the write succeeded. An
    /// `update` calls it only when it touches a provisioned field (username,
    /// email, status, metadata); login bookkeeping (`increment_failed_logins`,
    /// `update_totp_step`, lock and failed-login stamps) never does. The sink
    /// cannot fail the write (it returns nothing).
    ///
    /// Clones of the repository carry the sink with them, so one binding at
    /// the composition root reaches every service that clones the repository.
    #[must_use]
    pub fn with_provisioning_sink(mut self, sink: Arc<dyn ProvisioningSink>) -> Self {
        self.provisioning_sink = Some(sink);
        self
    }

    /// Report each lockout to `sink`, once, from the write that sets the lock.
    /// Clones carry the sink with them, so every path that counts a failed
    /// attempt is covered.
    #[must_use]
    pub fn with_lockout_sink(mut self, sink: Arc<dyn AccountLockoutSink>) -> Self {
        self.lockout_sink = Some(sink);
        self
    }

    /// Serve `get_by_id_cached` from `caches` (see [`crate::record_cache`]).
    #[must_use]
    pub fn with_record_caches(mut self, caches: Arc<RecordCaches>) -> Self {
        self.record_caches = Some(caches);
        self
    }

    /// Tell the sink the user changed. A no-op when no sink is attached.
    async fn notify_user_changed(&self, tenant_id: Uuid, user_id: Uuid) {
        if let Some(sink) = &self.provisioning_sink {
            sink.user_changed(tenant_id, user_id).await;
        }
    }
}

impl<C: Connection> SurrealUserRepository<C> {
    /// The one write that counts a failed attempt, and reports the lockout
    /// when this attempt caused one.
    async fn count_failed_login(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        lockout: LockoutTerms,
        charged_in_advance: bool,
        password: bool,
    ) -> AxiamResult<()> {
        let _forget = RecordCaches::user_write(self.record_caches.as_deref(), tenant_id, user_id);
        let user_id_str = user_id.to_string();
        let tenant_id_str = tenant_id.to_string();
        // Retried on an optimistic-concurrency loss — see
        // `helpers::retry_on_write_conflict`, which this method's own
        // hand-rolled loop became once a second caller (`update`, above) needed
        // the same thing.
        //
        // SurrealDB is optimistic, and this statement targets ONE row: every
        // failed credential check for a given user updates the SAME record, so
        // two concurrent failures race by construction. Before the retry existed
        // the loser was reported to the caller as a 5xx — `grpc_admin_validate`
        // reproduces it as gRPC INTERNAL on ~0.3-0.7 % of calls — for a write
        // the datastore itself labels "can be retried".
        //
        // Replaying is safe precisely because the loser commits NOTHING, so the
        // non-idempotent `failed_login_attempts += 1` cannot double-count. Only
        // the conflict class is retried; any other error returns immediately.
        //
        // S2-R1: an account without a password of its own is neither counted
        // nor locked. The row is written all the same: the answer to a wrong
        // guess must not come sooner for such an account than for another.
        let query = format!(
            // SurrealDB evaluates each RHS in this SET against the
            // pre-update document, so `failed_login_attempts` inside the IF
            // is the OLD count (before `+= 1`). Compare `+ 1` so the lock
            // fires on the Nth failure (when the new count reaches the
            // threshold), not the N+1th — otherwise an account gets one
            // extra guess past the configured limit.
            //
            // Lockout duration grows exponentially with each lockout past
            // the threshold and is capped at $max_secs (brute-force
            // protection): d = min(base * mult^(new_count - threshold), max).
            // `duration::from_secs` needs an int, so the float result of the
            // math is cast with `<int>`. (SurrealDB v3 renamed the duration
            // constructor; `duration::secs` is now an accessor, not a ctor.)
            "UPDATE type::record('user', $id) \
             SET \
             failed_login_attempts = IF {NO_OWN_PASSWORD} THEN failed_login_attempts \
             ELSE failed_login_attempts + 1 END, \
             password_failures = IF $password AND directory_external_id = NONE \
             AND !{NO_OWN_PASSWORD} THEN (password_failures ?? 0) + 1 \
             ELSE password_failures END, \
             last_failed_login_at = time::now(), \
             locked_until = IF !{NO_OWN_PASSWORD} AND (failed_login_attempts + 1 >= $threshold) \
             THEN time::now() + duration::from_secs(<int> math::min([ \
             $base_secs * math::pow($mult, failed_login_attempts + 1 - $threshold), \
             $max_secs \
             ])) \
             ELSE locked_until \
             END, \
             updated_at = time::now() \
             WHERE tenant_id = $tenant_id \
             RETURN locked_until, \
             locked_until > time::now() \
             AND !($before.locked_until > time::now()) AS newly_locked, \
             (password_failures ?? 0) >= $limit \
             AND ($before.password_failures ?? 0) < $limit AS newly_disabled"
        );
        // Compared inside the write, so of guesses that arrive together exactly
        // one reports the lock; an attempt on an account locked already reports
        // nothing.
        let rows = crate::helpers::retry_on_write_conflict(|| async {
            self.db
                .current()
                .query(&query)
                // Cloned per attempt: `bind` takes owned values and this loop
                // may run more than once, so it cannot move these out.
                .bind(("id", user_id_str.clone()))
                .bind(("tenant_id", tenant_id_str.clone()))
                // H-104: a 0 stored before it was refused reads as 1, as for
                // a name with no account (`axiam-auth`'s unknown-name lockout).
                .bind(("threshold", lockout.threshold.max(1)))
                .bind(("base_secs", lockout.base_secs))
                .bind(("mult", lockout.multiplier))
                .bind(("max_secs", lockout.max_secs))
                .bind(("password", password))
                .bind(("limit", PASSWORD_FAILURE_LIMIT))
                .await
                .map_err(DbError::from)
                .and_then(|r| {
                    r.check()
                        .map_err(|e| classify_write_error(e.to_string(), "user"))
                })
                .and_then(|mut r| r.take::<Vec<CountedLoginRow>>(0).map_err(DbError::from))
        })
        .await?;
        let counted = rows.into_iter().next();
        if let Some(sink) = &self.lockout_sink
            && let Some(counted) = counted
        {
            if counted.newly_disabled {
                sink.password_disabled(tenant_id, user_id, charged_in_advance);
            }
            if counted.newly_locked
                && let Some(locked_until) = counted.locked_until
            {
                sink.locked_out(AccountLockout {
                    tenant_id,
                    user_id,
                    locked_until,
                    charged_in_advance,
                });
            }
        }
        Ok(())
    }

    /// Refuse an address another account of the tenant holds, in any letter
    /// case, before an account is created with it. The unique index decides a
    /// race; this covers the accounts it does not (v153), which are not new.
    async fn refuse_taken_address(&self, tenant_id: Uuid, email: &str) -> AxiamResult<()> {
        let mut result = self
            .db
            .current()
            .query(
                "SELECT count() AS total FROM user \
                 WHERE tenant_id = $tenant_id AND email_folded = $email_folded GROUP ALL",
            )
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("email_folded", fold_email(email)))
            .await
            .map_err(DbError::from)?;
        let held: Vec<CountRow> = result.take(0).map_err(DbError::from)?;
        if held.first().is_some_and(|row| row.total > 0) {
            return Err(address_taken().into());
        }
        Ok(())
    }

    /// The shared body of the two collision probes: any account of the tenant
    /// whose username or email equals one of `names` ignoring case, leaving
    /// `exclude` out when given.
    async fn identity_collision(
        &self,
        tenant_id: Uuid,
        names: &[String],
        exclude: Option<Uuid>,
    ) -> AxiamResult<Option<IdentityCollision>> {
        let folded: Vec<String> = names
            .iter()
            .map(|name| name.trim().to_lowercase())
            .filter(|name| !name.is_empty())
            .collect();
        if folded.is_empty() {
            return Ok(None);
        }
        // Every status, tombstones included. One indexed probe per column
        // (v153, v158); the username first, which is what is reported.
        let excluded = "($exclude = NONE OR meta::id(id) != $exclude)";
        let mut result = self
            .db
            .current()
            .query(format!(
                "SELECT meta::id(id) AS record_id, true AS by_username FROM user \
                 WHERE tenant_id = $tenant_id AND username_folded IN $names \
                   AND {excluded} LIMIT 1; \
                 SELECT meta::id(id) AS record_id, false AS by_username FROM user \
                 WHERE tenant_id = $tenant_id AND email_folded IN $names \
                   AND {excluded} LIMIT 1"
            ))
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("names", folded))
            .bind(("exclude", exclude.map(|id| id.to_string())))
            .await
            .map_err(DbError::from)?;
        let mut rows: Vec<CollisionRow> = result.take(0).map_err(DbError::from)?;
        if rows.is_empty() {
            rows = result.take(1).map_err(DbError::from)?;
        }
        let Some(row) = rows.into_iter().next() else {
            return Ok(None);
        };
        Ok(Some(IdentityCollision {
            user_id: parse_uuid(&row.record_id, "user")?,
            attribute: if row.by_username {
                CollisionAttribute::Username
            } else {
                CollisionAttribute::Email
            },
        }))
    }
}

impl<C: Connection> SurrealUserRepository<C> {
    /// Hash under this semaphore: the server's, which bounds all hash work.
    #[must_use]
    pub fn with_hash_gate(mut self, semaphore: Arc<Semaphore>, wait: Duration) -> Self {
        self.hash_gate = Some((semaphore, wait));
        self
    }

    /// Every password this repository stores is hashed here.
    async fn stored_hash(&self, password: &str) -> AxiamResult<String> {
        match &self.hash_gate {
            Some((semaphore, wait)) => {
                let gate = HashGate {
                    semaphore,
                    wait: *wait,
                };
                gate.hash(self.peppers.clone(), password).await
            }
            None => self
                .peppers
                .hash(password)
                .map_err(|e| classify_write_error(e, "user").into()),
        }
    }

    /// An unusable password: the Argon2id hash of 32 random bytes nobody
    /// holds, so the column keeps its shape (a valid PHC string that every
    /// verifier parses) without being a hash of anything guessable. Never
    /// empty: the empty string is the erasure tombstone, and a verifier handed
    /// one errors instead of answering "no".
    async fn unusable_password_hash(&self) -> AxiamResult<String> {
        use rand::Rng;
        let mut bytes = [0u8; 32];
        rand::rng().fill_bytes(&mut bytes);
        let secret = zeroize::Zeroizing::new(hex::encode(bytes));
        self.stored_hash(&secret).await
    }
}

/// A metadata patch as `MERGE` reads it: a `null` member becomes `NONE`, which
/// removes the key. Arrays are replaced whole and keep their values.
fn merge_value(patch: surrealdb_types::Value) -> surrealdb_types::Value {
    use surrealdb_types::Value;
    match patch {
        Value::Null => Value::None,
        Value::Object(mut object) => {
            for value in object.values_mut() {
                *value = merge_value(std::mem::take(value));
            }
            Value::Object(object)
        }
        other => other,
    }
}

/// Another account of the tenant holds the address.
fn address_taken() -> DbError {
    DbError::AlreadyExists {
        entity: "user".into(),
    }
}

/// The assignment of `email_provenance` in `update`'s statement (M-1), or
/// `None` for a write that says nothing about the address.
///
/// A changed address is its writer's, `$email_source`; so another letter case
/// is another address here, as it is for `email_verified_at`. An unchanged one
/// keeps what is recorded: repeating it, as every `PUT` does, neither clears
/// the record nor vouches for what the holder claimed.
fn provenance_clause(input: &UpdateUser) -> Option<String> {
    let address = if input.email.is_some() {
        "$email"
    } else {
        "email"
    };
    if matches!(input.email_verified_at, Some(Some(_))) {
        return Some(format!(
            "email_provenance = {{ source: '{}', at: $email_verified_at, address: {address} }}",
            EmailSource::Verification.as_str()
        ));
    }
    let written = format!("{{ source: $email_source, at: time::now(), address: {address} }}");
    let withdraws = input.email_verified_at == Some(None);
    // D-25: activating an account vouches for the address a federated sign-in
    // reported, which nobody has spoken for.
    let activates = input.status == Some(UserStatus::Active) && input.email_vouched_by.is_some();
    let mut kept = String::from("email_provenance");
    if withdraws {
        kept = format!(
            "(IF email_provenance.source = '{}' THEN NONE ELSE email_provenance END)",
            EmailSource::Verification.as_str()
        );
    }
    if activates {
        kept = format!("({kept} ?? {written})");
    }
    if input.email.is_some() {
        Some(format!(
            "email_provenance = IF $previous_email = $email THEN {kept} ELSE {written} END"
        ))
    } else {
        (withdraws || activates).then(|| format!("email_provenance = {kept}"))
    }
}

/// `get_by_id`'s statement over the user id in `id_param` — the bare record
/// fetch; the tenant is checked on the row ([`user_in_tenant_from_rows`]).
/// Shared with the one-round-trip client lookup
/// (`SurrealOAuth2ClientRepository::get_by_client_id_with_context`).
pub(crate) fn user_by_id_sql(id_param: &str) -> String {
    format!("SELECT * FROM type::record('user', {id_param})")
}

/// `get_by_id`'s answer from that statement's rows: the user if it lives in
/// `tenant_id` — the same exact string comparison a `WHERE` would make — and
/// `NotFound` otherwise.
pub(crate) fn user_in_tenant_from_rows(
    rows: Vec<UserRow>,
    tenant_id: Uuid,
    id: Uuid,
) -> Result<User, DbError> {
    let tenant_id = tenant_id.to_string();
    let row = rows
        .into_iter()
        .find(|row| row.tenant_id == tenant_id)
        .ok_or_else(|| DbError::NotFound {
            entity: "user".into(),
            id: id.to_string(),
        })?;
    row.into_user(id)
}

/// `externalId eq` over the column SCIM keeps it in (`SCIM_METADATA_KEY`),
/// served by the v135 index on it.
const EXTERNAL_ID_FILTER: &str = " AND metadata.scim.externalId = $external_id";

impl<C: Connection> SurrealUserRepository<C> {
    /// One page of the tenant's rows that also match `filter`, a fragment that
    /// may use `$search` and `$external_id`, with the count of all of them.
    async fn list_matching(
        &self,
        tenant_id: Uuid,
        filter: &str,
        external_id: &str,
        pagination: Pagination,
    ) -> AxiamResult<PaginatedResult<User>> {
        let tenant_id_str = tenant_id.to_string();

        // `filter` is applied to BOTH queries below so the total counts matches
        // rather than rows — a pager whose page count belongs to a different
        // result set than the page it shows is worse than no pager.
        let search_term = search_bind(&pagination);

        // `status != 'Deleted'` here and in the page query below, and the two
        // MUST agree: a count that includes tombstones with a page that excludes
        // them gives the admin UI a total it can never fill, so the last page
        // renders empty and the pagination controls promise rows that do not
        // exist. See `UserStatus::Deleted` for why the rows stay at all.
        let mut count_result = self
            .db
            .current()
            .query(format!(
                "SELECT count() AS total FROM user \
                 WHERE tenant_id = $tenant_id AND status != 'Deleted'{filter} GROUP ALL"
            ))
            .bind(("tenant_id", tenant_id_str.clone()))
            .bind(("search", search_term.clone()))
            .bind(("external_id", external_id.to_owned()))
            .await
            .map_err(DbError::from)?;
        let count_rows: Vec<CountRow> = count_result.take(0).map_err(DbError::from)?;
        let total = count_rows.first().map(|r| r.total).unwrap_or(0);

        let mut result = self
            .db
            .current()
            .query(format!(
                // SEC-043: explicit column projection — mfa_secret and
                // totp_last_used_step are intentionally excluded so they are
                // never hydrated into list responses.
                "SELECT meta::id(id) AS record_id, \
                        tenant_id, username, email, password_hash, status, \
                        mfa_enabled, \
                        failed_login_attempts, last_failed_login_at, \
                        locked_until, email_verified_at, email_provenance, \
                        deletion_pending, scheduled_purge_at, \
                        phone_number, phone_number_verified_at, address, \
                        directory_external_id, credential_changed_at, credential_version, \
                        federation_provisioned_at, no_password_version, password_failures, \
                        metadata, created_at, updated_at \
                 FROM user \
                 WHERE tenant_id = $tenant_id AND status != 'Deleted'{filter} \
                 ORDER BY created_at ASC \
                 LIMIT $limit START $offset"
            ))
            .bind(("tenant_id", tenant_id_str))
            .bind(("search", search_term))
            .bind(("external_id", external_id.to_owned()))
            .bind(("limit", pagination.limit))
            .bind(("offset", pagination.offset))
            .await
            .map_err(DbError::from)?;

        let rows: Vec<UserRowWithId> = result.take(0).map_err(DbError::from)?;

        let items = rows
            .into_iter()
            .map(|row| row.try_into_user())
            .collect::<Result<Vec<_>, DbError>>()?;

        Ok(PaginatedResult {
            items,
            total,
            offset: pagination.offset,
            limit: pagination.limit,
        })
    }

    /// The accounts a SCIM `userName eq` names: compared without letter case
    /// (RFC 7643 §4.1.1), deleted ones left out. Accounts from before a name
    /// was one in every case may share it: the exact spelling then names only
    /// its own account.
    pub async fn find_by_user_name(&self, tenant_id: Uuid, name: &str) -> AxiamResult<Vec<User>> {
        let mut result = self
            .db
            .current()
            .query(
                "SELECT meta::id(id) AS record_id, * FROM user \
                 WHERE tenant_id = $tenant_id AND username_folded = $name \
                   AND status != 'Deleted' \
                 ORDER BY record_id ASC",
            )
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("name", fold_email(name)))
            .await
            .map_err(DbError::from)?;
        let mut rows: Vec<UserRowWithId> = result.take(0).map_err(DbError::from)?;
        if let Some(exact) = rows.iter().position(|row| row.username == name) {
            rows = vec![rows.swap_remove(exact)];
        }
        Ok(rows
            .into_iter()
            .map(UserRowWithId::try_into_user)
            .collect::<Result<Vec<_>, DbError>>()?)
    }

    /// Whether the tenant's user names are the business of a provisioning
    /// source, so that nobody renames the own account (TA-02): it has an
    /// enabled directory, a SCIM token that works, or an account that SCIM or
    /// a directory wrote.
    pub async fn is_provisioned_tenant(&self, tenant_id: Uuid) -> AxiamResult<bool> {
        let mut result = self
            .db
            .current()
            .query(
                "RETURN \
                    array::len((SELECT VALUE id FROM directory_config \
                        WHERE tenant_id = $tenant_id AND enabled = true LIMIT 1)) > 0 \
                    OR array::len((SELECT VALUE id FROM scim_token \
                        WHERE tenant_id = $tenant_id AND revoked_at = NONE \
                          AND expires_at > time::now() LIMIT 1)) > 0 \
                    OR array::len((SELECT VALUE id FROM user \
                        WHERE tenant_id = $tenant_id \
                          AND (metadata.scim != NONE OR directory_external_id != NONE \
                               OR email_provenance.source = 'scim') LIMIT 1)) > 0",
            )
            .bind(("tenant_id", tenant_id.to_string()))
            .await
            .map_err(DbError::from)?;
        let provisioned: Option<bool> = result.take(0).map_err(DbError::from)?;
        provisioned.ok_or_else(|| {
            DbError::Migration("the provisioning check gave no answer".into()).into()
        })
    }
}

impl<C: Connection> UserRepository for SurrealUserRepository<C> {
    async fn create(&self, input: CreateUser) -> AxiamResult<User> {
        self.create_with_id(new_id(), input).await
    }

    async fn create_with_id(&self, id: Uuid, input: CreateUser) -> AxiamResult<User> {
        // No `email_provenance`: this is the account of a federated sign-in,
        // whose provider reported the address (D-25).
        self.refuse_taken_address(input.tenant_id, &input.email)
            .await?;
        let id_str = id.to_string();
        let tenant_id_str = input.tenant_id.to_string();

        let password_hash = self.stored_hash(&input.password).await?;

        let metadata = input
            .metadata
            .unwrap_or(serde_json::Value::Object(Default::default()));

        let result = self
            .db
            .current()
            .query(
                "CREATE type::record('user', $id) SET \
                 tenant_id = $tenant_id, \
                 username = $username, email = $email, \
                 password_hash = $password_hash, \
                 status = $status, \
                 mfa_enabled = false, \
                 failed_login_attempts = 0, \
                 last_failed_login_at = NONE, \
                 locked_until = NONE, \
                 email_verified_at = NONE, \
                 metadata = $metadata",
            )
            .bind(("id", id_str.clone()))
            .bind(("tenant_id", tenant_id_str))
            .bind(("username", input.username))
            .bind(("email", input.email))
            .bind(("password_hash", password_hash))
            .bind(("status", "PendingVerification".to_string()))
            .bind(("metadata", metadata))
            .await
            .map_err(DbError::from)?;

        let mut result = result
            .check()
            .map_err(|e| classify_write_error(e.to_string(), "user"))?;

        let rows: Vec<UserRow> = result.take(0).map_err(DbError::from)?;
        let row = rows.into_iter().next().ok_or_else(|| DbError::NotFound {
            entity: "user".into(),
            id: id_str,
        })?;

        let user = row.into_user(id)?;
        self.notify_user_changed(user.tenant_id, id).await;
        Ok(user)
    }

    async fn get_by_id(&self, tenant_id: Uuid, id: Uuid) -> AxiamResult<User> {
        // The tenant predicate is applied here, to the fetched row, rather than
        // as `WHERE tenant_id = $tenant_id` on the fetch. The two answer alike —
        // the same exact string comparison, a row of another tenant is the same
        // NotFound — but on SurrealDB 4.0.1 a predicate that references a bound
        // parameter is planned afresh on every execution, which made this
        // single-record read cost about 2.7× the CPU of the bare fetch
        // (claude_dev/db-query-optimization.md §4). This read is on the path of
        // every authenticated request, so the difference is paid everywhere.
        let mut result = self
            .db
            .current()
            .query(user_by_id_sql("$id"))
            .bind(("id", id.to_string()))
            .await
            .map_err(DbError::from)?;

        let rows: Vec<UserRow> = result.take(0).map_err(DbError::from)?;
        user_in_tenant_from_rows(rows, tenant_id, id).map_err(Into::into)
    }

    async fn get_by_id_cached(&self, tenant_id: Uuid, id: Uuid) -> AxiamResult<User> {
        let Some(caches) = self.record_caches.as_deref() else {
            return self.get_by_id(tenant_id, id).await;
        };
        if let Some(user) = caches.user(tenant_id, id) {
            return Ok(user);
        }
        let mut user = self.get_by_id(tenant_id, id).await?;
        caches.put_user(&user);
        // The same answer a hit gives: no credential material either way.
        user.password_hash.clear();
        user.mfa_secret = None;
        Ok(user)
    }

    async fn get_by_username(&self, tenant_id: Uuid, username: &str) -> AxiamResult<User> {
        let tenant_id_str = tenant_id.to_string();

        let mut result = self
            .db
            .current()
            .query(
                "SELECT meta::id(id) AS record_id, * FROM user \
                 WHERE tenant_id = $tenant_id AND username = $username \
                   AND status != 'Deleted'",
            )
            .bind(("tenant_id", tenant_id_str))
            .bind(("username", username.to_string()))
            .await
            .map_err(DbError::from)?;

        let rows: Vec<UserRowWithId> = result.take(0).map_err(DbError::from)?;
        let row = rows.into_iter().next().ok_or_else(|| DbError::NotFound {
            entity: "user".into(),
            id: format!("username={username}"),
        })?;

        Ok(row.try_into_user()?)
    }

    async fn get_by_email(&self, tenant_id: Uuid, email: &str) -> AxiamResult<User> {
        let tenant_id_str = tenant_id.to_string();

        let mut result = self
            .db
            .current()
            .query(
                "SELECT meta::id(id) AS record_id, * FROM user \
                 WHERE tenant_id = $tenant_id AND email_folded = $email_folded \
                   AND status != 'Deleted'",
            )
            .bind(("tenant_id", tenant_id_str))
            .bind(("email_folded", fold_email(email)))
            .await
            .map_err(DbError::from)?;

        let mut rows: Vec<UserRowWithId> = result.take(0).map_err(DbError::from)?;
        // Accounts from before the address was unique without letter case may
        // share one: each is then found by its exact spelling only.
        let found = match rows.iter().position(|row| row.email == email) {
            Some(exact) => Some(rows.swap_remove(exact)),
            None if rows.len() == 1 => rows.pop(),
            None => None,
        };
        let row = found.ok_or_else(|| DbError::NotFound {
            entity: "user".into(),
            id: format!("email={email}"),
        })?;

        Ok(row.try_into_user()?)
    }

    async fn update(&self, tenant_id: Uuid, id: Uuid, input: UpdateUser) -> AxiamResult<User> {
        self.update_with_replaced_address(tenant_id, id, input)
            .await
            .map(|(user, _)| user)
    }

    async fn update_with_replaced_address(
        &self,
        tenant_id: Uuid,
        id: Uuid,
        input: UpdateUser,
    ) -> AxiamResult<(User, Option<ReplacedAddress>)> {
        let _forget = RecordCaches::user_write(self.record_caches.as_deref(), tenant_id, id);
        // Retried on an optimistic-concurrency loss, for the same reason
        // `increment_failed_logins` below is: this statement targets ONE row, so
        // two concurrent writers to the same user race by construction and the
        // loser is aborted with a write the datastore itself labels retryable.
        //
        // Unlike that method, this one is reached by every administrative and
        // provisioning write — including SCIM `PATCH /scim/v2/Users/{id}`, whose
        // benchmark cell is a deliberate flood of `replace active` against a
        // single user and which returned HTTP 500 on 2.2% of its operations
        // before this loop existed. An IdP driving Okta/Entra-shaped
        // provisioning sees those as failed syncs and retries the whole record.
        //
        // `input` is cloned per attempt because SurrealDB's `bind` takes owned
        // values: the binding block below moves each field out of `input`, so a
        // second attempt needs its own copy. The clone is paid only on the
        // attempt itself, which the uncontended path never reaches past the
        // first.
        // G-6 (D-57): only a change to a field a downstream directory is told
        // about notifies the provisioning sink. A login's bookkeeping (lock
        // stamps, TOTP step, failed-login counters) and a credential or MFA
        // change do not.
        let touches_provisioned_field = input.username.is_some()
            || input.email.is_some()
            || input.status.is_some()
            || input.metadata.is_some();
        if let Some(record) = &input.opaque_record {
            if input.password_hash.is_none() {
                return Err(AxiamError::Validation {
                    message: "an OPAQUE record can only be written together with the \
                              password hash it answers to"
                        .into(),
                });
            }
            if record.tenant_id != tenant_id || record.user_id != id {
                return Err(AxiamError::Validation {
                    message: "the OPAQUE record belongs to a different user".into(),
                });
            }
        }
        if input.metadata.as_ref().is_some_and(|m| !m.is_object()) {
            return Err(AxiamError::Validation {
                message: "metadata must be a JSON object".into(),
            });
        }
        let updated = crate::helpers::retry_on_write_conflict(|| async {
            let input = input.clone();
            let id_str = id.to_string();
            let tenant_id_str = tenant_id.to_string();

            let clears_uncounted = format!(
                "failed_login_attempts = IF {NO_OWN_PASSWORD} THEN 0 \
                 ELSE failed_login_attempts END"
            );
            let clears_unlocked =
                format!("locked_until = IF {NO_OWN_PASSWORD} THEN NONE ELSE locked_until END");
            let spends_withdrawal = format!(
                "directory_withdrawn_at = IF $status IN {SHUT_OUT_STATUSES} \
                 THEN directory_withdrawn_at ELSE NONE END"
            );
            let deactivates_unless_locked =
                input.hold_while_locked && input.status == Some(UserStatus::Inactive);
            let marks_unusable = format!(
                "no_password_version = IF {NO_OWN_PASSWORD} \
                 THEN (credential_version ?? 0) + 1 ELSE NONE END"
            );
            let provenance = provenance_clause(&input);
            let mut sets: Vec<&str> = Vec::new();
            // First, so that it reads the row before this write changes the
            // credential, however the `SET` list is evaluated (S5g-M2).
            if input.password_hash.is_some() && input.password_unusable {
                sets.push(&marks_unusable);
            }
            if input.username.is_some() {
                sets.push("username = $username");
            }
            if input.email.is_some() {
                // Compared with the address this transaction read: the caller's
                // own read may be older than a change by somebody else.
                if input.unverify_changed_email && input.email_verified_at.is_none() {
                    sets.push(
                        "email_verified_at = IF $previous_email = $email \
                         THEN email_verified_at ELSE NONE END",
                    );
                }
                sets.push("email = $email");
                // Another address no longer collides (v153): `ADDRESS_TAKEN`.
                sets.push(
                    "email_collision = IF $previous_email = $email \
                         THEN email_collision ELSE NONE END",
                );
            }
            if let Some(provenance) = &provenance {
                sets.push(provenance);
            }
            if input.password_hash.is_some() {
                sets.push("password_hash = $password_hash");
            }
            if input.status.is_some() {
                // A deactivation by a writer that may not unlock keeps the lock:
                // `Inactive` is what that writer could reactivate afterwards.
                sets.push(if deactivates_unless_locked {
                    "status = IF $keeps_lock THEN status ELSE $status END"
                } else if input.resolves_lock_report.is_some() {
                    // S5g-L2: a pending erasure keeps its account `Inactive`;
                    // the request records `$status`, and its cancel restores it.
                    "status = IF deletion_pending = true THEN 'Inactive' ELSE $status END"
                } else {
                    "status = $status"
                });
            }
            if input.status.as_ref().is_some_and(|s| !s.shuts_out()) {
                sets.push(&spends_withdrawal);
            }
            if input.mfa_enabled.is_some() {
                sets.push("mfa_enabled = $mfa_enabled");
            }
            if input.mfa_secret.is_some() {
                sets.push("mfa_secret = $mfa_secret");
            }
            if input.totp_last_used_step.is_some() {
                sets.push("totp_last_used_step = $totp_last_used_step");
            }
            if input.failed_login_attempts.is_some() {
                sets.push("failed_login_attempts = $failed_login_attempts");
            }
            if input.last_failed_login_at.is_some() {
                sets.push("last_failed_login_at = $last_failed_login_at");
            }
            if input.locked_until.is_some() {
                sets.push("locked_until = $locked_until");
            }
            // A write of a password does this itself, below.
            if input.reenable_password && input.password_hash.is_none() {
                sets.push("password_failures = 0");
            }
            if input.email_verified_at.is_some() {
                sets.push("email_verified_at = $email_verified_at");
            }
            // W7 / X7 G8. Same `Option<Option<T>>` convention as the fields above:
            // `Some(Some(v))` sets, `Some(None)` clears, `None` leaves alone. The
            // clear direction is not decoration — it is how a data subject
            // withdrawing a telephone number gets it removed rather than hidden.
            if input.phone_number.is_some() {
                // #526 (P23W2-07). A verification vouches for the number it
                // saw: a write that changes the stored number clears the
                // timestamp unless the same write sets it, so SCIM's `PUT` and
                // `PATCH` and every other writer inherit the rule. Placed
                // before the number's own assignment so that it compares
                // against the stored value whichever way the `SET` list is
                // evaluated; an unchanged number keeps its verification.
                if input.phone_number_verified_at.is_none() {
                    sets.push(
                        "phone_number_verified_at = IF phone_number = $phone_number \
                         THEN phone_number_verified_at ELSE NONE END",
                    );
                }
                sets.push("phone_number = $phone_number");
            }
            if input.phone_number_verified_at.is_some() {
                sets.push("phone_number_verified_at = $phone_number_verified_at");
            }
            if input.address.is_some() {
                sets.push("address = $address");
            }
            // SA-06 (N7; S-1, S-6): a write of the hash moves the credential
            // epoch (stamped with the datastore clock, QR17-4) in the same
            // statement, so no moment exists at which the new hash is stored
            // and an artefact of the old one is still honoured.
            if input.password_hash.is_some() {
                // S2-R1: with its first password an account starts to be
                // counted, from zero and not from what an earlier version
                // counted while it had none.
                if input.failed_login_attempts.is_none() {
                    sets.push(&clears_uncounted);
                }
                if input.locked_until.is_none() {
                    sets.push(&clears_unlocked);
                }
                // A new password starts a new run of failures.
                sets.push("password_failures = 0");
                sets.push("credential_changed_at = time::now()");
                sets.push("credential_version = (credential_version ?? 0) + 1");
            }
            sets.push("updated_at = time::now()");

            // Item A of the 1.1.0 atomicity audit: a write that changes the
            // stored address deletes the user's unconsumed verification and
            // reset tokens in the same transaction. Both were mailed to the old
            // address; a verification token left behind verified the new one
            // (the token was not bound to its address before v102), and a
            // reset link left behind kept the old mailbox able to take the
            // account over. The comparison is against the value this
            // transaction read, not one the caller read earlier, so every
            // writer — self-service, an administrator, SCIM — inherits it.
            //
            // The wave-4 review (M2 a): and the row must not be a tombstone.
            // A write outside a transaction (a login's bookkeeping) then
            // matches nothing, and the probe below tells a tombstone (`409`)
            // from a missing row (`404`).
            let update = format!(
                "UPDATE type::record('user', $id) SET {} \
             WHERE tenant_id = $tenant_id AND status NOT IN {TOMBSTONE_STATUSES}",
                sets.join(", ")
            );
            // N7 / SA-06: a write of `password_hash` retires the user's OPAQUE
            // record in the same transaction. The record is a verifier for the
            // *previous* password; leaving it behind under `opaque_mode=optional`
            // lets that password keep authenticating on the OPAQUE endpoint after
            // a reset or change that supplied no new record. Living here, it
            // covers every writer of the hash — reset, self-service change,
            // SCIM — rather than each handler remembering to.
            //
            // SR4-2: a writer that DOES supply a new record (`opaque_record`)
            // has it replace the old one in this same transaction, so the hash,
            // the record, the epoch and the version come from one write. Storing
            // it afterwards let a concurrent writer's hash commit in between and
            // sit next to this writer's record.
            let rotates_hash = input.password_hash.is_some();
            let writes_record = input.opaque_record.is_some();
            let email_changes = input.email.is_some();
            // SR3-1 (N11): a status write on an account whose erasure request
            // is pending is the latest decision about that account, and the
            // request's `prior_status` is what a cancel restores. It is
            // recorded there in this same transaction, so a deactivation by an
            // administrator or SCIM `active=false` — which leaves an account
            // the request already parked as `Inactive` unchanged — survives the
            // cancel instead of being replaced by the older status.
            let writes_status = input.status.is_some();
            let writes_metadata = input.metadata.is_some();
            let reviewed_unlock = input.resolves_lock_report.is_some();
            // H-147: a status that shuts the account out takes its pending
            // password-reset link with it, for every writer of the status. A
            // failed-login lockout is `locked_until`, not a status, and keeps
            // the reset as its way out.
            let shuts_out = input.status.as_ref().is_some_and(UserStatus::shuts_out);
            let holds_identity = input.refuse_identity_if_locked;
            // What a locked account keeps from a writer that may not unlock it
            // (S2-R2). The identity is compared with the stored one: repeating
            // it is no change.
            let kept: Vec<&str> = [
                (input.username.is_some(), "$held.username != $username"),
                (input.email.is_some(), "$held.email != $email"),
                (rotates_hash, "true"),
                (input.status == Some(UserStatus::Active), "true"),
            ]
            .into_iter()
            .filter_map(|(written, refused)| {
                (input.hold_while_locked && written).then_some(refused)
            })
            .collect();
            let mut previous_slot = None;
            let (query, update_slot) = if email_changes
                || rotates_hash
                || writes_status
                || writes_metadata
                || holds_identity
                || reviewed_unlock
                || !kept.is_empty()
            {
                let mut q = String::from("BEGIN TRANSACTION; ");
                // BEGIN occupies slot 0; each `LET` below shifts the UPDATE.
                let mut slot = 1;
                // SB-14 (N12, N13), widened by the wave-4 review (M2 a): no
                // write reaches a deleted or anonymized account. Read in the
                // transaction, so a concurrent delete conflicts with this
                // write and is retried; a `THROW` writes nothing after it (the
                // OPAQUE record and the token deletions included).
                q.push_str(
                    "LET $standing = (SELECT VALUE status FROM type::record('user', $id) \
                         WHERE tenant_id = $tenant_id)[0]; ",
                );
                if input.refuse_if_shut_out {
                    // Before the tombstone refusal, so that every such status
                    // has the one answer.
                    q.push_str(&format!(
                        "IF $standing IN {SHUT_OUT_STATUSES} {{ THROW '{SHUT_OUT_WRITE}'; }}; "
                    ));
                    slot += 1;
                }
                if holds_identity {
                    q.push_str(&format!(
                        "IF $standing IN {SHUT_OUT_STATUSES} \
                             OR {HAS_OPEN_LOCK_REPORT} {{ THROW '{SHUT_OUT_WRITE}'; }}; "
                    ));
                    slot += 1;
                }
                q.push_str(&format!(
                    "IF $standing IN {TOMBSTONE_STATUSES} {{ THROW '{TOMBSTONE_WRITE}'; }}; "
                ));
                slot += 2;
                if reviewed_unlock {
                    // N-029, N-030: the report is resolved with the write it
                    // decides, and only an open one: a second reviewer writes
                    // nothing. Both write the report row, so concurrent ones
                    // conflict and the loser is retried and refused. The lock's
                    // wipe is complete by now (the caller ran it first).
                    q.push_str(&format!(
                        "IF $standing == NONE {{ THROW '{CREDENTIAL_TARGET_MISSING}'; }}; \
                         LET $resolved = (UPDATE type::record('account_lock_report', $report_id) \
                             SET status = 'resolved', resolved_at = time::now(), \
                                 resolved_by = $resolved_by, resolution_note = $resolution_note, \
                                 outcome = $outcome, lock_incomplete = false \
                             WHERE tenant_id = $tenant_id AND user_id = $id AND status = 'open' \
                             RETURN VALUE status); \
                         IF array::len($resolved) == 0 {{ THROW '{REPORT_NOT_OPEN}'; }}; "
                    ));
                    slot += 3;
                }
                if !kept.is_empty() {
                    q.push_str(&format!(
                        "LET $held = (SELECT username, email FROM type::record('user', $id) \
                             WHERE tenant_id = $tenant_id)[0]; \
                         IF ({IS_LOCKED} OR {HAS_OPEN_LOCK_REPORT}) AND ({}) \
                             {{ THROW '{LOCKED_ACCOUNT}'; }}; ",
                        kept.join(" OR ")
                    ));
                    slot += 2;
                }
                if deactivates_unless_locked {
                    q.push_str(&format!("LET $keeps_lock = {IS_LOCKED}; "));
                    slot += 1;
                }
                if writes_status && !reviewed_unlock {
                    // O-7c (wave-4 review, L4): a status the account can act
                    // under is refused while it has an open account-lock
                    // report, decided on the report rows this transaction reads.
                    q.push_str(&format!(
                        "IF $requested_status NOT IN {SHUT_OUT_STATUSES} \
                             AND {HAS_OPEN_LOCK_REPORT} {{ THROW '{OPEN_LOCK_REPORT}'; }}; "
                    ));
                    slot += 1;
                }
                if writes_status {
                    // N4 (S2 review): lifting the lock of an account its
                    // directory has disabled or lost meanwhile leaves it as
                    // the directory sync would have made it.
                    q.push_str(&format!(
                        "LET $status = IF $requested_status NOT IN {SHUT_OUT_STATUSES} \
                             AND {IS_LOCKED} \
                             AND (SELECT VALUE directory_withdrawn_at \
                                  FROM type::record('user', $id) \
                                  WHERE tenant_id = $tenant_id)[0] != NONE \
                             THEN 'Inactive' ELSE $requested_status END; "
                    ));
                    slot += 1;
                }
                if email_changes {
                    q.push_str(
                        "LET $previous_email = (SELECT VALUE email FROM type::record('user', $id) \
                             WHERE tenant_id = $tenant_id)[0]; \
                         SELECT email, (email_verified_at ?? NONE) != NONE AS verified \
                             FROM type::record('user', $id) WHERE tenant_id = $tenant_id; ",
                    );
                    previous_slot = Some(slot + 1);
                    // Not left to the unique index alone: it does not cover an
                    // account that collided when the index came (v153).
                    q.push_str(&format!(
                        "IF $previous_email != NONE AND $previous_email != $email \
                             AND array::len((SELECT VALUE id FROM user \
                                 WHERE tenant_id = $tenant_id AND email_folded = $email_folded \
                                   AND id != type::record('user', $id) LIMIT 1)) > 0 \
                             {{ THROW '{ADDRESS_TAKEN}'; }}; "
                    ));
                    slot += 3;
                }
                if rotates_hash {
                    // QR6-1 (owner decision "Enforce in the repository"): a
                    // directory account's password belongs to the tenant's
                    // directory, so no writer may give it a local hash or an
                    // OPAQUE record — refused here, whatever a caller forgets.
                    //
                    // QR6-4: and the follow-on DELETE/CREATE of the OPAQUE row
                    // runs only for a user that exists in this tenant. Read in
                    // the transaction, so the UPDATE below matches the row read
                    // here (a concurrent removal conflicts and is retried), and
                    // a `THROW` aborts every statement after it: nothing is
                    // written on either refusal.
                    q.push_str(
                        "LET $credential_target = (SELECT directory_external_id \
                             FROM type::record('user', $id) WHERE tenant_id = $tenant_id); ",
                    );
                    q.push_str(&format!(
                        "IF array::len($credential_target) == 0 {{ THROW '{CREDENTIAL_TARGET_MISSING}'; }}; "
                    ));
                    q.push_str(&format!(
                        "IF $credential_target[0].directory_external_id != NONE \
                             {{ THROW '{DIRECTORY_ACCOUNT_CREDENTIAL}'; }}; "
                    ));
                    slot += 3;
                }
                if writes_metadata {
                    // TA-02: `MERGE` is deep, removes a key set to `NONE` and
                    // merges into the row this transaction holds, so that no
                    // writer replaces the object from an earlier read. Before
                    // the `SET`, which then returns the merged row.
                    q.push_str(&format!(
                        "UPDATE type::record('user', $id) MERGE {{ metadata: $metadata }} \
                             WHERE tenant_id = $tenant_id \
                               AND status NOT IN {TOMBSTONE_STATUSES} RETURN NONE; "
                    ));
                    slot += 1;
                }
                q.push_str(&update);
                q.push_str("; ");
                if email_changes {
                    q.push_str(
                        "IF $previous_email != NONE AND $previous_email != $email { \
                             DELETE email_verification_token WHERE tenant_id = $tenant_id \
                                 AND user_id = $id AND consumed_at IS NONE; \
                             DELETE password_reset_token WHERE tenant_id = $tenant_id \
                                 AND user_id = $id AND consumed_at IS NONE; \
                         }; ",
                    );
                }
                if rotates_hash {
                    q.push_str(
                        "DELETE FROM opaque_credential \
                         WHERE tenant_id = $tenant_id AND user_id = $id; ",
                    );
                }
                if deactivates_unless_locked {
                    q.push_str(&format!(
                        "IF !$keeps_lock {{ {PENDING_ERASURE_RECORDS_STATUS}}}; "
                    ));
                } else if writes_status {
                    q.push_str(PENDING_ERASURE_RECORDS_STATUS);
                }
                if shuts_out {
                    q.push_str(
                        "DELETE password_reset_token WHERE tenant_id = $tenant_id \
                             AND user_id = $id AND consumed_at IS NONE; ",
                    );
                }
                if writes_record {
                    q.push_str(
                        "CREATE type::record('opaque_credential', $opaque_row_id) SET \
                         tenant_id = $tenant_id, \
                         user_id = $id, \
                         credential_identifier = $opaque_credential_identifier, \
                         suite = $opaque_suite, \
                         ksf = $opaque_ksf, \
                         ksf_memory_kib = $opaque_ksf_memory_kib, \
                         ksf_iterations = $opaque_ksf_iterations, \
                         ksf_parallelism = $opaque_ksf_parallelism, \
                         ksf_log_n = $opaque_ksf_log_n, \
                         ksf_r = $opaque_ksf_r, \
                         ksf_p = $opaque_ksf_p, \
                         record = $opaque_record; ",
                    );
                }
                q.push_str("COMMIT TRANSACTION");
                (q, slot)
            } else {
                (update, 0)
            };

            let written_email = input.email.clone();
            let db = self.db.current();
            let mut builder = db
                .query(&query)
                .bind(("id", id_str.clone()))
                .bind(("tenant_id", tenant_id_str.clone()));

            if let Some(username) = input.username {
                builder = builder.bind(("username", username));
            }
            if let Some(email) = input.email {
                builder = builder
                    .bind(("email_folded", fold_email(&email)))
                    .bind(("email", email));
            }
            builder = builder.bind((
                "email_source",
                input.email_vouched_by.unwrap_or(EmailSource::Owner).as_str(),
            ));
            if let Some(resolution) = input.resolves_lock_report {
                builder = builder
                    .bind(("report_id", resolution.report_id.to_string()))
                    .bind(("resolved_by", resolution.resolved_by.to_string()))
                    .bind(("resolution_note", resolution.note))
                    .bind(("outcome", resolution.outcome.as_str()));
            }
            if let Some(password_hash) = input.password_hash {
                builder = builder.bind(("password_hash", password_hash));
            }
            if let Some(record) = input.opaque_record {
                let (memory_kib, iterations, parallelism, log_n, r, p) =
                    crate::repository::opaque_credential::ksf_columns(record.ksf_params);
                builder = builder
                    .bind(("opaque_row_id", new_id().to_string()))
                    .bind(("opaque_credential_identifier", record.credential_identifier))
                    .bind(("opaque_suite", record.suite.to_string()))
                    .bind(("opaque_ksf", record.ksf_params.ksf().to_string()))
                    .bind(("opaque_ksf_memory_kib", memory_kib))
                    .bind(("opaque_ksf_iterations", iterations))
                    .bind(("opaque_ksf_parallelism", parallelism))
                    .bind(("opaque_ksf_log_n", log_n))
                    .bind(("opaque_ksf_r", r))
                    .bind(("opaque_ksf_p", p))
                    .bind(("opaque_record", record.record));
            }
            if let Some(ref status) = input.status {
                builder = builder.bind(("requested_status", status_to_string(status).to_string()));
            }
            if let Some(metadata) = input.metadata {
                builder = builder.bind(("metadata", merge_value(metadata.into_value())));
            }
            if let Some(mfa_enabled) = input.mfa_enabled {
                builder = builder.bind(("mfa_enabled", mfa_enabled));
            }
            if let Some(mfa_secret) = input.mfa_secret {
                // mfa_secret is Option<Option<String>>: Some(Some(v)) = set, Some(None) = clear
                builder = builder.bind(("mfa_secret", mfa_secret));
            }
            if let Some(totp_last_used_step) = input.totp_last_used_step {
                // totp_last_used_step is Option<Option<u64>>: Some(Some(v)) = set, Some(None) = clear
                builder = builder.bind(("totp_last_used_step", totp_last_used_step));
            }
            if let Some(failed_login_attempts) = input.failed_login_attempts {
                builder = builder.bind(("failed_login_attempts", failed_login_attempts));
            }
            if let Some(last_failed_login_at) = input.last_failed_login_at {
                builder = builder.bind(("last_failed_login_at", last_failed_login_at));
            }
            if let Some(locked_until) = input.locked_until {
                builder = builder.bind(("locked_until", locked_until));
            }
            if let Some(email_verified_at) = input.email_verified_at {
                builder = builder.bind(("email_verified_at", email_verified_at));
            }
            if let Some(phone_number) = input.phone_number {
                builder = builder.bind(("phone_number", phone_number));
            }
            if let Some(phone_number_verified_at) = input.phone_number_verified_at {
                builder = builder.bind(("phone_number_verified_at", phone_number_verified_at));
            }
            if let Some(address) = input.address {
                // An address with no members is stored as absent, so that "has an
                // address" and "the address says something" cannot disagree.
                let row = address
                    .as_ref()
                    .filter(|a| !a.is_empty())
                    .map(AddressRow::from);
                builder = builder.bind(("address", row));
            }

            let mut result = builder.await.map_err(DbError::from)?;
            // Every slot is read, not `check()`'s first: in the transaction a
            // UNIQUE violation on the address fires on the UPDATE's slot while
            // the others report "not executed due to a failed transaction",
            // which alone would read as a retryable conflict.
            let errors = result.take_errors();
            if !errors.is_empty() {
                // A `THROW` of this transaction is an answer, told apart before
                // anything is wrapped: the statements after it report "not
                // executed due to a failed transaction", a conflict marker, so
                // left as a database error it would be retried.
                let combined = errors
                    .values()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("; ");
                if thrown(&combined, DIRECTORY_ACCOUNT_CREDENTIAL) {
                    return Err(TxFail::Refused(
                        axiam_auth::error::AuthError::DirectoryAccountPassword.into(),
                    ));
                }
                if thrown(&combined, TOMBSTONE_WRITE) {
                    return Err(TxFail::Refused(AxiamError::Conflict {
                        reason: TOMBSTONE_WRITE_REASON.into(),
                    }));
                }
                if thrown(&combined, SHUT_OUT_WRITE) {
                    return Err(TxFail::Refused(AxiamError::AuthenticationFailed {
                        reason: "the account may not act".into(),
                    }));
                }
                if thrown(&combined, LOCKED_ACCOUNT) {
                    return Err(TxFail::Refused(AxiamError::Conflict {
                        reason: "the account is locked; only an administrator unlocks it, and \
                                 until then its username, email address and password do not change"
                            .into(),
                    }));
                }
                if thrown(&combined, OPEN_LOCK_REPORT) {
                    return Err(TxFail::Refused(AxiamError::Conflict {
                        reason: "the account is locked by an open account-lock report; \
                                 resolve it with POST /api/v1/account-lock-reports/{id}/unlock"
                            .into(),
                    }));
                }
                if thrown(&combined, REPORT_NOT_OPEN) {
                    return Err(TxFail::Refused(AxiamError::Conflict {
                        reason: "the account-lock report is already resolved".into(),
                    }));
                }
                if thrown(&combined, ADDRESS_TAKEN) {
                    return Err(TxFail::Db(address_taken()));
                }
                if thrown(&combined, CREDENTIAL_TARGET_MISSING) {
                    return Err(TxFail::Db(DbError::NotFound {
                        entity: "user".into(),
                        id: id_str,
                    }));
                }
            }
            if let Some(text) = tx_error_text(errors) {
                // Kept a `DbError` inside the retried closure: its text carries
                // the engine's conflict marker, which `retry_on_write_conflict`
                // reads; `AxiamError::WriteContention` would not.
                return Err(TxFail::Db(classify_write_error(text, "user")));
            }

            let rows: Vec<UserRow> = result.take(update_slot).map_err(DbError::from)?;
            let Some(row) = rows.into_iter().next() else {
                // Nothing matched: a tombstone (refused, M2 a) or no such
                // account in the tenant (`NotFound`, as before).
                let mut probe = db
                    .query(
                        "SELECT VALUE status FROM type::record('user', $id) \
                         WHERE tenant_id = $tenant_id",
                    )
                    .bind(("id", id_str.clone()))
                    .bind(("tenant_id", tenant_id_str))
                    .await
                    .map_err(DbError::from)?;
                let standing: Vec<String> = probe.take(0).map_err(DbError::from)?;
                if standing
                    .first()
                    .is_some_and(|s| s == "Deleted" || s == "Anonymized")
                {
                    return Err(TxFail::Refused(AxiamError::Conflict {
                        reason: TOMBSTONE_WRITE_REASON.into(),
                    }));
                }
                return Err(TxFail::Db(DbError::NotFound {
                    entity: "user".into(),
                    id: id_str,
                }));
            };

            let previous: Option<PreviousAddressRow> = match previous_slot {
                Some(slot) => result.take(slot).map_err(DbError::from)?,
                None => None,
            };
            let replaced = previous
                .filter(|p| written_email.as_ref() != Some(&p.email))
                .map(|p| ReplacedAddress {
                    email: p.email,
                    verified: p.verified,
                });

            Ok::<_, TxFail>((row.into_user(id)?, replaced))
        })
        .await?;
        if touches_provisioned_field {
            self.notify_user_changed(tenant_id, id).await;
        }
        Ok(updated)
    }

    async fn delete(&self, tenant_id: Uuid, id: Uuid) -> AxiamResult<()> {
        let _forget = RecordCaches::user_write(self.record_caches.as_deref(), tenant_id, id);
        // Anonymise the row in place, then mark it `Deleted`.
        //
        // This used to set `status = 'Inactive'` and stop there — the same value
        // the edit dialog's Active/Inactive toggle writes — so a "deleted" user
        // stayed in the list, kept their password hash and MFA secret, and was
        // indistinguishable from a suspended one. From the administrator's side,
        // Delete did nothing.
        //
        // # Why the row survives, and why it holds no personal data
        //
        // Audit entries are append-only and reference their actor by id, so
        // hard-deleting the row would leave every entry the user ever produced
        // pointing at nothing — an audit trail that cannot be resolved to a
        // person is not an audit trail. What must NOT survive is the personal
        // data, so `username` and `email` are overwritten rather than kept: a
        // tombstone holding someone's address indefinitely is not erasure, it is
        // retention with the UI hidden.
        //
        // The replacements derive from the row's own id, which is an internal
        // identifier and not personal data. They are deterministic (so this is
        // idempotent) and unique per user (so two deleted accounts cannot
        // collide on the unique indexes).
        //
        // # Re-registration
        //
        // Freeing the real `username` and `email` from
        // `idx_user_tenant_username` / `idx_user_tenant_email` is the point of
        // overwriting rather than merely hiding them. Erasure has to leave the
        // person able to sign up again, and a unique index still holding their
        // address would refuse — with a duplicate-account error that itself
        // discloses the deleted account had existed.
        //
        // # Relationship to scheduled Art. 17 erasure
        //
        // That pipeline (`anonymize_user`, driven by `axiam-server`'s purge
        // sweep) does everything this does AND pseudonymises the audit log's
        // actor references with a keyed HMAC, then writes a signed erasure
        // proof. This is the immediate operational removal an administrator
        // performs; that is the certified one a data subject requests. Both
        // leave the account unable to authenticate and holding no personal data;
        // only the second produces evidence of it.
        let id_str = id.to_string();
        let tenant_id_str = tenant_id.to_string();

        // `deleted-<id>` reads as what it is anywhere the row is still shown,
        // and the address keeps a syntactically valid shape so nothing that
        // assumes one chokes on it. `.invalid` is reserved by RFC 2606 precisely
        // so it can never be routed.
        let pseudonym = format!("deleted-{id_str}");
        let email_replacement = format!("deleted-{id_str}@deleted.invalid");

        // Every personal-data clause comes from `axiam_core::personal_data`,
        // which is the single declaration the Art. 17 pipeline below shares
        // with this path and the Art. 15 export is checked against (T-261). A
        // column added to the `user` schema and to nothing else fails the
        // introspection gate in `crates/axiam-db/tests/personal_data_gate.rs`
        // rather than silently surviving erasure here.
        //
        // The clauses appended after it are this path's own, and deliberately
        // so: `status = 'Deleted'` is what distinguishes the administrator's
        // tombstone from the certified erasure, and the three resets after it
        // are ones the Art. 17 pipeline does not perform. Those asymmetries
        // are recorded on the columns they belong to, not flattened here.
        //
        // The SAML single-logout rows naming the person go in the same
        // transaction (T23.2.4, schema v76, T-381), as on the Art. 17 path.
        let statement = format!(
            "BEGIN TRANSACTION; \
             UPDATE type::record('user', $id) SET {}, \
             status = 'Deleted', \
             totp_last_used_step = NONE, \
             failed_login_attempts = 0, \
             email_verified_at = NONE, \
             updated_at = time::now() \
             WHERE tenant_id = $tenant_id RETURN BEFORE; \
             {SAML_ERASURE_STATEMENTS} \
             COMMIT TRANSACTION",
            axiam_core::personal_data::shared_erasure_fragment()
        );

        let result = self
            .db
            .current()
            .query(statement)
            .bind(("id", id_str.clone()))
            .bind(("tenant_id", tenant_id_str))
            .bind(("pseudonym", pseudonym))
            .bind(("email_replacement", email_replacement))
            .await
            .map_err(DbError::from)?;

        let mut result = result
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;
        // BEGIN=0, UPDATE=1, then the SAML and SSF deletes and COMMIT.
        let rows: Vec<UserRow> = result.take(1).map_err(DbError::from)?;
        if rows.is_empty() {
            return Err(DbError::NotFound {
                entity: "user".into(),
                id: id_str,
            }
            .into());
        }
        self.notify_user_changed(tenant_id, id).await;
        Ok(())
    }

    async fn mark_directory_account(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        external_id: &str,
    ) -> AxiamResult<User> {
        let _forget = RecordCaches::user_write(self.record_caches.as_deref(), tenant_id, user_id);
        if external_id.trim().is_empty() {
            return Err(
                DbError::Migration("a directory external id must not be empty".into()).into(),
            );
        }
        let unusable = self.unusable_password_hash().await?;
        let id_str = user_id.to_string();
        let result = self
            .db
            .current()
            .query(
                "BEGIN TRANSACTION; \
                 UPDATE type::record('user', $id) SET \
                     directory_external_id = $external_id, \
                     password_hash = $password_hash, \
                     credential_changed_at = time::now(), \
                     credential_version = (credential_version ?? 0) + 1, \
                     updated_at = time::now() \
                 WHERE tenant_id = $tenant_id; \
                 DELETE FROM opaque_credential \
                 WHERE tenant_id = $tenant_id AND user_id = $id; \
                 COMMIT TRANSACTION",
            )
            .bind(("id", id_str.clone()))
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("external_id", external_id.to_string()))
            .bind(("password_hash", unusable))
            .await
            .map_err(DbError::from)?;
        let mut result = result
            .check()
            .map_err(|e| classify_write_error(e.to_string(), "user"))?;
        // BEGIN=0, UPDATE=1, DELETE=2.
        let rows: Vec<UserRow> = result.take(1).map_err(DbError::from)?;
        let row = rows.into_iter().next().ok_or_else(|| DbError::NotFound {
            entity: "user".into(),
            id: id_str,
        })?;
        let user = row.into_user(user_id)?;
        self.notify_user_changed(tenant_id, user_id).await;
        Ok(user)
    }

    async fn mark_federation_provisioned(&self, tenant_id: Uuid, user_id: Uuid) -> AxiamResult<()> {
        let _forget = RecordCaches::user_write(self.record_caches.as_deref(), tenant_id, user_id);
        let mut result = self
            .db
            .current()
            .query(
                "UPDATE type::record('user', $id) SET federation_provisioned_at = time::now() \
                 WHERE tenant_id = $tenant_id RETURN VALUE meta::id(id)",
            )
            .bind(("id", user_id.to_string()))
            .bind(("tenant_id", tenant_id.to_string()))
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(|e| classify_write_error(e.to_string(), "user"))?;
        let ids: Vec<String> = result.take(0).map_err(DbError::from)?;
        if ids.is_empty() {
            return Err(DbError::NotFound {
                entity: "user".into(),
                id: user_id.to_string(),
            }
            .into());
        }
        Ok(())
    }

    async fn note_own_password(&self, tenant_id: Uuid, user_id: Uuid) -> AxiamResult<()> {
        let _forget = RecordCaches::user_write(self.record_caches.as_deref(), tenant_id, user_id);
        // The credential epoch is not stamped instead of clearing the marker:
        // the password did not change, and a new epoch would end every session
        // and refresh token issued before.
        let query = format!(
            "UPDATE type::record('user', $id) SET \
             federation_provisioned_at = NONE, \
             failed_login_attempts = 0, \
             last_failed_login_at = NONE, \
             locked_until = NONE, \
             updated_at = time::now() \
             WHERE tenant_id = $tenant_id AND {NO_OWN_PASSWORD} RETURN NONE"
        );
        let (id, tenant) = (user_id.to_string(), tenant_id.to_string());
        crate::helpers::retry_on_write_conflict(|| async {
            self.db
                .current()
                .query(&query)
                .bind(("id", id.clone()))
                .bind(("tenant_id", tenant.clone()))
                .await
                .map_err(DbError::from)?
                .check()
                .map_err(|e| classify_write_error(e.to_string(), "user"))
                .map(|_| ())
        })
        .await
        .map_err(Into::into)
    }

    async fn upgrade_password_hash(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        verified_hash: &str,
        upgraded_hash: &str,
    ) -> AxiamResult<bool> {
        // `updated_at` stays: the account's owner sees it, and nothing they
        // would recognise has changed.
        crate::helpers::retry_on_write_conflict(|| async {
            let written: Vec<String> = self
                .db
                .current()
                .query(
                    "UPDATE type::record('user', $id) SET password_hash = $upgraded \
                     WHERE tenant_id = $tenant_id AND password_hash = $verified \
                     RETURN VALUE tenant_id",
                )
                .bind(("id", user_id.to_string()))
                .bind(("tenant_id", tenant_id.to_string()))
                .bind(("verified", verified_hash.to_owned()))
                .bind(("upgraded", upgraded_hash.to_owned()))
                .await
                .map_err(DbError::from)?
                .check()
                .map_err(|e| classify_write_error(e.to_string(), "user"))?
                .take(0)
                .map_err(DbError::from)?;
            Ok::<_, DbError>(!written.is_empty())
        })
        .await
        .map_err(Into::into)
    }

    async fn create_directory_account(&self, input: CreateDirectoryAccount) -> AxiamResult<User> {
        if input.external_id.trim().is_empty() {
            return Err(
                DbError::Migration("a directory external id must not be empty".into()).into(),
            );
        }
        self.refuse_taken_address(input.tenant_id, &input.email)
            .await?;
        let id = input.id;
        let id_str = id.to_string();
        let unusable = self.unusable_password_hash().await?;
        // One CREATE: the row is born `Active`, marked, with a hash nobody
        // holds. There is no earlier state to be left behind by a failure
        // between two writes, and the unique indexes (username, email, marker)
        // decide a race in the datastore.
        let result = self
            .db
            .current()
            .query(
                "CREATE type::record('user', $id) SET \
                 tenant_id = $tenant_id, \
                 username = $username, email = $email, \
                 password_hash = $password_hash, \
                 status = 'Active', \
                 mfa_enabled = false, \
                 failed_login_attempts = 0, \
                 last_failed_login_at = NONE, \
                 locked_until = NONE, \
                 email_verified_at = NONE, \
                 email_provenance = { source: $email_source, at: time::now(), \
                     address: $email }, \
                 directory_external_id = $external_id, \
                 metadata = $metadata",
            )
            .bind(("id", id_str.clone()))
            .bind(("tenant_id", input.tenant_id.to_string()))
            .bind(("username", input.username))
            .bind(("email", input.email))
            .bind(("password_hash", unusable))
            .bind(("external_id", input.external_id))
            .bind(("email_source", EmailSource::Directory.as_str()))
            .bind(("metadata", input.metadata))
            .await
            .map_err(DbError::from)?;
        let mut result = result
            .check()
            .map_err(|e| classify_write_error(e.to_string(), "user"))?;
        let rows: Vec<UserRow> = result.take(0).map_err(DbError::from)?;
        let row = rows.into_iter().next().ok_or_else(|| DbError::NotFound {
            entity: "user".into(),
            id: id_str,
        })?;
        let user = row.into_user(id)?;
        self.notify_user_changed(user.tenant_id, id).await;
        Ok(user)
    }

    async fn find_identity_collision(
        &self,
        tenant_id: Uuid,
        names: &[String],
    ) -> AxiamResult<Option<IdentityCollision>> {
        self.identity_collision(tenant_id, names, None).await
    }

    async fn find_identity_collision_excluding(
        &self,
        tenant_id: Uuid,
        names: &[String],
        exclude_user_id: Uuid,
    ) -> AxiamResult<Option<IdentityCollision>> {
        self.identity_collision(tenant_id, names, Some(exclude_user_id))
            .await
    }

    async fn get_by_directory_external_id(
        &self,
        tenant_id: Uuid,
        external_id: &str,
    ) -> AxiamResult<Option<User>> {
        // The unique `(tenant_id, directory_external_id)` index answers this.
        let mut result = self
            .db
            .current()
            .query(
                "SELECT meta::id(id) AS record_id, \
                        tenant_id, username, email, password_hash, status, \
                        mfa_enabled, \
                        failed_login_attempts, last_failed_login_at, \
                        locked_until, email_verified_at, email_provenance, \
                        deletion_pending, scheduled_purge_at, \
                        phone_number, phone_number_verified_at, address, \
                        directory_external_id, credential_changed_at, credential_version, \
                        federation_provisioned_at, no_password_version, password_failures, \
                        metadata, created_at, updated_at \
                 FROM user \
                 WHERE tenant_id = $tenant_id AND directory_external_id = $external_id \
                 LIMIT 1",
            )
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("external_id", external_id.to_string()))
            .await
            .map_err(DbError::from)?;
        let rows: Vec<UserRowWithId> = result.take(0).map_err(DbError::from)?;
        match rows.into_iter().next() {
            Some(row) => Ok(Some(row.try_into_user()?)),
            None => Ok(None),
        }
    }

    async fn list_directory_accounts(
        &self,
        tenant_id: Uuid,
        after: Option<Uuid>,
        limit: u32,
    ) -> AxiamResult<Vec<User>> {
        // Keyset pagination on the record id, so a long listing neither skips
        // nor repeats a row when accounts are created or changed meanwhile.
        // Same explicit projection as `list`: `mfa_secret` and the TOTP step
        // are never hydrated (SEC-043). Tombstones carry no marker (both
        // erasure paths clear it), so no status filter is needed.
        let mut result = self
            .db
            .current()
            .query(
                "SELECT meta::id(id) AS record_id, \
                        tenant_id, username, email, password_hash, status, \
                        mfa_enabled, \
                        failed_login_attempts, last_failed_login_at, \
                        locked_until, email_verified_at, email_provenance, \
                        deletion_pending, scheduled_purge_at, \
                        phone_number, phone_number_verified_at, address, \
                        directory_external_id, credential_changed_at, credential_version, \
                        federation_provisioned_at, no_password_version, password_failures, \
                        metadata, created_at, updated_at \
                 FROM user \
                 WHERE tenant_id = $tenant_id \
                   AND directory_external_id != NONE \
                   AND ($after = NONE OR meta::id(id) > $after) \
                 ORDER BY record_id ASC \
                 LIMIT $limit",
            )
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("after", after.map(|id| id.to_string())))
            .bind(("limit", i64::from(limit)))
            .await
            .map_err(DbError::from)?;
        let rows: Vec<UserRowWithId> = result.take(0).map_err(DbError::from)?;
        Ok(rows
            .into_iter()
            .map(UserRowWithId::try_into_user)
            .collect::<Result<Vec<_>, DbError>>()?)
    }

    async fn deactivate_directory_account(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> AxiamResult<Option<User>> {
        let _forget = RecordCaches::user_write(self.record_caches.as_deref(), tenant_id, user_id);
        // One compare-and-set: the `WHERE` is the whole rule. A row that is
        // already `Inactive`, was tombstoned (marker cleared) or anonymised
        // meanwhile matches nothing, so the job can never overwrite a state an
        // administrator or an erasure chose, and never writes any status but
        // `Inactive`. A lock stays (N4): the withdrawal is recorded beside it,
        // once, for `update` to honour when the lock is lifted. SR3-1: a write that lands on an account with a pending
        // erasure request records itself as the request's `prior_status`, in
        // the same transaction, so the request's cancel does not undo it.
        // H-147: and its pending password-reset link goes with it, as with
        // every other write of a status that shuts the account out.
        let id_str = user_id.to_string();
        let rows: Vec<UserRow> = crate::helpers::retry_on_write_conflict(|| async {
            let mut result = self
                .db
                .current()
                .query(format!(
                    "BEGIN TRANSACTION; \
                     LET $changed = (UPDATE type::record('user', $id) SET \
                         status = IF status = 'Locked' THEN status ELSE $status END, \
                         directory_withdrawn_at = time::now(), \
                         updated_at = time::now() \
                     WHERE tenant_id = $tenant_id \
                       AND directory_external_id != NONE \
                       AND (status IN ['Active', 'PendingVerification'] \
                            OR (status = 'Locked' AND directory_withdrawn_at = NONE)) \
                     RETURN AFTER); \
                     IF $changed[0].status = $status {{ {PENDING_ERASURE_RECORDS_STATUS} }}; \
                     IF $changed[0] != NONE {{ \
                         DELETE password_reset_token WHERE tenant_id = $tenant_id \
                             AND user_id = $id AND consumed_at IS NONE; \
                     }}; \
                     $changed; \
                     COMMIT TRANSACTION"
                ))
                .bind(("id", id_str.clone()))
                .bind(("tenant_id", tenant_id.to_string()))
                .bind(("status", "Inactive".to_string()))
                .await
                .map_err(DbError::from)?
                .check()
                .map_err(|e| classify_write_error(e.to_string(), "user"))?;
            // Slots: BEGIN=0, LET=1, IF=2, IF=3, $changed=4, COMMIT=5.
            let rows: Vec<UserRow> = result.take(4).map_err(DbError::from)?;
            Ok::<_, DbError>(rows)
        })
        .await?;
        match rows.into_iter().next() {
            Some(row) => {
                let user = row.into_user(user_id)?;
                self.notify_user_changed(tenant_id, user_id).await;
                Ok(Some(user))
            }
            None => Ok(None),
        }
    }

    async fn restore_directory_account(&self, tenant_id: Uuid, user_id: Uuid) -> AxiamResult<()> {
        let _forget = RecordCaches::user_write(self.record_caches.as_deref(), tenant_id, user_id);
        let (id, tenant) = (user_id.to_string(), tenant_id.to_string());
        crate::helpers::retry_on_write_conflict(|| async {
            self.db
                .current()
                .query(
                    "UPDATE type::record('user', $id) SET \
                     directory_withdrawn_at = NONE, updated_at = time::now() \
                     WHERE tenant_id = $tenant_id AND directory_external_id != NONE \
                       AND directory_withdrawn_at != NONE RETURN NONE",
                )
                .bind(("id", id.clone()))
                .bind(("tenant_id", tenant.clone()))
                .await
                .map_err(DbError::from)?
                .check()
                .map_err(|e| classify_write_error(e.to_string(), "user"))
                .map(|_| ())
        })
        .await
        .map_err(Into::into)
    }

    async fn list_withdrawn_locked_accounts(&self, tenant_id: Uuid) -> AxiamResult<Vec<Uuid>> {
        let mut result = self
            .db
            .current()
            .query(
                "SELECT VALUE meta::id(id) FROM user \
                 WHERE tenant_id = $tenant_id AND directory_external_id != NONE \
                   AND status = 'Locked' AND directory_withdrawn_at != NONE",
            )
            .bind(("tenant_id", tenant_id.to_string()))
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(DbError::from)?;
        let rows: Vec<String> = result.take(0).map_err(DbError::from)?;
        rows.iter()
            .map(|id| {
                Uuid::parse_str(id)
                    .map_err(|e| DbError::Migration(format!("invalid user UUID: {e}")).into())
            })
            .collect()
    }

    async fn list_missing_directory_accounts(
        &self,
        tenant_id: Uuid,
    ) -> AxiamResult<Vec<(Uuid, DateTime<Utc>)>> {
        let mut result = self
            .db
            .current()
            .query(
                "SELECT meta::id(id) AS record_id, directory_missing_since FROM user \
                 WHERE tenant_id = $tenant_id AND directory_missing_since != NONE",
            )
            .bind(("tenant_id", tenant_id.to_string()))
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(DbError::from)?;
        let rows: Vec<MissingRow> = result.take(0).map_err(DbError::from)?;
        rows.into_iter()
            .map(|row| {
                Ok((
                    parse_uuid(&row.record_id, "user")?,
                    row.directory_missing_since,
                ))
            })
            .collect()
    }

    async fn mark_directory_account_missing(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        external_id: &str,
        seen_at: DateTime<Utc>,
    ) -> AxiamResult<Option<DateTime<Utc>>> {
        let (id, tenant, marker) = (
            user_id.to_string(),
            tenant_id.to_string(),
            external_id.to_string(),
        );
        let stored = crate::helpers::retry_on_write_conflict(|| async {
            let mut result = self
                .db
                .current()
                .query(
                    "UPDATE type::record('user', $id) SET \
                     directory_missing_since = directory_missing_since ?? $seen_at \
                     WHERE tenant_id = $tenant_id AND directory_external_id = $external_id \
                     RETURN VALUE directory_missing_since",
                )
                .bind(("id", id.clone()))
                .bind(("tenant_id", tenant.clone()))
                .bind(("external_id", marker.clone()))
                .bind(("seen_at", seen_at))
                .await
                .map_err(DbError::from)?
                .check()
                .map_err(|e| classify_write_error(e.to_string(), "user"))?;
            let rows: Vec<DateTime<Utc>> = result.take(0).map_err(DbError::from)?;
            Ok::<_, DbError>(rows.into_iter().next())
        })
        .await?;
        Ok(stored)
    }

    async fn clear_directory_account_missing(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> AxiamResult<()> {
        let (id, tenant) = (user_id.to_string(), tenant_id.to_string());
        crate::helpers::retry_on_write_conflict(|| async {
            self.db
                .current()
                .query(
                    "UPDATE type::record('user', $id) SET directory_missing_since = NONE \
                     WHERE tenant_id = $tenant_id AND directory_missing_since != NONE \
                     RETURN NONE",
                )
                .bind(("id", id.clone()))
                .bind(("tenant_id", tenant.clone()))
                .await
                .map_err(DbError::from)?
                .check()
                .map_err(|e| classify_write_error(e.to_string(), "user"))
                .map(|_| ())
        })
        .await
        .map_err(Into::into)
    }

    async fn users_with_federation_links(
        &self,
        tenant_id: Uuid,
        user_ids: &[Uuid],
    ) -> AxiamResult<Vec<Uuid>> {
        let mut found = std::collections::BTreeSet::new();
        for chunk in user_ids.chunks(500) {
            let ids: Vec<String> = chunk.iter().map(Uuid::to_string).collect();
            let mut result = self
                .db
                .current()
                .query(
                    "SELECT VALUE user_id FROM federation_link \
                     WHERE tenant_id = $tenant_id AND user_id IN $ids",
                )
                .bind(("tenant_id", tenant_id.to_string()))
                .bind(("ids", ids))
                .await
                .map_err(DbError::from)?
                .check()
                .map_err(DbError::from)?;
            let rows: Vec<String> = result.take(0).map_err(DbError::from)?;
            for id in rows {
                found.insert(
                    Uuid::parse_str(&id)
                        .map_err(|e| DbError::Migration(format!("invalid user id: {e}")))?,
                );
            }
        }
        Ok(found.into_iter().collect())
    }

    async fn delete_links_of_vanished_directory_account(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        external_id: &str,
        missing_since: DateTime<Utc>,
    ) -> AxiamResult<usize> {
        let external_id = external_id.to_string();
        let deleted: Option<usize> = crate::helpers::retry_on_write_conflict(|| async {
            let mut result = self
                .db
                .current()
                .query(
                    "BEGIN TRANSACTION; \
                     LET $gone = (SELECT VALUE meta::id(id) FROM type::record('user', $id) \
                         WHERE tenant_id = $tenant_id \
                           AND directory_external_id = $external_id \
                           AND directory_missing_since = $missing_since \
                           AND status = 'Inactive'); \
                     LET $links = (DELETE federation_link WHERE tenant_id = $tenant_id \
                         AND user_id = $id AND array::len($gone) > 0 RETURN BEFORE); \
                     RETURN array::len($links); \
                     COMMIT TRANSACTION",
                )
                .bind(("id", user_id.to_string()))
                .bind(("tenant_id", tenant_id.to_string()))
                .bind(("external_id", external_id.clone()))
                .bind(("missing_since", missing_since))
                .await
                .map_err(DbError::from)?
                .check()
                .map_err(|e| classify_write_error(e.to_string(), "federation_link"))?;
            // Slots: BEGIN=0, LET=1, LET=2, RETURN=3, COMMIT=4.
            let deleted: Option<usize> = result.take(3).map_err(DbError::from)?;
            Ok::<_, DbError>(deleted)
        })
        .await?;
        Ok(deleted.unwrap_or(0))
    }

    async fn count_live_directory_accounts(&self, tenant_id: Uuid) -> AxiamResult<u64> {
        let result = self
            .db
            .current()
            .query(
                "SELECT count() AS total FROM user \
                 WHERE tenant_id = $tenant_id \
                   AND directory_external_id != NONE \
                   AND status IN ['Active', 'PendingVerification', 'Locked'] \
                 GROUP ALL",
            )
            .bind(("tenant_id", tenant_id.to_string()))
            .await
            .map_err(DbError::from)?;
        let mut result = result.check().map_err(DbError::from)?;
        let rows: Vec<crate::helpers::CountRow> = result.take(0).map_err(DbError::from)?;
        Ok(rows.first().map(|r| r.total).unwrap_or(0))
    }

    async fn update_totp_step(&self, tenant_id: Uuid, id: Uuid, step: u64) -> AxiamResult<bool> {
        let _forget = RecordCaches::user_write(self.record_caches.as_deref(), tenant_id, id);
        // Atomic compare-and-set (SEC-008/SECHRD-01): the UPDATE only matches
        // when the stored step is unset (NONE, first-ever verification —
        // mirrors `increment_failed_logins`'s NONE-handling) or strictly less
        // than the incoming step. Wrapping the UPDATE in a SELECT FROM (...)
        // subquery (same shape as `oauth2_auth_code.rs::consume`) makes the
        // read-of-affected-rows atomic with the write: exactly one concurrent
        // caller observes a non-empty row set for a given step.
        let result = self
            .db
            .current()
            .query(
                "SELECT meta::id(id) AS record_id FROM \
                 (UPDATE type::record('user', $id) SET \
                  totp_last_used_step = $step, updated_at = time::now() \
                  WHERE tenant_id = $tenant_id \
                    AND (totp_last_used_step = NONE OR totp_last_used_step < $step))",
            )
            .bind(("id", id.to_string()))
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("step", step))
            .await
            .map_err(DbError::from)?;

        let mut result = result
            .check()
            .map_err(|e| classify_write_error(e.to_string(), "user"))?;

        let rows: Vec<TotpStepCasRow> = result.take(0).map_err(DbError::from)?;
        Ok(!rows.is_empty())
    }

    async fn stage_pending_mfa_secret(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        encrypted_secret: String,
    ) -> AxiamResult<()> {
        let _forget = RecordCaches::user_write(self.record_caches.as_deref(), tenant_id, user_id);
        // SA-43: the pending column only — `mfa_secret` and `mfa_enabled` are
        // untouched until `promote_pending_mfa_secret`.
        let result = self
            .db
            .current()
            .query(
                "SELECT meta::id(id) AS record_id FROM \
                 (UPDATE type::record('user', $id) SET \
                  mfa_pending_secret = $secret, updated_at = time::now() \
                  WHERE tenant_id = $tenant_id)",
            )
            .bind(("id", user_id.to_string()))
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("secret", encrypted_secret))
            .await
            .map_err(DbError::from)?;
        let mut result = result
            .check()
            .map_err(|e| classify_write_error(e.to_string(), "user"))?;
        let rows: Vec<TotpStepCasRow> = result.take(0).map_err(DbError::from)?;
        if rows.is_empty() {
            return Err(DbError::NotFound {
                entity: "user".into(),
                id: user_id.to_string(),
            }
            .into());
        }
        Ok(())
    }

    async fn pending_mfa_secret(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> AxiamResult<Option<String>> {
        let mut result = self
            .db
            .current()
            .query(
                "SELECT VALUE mfa_pending_secret FROM type::record('user', $id) \
                 WHERE tenant_id = $tenant_id",
            )
            .bind(("id", user_id.to_string()))
            .bind(("tenant_id", tenant_id.to_string()))
            .await
            .map_err(DbError::from)?;
        let rows: Vec<Option<String>> = result.take(0).map_err(DbError::from)?;
        rows.into_iter().next().ok_or_else(|| {
            DbError::NotFound {
                entity: "user".into(),
                id: user_id.to_string(),
            }
            .into()
        })
    }

    async fn promote_pending_mfa_secret(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        expected: &str,
    ) -> AxiamResult<bool> {
        let _forget = RecordCaches::user_write(self.record_caches.as_deref(), tenant_id, user_id);
        // SA-43: compare-and-swap on the pending secret the caller verified the
        // code against, so a re-enrolment racing the confirmation cannot have
        // its (unverified) secret promoted. The value written is the bound one,
        // equal to the pending column by the WHERE.
        let result = self
            .db
            .current()
            .query(
                "SELECT meta::id(id) AS record_id FROM \
                 (UPDATE type::record('user', $id) SET \
                  mfa_secret = $expected, mfa_pending_secret = NONE, \
                  mfa_enabled = true, updated_at = time::now() \
                  WHERE tenant_id = $tenant_id AND mfa_pending_secret = $expected)",
            )
            .bind(("id", user_id.to_string()))
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("expected", expected.to_owned()))
            .await
            .map_err(DbError::from)?;
        let mut result = result
            .check()
            .map_err(|e| classify_write_error(e.to_string(), "user"))?;
        let rows: Vec<TotpStepCasRow> = result.take(0).map_err(DbError::from)?;
        let promoted = !rows.is_empty();
        if promoted {
            self.notify_user_changed(tenant_id, user_id).await;
        }
        Ok(promoted)
    }

    async fn clear_pending_mfa_secret(&self, tenant_id: Uuid, user_id: Uuid) -> AxiamResult<()> {
        let _forget = RecordCaches::user_write(self.record_caches.as_deref(), tenant_id, user_id);
        let result = self
            .db
            .current()
            .query(
                "UPDATE type::record('user', $id) SET \
                 mfa_pending_secret = NONE, updated_at = time::now() \
                 WHERE tenant_id = $tenant_id AND mfa_pending_secret != NONE",
            )
            .bind(("id", user_id.to_string()))
            .bind(("tenant_id", tenant_id.to_string()))
            .await
            .map_err(DbError::from)?;
        result
            .check()
            .map_err(|e| classify_write_error(e.to_string(), "user"))?;
        Ok(())
    }

    async fn remove_mfa_factor(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        factor: MfaFactor,
    ) -> AxiamResult<MfaFactorRemoval> {
        let _forget = RecordCaches::user_write(self.record_caches.as_deref(), tenant_id, user_id);
        let (remove, credential) = match factor {
            MfaFactor::Totp => (
                "UPDATE type::record('user', $id) SET mfa_secret = NONE RETURN NONE;".to_owned(),
                None,
            ),
            MfaFactor::Webauthn(credential) => (
                format!(
                    "IF array::is_empty(DELETE type::record('webauthn_credential', $credential) \
                         WHERE tenant_id = $tenant_id AND user_id = $id RETURN BEFORE) \
                     {{ THROW '{NO_SUCH_FACTOR}'; }};"
                ),
                Some(credential.to_string()),
            ),
        };
        // The first statement writes the user's row in every removal. Without
        // it two transactions would each count the key the other deletes and
        // both commit: a snapshot does not conflict on rows that are only read.
        let sql = format!(
            "BEGIN TRANSACTION; \
             LET $account = (UPDATE type::record('user', $id) SET updated_at = time::now() \
                 WHERE tenant_id = $tenant_id AND status NOT IN {TOMBSTONE_STATUSES} \
                 RETURN AFTER)[0]; \
             IF $account = NONE {{ THROW '{NO_SUCH_ACCOUNT}'; }}; \
             LET $keys = array::len(SELECT VALUE id FROM webauthn_credential \
                 WHERE tenant_id = $tenant_id AND user_id = $id); \
             LET $totp = IF $account.mfa_secret != NONE {{ 1 }} ELSE {{ 0 }}; \
             IF $account.mfa_enabled AND $keys + $totp <= 1 {{ THROW '{LAST_FACTOR}'; }}; \
             {remove} \
             COMMIT TRANSACTION"
        );
        let removal = crate::helpers::retry_on_write_conflict(|| async {
            let mut result = self
                .db
                .current()
                .query(&sql)
                .bind(("id", user_id.to_string()))
                .bind(("tenant_id", tenant_id.to_string()))
                .bind(("credential", credential.clone()))
                .await
                .map_err(DbError::from)?;
            let Some(text) = tx_error_text(result.take_errors()) else {
                return Ok(MfaFactorRemoval::Removed);
            };
            if thrown(&text, LAST_FACTOR) {
                Ok(MfaFactorRemoval::LastFactor)
            } else if thrown(&text, NO_SUCH_FACTOR) {
                Ok(MfaFactorRemoval::NotFound)
            } else if thrown(&text, NO_SUCH_ACCOUNT) {
                Err(DbError::NotFound {
                    entity: "user".into(),
                    id: user_id.to_string(),
                })
            } else {
                Err(classify_write_error(text, "user"))
            }
        })
        .await?;
        Ok(removal)
    }

    async fn enable_mfa(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        kind: MfaMethodType,
    ) -> AxiamResult<MfaActivation> {
        let _forget = RecordCaches::user_write(self.record_caches.as_deref(), tenant_id, user_id);
        // A confirmation of TOTP looks at the secret even when MFA is on: a
        // key enrolled meanwhile has dropped it.
        let (check, set) = match kind {
            MfaMethodType::Totp => (
                format!(
                    "IF $account.mfa_secret = NONE {{ THROW '{NO_SUCH_FACTOR}'; }}; \
                     IF $account.mfa_enabled {{ THROW '{MFA_ALREADY_ON}'; }};"
                ),
                "mfa_enabled = true",
            ),
            MfaMethodType::Passkey | MfaMethodType::SecurityKey => (
                format!(
                    "IF $account.mfa_enabled {{ THROW '{MFA_ALREADY_ON}'; }}; \
                     IF array::is_empty(SELECT VALUE id FROM webauthn_credential \
                         WHERE tenant_id = $tenant_id AND user_id = $id) \
                     {{ THROW '{NO_SUCH_FACTOR}'; }};"
                ),
                "mfa_enabled = true, mfa_secret = NONE",
            ),
        };
        // The user's row first, as in `remove_mfa_factor`: it is the row that
        // makes the two conflict.
        let sql = format!(
            "BEGIN TRANSACTION; \
             LET $account = (UPDATE type::record('user', $id) SET updated_at = time::now() \
                 WHERE tenant_id = $tenant_id AND status NOT IN {TOMBSTONE_STATUSES} \
                 RETURN AFTER)[0]; \
             IF $account = NONE {{ THROW '{NO_SUCH_ACCOUNT}'; }}; \
             {check} \
             UPDATE type::record('user', $id) SET {set} RETURN NONE; \
             COMMIT TRANSACTION"
        );
        let activation = crate::helpers::retry_on_write_conflict(|| async {
            let mut result = self
                .db
                .current()
                .query(&sql)
                .bind(("id", user_id.to_string()))
                .bind(("tenant_id", tenant_id.to_string()))
                .await
                .map_err(DbError::from)?;
            let Some(text) = tx_error_text(result.take_errors()) else {
                return Ok(MfaActivation::Enabled);
            };
            if thrown(&text, MFA_ALREADY_ON) {
                Ok(MfaActivation::AlreadyOn)
            } else if thrown(&text, NO_SUCH_FACTOR) {
                Ok(MfaActivation::NoFactor)
            } else if thrown(&text, NO_SUCH_ACCOUNT) {
                Err(DbError::NotFound {
                    entity: "user".into(),
                    id: user_id.to_string(),
                })
            } else {
                Err(classify_write_error(text, "user"))
            }
        })
        .await?;
        Ok(activation)
    }

    async fn disable_mfa_without_factor(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> AxiamResult<bool> {
        let _forget = RecordCaches::user_write(self.record_caches.as_deref(), tenant_id, user_id);
        let disabled = crate::helpers::retry_on_write_conflict(|| async {
            let mut result = self
                .db
                .current()
                .query(
                    "UPDATE type::record('user', $id) \
                     SET mfa_enabled = false, updated_at = time::now() \
                     WHERE tenant_id = $tenant_id AND mfa_enabled AND mfa_secret = NONE \
                       AND array::is_empty(SELECT VALUE id FROM webauthn_credential \
                           WHERE tenant_id = $tenant_id AND user_id = $id) \
                     RETURN VALUE mfa_enabled",
                )
                .bind(("id", user_id.to_string()))
                .bind(("tenant_id", tenant_id.to_string()))
                .await
                .map_err(DbError::from)?
                .check()
                .map_err(|e| classify_write_error(e.to_string(), "user"))?;
            let rows: Vec<bool> = result.take(0).map_err(DbError::from)?;
            Ok::<_, DbError>(!rows.is_empty())
        })
        .await?;
        Ok(disabled)
    }

    async fn consume_mfa_setup_token(
        &self,
        tenant_id: Uuid,
        jti: &str,
        expires_at: DateTime<Utc>,
    ) -> AxiamResult<()> {
        // SA-43: the replay store every other single-use purpose token uses
        // (`oauth2_proof_replay`), under the kind that records ceremony state
        // tokens and a scope of its own, `mfa_setup`. Reusing the kind keeps
        // v121 additive: widening the kind's ASSERT is an OVERWRITE (#729).
        // The UNIQUE `(tenant_id, kind, scope, jti)` index decides, and the
        // proof sweep removes the row once `expires_at` passes.
        use axiam_core::repository::ProofReplayRepository;
        crate::repository::oauth2_proof_replay::SurrealProofReplayRepository::new(self.db.clone())
            .insert_proof_jti(
                tenant_id,
                axiam_core::repository::ProofKind::WebauthnAssertion,
                "mfa_setup",
                jti,
                expires_at,
            )
            .await
    }

    async fn mfa_setup_token_spent(&self, tenant_id: Uuid, jti: &str) -> AxiamResult<bool> {
        // SR1-2: the row `consume_mfa_setup_token` writes, looked up by the
        // same `(tenant_id, kind, scope, jti)` its UNIQUE index covers.
        let mut result = self
            .db
            .current()
            .query(
                "SELECT VALUE meta::id(id) FROM oauth2_proof_replay \
                 WHERE tenant_id = $tenant_id AND kind = $kind \
                 AND scope = 'mfa_setup' AND jti = $jti LIMIT 1",
            )
            .bind(("tenant_id", tenant_id.to_string()))
            .bind((
                "kind",
                axiam_core::repository::ProofKind::WebauthnAssertion
                    .as_str()
                    .to_owned(),
            ))
            .bind(("jti", jti.to_owned()))
            .await
            .map_err(DbError::from)?;
        let rows: Vec<String> = result.take(0).map_err(DbError::from)?;
        Ok(!rows.is_empty())
    }

    async fn admit_unless_locked(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        clear_failures: bool,
    ) -> AxiamResult<bool> {
        let _forget = RecordCaches::user_write(self.record_caches.as_deref(), tenant_id, user_id);
        // Item 5 of the 1.1.0 atomicity audit: the lock is compared inside the
        // write. With `clear_failures` the reset is an UPDATE of the user row,
        // which is the row `increment_failed_logins` writes the lock to — so
        // a lock committed first makes this match nothing, and one committed
        // concurrently conflicts with it on that key: the loser is retried
        // (`retry_on_write_conflict`) on a fresh snapshot, where it sees the
        // lock. Without a counter to clear, nothing needs undoing and a read
        // made after the credential verified answers.
        // S2-R1: a lock an account without a password of its own carries from
        // an earlier version is no lock ([`lockout_state`]).
        let query = if clear_failures {
            format!(
                "SELECT meta::id(id) AS record_id FROM \
                 (UPDATE type::record('user', $id) SET \
                     failed_login_attempts = 0, \
                     last_failed_login_at = NONE, \
                     locked_until = NONE, \
                     updated_at = time::now() \
                  WHERE tenant_id = $tenant_id \
                    AND (locked_until IS NONE OR locked_until <= time::now() \
                         OR {NO_OWN_PASSWORD}))"
            )
        } else {
            format!(
                "SELECT meta::id(id) AS record_id FROM type::record('user', $id) \
                 WHERE tenant_id = $tenant_id \
                   AND (locked_until IS NONE OR locked_until <= time::now() \
                        OR {NO_OWN_PASSWORD})"
            )
        };
        let (id, tenant) = (user_id.to_string(), tenant_id.to_string());
        let rows = crate::helpers::retry_on_write_conflict(|| async {
            let result = self
                .db
                .current()
                .query(&query)
                .bind(("id", id.clone()))
                .bind(("tenant_id", tenant.clone()))
                .await
                .map_err(DbError::from)?;
            let mut result = result
                .check()
                .map_err(|e| classify_write_error(e.to_string(), "user"))?;
            let rows: Vec<TotpStepCasRow> = result.take(0).map_err(DbError::from)?;
            Ok::<_, DbError>(rows)
        })
        .await?;
        Ok(!rows.is_empty())
    }

    async fn refund_failed_login(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        charged: u32,
        charged_at: DateTime<Utc>,
    ) -> AxiamResult<bool> {
        if charged == 0 {
            return Ok(false);
        }
        let _forget = RecordCaches::user_write(self.record_caches.as_deref(), tenant_id, user_id);
        // N5 (SB-10): the counter is compared inside the write. It must still
        // read the value this exchange's own `login/start` charge produced,
        // and the last failure must still be that charge (H-148): every failure
        // stamps `last_failed_login_at` anew, while the number alone comes back
        // after a refund or a reset. Otherwise the refund is not this
        // exchange's to take. The UPDATE writes the user row,
        // the row `increment_failed_logins` writes, so a failure landing
        // concurrently conflicts with it and the loser is retried on a fresh
        // snapshot (`retry_on_write_conflict`), where the count no longer
        // matches.
        const REFUND: &str = "SELECT meta::id(id) AS record_id FROM \
             (UPDATE type::record('user', $id) SET \
                 failed_login_attempts = $restored, \
                 password_failures = math::max([(password_failures ?? 0) - 1, 0]), \
                 locked_until = NONE, \
                 updated_at = time::now() \
              WHERE tenant_id = $tenant_id \
                AND failed_login_attempts = $charged \
                AND last_failed_login_at = $charged_at)";
        let (id, tenant) = (user_id.to_string(), tenant_id.to_string());
        let rows = crate::helpers::retry_on_write_conflict(|| async {
            let result = self
                .db
                .current()
                .query(REFUND)
                .bind(("id", id.clone()))
                .bind(("tenant_id", tenant.clone()))
                .bind(("charged", charged))
                .bind(("charged_at", charged_at))
                .bind(("restored", charged - 1))
                .await
                .map_err(DbError::from)?;
            let mut result = result
                .check()
                .map_err(|e| classify_write_error(e.to_string(), "user"))?;
            let rows: Vec<TotpStepCasRow> = result.take(0).map_err(DbError::from)?;
            Ok::<_, DbError>(rows)
        })
        .await?;
        Ok(!rows.is_empty())
    }

    async fn redeem_email_verification(
        &self,
        tenant_id: Uuid,
        token_hash: &str,
    ) -> AxiamResult<EmailVerificationRedemption> {
        let _forget = RecordCaches::users_of_tenant_write(self.record_caches.as_deref(), tenant_id);
        // One transaction (item A of the 1.1.0 atomicity audit). The token is
        // consumed and the address verified together, and the verification
        // matches only while the account's `email` is the address the token
        // was minted for and is still unverified — compared inside the write,
        // not on a read made before it. The UPDATE writes the user row, as an
        // address change does, so a redemption and an email change that
        // overlap conflict on that key: the loser is retried on a fresh
        // snapshot (`retry_on_write_conflict`), where either the token is gone
        // (the change deleted it) or the address it names is verified and the
        // change then clears the verification (SEC-050).
        //
        // A token consumed here that verifies nothing — another address, an
        // address already verified, a token minted before v102 — stays
        // consumed: it can never verify anything later either.
        const REDEEM: &str = "BEGIN TRANSACTION; \
             LET $consumed = (UPDATE email_verification_token SET consumed_at = time::now() \
                 WHERE tenant_id = $tenant_id AND token_hash = $token_hash \
                   AND consumed_at IS NONE AND expires_at > time::now() \
                 RETURN AFTER); \
             LET $redeemed = $consumed[0]; \
             LET $verified = IF $redeemed.email != NONE { \
                 (UPDATE type::record('user', $redeemed.user_id) SET \
                     email_verified_at = time::now(), \
                     email_provenance = { source: 'verification', at: time::now(), \
                         address: $redeemed.email }, \
                     status = IF status = 'PendingVerification' THEN 'Active' ELSE status END, \
                     updated_at = time::now() \
                  WHERE tenant_id = $tenant_id AND email = $redeemed.email \
                    AND email_verified_at IS NONE \
                  RETURN BEFORE) \
             } ELSE { [] }; \
             LET $account = IF $redeemed != NONE { \
                 (SELECT email, email_verified_at FROM type::record('user', $redeemed.user_id) \
                  WHERE tenant_id = $tenant_id) \
             } ELSE { [] }; \
             RETURN { \
                 found: $redeemed != NONE, \
                 user_id: $redeemed.user_id ?? '', \
                 bound: ($redeemed.email ?? NONE) != NONE, \
                 verified: array::len($verified) > 0, \
                 was_pending: ($verified[0].status ?? '') = 'PendingVerification', \
                 same_address: $redeemed != NONE AND ($account[0].email ?? NONE) = $redeemed.email, \
                 already_verified: ($account[0].email_verified_at ?? NONE) != NONE \
             }; \
             COMMIT TRANSACTION";
        // Result slots: BEGIN (0), the four LETs (1-4), the RETURN (5).
        const OUTCOME_SLOT: usize = 5;

        let tenant_id_str = tenant_id.to_string();
        let row = crate::helpers::retry_on_write_conflict(|| async {
            let mut result = self
                .db
                .current()
                .query(REDEEM)
                .bind(("tenant_id", tenant_id_str.clone()))
                .bind(("token_hash", token_hash.to_owned()))
                .await
                .map_err(DbError::from)?;
            if let Some(text) = tx_error_text(result.take_errors()) {
                return Err(classify_write_error(text, "email_verification_token"));
            }
            let row: Option<RedemptionRow> = result.take(OUTCOME_SLOT).map_err(DbError::from)?;
            Ok::<_, DbError>(row)
        })
        .await?;

        let not_found = || DbError::NotFound {
            entity: "email_verification_token".into(),
            id: format!("token_hash={token_hash}"),
        };
        let row = row.filter(|r| r.found).ok_or_else(not_found)?;
        if !row.bound {
            // Minted before v102: it names no address, so it vouches for none.
            return Err(not_found().into());
        }
        if row.verified {
            let user_id = parse_uuid(&row.user_id, "user_id")?;
            // A downstream directory is told, as `update` tells it: the status
            // may have moved (`PendingVerification` → `Active`), and an address
            // it was not sent because its owner had only claimed it now is.
            self.notify_user_changed(tenant_id, user_id).await;
            return Ok(EmailVerificationRedemption::Verified { user_id });
        }
        if row.same_address && row.already_verified {
            return Ok(EmailVerificationRedemption::AlreadyVerified);
        }
        Ok(EmailVerificationRedemption::AddressMismatch)
    }

    async fn list(
        &self,
        tenant_id: Uuid,
        pagination: Pagination,
    ) -> AxiamResult<PaginatedResult<User>> {
        // Free-text filter. Empty when unsearched, so an unfiltered list runs
        // exactly the query it always ran.
        let search = search_filter(&pagination, &["username", "email"]);
        self.list_matching(tenant_id, &search, "", pagination).await
    }

    async fn list_by_external_id(
        &self,
        tenant_id: Uuid,
        external_id: &str,
        pagination: Pagination,
    ) -> AxiamResult<PaginatedResult<User>> {
        self.list_matching(tenant_id, EXTERNAL_ID_FILTER, external_id, pagination)
            .await
    }

    async fn increment_failed_logins(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        lockout_threshold: u32,
        base_lockout_secs: i64,
        backoff_multiplier: f64,
        max_lockout_secs: i64,
    ) -> AxiamResult<()> {
        let lockout = LockoutTerms {
            threshold: lockout_threshold,
            base_secs: base_lockout_secs,
            multiplier: backoff_multiplier,
            max_secs: max_lockout_secs,
        };
        self.count_failed_login(tenant_id, user_id, lockout, false, false)
            .await
    }

    async fn increment_failed_password_logins(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        lockout_threshold: u32,
        base_lockout_secs: i64,
        backoff_multiplier: f64,
        max_lockout_secs: i64,
    ) -> AxiamResult<()> {
        let lockout = LockoutTerms {
            threshold: lockout_threshold,
            base_secs: base_lockout_secs,
            multiplier: backoff_multiplier,
            max_secs: max_lockout_secs,
        };
        self.count_failed_login(tenant_id, user_id, lockout, false, true)
            .await
    }

    async fn admit_password(&self, tenant_id: Uuid, user_id: Uuid) -> AxiamResult<bool> {
        let _forget = RecordCaches::user_write(self.record_caches.as_deref(), tenant_id, user_id);
        let (id, tenant) = (user_id.to_string(), tenant_id.to_string());
        // Writes only when there is a run to end. The limit is compared inside
        // the write: of guesses sent together, the right one that lands after
        // the hundredth wrong one is refused.
        let admitted = crate::helpers::retry_on_write_conflict(|| async {
            let mut result = self
                .db
                .current()
                .query(
                    "UPDATE type::record('user', $id) SET password_failures = 0, \
                         updated_at = time::now() \
                     WHERE tenant_id = $tenant_id AND password_failures > 0 \
                         AND password_failures < $limit RETURN NONE; \
                     SELECT VALUE (password_failures ?? 0) < $limit \
                         OR directory_external_id != NONE \
                     FROM type::record('user', $id) WHERE tenant_id = $tenant_id",
                )
                .bind(("id", id.clone()))
                .bind(("tenant_id", tenant.clone()))
                .bind(("limit", PASSWORD_FAILURE_LIMIT))
                .await
                .map_err(DbError::from)?
                .check()
                .map_err(|e| classify_write_error(e.to_string(), "user"))?;
            let rows: Vec<bool> = result.take(1).map_err(DbError::from)?;
            Ok::<_, DbError>(rows.first().copied().unwrap_or(false))
        })
        .await?;
        Ok(admitted)
    }

    async fn increment_failed_logins_in_advance(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        lockout_threshold: u32,
        base_lockout_secs: i64,
        backoff_multiplier: f64,
        max_lockout_secs: i64,
    ) -> AxiamResult<()> {
        let lockout = LockoutTerms {
            threshold: lockout_threshold,
            base_secs: base_lockout_secs,
            multiplier: backoff_multiplier,
            max_secs: max_lockout_secs,
        };
        // Always a password: OPAQUE `login/start`.
        self.count_failed_login(tenant_id, user_id, lockout, true, true)
            .await
    }

    async fn note_refused_login(&self, tenant_id: Uuid, user_id: Uuid) -> AxiamResult<()> {
        let _forget = RecordCaches::user_write(self.record_caches.as_deref(), tenant_id, user_id);
        let (id, tenant) = (user_id.to_string(), tenant_id.to_string());
        crate::helpers::retry_on_write_conflict(|| async {
            self.db
                .current()
                .query(
                    "UPDATE type::record('user', $id) SET \
                     last_failed_login_at = time::now(), \
                     updated_at = time::now() \
                     WHERE tenant_id = $tenant_id",
                )
                .bind(("id", id.clone()))
                .bind(("tenant_id", tenant.clone()))
                .await
                .map_err(DbError::from)
                .and_then(|r| {
                    r.check()
                        .map_err(|e| classify_write_error(e.to_string(), "user"))
                })
                .map(|_| ())
        })
        .await
        .map_err(Into::into)
    }

    /// Anonymize a user row in-place (D-05).
    ///
    /// Scrubs every PII column:
    /// - email → `email_hash` (SHA-256 hex of original email, passed by caller)
    /// - username → `pseudonym` (DELETED_USER_<hmac>)
    /// - password_hash → NULL (login permanently blocked)
    /// - mfa_secret → NULL
    /// - metadata → `{}`
    /// - locked_until / last_failed_login_at → NULL
    /// - status → `Anonymized`
    /// - erasure_audit_pending → now (#689, schema v108); the erasure's own
    ///   unit chooses the stamp instead ([`Self::anonymize_user_marked`], #737)
    ///
    /// The row and its `id` are kept to preserve referential integrity for
    /// `created_by`/owner foreign-key references.
    ///
    /// This is the erasure's point of no return, so the marker that its
    /// `gdpr.user_pseudonymized` record is owed is written in the same
    /// transaction: the erasure clears it with the record, and a sweep finds it
    /// if the erasure was cut in between (`SurrealAccountDeletionRepository`'s
    /// erasure-record methods).
    async fn anonymize_user(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        email_hash: &str,
        pseudonym: &str,
    ) -> AxiamResult<()> {
        let _forget = RecordCaches::user_write(self.record_caches.as_deref(), tenant_id, user_id);
        self.anonymize(tenant_id, user_id, email_hash, pseudonym, Utc::now(), false)
            .await
            .map(|_| ())
    }

    /// [`Self::anonymize_user`], with `erasure_audit_pending` set to
    /// `record_stamp` (#737): the erasure arms its guard on the marker from
    /// that stamp before this write, so a cut anywhere from here on releases
    /// the marker and the next sweep records the erasure at once.
    ///
    /// Only while the account is still deletion-pending (#784): the condition
    /// is in the write, so of two units that both reach it — one stalled past
    /// its claim's lease, one that took the claim over — one anonymizes and the
    /// other matches nothing, writes nothing (no marker, no SAML statement) and
    /// gets `false`.
    async fn anonymize_user_marked(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        email_hash: &str,
        pseudonym: &str,
        record_stamp: DateTime<Utc>,
    ) -> AxiamResult<bool> {
        let _forget = RecordCaches::user_write(self.record_caches.as_deref(), tenant_id, user_id);
        self.anonymize(
            tenant_id,
            user_id,
            email_hash,
            pseudonym,
            record_stamp,
            true,
        )
        .await
    }
}

impl<C: Connection> SurrealUserRepository<C> {
    /// Whether the account has no password of its own: a federated sign-in
    /// created it and it never had one ([`NO_OWN_PASSWORD`]). Read from the
    /// datastore, not from the user cache: it decides a step-up.
    pub async fn has_no_own_password(&self, tenant_id: Uuid, user_id: Uuid) -> AxiamResult<bool> {
        let mut result = self
            .db
            .current()
            .query(format!(
                "SELECT VALUE {NO_OWN_PASSWORD} \
                 FROM type::record('user', $id) WHERE tenant_id = $tenant_id"
            ))
            .bind(("id", user_id.to_string()))
            .bind(("tenant_id", tenant_id.to_string()))
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(DbError::from)?;
        let none: Vec<bool> = result.take(0).map_err(DbError::from)?;
        Ok(none.first().copied().unwrap_or(false))
    }

    /// The anonymization of [`UserRepository::anonymize_user`] and
    /// [`UserRepository::anonymize_user_marked`]: `true` when it wrote the
    /// row. With `only_pending` it writes only a row still deletion-pending,
    /// and the SAML statements run only when it did.
    async fn anonymize(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        email_hash: &str,
        pseudonym: &str,
        record_stamp: DateTime<Utc>,
        only_pending: bool,
    ) -> AxiamResult<bool> {
        // password_hash is TYPE string (not nullable) — use empty string as
        // tombstone value. Argon2 output is never empty, so login is permanently
        // blocked without needing to make the column nullable.
        // The shared fragment is the same declaration `delete` renders
        // (T-261); what follows it is this path's own. Clearing
        // `deletion_pending` is the step that marks the erasure done — it is
        // the only one that does — which is why it is here and not in the
        // shared set.
        //
        // What SAML single logout remembers about the person goes in the same
        // transaction (T23.2.4, schema v76, D-37, T-381): the participant rows
        // hold the `NameID` each SP was given — an email address at an
        // `emailAddress` SP — and the logout runs name the user whose sessions
        // ended. Erasure that left them would be retention.
        let statement = format!(
            "BEGIN TRANSACTION; \
             LET $erased = (UPDATE type::record('user', $id) SET {}, \
             deletion_pending = false, \
             scheduled_purge_at = NONE, \
             status = 'Anonymized', \
             erasure_audit_pending = $record_stamp, \
             credential_changed_at = time::now(), \
             credential_version = (credential_version ?? 0) + 1, \
             updated_at = time::now() \
             WHERE tenant_id = $tenant_id AND ($only_pending = false OR deletion_pending = true) \
             RETURN VALUE meta::id(id)); \
             IF $only_pending = false OR array::len($erased) > 0 {{ {SAML_ERASURE_STATEMENTS} }}; \
             RETURN array::len($erased) > 0; \
             COMMIT TRANSACTION",
            axiam_core::personal_data::shared_erasure_fragment()
        );
        // Result slots: BEGIN (0), the LET (1), the IF (2), the RETURN (3).
        const OUTCOME_SLOT: usize = 3;

        // A unit and its successor that both reach the write conflict on the
        // user row: the loser is retried on a fresh snapshot, where it finds
        // the account no longer pending.
        let erased = crate::helpers::retry_on_write_conflict(|| async {
            let mut result = self
                .db
                .current()
                .query(statement.as_str())
                .bind(("id", user_id.to_string()))
                .bind(("email_replacement", email_hash.to_string()))
                .bind(("pseudonym", pseudonym.to_string()))
                .bind(("tenant_id", tenant_id.to_string()))
                .bind(("record_stamp", record_stamp))
                .bind(("only_pending", only_pending))
                .await
                .map_err(DbError::from)?;
            if let Some(text) = tx_error_text(result.take_errors()) {
                return Err(classify_write_error(text, "user"));
            }
            let erased: Option<bool> = result.take(OUTCOME_SLOT).map_err(DbError::from)?;
            Ok::<_, DbError>(erased.unwrap_or(false))
        })
        .await?;
        if erased {
            // G-6 (D-57, D-58): the deliverer sees `Anonymized` and sends the
            // downstream `DELETE`, whatever the target's deprovision policy
            // says.
            self.notify_user_changed(tenant_id, user_id).await;
        }
        Ok(erased)
    }
}

// ---------------------------------------------------------------------------
// GDPR deletion / anonymization methods (D-05, D-08)
// ---------------------------------------------------------------------------

impl<C: Connection> SurrealUserRepository<C> {
    /// Atomically create a user together with its `terms_of_service` consent
    /// row (REQ-8 / GDPR Art. 7 proof-of-consent).
    ///
    /// Both inserts run inside a single SurrealDB `BEGIN..COMMIT` transaction:
    /// if the consent insert fails, the user insert is rolled back. This makes
    /// the invariant *"a user never exists without proof-of-consent"* hold even
    /// on a partial DB failure (threat T-5-consent-gap). AXIAM never physically
    /// deletes user rows (anonymize-in-place preserves FK integrity), so a
    /// compensating delete could not satisfy this invariant — the transaction
    /// is required.
    ///
    /// `vouched_by` is who creates the account, and so vouches for its address
    /// (M-1).
    pub async fn create_with_consent(
        &self,
        input: CreateUser,
        vouched_by: EmailSource,
        consent_type: &str,
        consent_version: &str,
        ip_address: Option<String>,
        user_agent: Option<String>,
    ) -> AxiamResult<User> {
        self.refuse_taken_address(input.tenant_id, &input.email)
            .await?;
        let id = new_id();
        let id_str = id.to_string();
        let consent_id = new_id().to_string();
        let tenant_id_str = input.tenant_id.to_string();
        // SECHRD-12/T-24-93 (RESEARCH Pitfall 5): admin-created users go
        // through this write path, so their initial password must be seeded
        // into `password_history` in the SAME transaction — otherwise the
        // unauthenticated reset path's current-password-reuse check
        // (`PasswordResetService::confirm_reset`) has zero history rows to
        // work against for these users. Federated-user creation paths
        // (oidc.rs/saml.rs) have no local password and are intentionally
        // left untouched.
        let ph_id_str = new_id().to_string();

        let password_hash = self.stored_hash(&input.password).await?;

        let metadata = input
            .metadata
            .unwrap_or(serde_json::Value::Object(Default::default()));

        // Result slots: BEGIN=0, CREATE user=1, CREATE consent=2,
        // CREATE password_history=3, COMMIT=4.
        let result = self
            .db
            .current()
            .query(
                "BEGIN TRANSACTION; \
                 CREATE type::record('user', $id) SET \
                 tenant_id = $tenant_id, \
                 username = $username, email = $email, \
                 password_hash = $password_hash, \
                 status = $status, \
                 mfa_enabled = false, \
                 failed_login_attempts = 0, \
                 last_failed_login_at = NONE, \
                 locked_until = NONE, \
                 email_verified_at = NONE, \
                 email_provenance = { source: $email_source, at: time::now(), \
                     address: $email }, \
                 metadata = $metadata; \
                 CREATE type::record('consent', $consent_id) SET \
                 tenant_id = $tenant_id, \
                 user_id = $id, \
                 consent_type = $consent_type, \
                 version = $consent_version, \
                 accepted_at = time::now(), \
                 ip_address = $ip_address, \
                 user_agent = $user_agent; \
                 CREATE type::record('password_history', $ph_id) SET \
                 tenant_id = $tenant_id, \
                 user_id = $id, \
                 password_hash = $password_hash; \
                 COMMIT TRANSACTION",
            )
            .bind(("id", id_str.clone()))
            .bind(("consent_id", consent_id))
            .bind(("ph_id", ph_id_str))
            .bind(("tenant_id", tenant_id_str))
            .bind(("username", input.username))
            .bind(("email", input.email))
            .bind(("password_hash", password_hash))
            .bind(("status", "PendingVerification".to_string()))
            .bind(("metadata", metadata))
            .bind(("email_source", vouched_by.as_str()))
            .bind(("consent_type", consent_type.to_string()))
            .bind(("consent_version", consent_version.to_string()))
            .bind(("ip_address", ip_address))
            .bind(("user_agent", user_agent))
            .await
            .map_err(DbError::from)?;

        let mut result = result
            .check()
            .map_err(|e| classify_write_error(e.to_string(), "user"))?;

        // The user CREATE result is at index 1 (BEGIN occupies slot 0).
        let rows: Vec<UserRow> = result.take(1).map_err(DbError::from)?;
        let row = rows.into_iter().next().ok_or_else(|| DbError::NotFound {
            entity: "user".into(),
            id: id_str,
        })?;

        let user = row.into_user(id)?;
        self.notify_user_changed(user.tenant_id, id).await;
        Ok(user)
    }

    /// Mark a user as deletion-pending and set the scheduled purge date (D-08).
    ///
    /// The user account is immediately disabled (status Inactive) so that
    /// login is blocked during the grace period.
    pub async fn mark_deletion_pending(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        scheduled_purge_at: DateTime<Utc>,
    ) -> AxiamResult<()> {
        let _forget = RecordCaches::user_write(self.record_caches.as_deref(), tenant_id, user_id);
        // Wave-4 review of SB-14 (M2 b): a tombstone is not parked `Inactive`
        // (from where a status write would make it `Active`): `409`.
        let mut result = self
            .db
            .current()
            .query(format!(
                "BEGIN TRANSACTION; \
                 LET $standing = (SELECT VALUE status FROM type::record('user', $id) \
                     WHERE tenant_id = $tenant_id)[0]; \
                 IF $standing IN {TOMBSTONE_STATUSES} {{ THROW '{TOMBSTONE_WRITE}'; }}; \
                 UPDATE type::record('user', $id) SET \
                 deletion_pending = true, \
                 scheduled_purge_at = $purge_at, \
                 status = 'Inactive', \
                 updated_at = time::now() \
                 WHERE tenant_id = $tenant_id; \
                 COMMIT TRANSACTION"
            ))
            .bind(("id", user_id.to_string()))
            .bind(("purge_at", scheduled_purge_at))
            .bind(("tenant_id", tenant_id.to_string()))
            .await
            .map_err(DbError::from)?;
        let errors = result.take_errors();
        if !errors.is_empty() {
            let combined = errors
                .values()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; ");
            if thrown(&combined, TOMBSTONE_WRITE) {
                return Err(AxiamError::Conflict {
                    reason: TOMBSTONE_WRITE_REASON.into(),
                });
            }
            if let Some(text) = tx_error_text(errors) {
                return Err(classify_write_error(text, "user").into());
            }
        }
        // The account is set `Inactive` here: a provisioned field.
        self.notify_user_changed(tenant_id, user_id).await;
        Ok(())
    }

    /// Clear deletion-pending state and re-enable a user (D-09 cancel path).
    ///
    /// Called when the user clicks the emailed cancel link within the grace
    /// window.  Resets `deletion_pending`, `scheduled_purge_at`, and sets
    /// status back to `Active`.
    pub async fn clear_deletion_pending(&self, tenant_id: Uuid, user_id: Uuid) -> AxiamResult<()> {
        let _forget = RecordCaches::user_write(self.record_caches.as_deref(), tenant_id, user_id);
        self.db
            .current()
            .query(
                "UPDATE type::record('user', $id) SET \
                 deletion_pending = false, \
                 scheduled_purge_at = NONE, \
                 status = IF status IN ['Deleted', 'Anonymized'] THEN status ELSE 'Active' END, \
                 updated_at = time::now() \
                 WHERE tenant_id = $tenant_id",
            )
            .bind(("id", user_id.to_string()))
            .bind(("tenant_id", tenant_id.to_string()))
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(|e| classify_write_error(e.to_string(), "user"))?;
        // The account is set `Active` again here: a provisioned field.
        self.notify_user_changed(tenant_id, user_id).await;
        Ok(())
    }

    /// Find users whose scheduled purge date has passed (D-08).
    ///
    /// Used by the `CleanupTask` sweep to run the purge pipeline.
    pub async fn find_due_for_purge(&self, now: DateTime<Utc>) -> AxiamResult<Vec<User>> {
        let mut result = self
            .db
            .current()
            .query(
                "SELECT meta::id(id) AS record_id, * FROM user \
                 WHERE deletion_pending = true \
                 AND scheduled_purge_at <= $now",
            )
            .bind(("now", now))
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(|e| classify_write_error(e.to_string(), "user"))?;

        let rows: Vec<UserRowWithId> = result.take(0).map_err(DbError::from)?;
        rows.into_iter()
            .map(|r| r.try_into_user().map_err(Into::into))
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use axiam_core::models::user::CreateUser;
    use axiam_test_support::test_password;
    use surrealdb::Surreal;
    use surrealdb::engine::local::Mem;

    async fn setup_db() -> Surreal<surrealdb::engine::local::Db> {
        let db = Surreal::new::<Mem>(()).await.unwrap();
        db.use_ns("test").use_db("test").await.unwrap();
        crate::schema::run_migrations(&db).await.unwrap();
        db
    }

    #[tokio::test]
    async fn mark_deletion_pending_and_anonymize() {
        let db = setup_db().await;
        let repo = SurrealUserRepository::new(db);
        let tenant_id = Uuid::new_v4();

        // Create a user.
        let user = repo
            .create(CreateUser {
                tenant_id,
                username: "alice".into(),
                email: "alice@example.com".into(),
                password: "correct-horse".into(),
                metadata: None,
            })
            .await
            .unwrap();

        // Mark deletion pending.
        let purge_at = Utc::now() + chrono::Duration::days(30);
        repo.mark_deletion_pending(tenant_id, user.id, purge_at)
            .await
            .unwrap();

        let updated = repo.get_by_id(tenant_id, user.id).await.unwrap();
        assert!(updated.deletion_pending, "deletion_pending must be true");
        assert_eq!(updated.status, UserStatus::Inactive);

        // find_due_for_purge should find it when purge_at is in the past.
        let past = Utc::now() + chrono::Duration::days(31);
        let due = repo.find_due_for_purge(past).await.unwrap();
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].id, user.id);

        // Not found when querying in the present (purge_at is 30 days away).
        let now = Utc::now();
        let not_due = repo.find_due_for_purge(now).await.unwrap();
        assert!(not_due.is_empty());

        // Anonymize.
        repo.anonymize_user(
            tenant_id,
            user.id,
            "sha256_of_alice_at_example_com",
            "DELETED_USER_deadbeef01234567",
        )
        .await
        .unwrap();

        let anon = repo.get_by_id(tenant_id, user.id).await.unwrap();
        assert_eq!(anon.status, UserStatus::Anonymized);
        assert_eq!(anon.email, "sha256_of_alice_at_example_com");
        assert_eq!(anon.username, "DELETED_USER_deadbeef01234567");
        // password_hash schema is TYPE string (not nullable); tombstone = empty string
        assert_eq!(
            anon.password_hash, "",
            "password_hash must be empty (tombstone) after anonymization"
        );
        assert!(anon.mfa_secret.is_none(), "mfa_secret must be scrubbed");
        assert!(
            !anon.deletion_pending,
            "deletion_pending cleared after anonymization"
        );
    }

    /// SECHRD-12/T-24-93 (RESEARCH Pitfall 5): `create_with_consent` must
    /// seed exactly one `password_history` row from the user's initial
    /// password hash, in the SAME transaction as the user/consent creation,
    /// so the unauthenticated reset path's current-password-reuse check has
    /// data for admin-created users.
    #[tokio::test]
    async fn create_with_consent_seeds_history() {
        use crate::SurrealPasswordHistoryRepository;
        use axiam_core::repository::PasswordHistoryRepository;

        let db = setup_db().await;
        let repo = SurrealUserRepository::new(db.clone());
        let history_repo = SurrealPasswordHistoryRepository::new(db);
        let tenant_id = Uuid::new_v4();

        let user = repo
            .create_with_consent(
                CreateUser {
                    tenant_id,
                    username: "admin-created".into(),
                    email: "admin-created@example.com".into(),
                    password: "InitialStr0ngPassword!".into(),
                    metadata: None,
                },
                EmailSource::Administrator,
                "terms_of_service",
                "v1",
                Some("127.0.0.1".into()),
                Some("test-agent".into()),
            )
            .await
            .unwrap();

        let history = history_repo
            .get_recent(tenant_id, user.id, 10)
            .await
            .unwrap();
        assert_eq!(
            history.len(),
            1,
            "expected exactly one seeded password_history row, got: {history:?}"
        );
        assert_eq!(history[0].tenant_id, tenant_id);
        assert_eq!(history[0].user_id, user.id);
        assert_eq!(
            history[0].password_hash, user.password_hash,
            "seeded history hash must match the user's initial password_hash"
        );
    }

    /// Exercises the `update()` SET-clause branches not covered by
    /// `user_repository_test.rs::update_user` or
    /// `user_repository_gaps_test.rs`: email, password_hash,
    /// failed_login_attempts, last_failed_login_at, locked_until, and
    /// email_verified_at.
    #[tokio::test]
    async fn update_covers_remaining_scalar_and_datetime_fields() {
        let db = setup_db().await;
        let repo = SurrealUserRepository::new(db);
        let tenant_id = Uuid::new_v4();

        let user = repo
            .create(CreateUser {
                tenant_id,
                username: "gwen".into(),
                email: "gwen@example.com".into(),
                password: test_password(),
                metadata: None,
            })
            .await
            .unwrap();

        let failed_at = Utc::now() - chrono::Duration::minutes(5);
        let locked_at = Utc::now() + chrono::Duration::minutes(30);
        let verified_at = Utc::now();

        let updated = repo
            .update(
                tenant_id,
                user.id,
                UpdateUser {
                    email: Some("gwen-new@example.com".into()),
                    password_hash: Some("$argon2id$fake-hash".into()),
                    failed_login_attempts: Some(2),
                    last_failed_login_at: Some(Some(failed_at)),
                    locked_until: Some(Some(locked_at)),
                    email_verified_at: Some(Some(verified_at)),
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        assert_eq!(updated.email, "gwen-new@example.com");
        assert_eq!(updated.password_hash, "$argon2id$fake-hash");
        assert_eq!(updated.failed_login_attempts, 2);
        assert!(updated.last_failed_login_at.is_some());
        assert!(updated.locked_until.is_some());
        assert!(updated.email_verified_at.is_some());
    }

    /// SEC-043: `UserRow`'s and `UserRowWithId`'s manual `Debug` impls must
    /// redact `mfa_secret`/`totp_last_used_step` ciphertext rather than
    /// leaking it via `{:?}` — proven directly since these row structs are
    /// private to this module and never `Debug`-printed in production code.
    #[tokio::test]
    async fn user_row_debug_redacts_mfa_secret_and_totp_step() {
        let db = setup_db().await;
        let repo = SurrealUserRepository::new(db.clone());
        let tenant_id = Uuid::new_v4();

        let user = repo
            .create(CreateUser {
                tenant_id,
                username: "debug-check".into(),
                email: "debug-check@example.com".into(),
                password: test_password(),
                metadata: None,
            })
            .await
            .unwrap();
        repo.update(
            tenant_id,
            user.id,
            UpdateUser {
                mfa_secret: Some(Some("super-secret-ciphertext".into())),
                totp_last_used_step: Some(Some(42)),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        // Re-fetch as UserRow (get_by_id path) and format it directly.
        let mut result = db
            .query("SELECT * FROM type::record('user', $id) WHERE tenant_id = $tenant_id")
            .bind(("id", user.id.to_string()))
            .bind(("tenant_id", tenant_id.to_string()))
            .await
            .unwrap();
        let rows: Vec<UserRow> = result.take(0).unwrap();
        let row = rows.into_iter().next().unwrap();
        let debug_str = format!("{row:?}");
        assert!(
            !debug_str.contains("super-secret-ciphertext"),
            "UserRow Debug must never leak the mfa_secret ciphertext: {debug_str}"
        );
        assert!(debug_str.contains("[REDACTED]"));

        // Re-fetch as UserRowWithId (list path) and format it directly.
        let mut result = db
            .query(
                "SELECT meta::id(id) AS record_id, * FROM user \
                 WHERE tenant_id = $tenant_id AND username = $username",
            )
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("username", "debug-check".to_string()))
            .await
            .unwrap();
        let rows: Vec<UserRowWithId> = result.take(0).unwrap();
        let row = rows.into_iter().next().unwrap();
        let debug_str = format!("{row:?}");
        assert!(
            !debug_str.contains("super-secret-ciphertext"),
            "UserRowWithId Debug must never leak mfa_secret: {debug_str}"
        );
        assert!(debug_str.contains("REDACTED"));
    }

    /// R-01: every door that stores a password, or an unusable one, takes a
    /// permit of the hash gate and writes nothing without one.
    #[tokio::test]
    async fn no_password_is_hashed_without_a_permit() {
        let db = surrealdb::Surreal::new::<surrealdb::engine::local::Mem>(())
            .await
            .unwrap();
        db.use_ns("test").use_db("test").await.unwrap();
        crate::run_migrations(&db).await.unwrap();
        let tenant_id = Uuid::new_v4();
        let input = |name: &str| CreateUser {
            tenant_id,
            username: name.into(),
            email: format!("{name}@example.com"),
            password: axiam_test_support::test_password(),
            metadata: None,
        };
        let existing = SurrealUserRepository::new(db.clone())
            .create(input("existing"))
            .await
            .unwrap()
            .id;
        let permits = Arc::new(Semaphore::new(1));
        let repo =
            SurrealUserRepository::new(db).with_hash_gate(Arc::clone(&permits), Duration::ZERO);
        let _held = permits.try_acquire().unwrap();

        let busy = |r: AxiamResult<User>| {
            assert!(matches!(r, Err(AxiamError::ServiceUnavailable(_))), "{r:?}")
        };
        busy(repo.create(input("a")).await);
        busy(
            repo.create_with_consent(
                input("b"),
                EmailSource::Owner,
                "terms_of_service",
                "current",
                None,
                None,
            )
            .await,
        );
        busy(
            repo.create_directory_account(CreateDirectoryAccount {
                id: new_id(),
                tenant_id,
                username: "c".into(),
                email: "c@example.com".into(),
                external_id: "entry-c".into(),
                metadata: serde_json::json!({}),
            })
            .await,
        );
        busy(
            repo.mark_directory_account(tenant_id, existing, "entry-d")
                .await,
        );
        for name in ["a", "b", "c"] {
            assert!(repo.get_by_username(tenant_id, name).await.is_err());
        }
        let untouched = repo.get_by_id(tenant_id, existing).await.unwrap();
        assert!(untouched.directory_external_id.is_none());
    }
}
