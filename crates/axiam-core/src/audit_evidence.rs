//! Signed evidence over the audit log (TA-25, #1142): what is signed.
//!
//! # Design
//!
//! Every few minutes one replica reads the audit rows written since the last
//! pass and signs them in batches (ECDSA P-384, `axiam_auth::audit_keys`). A
//! batch belongs to one **chain**: a tenant, an organization's system rows, or
//! the system rows that name no organization. It holds the id, the time and the
//! [`row_digest`] of each of its rows, its number in the chain and the digest
//! of the batch before it; the signature covers all of it ([`AuditBatch::encode`]).
//!
//! **What a chain proves.** A signed row that was changed, deleted or moved in
//! time no longer matches its batch. A row no batch names, older than the time
//! signing has reached, was inserted. A batch that was removed or exchanged
//! breaks the link of the batch after it.
//!
//! **What it does not prove.**
//!
//! * Anything against the holder of the signing key, who can sign a new chain.
//!   The server process holds it; the datastore does not.
//! * Anything about rows nothing has signed yet: the last minutes, and every row
//!   written before the key was configured, which the first pass signs as it
//!   finds it. Who can write to the datastore before a row is signed has it
//!   signed as they left it. Verification counts these rows as pending.
//! * That the newest batches are still there. With them removed the rest of the
//!   chain is intact, and the next pass signs the rows again as they then are. Only a copy
//!   outside the datastore shows it: the server logs the chain, number and
//!   digest of each batch, and verification returns the chain's head to compare.
//! * Who acted, on what and from where. An Art. 17 erasure changes those fields,
//!   so the digest leaves them out ([`UNSIGNED_COLUMNS`], [`UNSIGNED_METADATA`],
//!   ids in the action); a change to them alone is not seen.
//!
//! **Retention.** A batch signs the time before which retention may have
//! deleted ([`AuditBatch::retained_from`]), and it only moves forward. A row
//! that is missing and older than that, or older than the configured window,
//! aged out; a younger one was deleted by someone else. The list of ids, times and digests
//! stays in the batch, so a batch at the edge verifies with some of its rows gone.

use chrono::{DateTime, Duration, Utc};
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::models::audit::{ActorType, AuditLogEntry, AuditOutcome};

/// The metadata keys whose value is an account id: set to the nil UUID where it
/// is the erased person's.
pub const ERASED_ID_KEYS: &[&str] = &[
    "user_id",
    "subject_id",
    "queried_subject",
    "actor_id",
    "existing_user_id",
    "created_by",
    "exported_by",
];

/// The metadata keys holding what another system calls the person (a provider's
/// subject or address, a directory entry): removed from the rows about them.
pub const ERASED_EXTERNAL_KEYS: &[&str] = &[
    "external_subject",
    "external_account",
    "directory_external_id",
];

/// The metadata keys redacted in the subject's own rows and in the rows that
/// name them in `user_id`.
pub const ERASED_PII_KEYS: &[&str] = &["email", "username", "name", "display_name", "phone"];

/// The keys that the erasure names one by one in its statements.
pub const ERASED_SINGLE_KEYS: &[&str] = &[
    "forwarded_for_claimed",
    "client_ip_unverified",
    "account_id",
    "grantee",
    "user",
    "unrelated_token",
];

/// What the erasure writes into the rows of the erased actor.
const PSEUDONYM_KEY: &[&str] = &["actor_pseudonym"];

/// **The one list** of the metadata keys an erasure may change, at any depth.
/// No signature covers them. A key added here is also left out of the digest of
/// rows that are signed already, so it needs a new version of [`row_digest`].
pub const UNSIGNED_METADATA: &[&[&str]] = &[
    ERASED_SINGLE_KEYS,
    ERASED_ID_KEYS,
    ERASED_EXTERNAL_KEYS,
    ERASED_PII_KEYS,
    PSEUDONYM_KEY,
];

/// The columns an erasure may change. `action` is signed with the ids in its
/// path masked ([`masked_action`]).
pub const UNSIGNED_COLUMNS: &[&str] = &["actor_id", "resource_id", "ip_address"];

/// Rows in one batch, at most.
pub const MAX_BATCH_ROWS: usize = 1000;

/// The rows of one batch lie within this time of each other. It bounds how far
/// around a range verification looks for batches.
pub const MAX_BATCH_SPAN: Duration = Duration::minutes(10);

/// How long a row stays unsigned: a write under way may still commit before it.
pub const SETTLE: Duration = Duration::minutes(5);

/// How far behind the time signing has reached a pass looks again, for a row
/// that became visible late. Also the largest difference between the time in a
/// row's id and its timestamp: a row back-dated by more is never signed.
pub const LOOKBACK: Duration = Duration::minutes(10);

const ROW_DOMAIN: &str = "axiam/audit-row/v1";
const BATCH_DOMAIN: &str = "axiam/audit-batch/v1";

/// An unambiguous encoding: every field is its length and its bytes, so no two
/// different lists of fields give the same bytes.
struct Encoder(Vec<u8>);

impl Encoder {
    fn new(domain: &str) -> Self {
        let mut encoder = Self(Vec::new());
        encoder.text(domain);
        encoder
    }

    fn bytes(&mut self, value: &[u8]) {
        self.number(value.len() as u64);
        self.0.extend_from_slice(value);
    }

    fn text(&mut self, value: &str) {
        self.bytes(value.as_bytes());
    }

    fn number(&mut self, value: u64) {
        self.0.extend_from_slice(&value.to_be_bytes());
    }

    fn time(&mut self, value: DateTime<Utc>) {
        self.0.extend_from_slice(&value.timestamp().to_be_bytes());
        self.0
            .extend_from_slice(&value.timestamp_subsec_nanos().to_be_bytes());
    }

    fn optional<T>(&mut self, value: Option<T>, write: impl FnOnce(&mut Self, T)) {
        self.0.push(u8::from(value.is_some()));
        if let Some(value) = value {
            write(self, value);
        }
    }

    /// The signed part of `metadata`. An absent, a null and an empty value are
    /// one: the erasure's statements may leave an empty object behind.
    fn metadata(&mut self, value: &Value) {
        match value {
            Value::Null => self.0.push(b'n'),
            Value::Bool(b) => self.0.extend_from_slice(&[b'b', u8::from(*b)]),
            Value::Number(n) => {
                self.0.push(b'd');
                self.text(&n.to_string());
            }
            Value::String(s) => {
                self.0.push(b's');
                self.text(s);
            }
            Value::Array(items) => {
                self.0.push(b'a');
                self.number(items.len() as u64);
                for item in items {
                    self.metadata(item);
                }
            }
            Value::Object(map) => {
                let mut fields: Vec<_> = map
                    .iter()
                    .filter(|(key, value)| !is_unsigned_key(key) && !is_empty(value))
                    .collect();
                fields.sort_by(|a, b| a.0.cmp(b.0));
                self.0.push(b'o');
                self.number(fields.len() as u64);
                for (key, value) in fields {
                    self.text(key);
                    self.metadata(value);
                }
            }
        }
    }

    fn digest(self) -> [u8; 32] {
        Sha256::digest(&self.0).into()
    }
}

fn is_unsigned_key(key: &str) -> bool {
    UNSIGNED_METADATA.iter().any(|keys| keys.contains(&key))
}

fn is_empty(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Object(map) => map
            .iter()
            .all(|(key, value)| is_unsigned_key(key) || is_empty(value)),
        _ => false,
    }
}

/// `action` with every path segment that is a UUID, in any spelling a path can
/// carry, replaced by what `replacement` answers for it.
fn replace_path_ids(action: &str, replacement: impl Fn(Uuid) -> Option<String>) -> String {
    action
        .split_inclusive(['/', ' ', '?', '&', '=', ';'])
        .map(|part| {
            let segment = part.trim_end_matches(['/', ' ', '?', '&', '=', ';']);
            match Uuid::parse_str(&percent_decoded(segment))
                .ok()
                .and_then(&replacement)
            {
                Some(new) => format!("{new}{}", &part[segment.len()..]),
                None => part.to_owned(),
            }
        })
        .collect()
}

/// Every id in `action` masked: it may be a person's, and a later scrub may
/// clear it.
fn masked_action(action: &str) -> String {
    replace_path_ids(action, |_| Some("{id}".to_owned()))
}

/// `action` with the path segments that are an erased account's id made the nil
/// UUID, which leaves [`row_digest`] as it was. `None` when it names none.
#[must_use]
pub fn action_without_ids(action: &str, erased: impl Fn(Uuid) -> bool) -> Option<String> {
    let out = replace_path_ids(action, |id| {
        (!id.is_nil() && erased(id)).then(|| Uuid::nil().to_string())
    });
    (out != action).then_some(out)
}

fn percent_decoded(segment: &str) -> String {
    let mut out = Vec::with_capacity(segment.len());
    let mut rest = segment.as_bytes();
    while let Some((&first, tail)) = rest.split_first() {
        let decoded = (first == b'%')
            .then(|| std::str::from_utf8(tail.get(..2)?).ok())
            .flatten()
            .and_then(|hex| u8::from_str_radix(hex, 16).ok());
        out.push(decoded.unwrap_or(first));
        rest = if decoded.is_some() { &tail[2..] } else { tail };
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The digest of what is signed of one audit row, version 1.
#[must_use]
pub fn row_digest(row: &AuditLogEntry) -> [u8; 32] {
    // A new column is a compile error here: it is signed, or it is on the list.
    let AuditLogEntry {
        id,
        tenant_id,
        actor_id: _,
        actor_type,
        action,
        resource_id: _,
        outcome,
        ip_address: _,
        metadata,
        timestamp,
        organization_id,
    } = row;
    let mut out = Encoder::new(ROW_DOMAIN);
    out.bytes(id.as_bytes());
    out.bytes(tenant_id.as_bytes());
    out.optional(*organization_id, |out, id| out.bytes(id.as_bytes()));
    out.text(match actor_type {
        ActorType::User => "User",
        ActorType::ServiceAccount => "ServiceAccount",
        ActorType::System => "System",
    });
    out.text(&masked_action(action));
    out.text(match outcome {
        AuditOutcome::Success => "Success",
        AuditOutcome::Failure => "Failure",
        AuditOutcome::Denied => "Denied",
    });
    out.time(*timestamp);
    out.metadata(metadata);
    out.digest()
}

/// The time in a UUIDv7 row id. `None` for any other id, which no row of this
/// server has.
#[must_use]
pub fn id_time(id: Uuid) -> Option<DateTime<Utc>> {
    if id.get_version_num() != 7 {
        return None;
    }
    let millis = u64::from_be_bytes(id.as_bytes()[..8].try_into().ok()?) >> 16;
    DateTime::from_timestamp_millis(i64::try_from(millis).ok()?)
}

/// Whether the time in the row's id agrees with its timestamp. The id is from
/// the server's clock, the timestamp from the datastore's.
#[must_use]
pub fn times_agree(row: &AuditLogEntry) -> bool {
    id_time(row.id).is_some_and(|at| (at - row.timestamp).abs() <= LOOKBACK)
}

/// A chain of batches: a tenant's rows, or the system rows of one organization
/// or of none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AuditChain {
    /// Nil for system rows.
    pub tenant_id: Uuid,
    /// Set on system rows that name an organization.
    pub organization_id: Option<Uuid>,
}

impl AuditChain {
    /// The chain `row` belongs to. A tenant's row is in its tenant's chain,
    /// whatever organization it names.
    #[must_use]
    pub fn of(row: &AuditLogEntry) -> Self {
        Self {
            tenant_id: row.tenant_id,
            organization_id: row.organization_id.filter(|_| row.tenant_id.is_nil()),
        }
    }

    /// The chain of a tenant.
    #[must_use]
    pub fn tenant(tenant_id: Uuid) -> Self {
        Self {
            tenant_id,
            organization_id: None,
        }
    }

    /// The chain of an organization's system rows.
    #[must_use]
    pub fn system(organization_id: Uuid) -> Self {
        Self {
            tenant_id: Uuid::nil(),
            organization_id: Some(organization_id),
        }
    }
}

/// `<tenant id>`, `system/<organization id>` or `system`.
impl std::fmt::Display for AuditChain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match (self.tenant_id.is_nil(), self.organization_id) {
            (false, _) => write!(f, "{}", self.tenant_id),
            (true, Some(org)) => write!(f, "system/{org}"),
            (true, None) => f.write_str("system"),
        }
    }
}

/// One signed row of a batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditBatchEntry {
    /// The row's id.
    pub id: Uuid,
    /// Its timestamp when it was signed.
    pub timestamp: DateTime<Utc>,
    /// Its [`row_digest`].
    pub digest: [u8; 32],
}

/// What one signature covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditBatch {
    /// The chain it belongs to.
    pub chain: AuditChain,
    /// Its number in the chain, from 0 without gaps.
    pub sequence: u64,
    /// The [`Self::digest`] of the batch before it; `None` for the first.
    pub previous: Option<[u8; 32]>,
    /// When the batch before it was signed: the age at which retention may have
    /// deleted it.
    pub previous_signed_at: Option<DateTime<Utc>>,
    /// When it was signed.
    pub signed_at: DateTime<Utc>,
    /// Every row of the deployment with an older id had been looked at.
    pub scanned_through: DateTime<Utc>,
    /// Retention may have deleted rows older than this. `None`: none, ever.
    pub retained_from: Option<DateTime<Utc>>,
    /// The key that signed it.
    pub key_id: String,
    /// Its rows, by time and id.
    pub entries: Vec<AuditBatchEntry>,
}

impl AuditBatch {
    /// The signed bytes, version 1.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        self.encoder().0
    }

    /// What the next batch of the chain names as its predecessor.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        self.encoder().digest()
    }

    fn encoder(&self) -> Encoder {
        let Self {
            chain,
            sequence,
            previous,
            previous_signed_at,
            signed_at,
            scanned_through,
            retained_from,
            key_id,
            entries,
        } = self;
        let mut out = Encoder::new(BATCH_DOMAIN);
        out.bytes(chain.tenant_id.as_bytes());
        out.optional(chain.organization_id, |out, id| out.bytes(id.as_bytes()));
        out.number(*sequence);
        out.optional(*previous, |out, digest| out.bytes(&digest));
        out.optional(*previous_signed_at, Encoder::time);
        out.time(*signed_at);
        out.time(*scanned_through);
        out.optional(*retained_from, Encoder::time);
        out.text(key_id);
        out.number(entries.len() as u64);
        for entry in entries {
            out.bytes(entry.id.as_bytes());
            out.time(entry.timestamp);
            out.bytes(&entry.digest);
        }
        out
    }
}

/// Lower-case hexadecimal, as digests are stored and logged.
#[must_use]
pub fn hex(digest: &[u8; 32]) -> String {
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// A batch and its signature, as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredAuditBatch {
    /// What is signed.
    pub batch: AuditBatch,
    /// The signature over [`AuditBatch::encode`], base64url.
    pub signature: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn row() -> AuditLogEntry {
        AuditLogEntry {
            id: Uuid::now_v7(),
            tenant_id: Uuid::new_v4(),
            actor_id: Uuid::new_v4(),
            actor_type: ActorType::User,
            action: "GET /api/v1/users".into(),
            resource_id: Some(Uuid::new_v4()),
            outcome: AuditOutcome::Success,
            ip_address: Some("203.0.113.9".into()),
            metadata: json!({ "status": 200, "after": { "limit": 5, "user": "u" }, "user_id": "u" }),
            timestamp: Utc::now(),
            organization_id: None,
        }
    }

    #[test]
    fn every_signed_field_changes_the_digest() {
        let signed = row();
        let base = row_digest(&signed);
        type Change = fn(&mut AuditLogEntry);
        let changes: [(&str, Change); 9] = [
            ("id", |r| r.id = Uuid::now_v7()),
            ("tenant", |r| r.tenant_id = Uuid::new_v4()),
            ("organization", |r| r.organization_id = Some(Uuid::nil())),
            ("actor type", |r| r.actor_type = ActorType::System),
            ("action", |r| r.action = "GET /api/v1/groups".into()),
            ("outcome", |r| r.outcome = AuditOutcome::Denied),
            ("time", |r| r.timestamp += Duration::nanoseconds(1)),
            ("nested metadata", |r| {
                r.metadata["after"]["limit"] = json!(6)
            }),
            ("metadata type", |r| r.metadata["status"] = json!("200")),
        ];
        for (what, change) in changes {
            let mut changed = signed.clone();
            change(&mut changed);
            assert_ne!(row_digest(&changed), base, "{what}");
        }
    }

    #[test]
    fn what_an_erasure_changes_is_not_signed() {
        let signed = row();
        let base = row_digest(&signed);
        let mut erased = signed.clone();
        erased.actor_id = Uuid::nil();
        erased.resource_id = Some(Uuid::nil());
        erased.ip_address = None;
        erased.metadata["user_id"] = json!(Uuid::nil());
        erased.metadata["actor_pseudonym"] = json!("p");
        erased.metadata["after"]["user"] = json!(Uuid::nil());
        erased.metadata["before"] = json!({});
        erased.metadata["grantee"] = json!({ "id": null });
        assert_eq!(row_digest(&erased), base);
        // The serialized columns on the list are exactly the ones left out.
        let Value::Object(columns) = serde_json::to_value(&signed).unwrap() else {
            unreachable!()
        };
        for column in UNSIGNED_COLUMNS {
            assert!(columns.contains_key(*column), "{column}");
        }
    }

    #[test]
    fn an_id_in_the_action_may_be_cleared_and_nothing_else_of_it() {
        let id = Uuid::new_v4();
        let nil = "GET /api/v1/users/00000000-0000-0000-0000-000000000000/roles";
        for spelling in [
            id.to_string(),
            id.simple().to_string(),
            id.urn().to_string(),
            id.to_string().to_uppercase(),
            id.to_string().replace('-', "%2D"),
        ] {
            let action = format!("GET /api/v1/users/{spelling}/roles");
            assert_eq!(masked_action(&action), masked_action(nil), "{spelling}");
        }
        assert_eq!(masked_action("user.created"), "user.created");
        assert_eq!(masked_action("GET /a%2/%zz"), "GET /a%2/%zz");
        assert_ne!(
            masked_action(nil),
            masked_action("GET /api/v1/users/x/roles")
        );
    }

    /// Two different lists of fields never have one encoding.
    #[test]
    fn neighbouring_fields_do_not_run_together() {
        let mut a = row();
        a.metadata = json!({ "a": "bc" });
        let mut b = a.clone();
        b.metadata = json!({ "ab": "c" });
        assert_ne!(row_digest(&a), row_digest(&b));
        a.metadata = json!({ "x": [["y"], "z"] });
        b.metadata = json!({ "x": [["y", "z"]] });
        assert_ne!(row_digest(&a), row_digest(&b));
    }

    /// Stored signatures outlive a release: the encoding of version 1 is fixed.
    #[test]
    fn version_1_is_fixed() {
        let at = DateTime::from_timestamp(1_800_000_000, 5).unwrap();
        let entry = AuditLogEntry {
            id: Uuid::from_u128(1),
            tenant_id: Uuid::from_u128(2),
            actor_id: Uuid::from_u128(3),
            actor_type: ActorType::User,
            action: format!("GET /api/v1/users/{}", Uuid::from_u128(4)),
            resource_id: None,
            outcome: AuditOutcome::Success,
            ip_address: None,
            metadata: json!({ "b": [1, 2.5, null, true], "a": { "c": "d" }, "email": "x" }),
            timestamp: at,
            organization_id: None,
        };
        let digest = row_digest(&entry);
        let batch = AuditBatch {
            chain: AuditChain::of(&entry),
            sequence: 7,
            previous: Some([9; 32]),
            previous_signed_at: Some(at),
            signed_at: at,
            scanned_through: at,
            retained_from: None,
            key_id: "k".into(),
            entries: vec![AuditBatchEntry {
                id: entry.id,
                timestamp: at,
                digest,
            }],
        };
        assert_eq!(
            hex(&digest),
            "a01352070567a2da232cac32dc5d16845e34c5bc83f771d60bc8d8f0bfe1c148"
        );
        assert_eq!(
            hex(&batch.digest()),
            "7836658a97f535f730d965e9b710f3865c8306f9ddf73cb47cca6284b7562fc8"
        );
    }

    #[test]
    fn the_time_in_an_id_is_read_and_compared() {
        let mut row = row();
        assert!(times_agree(&row));
        row.timestamp -= LOOKBACK + Duration::minutes(1);
        assert!(!times_agree(&row), "back-dated");
        assert_eq!(id_time(Uuid::new_v4()), None);
    }

    /// The digests use what the registry says (CA-05).
    #[test]
    fn the_registry_names_the_digest() {
        let entry = crate::crypto_policy::find("audit-evidence-digest").unwrap();
        assert_eq!(entry.current, crate::crypto_policy::Alg::Sha256);
        assert_eq!(entry.owner, ["crates/axiam-core/src/audit_evidence.rs"]);
    }
}
