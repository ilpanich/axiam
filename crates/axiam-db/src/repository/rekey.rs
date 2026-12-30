//! Re-encryption of the stored values (#1105): what `axiam-server rekey` does to
//! the database.
//!
//! It runs beside servers that read and write the same rows. A value is replaced
//! only if it still is the one that was read, so a concurrent change always
//! wins, and nothing is kept between runs: stopped at any point, or run twice, it
//! leaves values the servers read and can simply run again.

use std::collections::HashMap;
use std::fmt;
use std::ops::Bound;

use axiam_core::at_rest::{
    AtRestError, AtRestFormat, AtRestKeyring, Field, Location, Stored, StoredState,
};
use axiam_core::error::AxiamResult;
use axiam_core::models::opaque::OpaqueSuite;
use axiam_core::secrets as names;
use surrealdb::Connection;
use surrealdb_types::{Bytes, Object, RecordId, RecordIdKey, RecordIdKeyRange, Value};
use uuid::Uuid;

use crate::connection::DbManager;
use crate::error::DbError;
use crate::handle::DbHandle;
use crate::helpers::{is_write_conflict, retry_on_write_conflict};

/// Rows read at once.
const BATCH: usize = 200;
/// The same for export files: each value is a user's whole export.
const EXPORT_BATCH: usize = 5;
/// How often a row that changes while it is rewritten is tried in one run.
const PASSES: usize = 3;

/// The keys of every encrypted field, as the server has them. `None` is a key
/// that is not configured: its values are reported, not skipped.
#[derive(Clone, Default)]
pub struct RekeyKeys {
    /// `mfa_encryption_key`.
    pub mfa: Option<AtRestKeyring>,
    /// `opaque_setup_key`.
    pub opaque_setup: Option<AtRestKeyring>,
    /// `pki_encryption_key`.
    pub pki: Option<AtRestKeyring>,
    /// `federation_encryption_key`.
    pub federation: Option<AtRestKeyring>,
    /// `email_encryption_key`.
    pub email: Option<AtRestKeyring>,
    /// `directory_encryption_key`.
    pub directory: Option<AtRestKeyring>,
}

/// Which key seals a field.
#[derive(Clone, Copy)]
enum Purpose {
    Mfa,
    OpaqueSetup,
    Pki,
    Federation,
    Email,
    Directory,
}

impl RekeyKeys {
    /// The ring and the name of its key.
    fn of(&self, purpose: Purpose) -> (Option<&AtRestKeyring>, &'static str) {
        match purpose {
            Purpose::Mfa => (self.mfa.as_ref(), names::MFA_ENCRYPTION_KEY),
            Purpose::OpaqueSetup => (self.opaque_setup.as_ref(), names::OPAQUE_SETUP_KEY),
            Purpose::Pki => (self.pki.as_ref(), names::PKI_ENCRYPTION_KEY),
            Purpose::Federation => (self.federation.as_ref(), names::FEDERATION_ENCRYPTION_KEY),
            Purpose::Email => (self.email.as_ref(), names::EMAIL_ENCRYPTION_KEY),
            Purpose::Directory => (self.directory.as_ref(), names::DIRECTORY_ENCRYPTION_KEY),
        }
    }
}

/// The column or columns that hold one value.
#[derive(Clone, Copy)]
enum Column {
    Text(&'static str),
    Bytes(&'static str),
    Split {
        ciphertext: &'static str,
        nonce: &'static str,
        /// Whether the nonce column can be absent. If not, it is empty beside an
        /// envelope.
        optional: bool,
    },
}

impl Column {
    const fn split(ciphertext: &'static str, nonce: &'static str) -> Self {
        Self::Split {
            ciphertext,
            nonce,
            optional: true,
        }
    }

    /// The column that tells whether there is a value.
    const fn main(self) -> &'static str {
        match self {
            Self::Text(name) | Self::Bytes(name) => name,
            Self::Split { ciphertext, .. } => ciphertext,
        }
    }

    const fn nonce(self) -> Option<&'static str> {
        match self {
            Self::Split { nonce, .. } => Some(nonce),
            Self::Text(_) | Self::Bytes(_) => None,
        }
    }

    /// The stored value; `None` when there is none.
    fn stored(self, row: &Object) -> Result<Option<Stored<'_>>, String> {
        let value = match row.get(self.main()) {
            None | Some(Value::None | Value::Null) => return Ok(None),
            Some(value) => value,
        };
        match (self, value) {
            (Self::Text(_), Value::String(text)) => Ok(Some(Stored::Text(text))),
            (Self::Bytes(_), Value::Bytes(bytes)) => Ok(Some(Stored::Bytes(bytes))),
            (Self::Split { nonce, .. }, Value::String(ciphertext)) => Ok(Some(Stored::Split {
                nonce: text(row, nonce),
                ciphertext,
            })),
            _ => Err(format!("{} has an unexpected type", self.main())),
        }
    }

    /// `plaintext` sealed by `ring`, as the assignments that store it.
    fn seal(
        self,
        ring: &AtRestKeyring,
        at: &Location,
        plaintext: &[u8],
    ) -> Result<Vec<(&'static str, Value)>, AtRestError> {
        Ok(match self {
            Self::Text(name) => vec![(name, Value::String(ring.seal_text(at, plaintext)?))],
            Self::Bytes(name) => {
                let sealed = ring.seal_bytes(at, plaintext)?;
                vec![(name, Value::Bytes(Bytes::from(sealed)))]
            }
            Self::Split {
                ciphertext,
                nonce,
                optional,
            } => {
                let sealed = ring.seal_split(at, plaintext)?;
                let sealed_nonce = match sealed.nonce {
                    Some(value) => Value::String(value),
                    None if optional => Value::None,
                    None => Value::String(String::new()),
                };
                vec![
                    (ciphertext, Value::String(sealed.ciphertext)),
                    (nonce, sealed_nonce),
                ]
            }
        })
    }
}

/// How an encrypted field is stored.
struct Entry {
    purpose: Purpose,
    columns: &'static [Column],
    /// The columns [`locate`] reads besides the record id.
    bindings: &'static [&'static str],
    /// The value goes away by itself within a day, so it is counted and never
    /// rewritten.
    expires: bool,
}

/// The one list of what is encrypted and where. A new [`Field`] does not compile
/// before it has an entry here and in [`locate`].
const fn entry(field: Field) -> Entry {
    use Column::{Bytes, Text};
    const TENANT: &[&str] = &["tenant_id"];
    const SCOPE: &[&str] = &["scope", "scope_id"];
    const OPAQUE: &[&str] = &["tenant_id", "suite"];
    const PRIVATE_KEY: &[Column] = &[Bytes("encrypted_private_key")];
    let (purpose, columns, bindings): (_, &[Column], _) = match field {
        Field::MfaSecret => (
            Purpose::Mfa,
            &[Text("mfa_secret"), Text("mfa_pending_secret")],
            TENANT,
        ),
        Field::Passkey => (
            Purpose::Mfa,
            &[Text("passkey_json")],
            &["tenant_id", "user_id", "credential_id"],
        ),
        Field::OpaqueSetup => (Purpose::OpaqueSetup, &[Text("sealed_setup")], OPAQUE),
        Field::OpaqueDecoyKey => (Purpose::OpaqueSetup, &[Text("sealed_decoy_key")], OPAQUE),
        Field::CaPrivateKey => (Purpose::Pki, PRIVATE_KEY, &["organization_id"]),
        Field::SamlIdpPrivateKey => (Purpose::Pki, PRIVATE_KEY, TENANT),
        Field::PgpPrivateKey => (Purpose::Pki, PRIVATE_KEY, &["tenant_id", "fingerprint"]),
        Field::WebhookSecret => (
            Purpose::Pki,
            &[Text("secret"), Text("previous_secret")],
            TENANT,
        ),
        Field::FederationClientSecret => (
            Purpose::Federation,
            const {
                &[Column::split(
                    "client_secret_ciphertext",
                    "client_secret_nonce",
                )]
            },
            TENANT,
        ),
        Field::EmailSmtpPassword => (
            Purpose::Email,
            const {
                &[Column::split(
                    "smtp_password_ciphertext",
                    "smtp_password_nonce",
                )]
            },
            SCOPE,
        ),
        Field::EmailApiKey => (
            Purpose::Email,
            const { &[Column::split("api_key_ciphertext", "api_key_nonce")] },
            SCOPE,
        ),
        Field::DirectoryBindSecret => (
            Purpose::Directory,
            &[Column::Split {
                ciphertext: "bind_secret_ciphertext",
                nonce: "bind_secret_nonce",
                optional: false,
            }],
            TENANT,
        ),
        Field::ScimTargetCredential => (
            Purpose::Pki,
            const { &[Column::split("cred_ciphertext", "cred_nonce")] },
            TENANT,
        ),
        Field::SsfStreamAuthHeader => (
            Purpose::Pki,
            const { &[Column::split("auth_header_ciphertext", "auth_header_nonce")] },
            TENANT,
        ),
        Field::CibaPing => (
            Purpose::Pki,
            const { &[Column::split("ping_ciphertext", "ping_nonce")] },
            TENANT,
        ),
        Field::ExportBlob => (
            Purpose::Email,
            const { &[Column::split("encrypted_blob", "blob_nonce")] },
            TENANT,
        ),
    };
    Entry {
        purpose,
        columns,
        bindings,
        expires: matches!(field, Field::CibaPing | Field::ExportBlob),
    }
}

fn text<'a>(row: &'a Object, column: &str) -> Option<&'a str> {
    match row.get(column) {
        Some(Value::String(text)) => Some(text),
        _ => None,
    }
}

/// Where the values of `row` belong. `organization` is that of the row's tenant,
/// and only a field that is bound to it needs one.
fn locate(
    field: Field,
    row: &Object,
    record: &str,
    organization: Option<Uuid>,
) -> Result<Location, String> {
    let column = |name: &str| text(row, name).ok_or_else(|| format!("{name} is missing"));
    let uuid = |name: &str, value: &str| {
        Uuid::parse_str(value).map_err(|_| format!("{name} is not a UUID"))
    };
    let owner = |name: &str| uuid(name, column(name)?);
    let id = || uuid("the record id", record);
    let suite = || {
        column("suite")?
            .parse::<OpaqueSuite>()
            .map_err(|_| "an unknown OPAQUE suite".to_owned())
    };
    Ok(match field {
        Field::MfaSecret => Location::mfa_secret(owner("tenant_id")?, id()?),
        Field::Passkey => Location::passkey(
            owner("tenant_id")?,
            owner("user_id")?,
            column("credential_id")?,
        ),
        Field::OpaqueSetup => Location::opaque_setup(owner("tenant_id")?, suite()?),
        Field::OpaqueDecoyKey => Location::opaque_decoy_key(owner("tenant_id")?, suite()?),
        Field::CaPrivateKey => Location::ca_private_key(owner("organization_id")?, id()?),
        Field::SamlIdpPrivateKey => {
            let organization =
                organization.ok_or("its tenant does not exist, so its organization is unknown")?;
            Location::saml_idp_private_key(organization, id()?)
        }
        Field::PgpPrivateKey => {
            Location::pgp_private_key(owner("tenant_id")?, column("fingerprint")?)
        }
        Field::WebhookSecret => Location::webhook_secret(owner("tenant_id")?, id()?),
        Field::FederationClientSecret => {
            Location::federation_client_secret(owner("tenant_id")?, id()?)
        }
        Field::EmailSmtpPassword => {
            Location::email_smtp_password(column("scope")?, owner("scope_id")?)
        }
        Field::EmailApiKey => Location::email_api_key(column("scope")?, owner("scope_id")?),
        Field::DirectoryBindSecret => Location::directory_bind_secret(owner("tenant_id")?, id()?),
        Field::ScimTargetCredential => Location::scim_target_credential(owner("tenant_id")?, id()?),
        Field::SsfStreamAuthHeader => Location::ssf_stream_auth_header(owner("tenant_id")?, id()?),
        Field::CibaPing => Location::ciba_ping(owner("tenant_id")?, id()?),
        Field::ExportBlob => Location::export_blob(owner("tenant_id")?, id()?),
    })
}

/// What to do with the values of a table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RekeyMode {
    /// Count them.
    Status,
    /// Bring them into the form this format writes, under the current key.
    Rewrite {
        /// The form to write. With [`AtRestFormat::EnvelopeOnly`] a value of the
        /// 1.8 form is a failure: the servers refuse it, whoever stored it, and
        /// rewritten it would be bound to its row and accepted.
        to: AtRestFormat,
        /// Count what would be written and write nothing.
        dry_run: bool,
    },
}

/// A row that was not done, or only in part: a value does not open, or the
/// database refused the update.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RekeyFailure {
    /// The record id without its table.
    pub id: String,
    /// Names columns, ids and key ids, never a value.
    pub reason: String,
}

/// What was found in, and done to, one table. Counts are values, of which a row
/// can have two.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RekeyReport {
    /// The database table.
    pub table: &'static str,
    /// Values of the new form under the current key.
    pub current: u64,
    /// Values under another key, in either form, and those that do not open.
    pub other: u64,
    /// Values of the 1.8 form under the current key.
    pub legacy: u64,
    /// Values rewritten, or that a dry run would rewrite.
    pub rewritten: u64,
    /// Rows that changed after they were read, every time, and were left as they
    /// are. Their values are in no other count.
    pub overtaken: u64,
    /// The rows that were not done, or only in part.
    pub failures: Vec<RekeyFailure>,
    /// Values of the 1.8 form that [`AtRestFormat::EnvelopeOnly`] refuses. Their
    /// rows are among the failures.
    pub refused_legacy: u64,
    /// The table is counted, and never rewritten.
    pub expires: bool,
}

/// The tables with encrypted values, each once.
#[must_use]
pub fn rekey_tables() -> Vec<&'static str> {
    let mut tables: Vec<&'static str> = Vec::new();
    for field in Field::ALL {
        if !tables.contains(&field.table()) {
            tables.push(field.table());
        }
    }
    tables
}

/// Reads, and rewrites, the encrypted values of the database.
pub struct SurrealRekey<C: Connection> {
    db: DbHandle<C>,
    keys: RekeyKeys,
}

/// Where a batch comes from.
enum Source {
    /// The rows of the table behind this id.
    From(Bound<RecordIdKey>),
    /// These rows, as far as they still are there.
    These(Vec<RecordId>),
}

/// What became of the changes of one row.
enum Written {
    Yes,
    /// The row changed since it was read.
    Overtaken,
    /// The database does not accept the row.
    Refused(String),
}

/// Why the update of one row failed.
enum UpdateError {
    /// The statement ran, and this is its answer.
    Statement(surrealdb::Error),
    /// There was no answer.
    Request(surrealdb::Error),
}

impl fmt::Display for UpdateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Statement(e) | Self::Request(e) => e.fmt(f),
        }
    }
}

/// Why the database refused a row, without the engine's own text: that quotes
/// the value it refused.
fn refusal(error: &surrealdb::Error) -> String {
    let message = error.message();
    let rest = match message.strip_prefix("Couldn't coerce value for field `") {
        Some(rest) => Some(rest),
        // `Found <value> for field …`: the value can contain the same words, so
        // the last ones are the engine's.
        None if message.starts_with("Found ") => {
            message.rsplit_once(" for field `").map(|(_, rest)| rest)
        }
        None => None,
    };
    let field = rest
        .and_then(|rest| rest.split_once('`'))
        .map(|(field, _)| field);
    let named = field.filter(|field| {
        field.len() <= 64
            && field
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.*[]".contains(&b))
    });
    match named {
        Some(field) => format!("the database refused the update because of the field {field}"),
        None => format!(
            "the database refused the update ({} error)",
            error.kind_str()
        ),
    }
}

/// A value that is not opened.
struct Unopened {
    reason: String,
    refused_legacy: bool,
}

impl From<String> for Unopened {
    fn from(reason: String) -> Self {
        Self {
            reason,
            refused_legacy: false,
        }
    }
}

/// A value to write over the one that was read.
struct Change {
    column: &'static str,
    read: Value,
    assignments: Vec<(&'static str, Value)>,
}

impl<C: Connection> SurrealRekey<C> {
    /// `keys` as the server builds them.
    pub fn new(db: impl Into<DbHandle<C>>, keys: RekeyKeys) -> Self {
        Self {
            db: db.into(),
            keys,
        }
    }

    /// Go through `table`, one of [`rekey_tables`].
    ///
    /// # Errors
    ///
    /// The database cannot be read or reached. What was written before stays, and
    /// is valid. A row that the database refuses is a failure in the report.
    pub async fn table(&self, table: &'static str, mode: RekeyMode) -> AxiamResult<RekeyReport> {
        let fields: Vec<(Field, Entry)> = Field::ALL
            .iter()
            .filter(|field| field.table() == table)
            .map(|field| (*field, entry(*field)))
            .collect();
        let mut report = RekeyReport {
            table,
            expires: fields.iter().any(|(_, entry)| entry.expires),
            ..Default::default()
        };
        if report.expires && mode != RekeyMode::Status {
            return Ok(report);
        }

        let batch = match table == Field::ExportBlob.table() {
            true => EXPORT_BATCH,
            false => BATCH,
        };
        let mut organizations = HashMap::new();
        let mut skipped = Vec::new();
        let mut after = Bound::Unbounded;
        loop {
            let rows = self
                .batch(table, &fields, Source::From(after), batch)
                .await?;
            let last = rows.last().map(|(id, _)| id.key.clone());
            let full = rows.len() == batch;
            skipped.extend(
                self.rows(&fields, rows, mode, &mut organizations, &mut report)
                    .await?,
            );
            match last {
                Some(key) if full => after = Bound::Excluded(key),
                _ => break,
            }
        }
        for _ in 1..PASSES {
            let again = std::mem::take(&mut skipped);
            for ids in again.chunks(batch) {
                let rows = self
                    .batch(table, &fields, Source::These(ids.to_vec()), batch)
                    .await?;
                skipped.extend(
                    self.rows(&fields, rows, mode, &mut organizations, &mut report)
                        .await?,
                );
            }
        }
        report.overtaken = skipped.len() as u64;
        Ok(report)
    }

    /// Up to `limit` rows that hold a value, in the order of their ids.
    async fn batch(
        &self,
        table: &'static str,
        fields: &[(Field, Entry)],
        source: Source,
        limit: usize,
    ) -> Result<Vec<(RecordId, Object)>, DbError> {
        let mut projection = vec!["id"];
        let mut present = Vec::new();
        for (_, entry) in fields {
            projection.extend(entry.bindings);
            for column in entry.columns {
                projection.push(column.main());
                projection.extend(column.nonce());
                present.push(format!("{} != NONE", column.main()));
            }
        }
        projection.sort_unstable();
        projection.dedup();
        let query = format!(
            "SELECT {} FROM $source WHERE {} LIMIT {limit}",
            projection.join(", "),
            present.join(" OR ")
        );
        let source = match source {
            Source::From(start) => {
                let end = Bound::Unbounded;
                let range = RecordIdKey::Range(Box::new(RecordIdKeyRange { start, end }));
                Value::RecordId(RecordId::new(table, range))
            }
            Source::These(ids) => Value::Array(
                ids.into_iter()
                    .map(Value::RecordId)
                    .collect::<Vec<_>>()
                    .into(),
            ),
        };
        let rows: Vec<Object> = self
            .db
            .current()
            .query(query)
            .bind(("source", source))
            .await?
            .check()?
            .take(0)?;
        rows.into_iter()
            .map(|row| match row.get("id") {
                Some(Value::RecordId(id)) => Ok((id.clone(), row)),
                _ => Err(DbError::Migration(format!("a {table} row without an id"))),
            })
            .collect()
    }

    /// Go through `rows`. Gives those that changed meanwhile, which are not in
    /// `report`.
    async fn rows(
        &self,
        fields: &[(Field, Entry)],
        rows: Vec<(RecordId, Object)>,
        mode: RekeyMode,
        organizations: &mut HashMap<String, Option<Uuid>>,
        report: &mut RekeyReport,
    ) -> Result<Vec<RecordId>, DbError> {
        let mut overtaken = Vec::new();
        for (id, row) in rows {
            let organization = if report.table == Field::SamlIdpPrivateKey.table() {
                self.organization(&row, organizations).await?
            } else {
                None
            };
            if !self
                .row(fields, &id, &row, organization, mode, report)
                .await?
            {
                overtaken.push(id);
            }
        }
        Ok(overtaken)
    }

    /// The organization of the row's tenant, if there still is one.
    async fn organization(
        &self,
        row: &Object,
        known: &mut HashMap<String, Option<Uuid>>,
    ) -> Result<Option<Uuid>, DbError> {
        let Some(tenant) = text(row, "tenant_id") else {
            return Ok(None);
        };
        if let Some(organization) = known.get(tenant) {
            return Ok(*organization);
        }
        let organization: Option<String> = self
            .db
            .current()
            .query("SELECT VALUE organization_id FROM type::record('tenant', $tenant)")
            .bind(("tenant", tenant.to_owned()))
            .await?
            .check()?
            .take(0)?;
        let organization = organization.and_then(|id| Uuid::parse_str(&id).ok());
        known.insert(tenant.to_owned(), organization);
        Ok(organization)
    }

    /// `false` when the row changed since it was read. It is not in `report` then.
    async fn row(
        &self,
        fields: &[(Field, Entry)],
        id: &RecordId,
        row: &Object,
        organization: Option<Uuid>,
        mode: RekeyMode,
        report: &mut RekeyReport,
    ) -> Result<bool, DbError> {
        let record = match &id.key {
            RecordIdKey::String(key) => key.clone(),
            key => format!("{key:?}"),
        };
        let mut states = Vec::new();
        let mut changes = Vec::new();
        let mut reasons = Vec::new();
        let mut refused_legacy = 0;
        for (field, entry) in fields {
            for column in entry.columns {
                match self.value(*field, entry, *column, row, &record, organization, mode) {
                    Ok(None) => {}
                    Ok(Some((state, change))) => {
                        states.push(state);
                        changes.extend(change);
                    }
                    Err(unopened) => {
                        states.push(StoredState::Unreadable);
                        refused_legacy += u64::from(unopened.refused_legacy);
                        reasons.push(format!("{}: {}", column.main(), unopened.reason));
                    }
                }
            }
        }

        // Also beside a value that does not open: that one may be lost, and the
        // others must not be lost with it when the old key goes.
        let dry_run = matches!(mode, RekeyMode::Rewrite { dry_run: true, .. });
        let written = match changes.is_empty() || dry_run {
            true => Written::Yes,
            false => self.replace(id, &changes).await?,
        };
        match written {
            Written::Yes => report.rewritten += changes.len() as u64,
            Written::Overtaken => return Ok(false),
            Written::Refused(reason) => reasons.push(reason),
        }
        for state in states {
            *match state {
                StoredState::CurrentKey => &mut report.current,
                StoredState::Legacy => &mut report.legacy,
                StoredState::OtherKey | StoredState::Unreadable => &mut report.other,
            } += 1;
        }
        report.refused_legacy += refused_legacy;
        if !reasons.is_empty() {
            report.failures.push(RekeyFailure {
                id: record,
                reason: reasons.join("; "),
            });
        }
        Ok(true)
    }

    /// The state of one value, which was opened to tell, and what to write over
    /// it. `None` when the row has no such value.
    #[allow(clippy::too_many_arguments)] // one caller, one row
    fn value(
        &self,
        field: Field,
        entry: &Entry,
        column: Column,
        row: &Object,
        record: &str,
        organization: Option<Uuid>,
        mode: RekeyMode,
    ) -> Result<Option<(StoredState, Option<Change>)>, Unopened> {
        let Some(stored) = column.stored(row)? else {
            return Ok(None);
        };
        let (ring, name) = self.keys.of(entry.purpose);
        let ring = ring.ok_or_else(|| format!("{name} is not configured"))?;
        let at = locate(field, row, record, organization)?;
        // Counting reads both forms, whatever the servers accept.
        let ring = ring.with_format(match mode {
            RekeyMode::Rewrite {
                to: AtRestFormat::EnvelopeOnly,
                ..
            } => AtRestFormat::EnvelopeOnly,
            _ => AtRestFormat::Envelope,
        });
        let plaintext = ring.open(&at, stored).map_err(|e| Unopened {
            reason: e.to_string(),
            refused_legacy: matches!(e, AtRestError::LegacyRefused { .. }),
        })?;

        let legacy = ring.with_format(AtRestFormat::Compat18);
        let state = match ring.state(stored) {
            // The old form does not name its key: only the current one is `legacy`.
            StoredState::Legacy if !legacy.is_current(stored) => StoredState::OtherKey,
            state => state,
        };
        let target = match mode {
            RekeyMode::Rewrite {
                to: AtRestFormat::Compat18,
                ..
            } => legacy,
            RekeyMode::Rewrite { .. } => ring,
            RekeyMode::Status => return Ok(Some((state, None))),
        };
        if target.is_current(stored) {
            return Ok(Some((state, None)));
        }
        let assignments = column
            .seal(&target, &at, &plaintext)
            .map_err(|e| e.to_string())?;
        let read = row.get(column.main()).cloned().unwrap_or_default();
        let change = Change {
            column: column.main(),
            read,
            assignments,
        };
        Ok(Some((state, Some(change))))
    }

    /// Write all `changes` of a row, unless one of the values is no longer the
    /// one that was read. A ciphertext has a random nonce, so an equal one is
    /// the same one.
    async fn replace(&self, id: &RecordId, changes: &[Change]) -> Result<Written, DbError> {
        let mut set = Vec::new();
        let mut guard = Vec::new();
        let mut binds = Vec::new();
        for (index, change) in changes.iter().enumerate() {
            guard.push(format!("{} = $read{index}", change.column));
            binds.push((format!("read{index}"), change.read.clone()));
            for (column, value) in &change.assignments {
                set.push(format!("{column} = $new_{column}"));
                binds.push((format!("new_{column}"), value.clone()));
            }
        }
        let query = format!(
            "UPDATE $row SET {} WHERE {} RETURN VALUE true",
            set.join(", "),
            guard.join(" AND ")
        );
        let written = retry_on_write_conflict(|| async {
            let db = self.db.current();
            let mut query = db.query(query.as_str()).bind(("row", id.clone()));
            for (name, value) in &binds {
                query = query.bind((name.clone(), value.clone()));
            }
            let answer = query.await.map_err(UpdateError::Request)?;
            let written = answer.check().and_then(|mut rows| rows.take(0));
            let written: Vec<bool> = written.map_err(UpdateError::Statement)?;
            Ok(!written.is_empty())
        })
        .await;
        match written {
            Ok(true) => Ok(Written::Yes),
            Ok(false) => Ok(Written::Overtaken),
            // Somebody keeps writing this row: theirs stands.
            Err(e) if is_write_conflict(&e.to_string()) => Ok(Written::Overtaken),
            Err(UpdateError::Request(e)) => Err(DbManager::classify_query_error(e)),
            Err(UpdateError::Statement(e)) if e.is_connection() => Err(e.into()),
            Err(UpdateError::Statement(e)) => {
                let reason = refusal(&e);
                match DbManager::classify_query_error(e) {
                    signed_out @ DbError::Unhealthy(_) => Err(signed_out),
                    _ => Ok(Written::Refused(reason)),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use surrealdb::Surreal;
    use surrealdb::engine::local::Mem;

    /// Every column whose name says that it holds something sealed has an entry,
    /// and every entry names columns that exist.
    #[tokio::test]
    async fn the_schema_and_the_entries_name_the_same_columns() {
        let db = Surreal::new::<Mem>(()).await.unwrap();
        db.use_ns("test").use_db("test").await.unwrap();
        crate::run_migrations(&db).await.unwrap();

        let mut listed = Vec::new();
        for field in Field::ALL {
            let entry = entry(*field);
            for column in entry.columns {
                listed.push((field.table().to_owned(), column.main().to_owned()));
                if let Some(nonce) = column.nonce() {
                    listed.push((field.table().to_owned(), nonce.to_owned()));
                }
            }
            for binding in entry.bindings {
                let fields = columns(&db, field.table()).await;
                assert!(
                    fields.contains(&(*binding).to_owned()),
                    "{field:?}: {binding}"
                );
            }
        }
        listed.sort();

        let info: Option<Object> = db.query("INFO FOR DB").await.unwrap().take(0).unwrap();
        let Some(Value::Object(tables)) = info.unwrap().get("tables").cloned() else {
            panic!("INFO FOR DB lists the tables");
        };
        // Named by their own words, not by a suffix.
        let named = [
            ("user", "mfa_secret"),
            ("user", "mfa_pending_secret"),
            ("webauthn_credential", "passkey_json"),
            ("webhook", "secret"),
            ("webhook", "previous_secret"),
        ];
        let mut found = Vec::new();
        for table in tables.keys() {
            for column in columns(&db, table).await {
                let sealed = column.ends_with("_ciphertext")
                    || column.ends_with("_nonce") && column != "dpop_require_nonce"
                    || column.starts_with("sealed_")
                    || column.starts_with("encrypted_")
                    || named.contains(&(table.as_str(), column.as_str()));
                if sealed {
                    found.push((table.clone(), column));
                }
            }
        }
        found.sort();
        assert_eq!(found, listed);
    }

    async fn columns(db: &Surreal<surrealdb::engine::local::Db>, table: &str) -> Vec<String> {
        let info: Option<Object> = db
            .query(format!("INFO FOR TABLE {table}"))
            .await
            .unwrap()
            .take(0)
            .unwrap();
        match info.unwrap().get("fields") {
            Some(Value::Object(fields)) => fields.keys().cloned().collect(),
            _ => panic!("INFO FOR TABLE lists the fields"),
        }
    }
}
