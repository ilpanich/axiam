//! Signing the audit log in batches, and verifying it (TA-25, #1142). What is
//! signed and what that proves: [`axiam_core::audit_evidence`].
//!
//! # How a pass finds its rows
//!
//! Not by `timestamp`: a statement gets its time when it runs and becomes
//! visible when it commits, so a row can appear behind one that is signed
//! already. A pass walks the primary key instead (UUIDv7, in the order of the
//! server's clock) up to [`SETTLE`] before now, and starts [`LOOKBACK`] before the
//! time the last pass reached, leaving out the ids that a batch holds already. That
//! time is part of the signed batches and written with them in one statement, so a pass
//! that was cut off is continued and no row is signed twice.
//!
//! The pass only reads `audit_log`, in pages of [`PAGE_ROWS`], so writing an
//! audit row costs what it did.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use axiam_auth::audit_keys::{AuditKeys, BatchSignature};
use axiam_core::audit_evidence::{
    AuditBatch, AuditBatchEntry, AuditChain, LOOKBACK, MAX_BATCH_ROWS, MAX_BATCH_SPAN, SETTLE,
    StoredAuditBatch, hex, id_time, row_digest, times_agree,
};
use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::models::audit::{
    AuditChainHead, AuditFinding, AuditFindingKind, AuditLogEntry, AuditVerification,
    AuditVerificationQuery,
};
use chrono::{DateTime, Duration, Utc};
use surrealdb::Connection;
use surrealdb::method::Query;
use surrealdb_types::{RecordId, SurrealValue};
use uuid::Uuid;

use super::audit::AuditLogRowWithId;
use super::{LeaseClaim, SurrealMinimalProfileLeaseRepository};
use crate::error::DbError;
use crate::handle::DbHandle;

/// Rows read at a time, and rows one verification call looks at.
const PAGE_ROWS: usize = 2000;
/// Batches one verification call looks at.
const PAGE_BATCHES: usize = 200;
/// Pages of one pass. A backlog takes several.
const PASS_PAGES: usize = 50;
/// How long the lease outlives its last renewal, which comes with every page.
const LEASE_TTL: Duration = Duration::minutes(2);
/// How far the clocks of two replicas may differ where retention is judged.
const CLOCK_SLACK: Duration = Duration::minutes(5);

/// What a pass did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignOutcome {
    /// Another replica is at it.
    Held,
    /// It signed what there was.
    Done {
        /// Rows signed.
        rows: usize,
        /// Whether rows are left for the next pass at once.
        more: bool,
    },
}

/// `audit_signature`: signs and verifies.
pub struct SurrealAuditEvidenceRepository<C: Connection> {
    db: DbHandle<C>,
    keys: Arc<AuditKeys>,
    /// How long audit rows are kept; `None` for ever.
    retention: Option<Duration>,
}

impl<C: Connection> Clone for SurrealAuditEvidenceRepository<C> {
    fn clone(&self) -> Self {
        Self {
            db: self.db.clone(),
            keys: Arc::clone(&self.keys),
            retention: self.retention,
        }
    }
}

#[derive(Debug, SurrealValue)]
struct BatchRow {
    tenant_id: String,
    organization_id: Option<String>,
    sequence: i64,
    previous: Option<String>,
    previous_signed_at: Option<DateTime<Utc>>,
    signed_at: DateTime<Utc>,
    scanned_through: DateTime<Utc>,
    retained_from: Option<DateTime<Utc>>,
    signing_key_id: String,
    entry_ids: Vec<String>,
    entry_times: Vec<DateTime<Utc>>,
    entry_digests: Vec<String>,
    signature_armored: String,
}

#[derive(Debug, SurrealValue)]
struct NewBatchRow {
    id: RecordId,
    chain: String,
    tenant_id: String,
    organization_id: Option<String>,
    sequence: i64,
    previous: Option<String>,
    previous_signed_at: Option<DateTime<Utc>>,
    signed_at: DateTime<Utc>,
    scanned_through: DateTime<Utc>,
    retained_from: Option<DateTime<Utc>>,
    first_at: DateTime<Utc>,
    last_at: DateTime<Utc>,
    signing_key_id: String,
    entry_ids: Vec<String>,
    entry_times: Vec<DateTime<Utc>>,
    entry_digests: Vec<String>,
    signature_armored: String,
}

const BATCH_COLUMNS: &str = "tenant_id, organization_id, sequence, previous, previous_signed_at, \
    signed_at, scanned_through, retained_from, signing_key_id, entry_ids, entry_times, \
    entry_digests, signature_armored";

/// The retention prune builds the same id to look for a successor.
fn batch_id(chain: AuditChain, sequence: u64) -> RecordId {
    RecordId::new("audit_signature", format!("{chain}/{sequence}"))
}

fn digest_from_hex(text: &str) -> Option<[u8; 32]> {
    hex::decode(text).ok()?.try_into().ok()
}

impl BatchRow {
    /// A value that does not parse was not written by [`NewBatchRow`]: the row
    /// reads as a batch whose signature cannot fit, so it is reported like any
    /// other change.
    fn into_signed(self) -> StoredAuditBatch {
        let lengths_agree = self.entry_ids.len() == self.entry_times.len()
            && self.entry_ids.len() == self.entry_digests.len();
        let mut readable = lengths_agree;
        let mut take = |ok: bool| readable &= ok;
        let uuid = |text: &str| Uuid::parse_str(text).ok();
        let tenant_id = uuid(&self.tenant_id);
        let organization_id = self.organization_id.as_deref().map(uuid);
        let previous = self.previous.as_deref().map(digest_from_hex);
        let sequence = u64::try_from(self.sequence).ok();
        take(tenant_id.is_some() && sequence.is_some());
        take(organization_id != Some(None) && previous != Some(None));
        let entries: Vec<_> = self
            .entry_ids
            .iter()
            .zip(&self.entry_times)
            .zip(&self.entry_digests)
            .filter_map(|((id, timestamp), digest)| {
                Some(AuditBatchEntry {
                    id: uuid(id)?,
                    timestamp: *timestamp,
                    digest: digest_from_hex(digest)?,
                })
            })
            .collect();
        take(entries.len() == self.entry_ids.len());
        StoredAuditBatch {
            batch: AuditBatch {
                chain: AuditChain {
                    tenant_id: tenant_id.unwrap_or_default(),
                    organization_id: organization_id.flatten(),
                },
                sequence: sequence.unwrap_or_default(),
                previous: previous.flatten(),
                previous_signed_at: self.previous_signed_at,
                signed_at: self.signed_at,
                scanned_through: self.scanned_through,
                retained_from: self.retained_from,
                key_id: self.signing_key_id,
                entries,
            },
            signature: if readable {
                self.signature_armored
            } else {
                String::new()
            },
        }
    }
}

impl NewBatchRow {
    fn new(signed: StoredAuditBatch) -> Self {
        let StoredAuditBatch { batch, signature } = signed;
        // Entries are sorted by time and never empty.
        let times: Vec<_> = batch.entries.iter().map(|e| e.timestamp).collect();
        Self {
            id: batch_id(batch.chain, batch.sequence),
            chain: batch.chain.to_string(),
            tenant_id: batch.chain.tenant_id.to_string(),
            organization_id: batch.chain.organization_id.map(|id| id.to_string()),
            sequence: batch.sequence as i64,
            previous: batch.previous.as_ref().map(hex),
            previous_signed_at: batch.previous_signed_at,
            signed_at: batch.signed_at,
            scanned_through: batch.scanned_through,
            retained_from: batch.retained_from,
            first_at: times.first().copied().unwrap_or(batch.signed_at),
            last_at: times.last().copied().unwrap_or(batch.signed_at),
            signing_key_id: batch.key_id,
            entry_ids: batch.entries.iter().map(|e| e.id.to_string()).collect(),
            entry_times: times,
            entry_digests: batch.entries.iter().map(|e| hex(&e.digest)).collect(),
            signature_armored: signature,
        }
    }
}

/// A place in the order verification walks: time, then id.
type Position = (DateTime<Utc>, Uuid);

/// The cursor is not signed: it only says where to look.
fn cursor_text((at, id): Position) -> String {
    format!("{}_{id}", at.format("%Y-%m-%dT%H:%M:%S%.9fZ"))
}

fn parse_cursor(text: &str) -> AxiamResult<Position> {
    text.split_once('_')
        .and_then(|(at, id)| Some((at.parse().ok()?, Uuid::parse_str(id).ok()?)))
        .ok_or_else(|| AxiamError::Validation {
            message: "cursor: expected the `next_cursor` of an earlier answer".into(),
        })
}

impl<C: Connection> SurrealAuditEvidenceRepository<C> {
    /// Bind to a datastore handle. `retention` is how long audit rows are kept,
    /// `None` for ever.
    pub fn new(
        db: impl Into<DbHandle<C>>,
        keys: Arc<AuditKeys>,
        retention: Option<Duration>,
    ) -> Self {
        Self {
            db: db.into(),
            keys,
            retention,
        }
    }

    /// Whether a key to sign with is configured.
    #[must_use]
    pub fn signs(&self) -> bool {
        self.keys.signing_key_id().is_some()
    }

    async fn rows<T: SurrealValue>(
        &self,
        sql: &str,
        bind: impl for<'q> FnOnce(Query<'q, C>) -> Query<'q, C>,
    ) -> AxiamResult<Vec<T>> {
        let db = self.db.current();
        let mut result = bind(db.query(sql))
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;
        Ok(result.take(0).map_err(DbError::from)?)
    }

    async fn batches_where(
        &self,
        clause: &str,
        bind: impl for<'q> FnOnce(Query<'q, C>) -> Query<'q, C>,
    ) -> AxiamResult<Vec<StoredAuditBatch>> {
        let rows: Vec<BatchRow> = self
            .rows(
                &format!("SELECT {BATCH_COLUMNS} FROM audit_signature WHERE {clause}"),
                bind,
            )
            .await?;
        Ok(rows.into_iter().map(BatchRow::into_signed).collect())
    }

    /// The batch whose pass reached furthest, of any chain.
    pub async fn newest(&self) -> AxiamResult<Option<StoredAuditBatch>> {
        let found = self
            .batches_where(
                "scanned_through > d'1970-01-01T00:00:00Z' ORDER BY scanned_through DESC LIMIT 1",
                |q| q,
            )
            .await?;
        Ok(found.into_iter().next())
    }

    /// Every chain that can be verified: the tenants', the organizations' system
    /// rows, an organization's that is gone but signed, and the system rows that
    /// name none. Not a purged tenant's: the purge took rows out of it.
    pub async fn chains(&self) -> AxiamResult<Vec<AuditChain>> {
        let ids = |rows: Vec<String>| -> AxiamResult<Vec<Uuid>> {
            rows.iter()
                .map(|id| Ok(crate::helpers::parse_uuid(id, "id")?))
                .collect()
        };
        let tenants = self
            .rows("SELECT VALUE meta::id(id) FROM tenant", |q| q)
            .await?;
        let organizations = self
            .rows(
                "RETURN array::union((SELECT VALUE meta::id(id) FROM organization), \
                 (SELECT VALUE organization_id FROM audit_signature \
                  WHERE tenant_id = $nil AND organization_id != NONE))",
                |q| q.bind(("nil", Uuid::nil().to_string())),
            )
            .await?;
        Ok(ids(tenants)?
            .into_iter()
            .map(AuditChain::tenant)
            .chain(ids(organizations)?.into_iter().map(AuditChain::system))
            .chain([AuditChain {
                tenant_id: Uuid::nil(),
                organization_id: None,
            }])
            .collect())
    }

    async fn head(&self, chain: AuditChain) -> AxiamResult<Option<StoredAuditBatch>> {
        let found = self
            .batches_where(
                "chain = $chain AND sequence >= 0 ORDER BY sequence DESC LIMIT 1",
                |q| q.bind(("chain", chain.to_string())),
            )
            .await?;
        Ok(found.into_iter().next())
    }

    /// The audit rows with these ids, in no order.
    async fn rows_by_id(&self, ids: &[Uuid]) -> AxiamResult<Vec<AuditLogEntry>> {
        let records: Vec<RecordId> = ids
            .iter()
            .map(|id| RecordId::new("audit_log", id.to_string()))
            .collect();
        let rows: Vec<AuditLogRowWithId> = self
            .rows(
                "SELECT meta::id(id) AS record_id, * FROM $records WHERE tenant_id != NONE",
                |q| q.bind(("records", records)),
            )
            .await?;
        Ok(rows
            .into_iter()
            .map(AuditLogRowWithId::try_into_entry)
            .collect::<Result<_, _>>()?)
    }

    /// Sign what is not signed yet, if no other replica is at it: one pass.
    ///
    /// # Errors
    ///
    /// The datastore fails; or a batch to continue from does not verify with
    /// `keys`. The newest says how far signing came, so an untrue one could keep
    /// rows from ever being signed: nothing is signed until it is looked into.
    pub async fn sign_pending(&self, holder: &str, now: DateTime<Utc>) -> AxiamResult<SignOutcome> {
        let lease = SurrealMinimalProfileLeaseRepository::for_audit_signing(self.db.clone());
        if let LeaseClaim::Held { .. } = lease.claim(holder, Utc::now(), LEASE_TTL).await? {
            return Ok(SignOutcome::Held);
        }
        let outcome = self.sign_held(holder, now, &lease).await;
        // Not released after an error of the datastore itself; it runs out.
        let _ = lease.release(holder).await;
        outcome
    }

    async fn sign_held(
        &self,
        holder: &str,
        now: DateTime<Utc>,
        lease: &SurrealMinimalProfileLeaseRepository<C>,
    ) -> AxiamResult<SignOutcome> {
        let newest = self.newest().await?;
        if let Some(newest) = &newest {
            require_valid(&self.keys, newest)?;
        }
        let until = now - SETTLE;
        let retained_from = [
            self.retention.map(|keep| now - keep),
            newest.as_ref().and_then(|n| n.batch.retained_from),
        ]
        .into_iter()
        .flatten()
        .max();

        let from = newest.as_ref().map(|n| n.batch.scanned_through - LOOKBACK);
        let signed: HashSet<Uuid> = match from {
            None => HashSet::new(),
            Some(from) => {
                let ids: Vec<Vec<String>> = self
                    .rows(
                        "SELECT VALUE entry_ids FROM audit_signature WHERE scanned_through >= $from",
                        |q| q.bind(("from", from)),
                    )
                    .await?;
                ids.iter()
                    .flatten()
                    .filter_map(|id| Uuid::parse_str(id).ok())
                    .collect()
            }
        };

        let end = id_bound(until);
        let mut start = format!("⟨{}⟩", from.map_or_else(|| "0".to_owned(), id_bound));
        let mut reached = from;
        let mut rows_signed = 0;
        for _ in 0..PASS_PAGES {
            // Both ends are made of hexadecimal digits here, or are an id this
            // table returned and that parses; a range takes no parameter.
            let ids: Vec<String> = self
                .rows(
                    &format!(
                        "SELECT VALUE meta::id(id) FROM audit_log:{start}..⟨{end}⟩ LIMIT {PAGE_ROWS}"
                    ),
                    |q| q,
                )
                .await?;
            let full = ids.len() == PAGE_ROWS;
            let parsed: Vec<Uuid> = ids
                .iter()
                .filter_map(|id| Uuid::parse_str(id).ok())
                .collect();
            if parsed.len() < ids.len() {
                tracing::error!("audit rows with an id that is no UUID exist and are not signed");
            }
            reached = if full {
                parsed
                    .iter()
                    .copied()
                    .filter_map(id_time)
                    .max()
                    .max(reached)
            } else {
                Some(until)
            };
            let Some(scanned_through) = reached else {
                return Err(AxiamError::Internal(
                    "a page of audit rows without one usable id".into(),
                ));
            };
            let unsigned: Vec<Uuid> = parsed
                .iter()
                .copied()
                .filter(|id| !signed.contains(id))
                .collect();
            if !unsigned.is_empty() {
                let (fit, refused): (Vec<_>, Vec<_>) = self
                    .rows_by_id(&unsigned)
                    .await?
                    .into_iter()
                    .partition(times_agree);
                if let Some(row) = refused.first() {
                    tracing::error!(
                        rows = refused.len(),
                        first = %row.id,
                        "audit rows whose timestamp contradicts their id are not signed; \
                         verification reports them as inserted"
                    );
                }
                rows_signed += fit.len();
                let template = (now, scanned_through, retained_from);
                let batches = self.sign_rows(fit, template).await?;
                if !lease.renew(holder, Utc::now(), LEASE_TTL).await? {
                    return Ok(SignOutcome::Held);
                }
                self.insert(batches).await?;
            }
            if !full {
                return Ok(SignOutcome::Done {
                    rows: rows_signed,
                    more: false,
                });
            }
            let Some(last) = parsed.last() else {
                return Err(AxiamError::Internal(
                    "a page of audit rows without one usable id".into(),
                ));
            };
            start = format!("⟨{last}⟩>");
        }
        Ok(SignOutcome::Done {
            rows: rows_signed,
            more: true,
        })
    }

    async fn sign_rows(
        &self,
        rows: Vec<AuditLogEntry>,
        (signed_at, scanned_through, retained_from): (
            DateTime<Utc>,
            DateTime<Utc>,
            Option<DateTime<Utc>>,
        ),
    ) -> AxiamResult<Vec<StoredAuditBatch>> {
        let mut by_chain: BTreeMap<AuditChain, Vec<AuditBatchEntry>> = BTreeMap::new();
        for row in &rows {
            by_chain
                .entry(AuditChain::of(row))
                .or_default()
                .push(AuditBatchEntry {
                    id: row.id,
                    timestamp: row.timestamp,
                    digest: row_digest(row),
                });
        }
        let mut out = Vec::new();
        for (chain, mut entries) in by_chain {
            entries.sort_by_key(|e| (e.timestamp, e.id));
            let head = self.head(chain).await?;
            if let Some(head) = &head {
                require_valid(&self.keys, head)?;
            }
            let mut previous = head.map(|signed| signed.batch);
            while !entries.is_empty() {
                let limit = entries[0].timestamp + MAX_BATCH_SPAN;
                let fits = entries.partition_point(|e| e.timestamp <= limit);
                let rest = entries.split_off(fits.min(MAX_BATCH_ROWS));
                let batch = AuditBatch {
                    chain,
                    sequence: previous.as_ref().map_or(0, |p| p.sequence + 1),
                    previous: previous.as_ref().map(AuditBatch::digest),
                    previous_signed_at: previous.as_ref().map(|p| p.signed_at),
                    signed_at,
                    scanned_through,
                    retained_from,
                    key_id: String::new(),
                    entries: std::mem::replace(&mut entries, rest),
                };
                let signed = self.keys.sign(batch).map_err(AxiamError::Internal)?;
                previous = Some(signed.batch.clone());
                out.push(signed);
            }
        }
        Ok(out)
    }

    /// One statement, so all of them or none. A number that is taken refuses
    /// it: two signers never both continue one chain.
    async fn insert(&self, batches: Vec<StoredAuditBatch>) -> AxiamResult<()> {
        if batches.is_empty() {
            return Ok(());
        }
        // The copy outside the datastore that shows a removal of the newest.
        let logged: Vec<_> = batches
            .iter()
            .map(|s| (s.batch.chain, s.batch.sequence, s.batch.digest()))
            .collect();
        let rows: Vec<NewBatchRow> = batches.into_iter().map(NewBatchRow::new).collect();
        self.db
            .current()
            .query("INSERT INTO audit_signature $rows RETURN NONE")
            .bind(("rows", rows))
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(|e| DbError::Migration(format!("storing signed audit batches: {e}")))?;
        for (chain, sequence, digest) in logged {
            tracing::info!(%chain, sequence, digest = %hex(&digest), "audit batch signed");
        }
        Ok(())
    }

    /// Compare a part of `chain` with its signatures: at most [`PAGE_ROWS`]
    /// rows and [`PAGE_BATCHES`] batches, from `query.cursor` on.
    ///
    /// A batch at the seam of two calls is
    /// looked at by both, so a finding about a batch can come twice.
    ///
    /// # Errors
    ///
    /// A malformed cursor, a datastore failure, or more batches at one instant
    /// than signing makes.
    pub async fn verify(
        &self,
        chain: AuditChain,
        query: &AuditVerificationQuery,
    ) -> AxiamResult<AuditVerification> {
        let cursor = query.cursor.as_deref().map(parse_cursor).transpose()?;
        let from = query.from.unwrap_or(DateTime::UNIX_EPOCH);
        let from = cursor.map_or(from, |(at, _)| at.max(from));
        // Within what the datastore's `datetime` takes, with room for the span.
        let last = DateTime::from_timestamp(4_102_444_800, 0).unwrap_or(DateTime::<Utc>::MAX_UTC);
        let to = query.to.unwrap_or(last).min(last);

        let mut rows = self.rows_between(chain, from, cursor, to).await?;
        let mut stop: Option<Position> = None;
        if rows.len() > PAGE_ROWS {
            rows.truncate(PAGE_ROWS);
            stop = rows.last().map(|r| (r.timestamp, r.id));
        }

        let mut batches = self
            .batches_between(chain, from, stop.map_or(to, |(at, _)| at))
            .await?;
        if batches.len() > PAGE_BATCHES {
            // A batch not read yet ends no earlier than the first one left out,
            // and spans no more than `MAX_BATCH_SPAN`.
            let left_out = batches.split_off(PAGE_BATCHES);
            let seen = left_out
                .iter()
                .filter_map(|s| s.batch.entries.last())
                .map(|e| e.timestamp)
                .min()
                .map(|at| at - MAX_BATCH_SPAN - Duration::nanoseconds(1))
                .filter(|at| *at > from)
                .ok_or_else(|| {
                    AxiamError::Internal(format!(
                        "more signed audit batches of {chain} around {from} than the server makes"
                    ))
                })?;
            stop = Some((seen, Uuid::max()));
        }

        let newest = self
            .newest()
            .await?
            .filter(|n| self.keys.verify(n) == BatchSignature::Valid);
        let mut report = Report::new(&self.keys, newest.as_ref(), self.retention);
        let checked = report.check_signatures(batches, chain);

        // Deleted rows count against the page as well.
        let in_range = |at: Position, stop: Option<Position>| {
            at.0 >= from
                && at.0 <= to
                && cursor.is_none_or(|c| at > c)
                && stop.is_none_or(|s| at <= s)
        };
        let mut expected: Vec<(Position, &AuditBatchEntry, u64)> = checked
            .iter()
            .flat_map(|b| {
                b.entries
                    .iter()
                    .map(|e| ((e.timestamp, e.id), e, b.sequence))
            })
            .filter(|(at, ..)| in_range(*at, stop))
            .collect();
        expected.sort_by_key(|(at, ..)| *at);
        if expected.len() > PAGE_ROWS {
            expected.truncate(PAGE_ROWS);
            stop = expected.last().map(|(at, ..)| *at);
        }
        rows.retain(|r| in_range((r.timestamp, r.id), stop));

        // The batch after the range, for the batches missing at its end.
        let after = match stop {
            Some(_) => None,
            None => self.batch_after(chain, to).await?,
        };
        let after = report.check_signatures(after.into_iter().collect(), chain);
        self.check_links(&mut report, chain, &checked, &after)
            .await?;

        report.present(&rows, &checked);
        let found: HashSet<Uuid> = rows.iter().map(|r| r.id).collect();
        let missing: Vec<_> = expected
            .iter()
            .filter(|(_, e, _)| !found.contains(&e.id))
            .map(|(_, e, sequence)| (**e, *sequence))
            .collect();
        let (aged, missing): (Vec<_>, Vec<_>) = missing
            .into_iter()
            .partition(|(e, _)| report.aged_out(e.timestamp));
        report.out.rows_aged_out += aged.len() as u64;
        // Still there under another time: changed, not deleted.
        let ids: Vec<Uuid> = missing.iter().map(|(e, _)| e.id).collect();
        let moved: HashSet<Uuid> = match ids.as_slice() {
            [] => HashSet::new(),
            ids => self
                .rows_by_id(ids)
                .await?
                .iter()
                .filter(|r| AuditChain::of(r) == chain)
                .map(|r| r.id)
                .collect(),
        };
        for (entry, sequence) in missing {
            let kind = if moved.contains(&entry.id) {
                AuditFindingKind::RowChanged
            } else {
                AuditFindingKind::RowDeleted
            };
            report.row(kind, entry.id, Some(sequence), entry.timestamp);
        }

        let mut out = report.out;
        out.next_cursor = stop.map(cursor_text);
        out.head = self.head(chain).await?.map(|signed| AuditChainHead {
            sequence: signed.batch.sequence,
            digest: hex(&signed.batch.digest()),
            signed_at: signed.batch.signed_at,
        });
        Ok(out)
    }

    /// The links from `checked` and `after` to the batches before them.
    async fn check_links(
        &self,
        report: &mut Report<'_>,
        chain: AuditChain,
        checked: &[AuditBatch],
        after: &[AuditBatch],
    ) -> AxiamResult<()> {
        let mut known: HashMap<u64, [u8; 32]> = checked
            .iter()
            .chain(after)
            .map(|b| (b.sequence, b.digest()))
            .collect();
        let links: Vec<&AuditBatch> = checked
            .iter()
            .chain(after)
            .filter(|b| b.sequence > 0)
            .collect();
        let wanted: Vec<RecordId> = links
            .iter()
            .map(|b| b.sequence - 1)
            .filter(|s| !known.contains_key(s) && !report.unreadable.contains(s))
            .map(|s| batch_id(chain, s))
            .collect();
        if !wanted.is_empty() {
            let rows: Vec<BatchRow> = self
                .rows(
                    &format!("SELECT {BATCH_COLUMNS} FROM $records WHERE sequence >= 0"),
                    |q| q.bind(("records", wanted)),
                )
                .await?;
            for signed in rows.into_iter().map(BatchRow::into_signed) {
                known.insert(signed.batch.sequence, signed.batch.digest());
            }
        }
        for batch in links {
            let before = batch.sequence - 1;
            let kind = match known.get(&before) {
                _ if report.unreadable.contains(&before) => continue,
                Some(digest) if Some(*digest) == batch.previous => continue,
                Some(_) => AuditFindingKind::BatchChainBroken,
                None if batch
                    .previous_signed_at
                    .is_some_and(|at| report.aged_out(at)) =>
                {
                    continue;
                }
                None => AuditFindingKind::BatchMissing,
            };
            report.batch(kind, before, batch.previous_signed_at);
        }
        Ok(())
    }

    async fn rows_between(
        &self,
        chain: AuditChain,
        from: DateTime<Utc>,
        cursor: Option<Position>,
        to: DateTime<Utc>,
    ) -> AxiamResult<Vec<AuditLogEntry>> {
        // A system row belongs to the chain of the organization it names.
        let organization = match (chain.tenant_id.is_nil(), chain.organization_id) {
            (false, _) => "",
            (true, Some(_)) => "AND organization_id = $org",
            (true, None) => "AND organization_id = NONE",
        };
        let after = match cursor {
            Some(_) => "AND (timestamp > $from OR id > $after)",
            None => "",
        };
        let sql = format!(
            "SELECT meta::id(id) AS record_id, * FROM audit_log \
             WHERE tenant_id = $tenant {organization} \
             AND timestamp >= $from AND timestamp <= $to {after} \
             ORDER BY timestamp, id LIMIT {}",
            PAGE_ROWS + 1
        );
        // `from` is the cursor's time where the cursor lies in the range; before
        // the range it excludes nothing.
        let after = cursor
            .filter(|(at, _)| *at == from)
            .map_or(Uuid::nil(), |c| c.1);
        let rows: Vec<AuditLogRowWithId> = self
            .rows(&sql, |q| {
                q.bind(("tenant", chain.tenant_id.to_string()))
                    .bind(("org", chain.organization_id.map(|id| id.to_string())))
                    .bind(("from", from))
                    .bind(("to", to))
                    .bind(("after", RecordId::new("audit_log", after.to_string())))
            })
            .await?;
        Ok(rows
            .into_iter()
            .map(AuditLogRowWithId::try_into_entry)
            .collect::<Result<_, _>>()?)
    }

    /// The batches with a row between `from` and `to`, one more than a page.
    async fn batches_between(
        &self,
        chain: AuditChain,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
    ) -> AxiamResult<Vec<StoredAuditBatch>> {
        self.batches_where(
            &format!(
                "chain = $chain AND last_at >= $from AND last_at <= $until AND first_at <= $to \
                 ORDER BY last_at, sequence LIMIT {}",
                PAGE_BATCHES + 1
            ),
            |q| {
                q.bind(("chain", chain.to_string()))
                    .bind(("from", from))
                    .bind(("until", to + MAX_BATCH_SPAN))
                    .bind(("to", to))
            },
        )
        .await
    }

    async fn batch_after(
        &self,
        chain: AuditChain,
        to: DateTime<Utc>,
    ) -> AxiamResult<Option<StoredAuditBatch>> {
        let found = self
            .batches_where(
                "chain = $chain AND last_at > $to AND first_at > $to ORDER BY last_at LIMIT 1",
                |q| q.bind(("chain", chain.to_string())).bind(("to", to)),
            )
            .await?;
        Ok(found.into_iter().next())
    }
}

fn require_valid(keys: &AuditKeys, last: &StoredAuditBatch) -> AxiamResult<()> {
    let why = match keys.verify(last) {
        BatchSignature::Valid => return Ok(()),
        BatchSignature::Invalid => "its signature does not fit it",
        BatchSignature::UnknownKey => {
            "the key that signed it is not configured; its public half belongs in \
             audit_previous_public_keys_pem"
        }
    };
    Err(AxiamError::Internal(format!(
        "signed audit batch {} of {} does not verify, and signing does not continue from it: {why}",
        last.batch.sequence, last.batch.chain
    )))
}

/// The smallest row id of the millisecond of `at`, as text.
fn id_bound(at: DateTime<Utc>) -> String {
    let millis = format!("{:012x}", at.timestamp_millis().max(0));
    format!("{}-{}", &millis[..8], &millis[8..])
}

/// A verification under way.
struct Report<'k> {
    keys: &'k AuditKeys,
    out: AuditVerification,
    /// Rows older than this may have been deleted by retention.
    horizon: Option<DateTime<Utc>>,
    /// Signing looked at every row with an id older than this.
    reached: Option<DateTime<Utc>>,
    /// The numbers and rows of batches that do not verify.
    unreadable: HashSet<u64>,
    unjudged: HashSet<Uuid>,
}

impl<'k> Report<'k> {
    fn new(
        keys: &'k AuditKeys,
        newest: Option<&StoredAuditBatch>,
        retention: Option<Duration>,
    ) -> Self {
        let configured = retention.map(|keep| Utc::now() - keep + CLOCK_SLACK);
        Self {
            keys,
            out: AuditVerification {
                signing_enabled: keys.signing_key_id().is_some(),
                rows_verified: 0,
                rows_pending: 0,
                oldest_pending_at: None,
                rows_aged_out: 0,
                batches_verified: 0,
                findings: Vec::new(),
                next_cursor: None,
                head: None,
            },
            horizon: configured.max(newest.and_then(|n| n.batch.retained_from)),
            reached: newest.map(|n| n.batch.scanned_through - LOOKBACK),
            unreadable: HashSet::new(),
            unjudged: HashSet::new(),
        }
    }

    fn aged_out(&self, at: DateTime<Utc>) -> bool {
        self.horizon.is_some_and(|horizon| at < horizon)
    }

    fn row(&mut self, kind: AuditFindingKind, id: Uuid, batch: Option<u64>, at: DateTime<Utc>) {
        self.out.findings.push(AuditFinding {
            kind,
            row_id: Some(id),
            sequence: batch,
            timestamp: Some(at),
        });
    }

    fn batch(&mut self, kind: AuditFindingKind, sequence: u64, at: Option<DateTime<Utc>>) {
        self.out.findings.push(AuditFinding {
            kind,
            row_id: None,
            sequence: Some(sequence),
            timestamp: at,
        });
    }

    /// The batches that are what was signed; the others become findings.
    fn check_signatures(
        &mut self,
        batches: Vec<StoredAuditBatch>,
        chain: AuditChain,
    ) -> Vec<AuditBatch> {
        let mut valid = Vec::new();
        for signed in batches {
            let batch = &signed.batch;
            let kind = match self.keys.verify(&signed) {
                // A batch of another chain, stored again under this one.
                BatchSignature::Valid if batch.chain != chain => AuditFindingKind::BatchInvalid,
                BatchSignature::Valid => {
                    self.out.batches_verified += 1;
                    self.horizon = self.horizon.max(batch.retained_from);
                    self.reached = self.reached.max(Some(batch.scanned_through - LOOKBACK));
                    valid.push(signed.batch);
                    continue;
                }
                BatchSignature::Invalid => AuditFindingKind::BatchInvalid,
                BatchSignature::UnknownKey => AuditFindingKind::BatchUnknownKey,
            };
            self.batch(kind, batch.sequence, Some(batch.signed_at));
            self.unreadable.insert(batch.sequence);
            self.unjudged.extend(batch.entries.iter().map(|e| e.id));
        }
        valid
    }

    /// The rows that are there, against the batches that name them.
    fn present(&mut self, rows: &[AuditLogEntry], batches: &[AuditBatch]) {
        let signed: HashMap<Uuid, ([u8; 32], u64)> = batches
            .iter()
            .flat_map(|b| b.entries.iter().map(|e| (e.id, (e.digest, b.sequence))))
            .collect();
        for row in rows {
            match signed.get(&row.id) {
                Some((digest, _)) if *digest == row_digest(row) => self.out.rows_verified += 1,
                Some((_, sequence)) => self.row(
                    AuditFindingKind::RowChanged,
                    row.id,
                    Some(*sequence),
                    row.timestamp,
                ),
                None if self.unjudged.contains(&row.id) || self.aged_out(row.timestamp) => {}
                None if times_agree(row)
                    && self.reached.is_none_or(|r| id_time(row.id) >= Some(r)) =>
                {
                    self.out.rows_pending += 1;
                    self.out.oldest_pending_at.get_or_insert(row.timestamp);
                }
                None => self.row(AuditFindingKind::RowInserted, row.id, None, row.timestamp),
            }
        }
    }
}
