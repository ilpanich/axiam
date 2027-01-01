//! SurrealDB implementation of [`DeviceGrantRepository`] (RFC 8628 / B2).
//!
//! # Why the state transitions live in the statements
//!
//! Every transition here — approve, deny, redeem — is expressed as a single
//! statement whose `WHERE` clause carries the precondition, rather than as a
//! read, a check in Rust, and a write.
//!
//! That is not stylistic. A device grant is polled in a loop by construction:
//! RFC 8628 §3.4 has the device hitting the token endpoint every few seconds
//! until something changes. So the moment a user approves, there is very
//! likely a poll already in flight, and a read-then-write redeem would let two
//! polls both observe `approved` and both mint a token set from one approval.
//! Putting the precondition in the statement is what makes a later,
//! non-concurrent poll match nothing.
//!
//! # Single-use, and what it is conditional on
//!
//! `redeem` is the single-use path, and it carries the same two layers as
//! `permission_ticket.consume` and `pushed_auth_request.consume` (X6, #302).
//! Single-use is a **guarantee, conditional on an attested persistent storage
//! engine**; a double redemption needs both layers to fail on one grant:
//!
//!   1. The guarded `UPDATE` runs inside an explicit `BEGIN`/`COMMIT`, so two
//!      concurrent polls conflict on one key and the deployed engine aborts the
//!      loser — 0 double redemptions in 5000 rounds of 8 racers on `surrealkv`
//!      and 0 in 1200 on `rocksdb` (`tools/surreal-race-probe`), with 54% of
//!      contended attempts aborted. `kv-mem` aborts at the same rate and then
//!      silently misses, 23 times in 1200.
//!   2. A per-attempt nonce is read back **after** the commit, in a query of
//!      its own, and only the caller whose nonce survived reports a redemption.
//!      That layer asks the engine for nothing, so it catches a conflict the
//!      engine missed — unless the two commits interleave around the read-back
//!      (A commits, A reads back and wins, *then* B commits and B's read-back
//!      also wins), which is why the honest claim is "a double redemption needs
//!      two independent failures" rather than "the nonce catches any conflict
//!      the engine misses" (SEC-105). It must stay outside the transaction:
//!      inside it every racer sees its own write and believes it won
//!      (`SCHEMA_V31`).
//!
//! What is at stake if both fail: one user approval minting two token sets,
//! on a flow whose normal shape is a device polling on a short interval and
//! retrying. On `kv-mem` the guarantee does not hold and is not claimed —
//! `axiam-server` attests the engine at startup so running one is a deliberate,
//! logged choice (`axiam_db::engine_attestation`).

use axiam_core::error::AxiamResult;
use axiam_core::id::new_id;
use axiam_core::models::oauth2_client::{
    CreateDeviceGrant, DeviceApproval, DeviceGrant, DeviceGrantStatus,
};
use axiam_core::models::session::Session;
use axiam_core::repository::DeviceGrantRepository;
use chrono::{DateTime, Utc};
use surrealdb::Connection;
use surrealdb_types::SurrealValue;
use uuid::Uuid;

use crate::error::DbError;
use crate::handle::DbHandle;
use crate::helpers::{is_transaction_conflict, retry_on_write_conflict};

/// Ceiling on the poll interval `slow_down` may raise a grant to.
///
/// Without a ceiling, a device stuck in a tight retry loop would be pushed to
/// an interval longer than the grant's own lifetime, turning a "slow down"
/// into a silent "never succeed". 60 s is comfortably above any sane polling
/// cadence and comfortably below the shortest sensible grant lifetime.
const MAX_INTERVAL_SECS: u64 = 60;

#[derive(Debug, SurrealValue)]
struct DeviceGrantRow {
    record_id: String,
    tenant_id: String,
    client_id: String,
    device_code_hash: String,
    user_code: String,
    scopes: Vec<String>,
    status: String,
    user_id: Option<String>,
    expires_at: DateTime<Utc>,
    interval_secs: i64,
    last_polled_at: Option<DateTime<Utc>>,
    /// T21.3 / RFC 8707 — see [`DeviceGrant::resource`]. `#[surreal(default)]`
    /// because schema v63 adds no backfill: a grant created before it named no
    /// resource, and absent is the value that says so.
    #[surreal(default)]
    resource: Option<String>,
    created_at: DateTime<Utc>,
}

impl DeviceGrantRow {
    fn try_into_grant(self) -> Result<DeviceGrant, DbError> {
        let id = Uuid::parse_str(&self.record_id)
            .map_err(|e| DbError::Migration(format!("invalid device grant UUID: {e}")))?;
        let tenant_id = Uuid::parse_str(&self.tenant_id)
            .map_err(|e| DbError::Migration(format!("invalid tenant UUID: {e}")))?;
        let user_id = match self.user_id.as_deref() {
            None | Some("") => None,
            Some(raw) => Some(
                Uuid::parse_str(raw)
                    .map_err(|e| DbError::Migration(format!("invalid user UUID: {e}")))?,
            ),
        };
        // An unrecognised status must NOT default to anything: the states
        // differ by whether they grant access, so guessing is the one
        // unacceptable answer.
        let status = DeviceGrantStatus::from_wire(&self.status).ok_or_else(|| {
            DbError::Migration(format!("unrecognised device grant status: {}", self.status))
        })?;

        Ok(DeviceGrant {
            id,
            tenant_id,
            client_id: self.client_id,
            device_code_hash: self.device_code_hash,
            user_code: self.user_code,
            scopes: self.scopes,
            status,
            user_id,
            expires_at: self.expires_at,
            interval_secs: self.interval_secs.max(1) as u64,
            last_polled_at: self.last_polled_at,
            resource: self.resource,
            created_at: self.created_at,
        })
    }
}

/// Projection shared by every read below.
const SELECT_FIELDS: &str = "meta::id(id) AS record_id, tenant_id, client_id, \
     device_code_hash, user_code, scopes, status, user_id, expires_at, \
     interval_secs, last_polled_at, resource, created_at";

/// SurrealDB implementation of the device-grant repository.
pub struct SurrealDeviceGrantRepository<C: Connection> {
    db: DbHandle<C>,
}

impl<C: Connection> Clone for SurrealDeviceGrantRepository<C> {
    fn clone(&self) -> Self {
        Self {
            db: self.db.clone(),
        }
    }
}

impl<C: Connection> SurrealDeviceGrantRepository<C> {
    pub fn new(db: impl Into<DbHandle<C>>) -> Self {
        Self { db: db.into() }
    }
}

impl<C: Connection> DeviceGrantRepository for SurrealDeviceGrantRepository<C> {
    async fn create(&self, input: CreateDeviceGrant) -> AxiamResult<DeviceGrant> {
        let id = new_id();

        let mut result = self
            .db
            .current()
            .query(format!(
                "CREATE type::record('device_grant', $id) SET \
                 tenant_id = $tenant_id, \
                 client_id = $client_id, \
                 device_code_hash = $device_code_hash, \
                 user_code = $user_code, \
                 scopes = $scopes, \
                 status = 'pending', \
                 user_id = NONE, \
                 expires_at = $expires_at, \
                 interval_secs = $interval_secs, \
                 last_polled_at = NONE, \
                 resource = $resource \
                 RETURN {SELECT_FIELDS}"
            ))
            .bind(("id", id.to_string()))
            .bind(("tenant_id", input.tenant_id.to_string()))
            .bind(("client_id", input.client_id))
            .bind(("device_code_hash", input.device_code_hash))
            .bind(("user_code", input.user_code))
            .bind(("scopes", input.scopes))
            .bind(("expires_at", input.expires_at))
            .bind(("interval_secs", input.interval_secs as i64))
            .bind(("resource", input.resource))
            .await
            .map_err(DbError::from)?;

        let rows: Vec<DeviceGrantRow> = result.take(0).map_err(DbError::from)?;
        rows.into_iter()
            .next()
            .ok_or_else(|| DbError::Migration("device grant not returned after create".into()))?
            .try_into_grant()
            .map_err(Into::into)
    }

    async fn get_by_user_code(
        &self,
        tenant_id: Uuid,
        user_code: &str,
    ) -> AxiamResult<Option<DeviceGrant>> {
        let mut result = self
            .db
            .current()
            .query(format!(
                "SELECT {SELECT_FIELDS} FROM device_grant \
                 WHERE tenant_id = $tenant_id AND user_code = $user_code"
            ))
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("user_code", user_code.to_string()))
            .await
            .map_err(DbError::from)?;

        let rows: Vec<DeviceGrantRow> = result.take(0).map_err(DbError::from)?;
        rows.into_iter()
            .next()
            .map(DeviceGrantRow::try_into_grant)
            .transpose()
            .map_err(Into::into)
    }

    async fn get_by_device_code_hash(
        &self,
        tenant_id: Uuid,
        device_code_hash: &str,
    ) -> AxiamResult<Option<DeviceGrant>> {
        let mut result = self
            .db
            .current()
            .query(format!(
                "SELECT {SELECT_FIELDS} FROM device_grant \
                 WHERE tenant_id = $tenant_id AND device_code_hash = $hash"
            ))
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("hash", device_code_hash.to_string()))
            .await
            .map_err(DbError::from)?;

        let rows: Vec<DeviceGrantRow> = result.take(0).map_err(DbError::from)?;
        rows.into_iter()
            .next()
            .map(DeviceGrantRow::try_into_grant)
            .transpose()
            .map_err(Into::into)
    }

    async fn decide(
        &self,
        tenant_id: Uuid,
        user_code: &str,
        approved: bool,
        user_id: Uuid,
    ) -> AxiamResult<bool> {
        // `status = 'pending'` in the WHERE clause is the precondition: a
        // grant that was already decided (or already redeemed) must not be
        // re-decided, and the loser of a race gets `false` rather than
        // silently overwriting the earlier decision.
        let mut result = self
            .db
            .current()
            .query(
                "UPDATE device_grant SET status = $status, user_id = $user_id \
                 WHERE tenant_id = $tenant_id AND user_code = $user_code \
                 AND status = 'pending' AND expires_at > time::now() \
                 RETURN meta::id(id) AS record_id",
            )
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("user_code", user_code.to_string()))
            .bind((
                "status",
                if approved { "approved" } else { "denied" }.to_string(),
            ))
            .bind(("user_id", user_id.to_string()))
            .await
            .map_err(DbError::from)?;

        #[derive(SurrealValue)]
        struct IdRow {
            record_id: String,
        }
        let rows: Vec<IdRow> = result.take(0).map_err(DbError::from)?;
        Ok(!rows.is_empty())
    }

    async fn approve_in_session(
        &self,
        tenant_id: Uuid,
        user_code: &str,
        session: &Session,
    ) -> AxiamResult<DeviceApproval> {
        // First write: name the user on the still undecided grant. Committed
        // before the session is read below, so a revocation that ends the
        // session after that read deletes this row (`revoke_all_for_user`).
        let claimed = retry_on_write_conflict(|| async {
            let mut result = self
                .db
                .current()
                .query(
                    "UPDATE device_grant SET user_id = $user_id \
                     WHERE tenant_id = $tenant_id AND user_code = $user_code \
                     AND status = 'pending' AND expires_at > time::now() \
                     RETURN VALUE user_code",
                )
                .bind(("tenant_id", tenant_id.to_string()))
                .bind(("user_code", user_code.to_string()))
                .bind(("user_id", session.user_id.to_string()))
                .await?
                .check()?;
            result.take::<Vec<String>>(0).map_err(DbError::from)
        })
        .await?;
        if claimed.is_empty() {
            return Ok(DeviceApproval::NotPending);
        }

        // Second write. The session is looked up by its lineage, in the two ways
        // of `SessionRepository::lineage_is_live`. A deletion of the row in
        // between, or at the same time (a write conflict, retried), leaves
        // nothing to approve; so does another user who claimed the row since.
        let (live, approved) = retry_on_write_conflict(|| async {
            let mut result = self
                .db
                .current()
                .query(
                    "BEGIN TRANSACTION; \
                     LET $live = array::len((SELECT VALUE user_id FROM session \
                             WHERE tenant_id = $session_tenant AND lineage_id = $lineage_id \
                             AND user_id = $user_id AND expires_at > time::now() LIMIT 1)) > 0 \
                         OR array::len((SELECT VALUE user_id \
                             FROM type::record('session', $lineage_id) \
                             WHERE tenant_id = $session_tenant \
                             AND user_id = $user_id AND expires_at > time::now())) > 0; \
                     UPDATE device_grant SET status = 'approved' \
                         WHERE $live AND tenant_id = $tenant_id AND user_code = $user_code \
                         AND user_id = $user_id \
                         AND status = 'pending' AND expires_at > time::now() \
                         RETURN VALUE user_code; \
                     RETURN $live; \
                     COMMIT TRANSACTION",
                )
                .bind(("session_tenant", session.tenant_id.to_string()))
                .bind(("lineage_id", session.lineage_id.to_string()))
                .bind(("user_id", session.user_id.to_string()))
                .bind(("tenant_id", tenant_id.to_string()))
                .bind(("user_code", user_code.to_string()))
                .await?
                .check()?;
            // BEGIN=0, LET=1, UPDATE=2, RETURN=3.
            let approved: Vec<String> = result.take(2)?;
            let live: Option<bool> = result.take(3)?;
            Ok::<_, DbError>((live.unwrap_or(false), !approved.is_empty()))
        })
        .await?;
        Ok(match (live, approved) {
            (_, true) => DeviceApproval::Recorded,
            (true, false) => DeviceApproval::NotPending,
            (false, false) => DeviceApproval::SessionEnded,
        })
    }

    async fn claim_replay_record(
        &self,
        tenant_id: Uuid,
        device_code_hash: &str,
    ) -> AxiamResult<bool> {
        let claimed = retry_on_write_conflict(|| async {
            let mut result = self
                .db
                .current()
                .query(
                    "UPDATE device_grant SET replay_recorded_at = time::now() \
                     WHERE tenant_id = $tenant_id AND device_code_hash = $hash \
                     AND status = 'redeemed' AND replay_recorded_at IS NONE \
                     RETURN VALUE user_code",
                )
                .bind(("tenant_id", tenant_id.to_string()))
                .bind(("hash", device_code_hash.to_string()))
                .await?
                .check()?;
            result.take::<Vec<String>>(0).map_err(DbError::from)
        })
        .await?;
        Ok(!claimed.is_empty())
    }

    async fn redeem(
        &self,
        tenant_id: Uuid,
        device_code_hash: &str,
    ) -> AxiamResult<Option<DeviceGrant>> {
        // Single-use, in two layers and two queries (X6/#302 — see the module
        // header). `RETURN BEFORE` yields the pre-transition row, and the
        // `status = 'approved'` guard is what makes a later, non-concurrent
        // poll match nothing.
        //
        // Layer 1, here: the guarded `UPDATE` inside an explicit transaction,
        // so two concurrent polls conflict on one key and the deployed engine
        // aborts the loser.
        //
        // Layer 2, in the SEPARATE query below: the per-attempt nonce read back
        // after this transaction has committed. It must not be folded into the
        // statements here — under snapshot isolation every racer would see its
        // own write and believe it won (`SCHEMA_V31`).
        //
        // A write conflict here can also mean a concurrent `record_poll` wrote
        // `last_polled_at` on this row: SurrealDB 4 aborts on that, and an
        // aborted transaction wrote nothing. Answering "already redeemed" would
        // refuse an approved grant nobody used, so the attempt is retried; the
        // status guard keeps it single-use when the other writer did redeem.
        let nonce = new_id().to_string();
        let attempt = || async {
            let mut result = self
                .db
                .current()
                .query(format!(
                    "BEGIN TRANSACTION; \
                     LET $before = (UPDATE device_grant \
                         SET status = 'redeemed', redemption_id = $nonce \
                         WHERE tenant_id = $tenant_id AND device_code_hash = $hash \
                         AND status = 'approved' AND expires_at > time::now() \
                         RETURN BEFORE); \
                     SELECT {SELECT_FIELDS} FROM $before; \
                     COMMIT TRANSACTION"
                ))
                .bind(("tenant_id", tenant_id.to_string()))
                .bind(("hash", device_code_hash.to_string()))
                .bind(("nonce", nonce.clone()))
                .await
                .map_err(DbError::from)?;
            // BEGIN=0, LET=1, SELECT=2, COMMIT=3.
            result.take::<Vec<DeviceGrantRow>>(2).map_err(DbError::from)
        };
        let rows = match retry_on_write_conflict(attempt).await {
            Ok(rows) => rows,
            // Still contended after the retries: refuse, never serve.
            Err(e) if is_transaction_conflict(&e) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        if rows.is_empty() {
            // Unknown, not approved, already redeemed, or expired. Nothing was
            // written, so nothing was burned.
            return Ok(None);
        }

        // Layer 2: outside, and after, the transaction above.
        let stored = self
            .db
            .current()
            .query(
                "SELECT VALUE redemption_id FROM device_grant \
                 WHERE tenant_id = $tenant_id AND device_code_hash = $hash LIMIT 1",
            )
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("hash", device_code_hash.to_string()))
            .await;
        let mut stored = match stored {
            Ok(r) => r,
            Err(e) if is_transaction_conflict(&e) => return Ok(None),
            Err(e) => return Err(DbError::from(e).into()),
        };
        let stored: Vec<Option<String>> = match stored.take::<Vec<Option<String>>>(0) {
            Ok(v) => v,
            Err(e) if is_transaction_conflict(&e) => return Ok(None),
            Err(e) => return Err(DbError::from(e).into()),
        };
        if stored.into_iter().flatten().next().as_deref() != Some(nonce.as_str()) {
            // Our write landed but another poll's landed after it. That poll
            // holds the redemption; this one must not also mint a token set.
            return Ok(None);
        }

        rows.into_iter()
            .next()
            .map(DeviceGrantRow::try_into_grant)
            .transpose()
            .map_err(Into::into)
    }

    async fn record_poll(
        &self,
        tenant_id: Uuid,
        device_code_hash: &str,
    ) -> AxiamResult<(u64, bool)> {
        let Some(grant) = self
            .get_by_device_code_hash(tenant_id, device_code_hash)
            .await?
        else {
            // Nothing to slow down; the caller will reject the unknown code.
            return Ok((0, false));
        };

        let now = Utc::now();
        let too_fast = grant.last_polled_at.is_some_and(|last| {
            (now - last).num_milliseconds() < (grant.interval_secs as i64) * 1000
        });

        // Capped: an uncapped `slow_down` would eventually push the interval
        // past the grant's own lifetime, turning "slow down" into "never
        // succeed" without ever saying so.
        let next_interval = if too_fast {
            (grant.interval_secs + 5).min(MAX_INTERVAL_SECS)
        } else {
            grant.interval_secs
        };

        self.db
            .current()
            .query(
                "UPDATE device_grant SET last_polled_at = $now, interval_secs = $interval \
                 WHERE tenant_id = $tenant_id AND device_code_hash = $hash",
            )
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("hash", device_code_hash.to_string()))
            .bind(("now", now))
            .bind(("interval", next_interval as i64))
            .await
            .map_err(DbError::from)?;

        Ok((next_interval, too_fast))
    }

    async fn cleanup_expired(&self, tenant_id: Uuid) -> AxiamResult<u64> {
        let mut result = self
            .db
            .current()
            .query(
                "LET $removed = (DELETE device_grant WHERE tenant_id = $tenant_id \
                     AND expires_at <= time::now() RETURN BEFORE); \
                 SELECT meta::id(id) AS record_id FROM $removed",
            )
            .bind(("tenant_id", tenant_id.to_string()))
            .await
            .map_err(DbError::from)?;

        // `RETURN BEFORE` yields the removed rows, so their count IS the
        // number deleted — no second query, and no window in which a
        // concurrent insert could inflate a follow-up `count()`.
        //
        // The before-images carry `id` as a record link rather than the
        // `record_id` string the row struct expects, so they are projected by
        // a second statement in the same query. Deserializing into the full
        // row type instead would fail on that one field and — because the
        // count is the only thing wanted here — fail *silently*, reporting
        // zero deletions for a cleanup that worked.
        #[derive(SurrealValue)]
        struct IdOnly {
            #[allow(dead_code)]
            record_id: String,
        }
        let deleted: Vec<IdOnly> = result.take(1).unwrap_or_default();
        Ok(deleted.len() as u64)
    }

    async fn delete_all_for_client(&self, tenant_id: Uuid, client_id: &str) -> AxiamResult<u64> {
        // Every status, expired or not: an approved grant is the one that
        // matters (it must not outlive its client, R101W3-01), but a
        // pending one could still be approved and a redeemed row is of no
        // further use. Tenant AND client id, as `client_id` is unique only
        // within its tenant.
        let mut result = self
            .db
            .current()
            .query(
                "SELECT count() AS c FROM (DELETE device_grant \
                 WHERE tenant_id = $tenant_id AND client_id = $client_id \
                 RETURN BEFORE) GROUP ALL",
            )
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("client_id", client_id.to_string()))
            .await
            .map_err(DbError::from)?;

        #[derive(Debug, SurrealValue)]
        struct CountRow {
            c: i64,
        }
        let rows: Vec<CountRow> = result.take(0).map_err(DbError::from)?;
        Ok(rows.first().map(|r| r.c.max(0) as u64).unwrap_or(0))
    }
}
