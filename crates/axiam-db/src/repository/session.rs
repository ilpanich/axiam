//! SurrealDB implementation of [`SessionRepository`].

use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::id::new_id;
use axiam_core::models::session::{Amr, CreateSession, Session, SessionLineage};
use axiam_core::models::ssf::SessionRevocationSink;
use axiam_core::models::user::User;
use axiam_core::repository::SessionRepository;
use axiam_core::session_end::{BackchannelLogoutSink, EndedSession, RevokedSessions, SessionEnd};
use chrono::{DateTime, Utc};
use surrealdb::Connection;
use surrealdb_types::SurrealValue;
use uuid::Uuid;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use crate::error::DbError;
use crate::handle::DbHandle;
use crate::helpers::{CountRow, retry_on_write_conflict, take_first_or_not_found, thrown};
use crate::repository::session_client::SurrealSessionClientRepository;
use crate::repository::user::{UserRow, user_by_id_sql, user_in_tenant_from_rows};
use crate::session_validation_cache::SessionValidationCache;

#[derive(Debug, SurrealValue)]
struct SessionRow {
    tenant_id: String,
    user_id: String,
    token_hash: String,
    ip_address: Option<String>,
    user_agent: Option<String>,
    expires_at: DateTime<Utc>,
    created_at: DateTime<Utc>,
    /// X7.2 — `#[surreal(default)]` for all three: a row written before schema
    /// v55 carries none of them, and v55 deliberately does not backfill. See
    /// [`decode_evidence`] for what absence means.
    #[surreal(default)]
    authenticated_at: Option<DateTime<Utc>>,
    #[surreal(default)]
    amr: Option<Vec<String>>,
    #[surreal(default)]
    browser_token_hash: Option<String>,
    /// T-254 — `#[surreal(default)]` for all three: schema v60 is additive and
    /// backfills nothing, so a row written before it carries none of them.
    /// [`decode_replay`] says what absence means.
    #[surreal(default)]
    refresh_replay_at: Option<DateTime<Utc>>,
    #[surreal(default)]
    refresh_replay_grace_accepted: Option<i64>,
    #[surreal(default)]
    refresh_replay_refused: Option<i64>,
    /// #844 — `#[surreal(default)]`: schema v115 is additive and backfills
    /// nothing. [`decode_lineage`] says what absence means.
    #[surreal(default)]
    lineage_id: Option<String>,
    /// SA-06 (N7, SR16-1) — `#[surreal(default)]`: schema v119 is additive and
    /// backfills nothing, so a row written before it carries none.
    #[surreal(default)]
    credential_version: Option<i64>,
}

#[derive(Debug, SurrealValue)]
struct SessionRowWithId {
    record_id: String,
    tenant_id: String,
    user_id: String,
    token_hash: String,
    ip_address: Option<String>,
    user_agent: Option<String>,
    expires_at: DateTime<Utc>,
    created_at: DateTime<Utc>,
    /// X7.2 — see [`SessionRow`].
    #[surreal(default)]
    authenticated_at: Option<DateTime<Utc>>,
    #[surreal(default)]
    amr: Option<Vec<String>>,
    #[surreal(default)]
    browser_token_hash: Option<String>,
    /// T-254 — see [`SessionRow`].
    #[surreal(default)]
    refresh_replay_at: Option<DateTime<Utc>>,
    #[surreal(default)]
    refresh_replay_grace_accepted: Option<i64>,
    #[surreal(default)]
    refresh_replay_refused: Option<i64>,
    /// #844 — `#[surreal(default)]`: schema v115 is additive and backfills
    /// nothing. [`decode_lineage`] says what absence means.
    #[surreal(default)]
    lineage_id: Option<String>,
    /// SA-06 (N7, SR16-1) — `#[surreal(default)]`: schema v119 is additive and
    /// backfills nothing, so a row written before it carries none.
    #[surreal(default)]
    credential_version: Option<i64>,
}

/// The pre-v55 decode path, specified once (plan §4.3).
///
/// An absent `authenticated_at` reads as the row's `created_at`: it is the
/// closest truthful answer the row contains, and it is never *later* than the
/// real authentication, so a session can only ever be judged staler than it
/// is. An absent `amr` reads as the empty list, which is evidence of nothing
/// and therefore satisfies no assurance level above the floor.
///
/// Both directions are the strict one. That is the whole point: a migration
/// that guessed generously here would silently credit every pre-existing
/// session with a freshness nobody proved.
fn decode_evidence(
    authenticated_at: Option<DateTime<Utc>>,
    amr: Option<Vec<String>>,
    created_at: DateTime<Utc>,
) -> (DateTime<Utc>, Vec<Amr>) {
    (
        authenticated_at.unwrap_or(created_at),
        amr.map(|raw| Amr::decode_list(&raw)).unwrap_or_default(),
    )
}

/// The pre-v60 decode path for the T-254 replay counters.
///
/// Absent reads as zero, which is the same statement schema v60 declined to
/// write into every existing row: a session that predates the migration saw no
/// replay anybody recorded, so it is credited with none. A stored negative — a
/// value nothing in this codebase can produce — is also read as zero rather
/// than saturating to a large `u32`, because a marker that overstates the
/// count is worse than one that says nothing.
fn decode_replay(stored: Option<i64>) -> u32 {
    u32::try_from(stored.unwrap_or(0)).unwrap_or(0)
}

/// The pre-v115 decode path for the lineage key (#844).
///
/// An absent lineage is the session's own id: a new lineage is keyed by the id
/// of the session that starts it, so this is the value the row would carry had
/// it been written after v115 — and the value every query that ends a lineage
/// matches such a row by. A stored value that does not parse is refused rather
/// than replaced: it is not something this codebase writes, and guessing would
/// put the row in a lineage nobody can end.
fn decode_lineage(stored: Option<&str>, id: Uuid) -> Result<Uuid, DbError> {
    match stored {
        None => Ok(id),
        Some(raw) => Uuid::parse_str(raw)
            .map_err(|e| DbError::Migration(format!("invalid session lineage UUID: {e}"))),
    }
}

fn row_to_session(row: SessionRow, id: Uuid) -> Result<Session, DbError> {
    let tenant_id = Uuid::parse_str(&row.tenant_id)
        .map_err(|e| DbError::Migration(format!("invalid tenant UUID: {e}")))?;
    let user_id = Uuid::parse_str(&row.user_id)
        .map_err(|e| DbError::Migration(format!("invalid user UUID: {e}")))?;
    let (authenticated_at, amr) = decode_evidence(row.authenticated_at, row.amr, row.created_at);
    Ok(Session {
        id,
        tenant_id,
        user_id,
        token_hash: row.token_hash,
        ip_address: row.ip_address,
        user_agent: row.user_agent,
        expires_at: row.expires_at,
        created_at: row.created_at,
        authenticated_at,
        amr,
        browser_token_hash: row.browser_token_hash,
        refresh_replay_at: row.refresh_replay_at,
        refresh_replay_grace_accepted: decode_replay(row.refresh_replay_grace_accepted),
        refresh_replay_refused: decode_replay(row.refresh_replay_refused),
        lineage_id: decode_lineage(row.lineage_id.as_deref(), id)?,
        credential_version: row.credential_version,
    })
}

impl SessionRowWithId {
    fn try_into_session(self) -> Result<Session, DbError> {
        let id = Uuid::parse_str(&self.record_id)
            .map_err(|e| DbError::Migration(format!("invalid UUID: {e}")))?;
        let tenant_id = Uuid::parse_str(&self.tenant_id)
            .map_err(|e| DbError::Migration(format!("invalid tenant UUID: {e}")))?;
        let user_id = Uuid::parse_str(&self.user_id)
            .map_err(|e| DbError::Migration(format!("invalid user UUID: {e}")))?;
        let (authenticated_at, amr) =
            decode_evidence(self.authenticated_at, self.amr, self.created_at);
        Ok(Session {
            id,
            tenant_id,
            user_id,
            token_hash: self.token_hash,
            ip_address: self.ip_address,
            user_agent: self.user_agent,
            expires_at: self.expires_at,
            created_at: self.created_at,
            authenticated_at,
            amr,
            browser_token_hash: self.browser_token_hash,
            refresh_replay_at: self.refresh_replay_at,
            refresh_replay_grace_accepted: decode_replay(self.refresh_replay_grace_accepted),
            refresh_replay_refused: decode_replay(self.refresh_replay_refused),
            lineage_id: decode_lineage(self.lineage_id.as_deref(), id)?,
            credential_version: self.credential_version,
        })
    }
}

/// What is reported of a session that ends.
const ENDED_FIELDS: &str = "meta::id(id) AS record_id, user_id, lineage_id";

/// A session a revocation removed, from the DELETE's own before-image: a session
/// that two revocations race for is reported by the one that removed it.
#[derive(Debug, SurrealValue)]
struct EndedRow {
    record_id: String,
    user_id: String,
    #[surreal(default)]
    lineage_id: Option<String>,
}

/// The [`EndedRow`]s of statement `index`. What does not decode is left out: the
/// session is gone all the same, and the others are still reported.
fn ended_sessions(result: &mut surrealdb::IndexedResults, index: usize) -> Vec<EndedSession> {
    let rows: Vec<EndedRow> = result.take(index).unwrap_or_else(|error| {
        tracing::error!(%error, "the sessions a revocation ended could not be read, so nobody is told");
        Vec::new()
    });
    rows.into_iter()
        .filter_map(|row| {
            let session_id = Uuid::parse_str(&row.record_id).ok()?;
            Some(EndedSession {
                session_id,
                lineage_id: decode_lineage(row.lineage_id.as_deref(), session_id).ok()?,
                user_id: Uuid::parse_str(&row.user_id).ok()?,
            })
        })
        .collect()
}

/// SurrealDB implementation of the Session repository.
pub struct SurrealSessionRepository<C: Connection> {
    db: DbHandle<C>,
    /// I6: optional short-TTL validity cache. `None` (the default) makes every
    /// method below byte-identical to the pre-I6 behaviour.
    validation_cache: Option<Arc<SessionValidationCache>>,
    /// T-39/T-143: how long a revoked session's hash is published for, or
    /// `None` — the default — for a deployment that does not run the feed.
    ///
    /// `None` means **no row is ever written**: a deployment that has not
    /// opted in pays nothing and is byte-identical to one built before the
    /// feed existed, which is the property that makes an off-by-default
    /// feature honest rather than merely unused.
    revocation_feed_ttl: Option<chrono::Duration>,
    /// G-5 (D-52): where a revocation is reported as a CAEP `session-revoked`
    /// event, or `None` — the default — for a repository nothing listens to.
    /// Called by the revocation paths, as the feed is, never by `consume*` and
    /// never by expiry, and independent of the feed's switch.
    revocation_sink: Option<Arc<dyn SessionRevocationSink>>,
    /// M-5: who tells the relying parties that joined a session of its end.
    logout_sink: Option<Arc<dyn BackchannelLogoutSink>>,
}

// Manual Clone impl (not derive): `#[derive(Clone)]` would add a `C: Clone`
// bound that generic `C: Connection` callers (e.g. REST handlers) cannot
// satisfy, silently cloning a `&Self` instead. Matches SurrealUserRepository.
impl<C: Connection> Clone for SurrealSessionRepository<C> {
    fn clone(&self) -> Self {
        Self {
            db: self.db.clone(),
            // Clones share the same cache: `axiam-server` clones this repository
            // into several services, and they must agree on what has been
            // revoked.
            validation_cache: self.validation_cache.clone(),
            revocation_feed_ttl: self.revocation_feed_ttl,
            revocation_sink: self.revocation_sink.clone(),
            logout_sink: self.logout_sink.clone(),
        }
    }
}

impl<C: Connection> SurrealSessionRepository<C> {
    pub fn new(db: impl Into<DbHandle<C>>) -> Self {
        let db = db.into();
        Self {
            db,
            validation_cache: None,
            revocation_feed_ttl: None,
            revocation_sink: None,
            logout_sink: None,
        }
    }

    /// Attach a [`SessionValidationCache`] (I6).
    ///
    /// Only [`Self::is_session_active_checked`] reads the cache; every delete path in
    /// this file writes to it. Attaching a cache therefore cannot desynchronise
    /// it from the rows this repository owns — see the invalidation contract in
    /// [`crate::session_validation_cache`].
    pub fn with_validation_cache(mut self, cache: Arc<SessionValidationCache>) -> Self {
        self.validation_cache = Some(cache);
        self
    }

    /// The attached validity cache, if any.
    pub fn validation_cache(&self) -> Option<&Arc<SessionValidationCache>> {
        self.validation_cache.as_ref()
    }

    /// Publish revoked sessions to the feed for `ttl` (T-39/T-143).
    ///
    /// `ttl` is one access-token lifetime: after that, every token naming the
    /// session has expired on its own `exp` and the entry proves nothing, so
    /// keeping it would be disclosure with no benefit.
    ///
    /// Without this the repository writes no `revoked_session` row at all.
    #[must_use]
    pub fn with_revocation_feed(mut self, ttl: chrono::Duration) -> Self {
        self.revocation_feed_ttl = Some(ttl);
        self
    }

    /// Report revoked sessions to `sink` (G-5, D-52).
    ///
    /// The sink hears of a revocation **after** it committed, never from
    /// `consume` or `consume_by_token_hash` (a redemption is not a revocation)
    /// and never from expiry. It does not depend on
    /// [`Self::with_revocation_feed`].
    #[must_use]
    pub fn with_revocation_sink(mut self, sink: Arc<dyn SessionRevocationSink>) -> Self {
        self.revocation_sink = Some(sink);
        self
    }

    /// Tell the relying parties of ended sessions through `sink` (M-5).
    #[must_use]
    pub fn with_logout_sink(mut self, sink: Arc<dyn BackchannelLogoutSink>) -> Self {
        self.logout_sink = Some(sink);
        self
    }

    fn sink_is_active(&self) -> bool {
        self.revocation_sink
            .as_ref()
            .is_some_and(|sink| sink.is_active())
    }

    /// Tell the sink these sessions of `user_id` were revoked. A no-op when no
    /// sink is attached or there is nothing to report; never fails the
    /// revocation (the sink returns nothing).
    async fn notify_sink(&self, tenant_id: Uuid, user_id: Uuid, session_ids: &[Uuid]) {
        let Some(sink) = &self.revocation_sink else {
            return;
        };
        if session_ids.is_empty() {
            return;
        }
        sink.sessions_revoked(tenant_id, user_id, session_ids).await;
    }

    /// Report sessions that are gone: to the revocation feed, to the relying
    /// parties that joined them (unless `end` is an exception of M-5) and to the
    /// SSF sink.
    async fn report_ended(&self, tenant_id: Uuid, ended: &[EndedSession], end: SessionEnd) {
        for revoked in self.publish_ended(tenant_id, ended, end).await {
            self.notify_sink(tenant_id, revoked.user_id, &revoked.session_ids)
                .await;
        }
    }

    /// [`Self::report_ended`] without the SSF sink; returns what to tell it.
    ///
    /// A-04: a console refresh gives the session row a new id, while a relying
    /// party's tokens keep the `sid` it joined under. The ids reported are
    /// therefore the ended row's and those of the lineage's participants.
    ///
    /// Participation records outlive the session row, so they are read once it
    /// is gone, and removed as they are read when the relying parties are told:
    /// a second pass, or a revocation that runs at the same time, finds none.
    /// A failure is logged; the sessions are revoked either way.
    async fn publish_ended(
        &self,
        tenant_id: Uuid,
        ended: &[EndedSession],
        end: SessionEnd,
    ) -> Vec<RevokedSessions> {
        let logout_sink = self
            .logout_sink
            .as_ref()
            .filter(|_| end.tells_relying_parties());
        let wanted =
            logout_sink.is_some() || self.revocation_feed_ttl.is_some() || self.sink_is_active();
        if ended.is_empty() || !wanted {
            return Vec::new();
        }
        let lineages: BTreeSet<Uuid> = ended.iter().map(|s| s.lineage_id).collect();
        let lineages: Vec<Uuid> = lineages.into_iter().collect();
        let clients = SurrealSessionClientRepository::new(self.db.clone());
        let read = match logout_sink {
            Some(_) => clients.take_for_lineages(tenant_id, &lineages).await,
            None => clients.list_for_lineages(tenant_id, &lineages).await,
        };
        let participants = read.unwrap_or_else(|error| {
            tracing::error!(
                %tenant_id, %error, sessions = ended.len(),
                "the relying parties of ended sessions could not be read and are not told"
            );
            Vec::new()
        });

        let mut users: BTreeMap<Uuid, Vec<Uuid>> = BTreeMap::new();
        for session in ended {
            users
                .entry(session.user_id)
                .or_default()
                .push(session.session_id);
        }
        let owners: HashMap<Uuid, Uuid> = ended.iter().map(|s| (s.lineage_id, s.user_id)).collect();
        for joined in &participants {
            if let Some(ids) = owners
                .get(&joined.lineage_id)
                .and_then(|user| users.get_mut(user))
                && !ids.contains(&joined.session_id)
            {
                ids.push(joined.session_id);
            }
        }
        for session_ids in users.values() {
            self.publish_revocations(session_ids).await;
        }
        if let Some(sink) = logout_sink
            && !participants.is_empty()
        {
            sink.sessions_ended(tenant_id, participants).await;
        }
        users
            .into_iter()
            .map(|(user_id, session_ids)| RevokedSessions {
                user_id,
                session_ids,
            })
            .collect()
    }

    /// Tell the relying parties of `lineage_id` that were not told yet: those of
    /// a session that had expired before the logout that names it.
    pub async fn tell_participants_of(&self, tenant_id: Uuid, lineage_id: Uuid) {
        let Some(sink) = &self.logout_sink else {
            return;
        };
        let clients = SurrealSessionClientRepository::new(self.db.clone());
        match clients.take_for_lineages(tenant_id, &[lineage_id]).await {
            Ok(left) if left.is_empty() => {}
            Ok(left) => sink.sessions_ended(tenant_id, left).await,
            Err(error) => tracing::error!(
                %tenant_id, %error,
                "the relying parties of a logout could not be read and are not told"
            ),
        }
    }

    /// Record that these sessions were revoked, if the feed is enabled.
    ///
    /// # Which delete paths call this, and which deliberately do not
    ///
    /// The **revocation** paths do, through [`Self::publish_ended`]. Those are
    /// the events T-39 and T-143 are about — a role removal, an account
    /// disable, a sign-out that an access token in flight does not hear about.
    ///
    /// `consume` and `consume_by_token_hash` do **not**. Those are single-use
    /// redemptions of a handoff, where the session is being exchanged rather
    /// than withdrawn, and publishing them would have a guard reject a token
    /// whose own grant is proceeding normally. A feed that can produce a false
    /// rejection is worse than the fifteen-minute window it narrows.
    ///
    /// # Why a failure here is not a failure of the revocation
    ///
    /// The revocation has already committed by the time this runs, and it is
    /// effective on every REST request regardless — the session row is gone.
    /// The feed is a **narrowing** of a residual window, not the control. So a
    /// failed publish is logged at `warn` and swallowed: turning it into an
    /// error would make a logout fail because an optional optimisation did,
    /// which is exactly the wrong trade.
    async fn publish_revocations(&self, session_ids: &[Uuid]) {
        let Some(ttl) = self.revocation_feed_ttl else {
            return;
        };
        if session_ids.is_empty() {
            return;
        }
        let expires_at = Utc::now() + ttl;
        for id in session_ids {
            let hash = axiam_core::revocation_feed::revocation_hash(*id);
            // `UPSERT ... WHERE` keyed on the hash: a session revoked twice —
            // a logout racing a password reset — must be one entry, and the
            // unique index would otherwise turn the second write into an
            // error on a path that has nothing useful to do with one.
            let written = self
                .db
                .current()
                .query(
                    "UPSERT revoked_session SET sid_hash = $hash, \
                     expires_at = $expires_at WHERE sid_hash = $hash",
                )
                .bind(("hash", hash))
                .bind(("expires_at", expires_at))
                .await;
            if let Err(e) = written {
                tracing::warn!(
                    error = %e,
                    "failed to publish a revocation to the feed; the session is \
                     revoked regardless — the feed narrows a residual window and \
                     is not the control"
                );
            }
        }
    }

    /// Every session of a tenant. A read only: nothing is revoked.
    ///
    /// For the tenant suspension (SA-13, QR1-5), whose status write deletes the
    /// sessions atomically with the status and reports none of them. It reads
    /// them first and hands them to [`Self::end_tenant_sessions`] once the write
    /// succeeded.
    ///
    /// # Errors
    ///
    /// A datastore failure.
    pub async fn tenant_sessions(&self, tenant_id: Uuid) -> AxiamResult<Vec<EndedSession>> {
        let mut result = self
            .db
            .current()
            .query(format!(
                "SELECT {ENDED_FIELDS} FROM session WHERE tenant_id = $tenant_id"
            ))
            .bind(("tenant_id", tenant_id.to_string()))
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;
        Ok(ended_sessions(&mut result, 0))
    }

    /// Revoke every session of a tenant — the first step of a tenant deletion
    /// (#523, D-4), run by the handler before the tenant is tombstoned.
    ///
    /// The bulk counterpart of `invalidate_user_sessions`: the rows go, the
    /// validity cache forgets the tenant (before the check, for the reason
    /// `invalidate` gives), the revocation feed, when it is on, names every
    /// session it removed, and the relying parties are told. The SSF sink is
    /// not: the tenant's streams are removed in the same request.
    ///
    /// Returns the number of sessions removed.
    ///
    /// # Errors
    ///
    /// A datastore failure, including a statement-level one (OBS-3).
    pub async fn invalidate_tenant_sessions(&self, tenant_id: Uuid) -> AxiamResult<u64> {
        self.end_tenant_sessions(tenant_id, Vec::new()).await.1
    }

    /// [`Self::invalidate_tenant_sessions`], reporting the sessions in
    /// `already_ended` too. Also returns what a suspension, which keeps the
    /// tenant's SSF streams, has to tell them; it stands when the second value is
    /// an error.
    pub async fn end_tenant_sessions(
        &self,
        tenant_id: Uuid,
        already_ended: Vec<EndedSession>,
    ) -> (Vec<RevokedSessions>, AxiamResult<u64>) {
        let mut revoked = self
            .publish_ended(tenant_id, &already_ended, SessionEnd::Revoked)
            .await;
        match self.delete_tenant_sessions(tenant_id).await {
            Ok(ended) => {
                revoked.extend(
                    self.publish_ended(tenant_id, &ended, SessionEnd::Revoked)
                        .await,
                );
                (revoked, Ok(ended.len() as u64))
            }
            Err(e) => (revoked, Err(e)),
        }
    }

    async fn delete_tenant_sessions(&self, tenant_id: Uuid) -> AxiamResult<Vec<EndedSession>> {
        let result = self
            .db
            .current()
            .query(format!(
                "LET $ended = (DELETE session WHERE tenant_id = $tenant_id RETURN BEFORE); \
                 SELECT {ENDED_FIELDS} FROM $ended"
            ))
            .bind(("tenant_id", tenant_id.to_string()))
            .await
            .map_err(DbError::from)?;

        // I6, ORDERING as in `invalidate`: before the fallible check.
        if let Some(cache) = &self.validation_cache {
            cache.invalidate_tenant(tenant_id);
        }

        let mut result = result
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;
        Ok(ended_sessions(&mut result, 1))
    }

    /// Is the session behind an access token still usable, by `user_id`, the
    /// token's subject? (D-15 / REQ-7.)
    ///
    /// Named `_checked` rather than `is_session_active` so it can never be
    /// confused with `axiam_api_rest::SessionValidator::is_session_active`,
    /// which delegates here — an accidental name collision there would recurse
    /// forever.
    ///
    /// This is the per-request session-revocation check every authenticated
    /// REST request performs. Without a cache attached it is exactly
    /// `get_by_id(..).is_ok() && expires_at > now` — one SurrealDB read per
    /// request. With one attached, a repeat check inside the TTL is answered in
    /// process.
    ///
    /// Another user's session is not usable (H-041): the answer is the `false`
    /// of a revoked one, from the cache and from the database alike.
    ///
    /// Negative answers are never cached (see the module docs), so a revoked or
    /// unknown session always costs a read and can never be resurrected.
    pub async fn is_session_active_checked(
        &self,
        tenant_id: Uuid,
        session_id: Uuid,
        user_id: Uuid,
    ) -> bool {
        if let Some(cache) = &self.validation_cache
            && cache.get(tenant_id, session_id, user_id) == Some(true)
        {
            return true;
        }

        self.read_usable(tenant_id, session_id, user_id, async {
            Some((self.get_by_id(tenant_id, session_id).await.ok()?, ()))
        })
        .await
        .is_some()
    }

    /// Await `read`, the store's answer about `session_id`, and remember a
    /// session that `user_id` may use, unless a revocation overtook the read
    /// (N-104). `Some` is a usable session, with whatever else `read` brought.
    async fn read_usable<T>(
        &self,
        tenant_id: Uuid,
        session_id: Uuid,
        user_id: Uuid,
        read: impl Future<Output = Option<(Session, T)>>,
    ) -> Option<T> {
        let remember = self
            .validation_cache
            .as_ref()
            .and_then(|cache| Some((cache, cache.generation(session_id)?)));
        let (session, rest) = read.await?;
        if !usable_by(&session, user_id) {
            return None;
        }
        if let Some((cache, generation)) = remember {
            cache.insert_if_unchanged(tenant_id, session.user_id, session.expires_at, generation);
        }
        Some(rest)
    }

    /// [`Self::is_session_active_checked`] — the same verdict, the same cache
    /// use — and, in the same round trip, the account `user_id` names in
    /// `tenant_id`, as `UserRepository::get_by_id` would return it.
    ///
    /// For a route that reads the principal's own account right after the
    /// session check (`/oauth2/userinfo`): one request instead of two. The
    /// account is returned only when the session is active. A cached "active"
    /// answers without the database, and then there is no account to hand on —
    /// the caller reads it as before.
    pub async fn is_session_active_checked_with_account(
        &self,
        tenant_id: Uuid,
        session_id: Uuid,
        user_id: Uuid,
    ) -> (bool, Option<AxiamResult<User>>) {
        if let Some(cache) = &self.validation_cache
            && cache.get(tenant_id, session_id, user_id) == Some(true)
        {
            return (true, None);
        }

        let read = async {
            let mut result = self
                .db
                .current()
                .query(format!(
                    "{SESSION_BY_ID_SQL}; {};",
                    user_by_id_sql("$user_id")
                ))
                .bind(("id", session_id.to_string()))
                .bind(("user_id", user_id.to_string()))
                .await
                .ok()?;
            let rows = result.take::<Vec<SessionRow>>(0).ok()?;
            let session =
                session_in_tenant_from_rows(rows, &tenant_id.to_string(), session_id).ok()?;
            Some((session, result))
        };
        let Some(mut result) = self.read_usable(tenant_id, session_id, user_id, read).await else {
            return (false, None);
        };
        let account = result
            .take::<Vec<UserRow>>(1)
            .map_err(DbError::from)
            .and_then(|rows| user_in_tenant_from_rows(rows, tenant_id, user_id))
            .map_err(Into::into);
        (true, Some(account))
    }
}

/// The rows one page of a session sweep reads: `$limit` of `table` after the
/// record key `after` (nil for the start). A range of keys, so a page costs the
/// same wherever it lies; `due` marks the rows to look at more closely, because
/// a condition here would make a page read on until enough rows match it.
#[doc(hidden)]
pub fn session_sweep_page(table: &str, after: Uuid) -> String {
    let columns = match table {
        "session" => "meta::id(id) AS session_id, expires_at < $before AS due",
        _ => {
            "session_id, created_at < $before \
             AND type::record('session', session_id).tenant_id IS NONE AS due"
        }
    };
    format!(
        "SELECT meta::id(id) AS key, tenant_id, lineage_id, {columns} \
         FROM {table}:⟨{after}⟩>.. LIMIT $limit"
    )
}

/// The reads that decide whether a refresh token still needs the session
/// `$session_{n}` or the lineage `$lineage_{n}` of tenant `$tenant_{n}`; no
/// rows from any of them means none does. A token rotated since `$before`
/// counts: its successor may be the row a concurrent refresh is writing.
///
/// Each row gets its own numbered parameters, bound with the query. SurrealDB
/// 4.0 uses the second column of an index only for a value it knows before the
/// statement runs: with a variable of a closure or a `FOR` body it reads every
/// token of the tenant instead, for every row.
#[doc(hidden)]
pub fn session_sweep_token_reads(n: usize) -> [String; 3] {
    [
        format!("session_id = $session_{n}"),
        format!("session_id = $lineage_{n}"),
        format!("lineage_id = $lineage_{n}"),
    ]
    .map(|key| {
        format!(
            "SELECT VALUE id FROM oauth2_refresh_token \
             WHERE tenant_id = $tenant_{n} AND {key} AND expires_at > time::now() \
               AND (revoked = false OR rotated_at > $before) LIMIT 1"
        )
    })
}

/// As [`session_sweep_token_reads`], for a session of the lineage.
#[doc(hidden)]
pub fn session_sweep_lineage_read(n: usize) -> String {
    format!(
        "SELECT VALUE id FROM session \
         WHERE tenant_id = $tenant_{n} AND lineage_id = $lineage_{n} LIMIT 1"
    )
}

fn no_live_token(n: usize) -> String {
    session_sweep_token_reads(n)
        .map(|read| format!("array::len(({read})) = 0"))
        .join(" AND ")
}

/// Whether the session and the lineage of row `n` have no session row and no
/// refresh token left.
fn nothing_behind(n: usize) -> String {
    format!(
        "type::record('session', $session_{n}).tenant_id IS NONE \
         AND type::record('session', $lineage_{n}).tenant_id IS NONE \
         AND array::len(({})) = 0 AND {}",
        session_sweep_lineage_read(n),
        no_live_token(n)
    )
}

/// Rows the sweep decides on in one request, which has a statement for each.
const SWEEP_CHUNK: usize = 100;

/// What one page of [`SurrealSessionRepository::sweep_expired`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSweepPage {
    /// Rows deleted.
    pub removed: u64,
    /// The last row read, where the next page starts; `None` at the end.
    pub next: Option<Uuid>,
}

/// What one page of
/// [`SurrealSessionRepository::find_orphaned_participants`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrphanedParticipants {
    /// The participations nothing needs at the moment.
    pub orphaned: Vec<Uuid>,
    /// The last row read, where the next page starts; `None` at the end.
    pub next: Option<Uuid>,
}

/// A `session` or `session_client` row as the sweep reads it.
#[derive(Debug, Clone, SurrealValue)]
struct SweptRow {
    key: String,
    tenant_id: String,
    session_id: String,
    #[surreal(default)]
    lineage_id: Option<String>,
    due: bool,
}

/// The last of `rows`, where the next page starts, unless the page was short.
fn next_page(rows: &[SweptRow], limit: u32) -> AxiamResult<Option<Uuid>> {
    rows.last()
        .filter(|_| rows.len() >= limit as usize)
        .map(|row| record_key(&row.key))
        .transpose()
}

fn record_key(key: &str) -> AxiamResult<Uuid> {
    Uuid::parse_str(key).map_err(|e| DbError::Migration(format!("invalid UUID: {e}")).into())
}

impl<C: Connection> SurrealSessionRepository<C> {
    /// SESSION-SWEEP: read the `limit` sessions after `after` (nil for the
    /// start) and delete those that expired before `before` and that no refresh
    /// token still needs.
    ///
    /// An expired session authenticates nothing: every read of it filters on
    /// `expires_at`, so nothing is published and no cache entry is dropped.
    pub async fn sweep_expired(
        &self,
        before: DateTime<Utc>,
        after: Uuid,
        limit: u32,
    ) -> AxiamResult<SessionSweepPage> {
        let page = self.sweep_page("session", before, after, limit).await?;
        let due: Vec<_> = page.iter().filter(|row| row.due).cloned().collect();
        let removed = self
            .delete_swept("session", before, &due, |n| {
                format!("expires_at < $before AND {}", no_live_token(n))
            })
            .await?;
        Ok(SessionSweepPage {
            removed,
            next: next_page(&page, limit)?,
        })
    }

    /// SESSION-SWEEP: read the `limit` `session_client` rows after `after` (nil
    /// for the start) and name those recorded before `before` whose session and
    /// lineage have no session row and no refresh token left. Until then
    /// back-channel logout still has somebody to tell.
    ///
    /// Nothing is deleted yet: a console refresh deletes the old session row
    /// and then writes the new one, and in between the lineage looks finished.
    /// [`Self::delete_orphaned_participants`] looks again, later.
    pub async fn find_orphaned_participants(
        &self,
        before: DateTime<Utc>,
        after: Uuid,
        limit: u32,
    ) -> AxiamResult<OrphanedParticipants> {
        let page = self
            .sweep_page("session_client", before, after, limit)
            .await?;
        let due: Vec<_> = page.iter().filter(|row| row.due).cloned().collect();
        let mut orphaned = Vec::new();
        for rows in due.chunks(SWEEP_CHUNK) {
            let query: String = (0..rows.len())
                .map(|n| format!("RETURN {}; ", nothing_behind(n)))
                .collect();
            let mut answers = self.swept(&query, before, rows).await?;
            for (n, row) in rows.iter().enumerate() {
                let free: Option<bool> = answers.take(n).map_err(DbError::from)?;
                if free == Some(true) {
                    orphaned.push(record_key(&row.key)?);
                }
            }
        }
        Ok(OrphanedParticipants {
            orphaned,
            next: next_page(&page, limit)?,
        })
    }

    /// SESSION-SWEEP: delete those of the participations `keys` that still have
    /// nothing behind them, and report how many. `before` as for
    /// [`Self::find_orphaned_participants`].
    pub async fn delete_orphaned_participants(
        &self,
        before: DateTime<Utc>,
        keys: &[Uuid],
    ) -> AxiamResult<u64> {
        let keys: Vec<String> = keys.iter().map(Uuid::to_string).collect();
        let mut result = self
            .db
            .current()
            .query(
                "SELECT meta::id(id) AS key, tenant_id, session_id, lineage_id, true AS due \
                 FROM array::map($keys, |$key| type::record('session_client', $key))",
            )
            .bind(("keys", keys))
            .await
            .map_err(DbError::from)?;
        let rows: Vec<SweptRow> = result.take(0).map_err(DbError::from)?;
        self.delete_swept("session_client", before, &rows, nothing_behind)
            .await
    }

    async fn sweep_page(
        &self,
        table: &str,
        before: DateTime<Utc>,
        after: Uuid,
        limit: u32,
    ) -> AxiamResult<Vec<SweptRow>> {
        let mut result = self
            .db
            .current()
            .query(session_sweep_page(table, after))
            .bind(("before", before))
            .bind(("limit", limit))
            .await
            .map_err(DbError::from)?;
        Ok(result.take(0).map_err(DbError::from)?)
    }

    /// Delete those of `rows` for which `condition` (of the row's number) still
    /// holds, each in the statement that checks it, and report how many.
    async fn delete_swept(
        &self,
        table: &str,
        before: DateTime<Utc>,
        rows: &[SweptRow],
        condition: impl Fn(usize) -> String,
    ) -> AxiamResult<u64> {
        let mut removed = 0;
        for rows in rows.chunks(SWEEP_CHUNK) {
            let deletes: String = (0..rows.len())
                .map(|n| {
                    format!(
                        "LET $gone_{n} = (DELETE type::record('{table}', $key_{n}) \
                         WHERE {} RETURN BEFORE); ",
                        condition(n)
                    )
                })
                .collect();
            let counts: Vec<String> = (0..rows.len())
                .map(|n| format!("array::len($gone_{n})"))
                .collect();
            let query = format!("{deletes}RETURN math::sum([{}])", counts.join(", "));
            let mut answers = self.swept(&query, before, rows).await?;
            let gone: Option<u64> = answers.take(rows.len()).map_err(DbError::from)?;
            removed += gone.unwrap_or_default();
        }
        Ok(removed)
    }

    /// Run one of the sweep's queries with the parameters of `rows` bound under
    /// their numbers, replayed if a concurrent write conflicts with it.
    async fn swept(
        &self,
        query: &str,
        before: DateTime<Utc>,
        rows: &[SweptRow],
    ) -> AxiamResult<surrealdb::IndexedResults> {
        let answers = retry_on_write_conflict(|| async {
            let db = self.db.current();
            let mut query = db.query(query).bind(("before", before));
            for (n, row) in rows.iter().enumerate() {
                let lineage = row.lineage_id.as_ref().unwrap_or(&row.session_id);
                query = query
                    .bind((format!("key_{n}"), row.key.clone()))
                    .bind((format!("tenant_{n}"), row.tenant_id.clone()))
                    .bind((format!("session_{n}"), row.session_id.clone()))
                    .bind((format!("lineage_{n}"), lineage.clone()));
            }
            query
                .await
                .map_err(DbError::from)?
                .check()
                .map_err(DbError::from)
        })
        .await?;
        Ok(answers)
    }
}

/// Whether `session` is unexpired and `user_id`'s own (H-041).
fn usable_by(session: &Session, user_id: Uuid) -> bool {
    session.user_id == user_id && session.expires_at > Utc::now()
}

/// `get_by_id`'s statement: the bare record fetch; the tenant is checked on
/// the row ([`session_in_tenant_from_rows`]).
const SESSION_BY_ID_SQL: &str = "SELECT * FROM type::record('session', $id)";

/// `get_by_id`'s answer from that statement's rows: the session if it lives in
/// `tenant_id` (the exact string comparison a `WHERE` would make), `NotFound`
/// otherwise.
fn session_in_tenant_from_rows(
    rows: Vec<SessionRow>,
    tenant_id: &str,
    id: Uuid,
) -> Result<Session, DbError> {
    let rows: Vec<SessionRow> = rows
        .into_iter()
        .filter(|row| row.tenant_id == tenant_id)
        .collect();
    let row = take_first_or_not_found(rows, "session", &id.to_string())?;
    row_to_session(row, id)
}

/// Marker the version-checked session write throws with; matched on the
/// error text because the datastore reports a `THROW` only as a message, and
/// only through [`thrown`], so a stored value echoed in some other error cannot
/// pass for it (QR16-3).
const CREDENTIAL_VERSION_MOVED: &str = "axiam:credential_version_moved";

impl<C: Connection> SurrealSessionRepository<C> {
    /// The one session write. With `expected_credential_version` it runs as a
    /// transaction that first compares the user's stored version (absent = 0)
    /// with it and `THROW`s on a mismatch, so nothing is created; the refusal
    /// is `invalid credentials`, the answer a wrong password gets (SR10-1).
    async fn create_checked(
        &self,
        input: CreateSession,
        expected_credential_version: Option<i64>,
    ) -> AxiamResult<Session> {
        let id = new_id();
        let id_str = id.to_string();

        // SR16-1: a version-checked write also STORES the version it checked,
        // so a later refresh rotation can carry it forward and be refused when
        // the user's credential has moved since. An unchecked write stores
        // none (it reads as absent: a legacy row).
        let create = if expected_credential_version.is_some() {
            format!("{CREATE}, credential_version = $expected_cv")
        } else {
            CREATE.to_string()
        };
        let create = create.as_str();
        const CREATE: &str = "CREATE type::record('session', $id) SET \
                 tenant_id = $tenant_id, \
                 user_id = $user_id, \
                 token_hash = $token_hash, \
                 ip_address = $ip_address, \
                 user_agent = $user_agent, \
                 expires_at = $expires_at, \
                 authenticated_at = $authenticated_at, \
                 amr = $amr, \
                 browser_token_hash = $browser_token_hash, \
                 lineage_id = $lineage_id";
        // BEGIN=0, LET=1, IF/THROW=2, CREATE=3.
        let (statement, slot) = if expected_credential_version.is_some() {
            (
                format!(
                    "BEGIN TRANSACTION; \
                     LET $stored_cv = (SELECT VALUE credential_version FROM \
                         type::record('user', $user_id) \
                         WHERE tenant_id = $tenant_id)[0] ?? 0; \
                     IF $stored_cv != $expected_cv {{ THROW '{CREDENTIAL_VERSION_MOVED}'; }}; \
                     {create}; \
                     COMMIT TRANSACTION"
                ),
                3,
            )
        } else {
            (create.to_string(), 0)
        };

        let db = self.db.current();
        let mut query = db
            .query(statement)
            .bind(("id", id_str.clone()))
            .bind(("tenant_id", input.tenant_id.to_string()))
            .bind(("user_id", input.user_id.to_string()))
            .bind(("token_hash", input.token_hash))
            .bind(("ip_address", input.ip_address))
            .bind(("user_agent", input.user_agent))
            .bind(("expires_at", input.expires_at))
            // X7.2: the authentication event, as the caller observed it. Never
            // `time::now()` in the statement — a federated login's instant is
            // the upstream's, and a rotated session's is the one it inherited.
            .bind(("authenticated_at", input.authenticated_at))
            .bind(("amr", Amr::encode_list(&input.amr)))
            // W3: the digest of the `axiam_op_session` cookie this session was
            // handed, or NONE for every path that is not a browser sign-in.
            // Rotation binds the value it inherited, never a fresh one — the
            // cookie in the browser did not change.
            .bind(("browser_token_hash", input.browser_token_hash))
            // #844: the inherited lineage on rotation; a new one — keyed by
            // this row's own id — on every sign-in. Written explicitly rather
            // than left absent, so that "absent" keeps meaning "written before
            // v115" and nothing else.
            .bind(("lineage_id", input.lineage_id.unwrap_or(id).to_string()));
        if let Some(expected) = expected_credential_version {
            query = query.bind(("expected_cv", expected));
        }
        let mut result = query.await.map_err(DbError::from)?;

        // A `THROW` is reported on its own statement; the ones after it say
        // only "not executed due to a failed transaction", which is what
        // `check()` would surface first. So every error is read.
        let errors = result.take_errors();
        if !errors.is_empty() {
            let combined = errors
                .into_values()
                .map(|e| e.to_string())
                .collect::<Vec<_>>()
                .join("; ");
            if thrown(&combined, CREDENTIAL_VERSION_MOVED) {
                return Err(AxiamError::AuthenticationFailed {
                    reason: "invalid credentials".into(),
                });
            }
            return Err(DbError::Migration(combined).into());
        }

        let rows: Vec<SessionRow> = result.take(slot).map_err(DbError::from)?;
        let row = take_first_or_not_found(rows, "session", &id_str)?;

        row_to_session(row, id).map_err(Into::into)
    }
}

impl<C: Connection> SessionRepository for SurrealSessionRepository<C> {
    async fn create(&self, input: CreateSession) -> AxiamResult<Session> {
        self.create_checked(input, None).await
    }

    async fn create_if_credential_version(
        &self,
        input: CreateSession,
        expected_credential_version: i64,
    ) -> AxiamResult<Session> {
        self.create_checked(input, Some(expected_credential_version))
            .await
    }

    async fn get_by_id(&self, tenant_id: Uuid, id: Uuid) -> AxiamResult<Session> {
        let id_str = id.to_string();
        let tenant_id_str = tenant_id.to_string();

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
            .query(SESSION_BY_ID_SQL)
            .bind(("id", id_str))
            .await
            .map_err(DbError::from)?;

        let rows: Vec<SessionRow> = result.take(0).map_err(DbError::from)?;
        session_in_tenant_from_rows(rows, &tenant_id_str, id).map_err(Into::into)
    }

    async fn get_by_token_hash(&self, tenant_id: Uuid, token_hash: &str) -> AxiamResult<Session> {
        let token_hash_owned = token_hash.to_string();

        let mut result = self
            .db
            .current()
            .query(
                "SELECT meta::id(id) AS record_id, * FROM session \
                 WHERE tenant_id = $tenant_id AND token_hash = $token_hash",
            )
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("token_hash", token_hash_owned.clone()))
            .await
            .map_err(DbError::from)?;

        let rows: Vec<SessionRowWithId> = result.take(0).map_err(DbError::from)?;
        let row =
            take_first_or_not_found(rows, "session", &format!("token_hash={token_hash_owned}"))?;

        row.try_into_session().map_err(Into::into)
    }

    async fn get_by_browser_token_hash(
        &self,
        tenant_id: Uuid,
        token_hash: &str,
    ) -> AxiamResult<Option<Session>> {
        // An empty digest is not a value this column ever holds, but it *is*
        // what an empty cookie would hash to if a caller ever forgot to hash.
        // Refusing it here means no query can match rows by accident.
        if token_hash.is_empty() {
            return Ok(None);
        }

        // `LIMIT 2`, not `LIMIT 1`: the point of the read is to notice an
        // ambiguity, and a query that can only ever return one row cannot.
        let mut result = self
            .db
            .current()
            .query(
                "SELECT meta::id(id) AS record_id, * FROM session \
                 WHERE tenant_id = $tenant_id \
                 AND browser_token_hash = $token_hash LIMIT 2",
            )
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("token_hash", token_hash.to_string()))
            .await
            .map_err(DbError::from)?;

        let rows: Vec<SessionRowWithId> = result.take(0).map_err(DbError::from)?;
        if rows.len() > 1 {
            // Unreachable without a 256-bit collision or a bug that wrote one
            // digest to two rows. Either way the safe answer is "no principal":
            // picking a row would mint an authorization code for whichever
            // user the scan happened to return first.
            tracing::error!(
                %tenant_id,
                matched = rows.len(),
                "more than one live session claims the same OP browser-session \
                 digest; refusing to resolve a principal from it"
            );
            return Ok(None);
        }

        let Some(row) = rows.into_iter().next() else {
            return Ok(None);
        };
        let session: Session = row.try_into_session()?;

        // Expiry is filtered here rather than by the caller: nothing is
        // consumed on this path, so there is no replay to prevent by handing an
        // expired row back, and a check the caller must remember is a check the
        // caller can forget.
        if session.expires_at <= Utc::now() {
            return Ok(None);
        }
        Ok(Some(session))
    }

    async fn invalidate(&self, tenant_id: Uuid, id: Uuid) -> AxiamResult<()> {
        self.invalidate_for(tenant_id, id, SessionEnd::Revoked)
            .await
    }

    async fn report_unreplaced(&self, session: &Session) {
        let ended = EndedSession {
            session_id: session.id,
            lineage_id: session.lineage_id,
            user_id: session.user_id,
        };
        self.report_ended(session.tenant_id, &[ended], SessionEnd::Revoked)
            .await;
    }

    async fn invalidate_for(&self, tenant_id: Uuid, id: Uuid, end: SessionEnd) -> AxiamResult<()> {
        // The DELETE also says whose session it was, in the same request: no
        // window in which the row is gone before it is read.
        let result = self
            .db
            .current()
            .query(format!(
                "LET $ended = (DELETE type::record('session', $id) \
                     WHERE tenant_id = $tenant_id RETURN BEFORE); \
                 SELECT {ENDED_FIELDS} FROM $ended"
            ))
            .bind(("id", id.to_string()))
            .bind(("tenant_id", tenant_id.to_string()))
            .await
            .map_err(DbError::from)?;

        // I6: drop the validity entry in the same call that removes the row, so
        // a logout can never be outlived by a cached "still valid" answer on
        // this replica.
        //
        // ORDERING (residual 2, security re-verification 2026-08-03): this MUST
        // stay above the `.check()` below. Invalidation is infallible and
        // idempotent, and dropping a cache entry for a row that turned out NOT
        // to be deleted only costs one avoidable re-read — whereas the reverse
        // order would let a newly-fallible step strand a *positive* cache entry
        // for a session the DELETE did remove.
        if let Some(cache) = &self.validation_cache {
            cache.invalidate(tenant_id, id);
        }

        // OBS-3 (security re-verification 2026-08-03): a `DELETE` that fails at
        // the *statement* level still returns `Ok` from the `.await` — only
        // `.check()` surfaces it. Without this, logout / password-reset session
        // revocation / MFA reset were told "revoked" when nothing was deleted.
        let mut result = result
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;

        // After the check: a revocation that did not happen must not be reported
        // as one. Only the feed hears of a session that was already gone.
        let ended = ended_sessions(&mut result, 1);
        if ended.is_empty() {
            self.publish_revocations(&[id]).await;
        }
        self.report_ended(tenant_id, &ended, end).await;
        Ok(())
    }

    async fn lineage_of(
        &self,
        tenant_id: Uuid,
        session_id: Uuid,
    ) -> AxiamResult<Option<SessionLineage>> {
        // #844 — three reads in one round trip, in order of authority: the
        // live row; else a participant record written under the id (the
        // lineage it captured from the live row when a code was issued);
        // else a refresh token issued under it. All three are tenant-scoped
        // and on an index (the record id, `idx_session_client_session`,
        // `idx_refresh_token_session`).
        //
        // Absence of a stored lineage is the row's own session id on all
        // three, as everywhere else. A record that names no user (a
        // client-credentials token has no session at all, so cannot match)
        // is skipped rather than guessed at.
        #[derive(Debug, SurrealValue)]
        struct LineageRow {
            #[surreal(default)]
            lineage_id: Option<String>,
            #[surreal(default)]
            user_id: Option<String>,
        }
        let sid = session_id.to_string();
        let mut result = self
            .db
            .current()
            .query(
                "SELECT lineage_id, user_id FROM type::record('session', $sid) \
                     WHERE tenant_id = $tenant_id; \
                 SELECT lineage_id, user_id FROM session_client \
                     WHERE tenant_id = $tenant_id AND session_id = $sid LIMIT 8; \
                 SELECT lineage_id, user_id FROM oauth2_refresh_token \
                     WHERE tenant_id = $tenant_id AND session_id = $sid LIMIT 8",
            )
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("sid", sid.clone()))
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;

        for index in 0..3 {
            let rows: Vec<LineageRow> = result.take(index).map_err(DbError::from)?;
            // A row that recorded a lineage outranks one written before v115
            // under the same id: the latter's lineage is only the id itself.
            let best = rows
                .iter()
                .find(|r| r.lineage_id.is_some() && r.user_id.is_some())
                .or_else(|| rows.iter().find(|r| r.user_id.is_some()));
            if let Some(row) = best {
                let user_id = Uuid::parse_str(row.user_id.as_deref().unwrap_or_default())
                    .map_err(|e| DbError::Migration(format!("invalid user UUID: {e}")))?;
                let lineage_id = decode_lineage(row.lineage_id.as_deref(), session_id)?;
                return Ok(Some(SessionLineage {
                    lineage_id,
                    user_id,
                }));
            }
        }
        Ok(None)
    }

    async fn lineage_is_live(
        &self,
        tenant_id: Uuid,
        lineage_id: Uuid,
        user_id: Uuid,
    ) -> AxiamResult<bool> {
        // TA-07 — the rows that recorded the lineage, and its first row by id,
        // which carries none if it was written before v115; both as in
        // `invalidate_lineage`.
        #[derive(Debug, SurrealValue)]
        struct IdRow {
            #[allow(dead_code)]
            record_id: String,
        }
        let mut result = self
            .db
            .current()
            .query(
                "SELECT meta::id(id) AS record_id FROM session \
                     WHERE tenant_id = $tenant_id AND lineage_id = $lineage_id \
                       AND user_id = $user_id AND expires_at > time::now() LIMIT 1; \
                 SELECT meta::id(id) AS record_id FROM type::record('session', $lineage_id) \
                     WHERE tenant_id = $tenant_id AND user_id = $user_id \
                       AND expires_at > time::now()",
            )
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("lineage_id", lineage_id.to_string()))
            .bind(("user_id", user_id.to_string()))
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;
        let recorded: Vec<IdRow> = result.take(0).map_err(DbError::from)?;
        let first: Vec<IdRow> = result.take(1).map_err(DbError::from)?;
        Ok(!recorded.is_empty() || !first.is_empty())
    }

    async fn invalidate_lineage(
        &self,
        tenant_id: Uuid,
        lineage_id: Uuid,
        user_id: Uuid,
        except: Option<Uuid>,
    ) -> AxiamResult<u64> {
        self.invalidate_lineage_for(tenant_id, lineage_id, user_id, except, SessionEnd::Revoked)
            .await
    }

    async fn invalidate_lineage_for(
        &self,
        tenant_id: Uuid,
        lineage_id: Uuid,
        user_id: Uuid,
        except: Option<Uuid>,
        end: SessionEnd,
    ) -> AxiamResult<u64> {
        // #844 — the live rows of the lineage: those that recorded it, and the
        // lineage's first row, whose id *is* the key (and which carries no
        // stored lineage if it was written before v115). Each is then ended by
        // `invalidate`, so the validity cache, the revocation feed and the SSF
        // sink see a lineage logout exactly as they see any other. A logout is
        // one or two rows; the extra statements are not on any hot path.
        #[derive(Debug, SurrealValue)]
        struct IdRow {
            record_id: String,
        }
        let mut result = self
            .db
            .current()
            .query(
                "SELECT meta::id(id) AS record_id FROM session \
                     WHERE tenant_id = $tenant_id AND lineage_id = $lineage_id \
                       AND user_id = $user_id; \
                 SELECT meta::id(id) AS record_id FROM type::record('session', $lineage_id) \
                     WHERE tenant_id = $tenant_id AND user_id = $user_id",
            )
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("lineage_id", lineage_id.to_string()))
            .bind(("user_id", user_id.to_string()))
            .await
            .map_err(DbError::from)?
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;

        let mut ids: Vec<IdRow> = result.take(0).map_err(DbError::from)?;
        let first: Vec<IdRow> = result.take(1).map_err(DbError::from)?;
        ids.extend(first);
        let mut ended = std::collections::BTreeSet::new();
        for row in ids {
            let id = Uuid::parse_str(&row.record_id)
                .map_err(|e| DbError::Migration(format!("invalid UUID: {e}")))?;
            if Some(id) == except || !ended.insert(id) {
                continue;
            }
            self.invalidate_for(tenant_id, id, end).await?;
        }
        Ok(ended.len() as u64)
    }

    async fn consume(&self, tenant_id: Uuid, id: Uuid) -> AxiamResult<bool> {
        // NEW-3: `RETURN BEFORE` yields the pre-delete row; a non-empty result
        // means THIS statement removed the session. SurrealDB serializes two
        // concurrent DELETEs on the same record, so exactly one caller sees a
        // non-empty BEFORE image — the single-use gate for refresh rotation.
        let result = self
            .db
            .current()
            .query(
                "DELETE type::record('session', $id) \
                 WHERE tenant_id = $tenant_id RETURN BEFORE",
            )
            .bind(("id", id.to_string()))
            .bind(("tenant_id", tenant_id.to_string()))
            .await
            .map_err(DbError::from)?;

        // I6: invalidate unconditionally — whether or not this caller won the
        // single-use race, the row is gone once any caller consumed it.
        //
        // This MUST come before `take(0)` (security re-verification
        // 2026-08-03, residual 2). The DELETE has already committed by the
        // time the `.await` returns `Ok`; if the BEFORE image then failed to
        // deserialize, an early `?` would leave a *positive* cache entry live
        // for up to the TTL — i.e. a deleted session would keep validating.
        // Invalidation is infallible and idempotent, so running it first is
        // free.
        if let Some(cache) = &self.validation_cache {
            cache.invalidate(tenant_id, id);
        }

        // OBS-3: `.check()` before `take(0)` so a statement-level failure is
        // reported as such rather than as a "no rows" (`won == false`) answer.
        // `take(0)` alone would already surface it for this single-statement
        // query; the explicit check keeps all five delete paths uniform.
        let mut result = result
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;

        let deleted: Vec<SessionRow> = result.take(0).map_err(DbError::from)?;
        Ok(!deleted.is_empty())
    }

    async fn consume_by_token_hash(
        &self,
        tenant_id: Uuid,
        token_hash: &str,
    ) -> AxiamResult<Option<Session>> {
        // A2/J2: the SELECT-then-DELETE pair collapsed into one statement.
        // Same `RETURN BEFORE` single-use gate as `consume` (SurrealDB
        // serializes concurrent DELETEs touching the same row, so exactly one
        // caller receives a non-empty before-image), except that the row is
        // also *found* by this statement — so there is no window between
        // finding it and removing it, and the rotation path pays one round
        // trip here instead of two.
        //
        // Two statements, ONE round trip. `RETURN BEFORE` does not accept a
        // projection list, and the caller needs `session.id`, so the
        // before-image is captured into `$before` and projected by a second
        // statement in the same query — `meta::id(id) AS record_id`, the same
        // shape `get_by_token_hash` produces and `SessionRowWithId` expects.
        //
        // Atomicity is unaffected by the split: the DELETE alone decides who
        // wins, and `$before` is that decision's own output, not a re-read.
        let result = self
            .db
            .current()
            .query(
                "LET $before = (DELETE session \
                     WHERE tenant_id = $tenant_id AND token_hash = $token_hash \
                     RETURN BEFORE); \
                 SELECT meta::id(id) AS record_id, * FROM $before",
            )
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("token_hash", token_hash.to_string()))
            .await
            .map_err(DbError::from)?;

        // OBS-3 / residual 2 ordering, same as `consume`: `.check()` the
        // statement before deserializing, and drop any cached validity entry
        // before an error can short-circuit us past it. The row id is only
        // known after deserialization here, so the cache drop moves below —
        // which is sound because a *failed* deserialization of a committed
        // DELETE is exactly the case the unconditional `invalidate` below
        // handles, and there is no id to invalidate before that point.
        let mut result = result
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;

        // Statement index 1: the projected SELECT (index 0 is the `LET`).
        let rows: Vec<SessionRowWithId> = result.take(1).map_err(DbError::from)?;
        let Some(row) = rows.into_iter().next() else {
            return Ok(None);
        };

        let session: Session = row.try_into_session()?;

        // I6: the row is gone, so no cached "still valid" answer may outlive
        // it on this replica.
        if let Some(cache) = &self.validation_cache {
            cache.invalidate(tenant_id, session.id);
        }

        Ok(Some(session))
    }

    async fn invalidate_user_sessions(&self, tenant_id: Uuid, user_id: Uuid) -> AxiamResult<()> {
        let result = self
            .db
            .current()
            .query(format!(
                "LET $ended = (DELETE session \
                     WHERE tenant_id = $tenant_id AND user_id = $user_id RETURN BEFORE); \
                 SELECT {ENDED_FIELDS} FROM $ended"
            ))
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("user_id", user_id.to_string()))
            .await
            .map_err(DbError::from)?;

        // I6: every session of this user just disappeared.
        //
        // ORDERING: above `.check()` for the same reason as `invalidate` —
        // see the note there (residual 2).
        if let Some(cache) = &self.validation_cache {
            cache.invalidate_user(tenant_id, user_id, None);
        }

        // OBS-3: propagate a statement-level DELETE failure instead of
        // reporting a revocation that may not have happened.
        let mut result = result
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;

        let ended = ended_sessions(&mut result, 1);
        self.report_ended(tenant_id, &ended, SessionEnd::Revoked)
            .await;
        Ok(())
    }

    async fn invalidate_user_sessions_except(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        current_session_id: Uuid,
    ) -> AxiamResult<u64> {
        // DELETE all sessions for this user in this tenant EXCEPT the
        // current one (identified by its record ID). RETURN BEFORE gives us
        // the deleted rows so we can count and report them.
        let result = self
            .db
            .current()
            .query(format!(
                // SR16-1: the kept session is the one the caller deliberately
                // continues with after a credential change, and it must still
                // be able to rotate its refresh token. It therefore takes the
                // user's CURRENT credential version (the change already
                // committed it) in the same transaction as the DELETE of the
                // others: the rotation compares the version its row carries
                // with the user's, and a row stamped before the change would
                // be refused. Stamped only if the row exists; any LATER
                // credential change moves the user's version past this stamp
                // (and a reset deletes the row), so the stamp never outlives
                // the credential it vouches for.
                "BEGIN TRANSACTION; \
                 UPDATE type::record('session', $current_session_id) \
                   SET credential_version = (SELECT VALUE credential_version FROM \
                         type::record('user', $user_id) \
                         WHERE tenant_id = $tenant_id)[0] ?? 0 \
                   WHERE tenant_id = $tenant_id AND user_id = $user_id; \
                 LET $ended = (DELETE session \
                 WHERE tenant_id = $tenant_id \
                   AND user_id = $user_id \
                   AND id != type::record('session', $current_session_id) \
                 RETURN BEFORE); \
                 SELECT {ENDED_FIELDS} FROM $ended; \
                 COMMIT TRANSACTION",
            ))
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("user_id", user_id.to_string()))
            .bind(("current_session_id", current_session_id.to_string()))
            .await
            .map_err(DbError::from)?;

        // I6: same set, minus the session the caller deliberately kept.
        //
        // Ordered before the decoding for the same reason as `consume` — the
        // DELETE is already committed once the `.await` returns, so a
        // deserialize failure of the BEFORE image must not be able to strand a
        // positive cache entry for a session that no longer exists
        // (residual 2).
        if let Some(cache) = &self.validation_cache {
            cache.invalidate_user(tenant_id, user_id, Some(current_session_id));
        }

        // OBS-3: uniform with the other four delete paths — a statement-level
        // failure must never be reported as "0 sessions deleted".
        let mut result = result
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;

        // BEGIN=0, UPDATE=1, LET=2, SELECT=3.
        let ended = ended_sessions(&mut result, 3);
        self.report_ended(tenant_id, &ended, SessionEnd::Revoked)
            .await;
        Ok(ended.len() as u64)
    }

    async fn list_by_user(&self, tenant_id: Uuid, user_id: Uuid) -> AxiamResult<Vec<Session>> {
        let mut result = self
            .db
            .current()
            .query(
                "SELECT meta::id(id) AS record_id, * FROM session \
                 WHERE tenant_id = $tenant_id AND user_id = $user_id",
            )
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("user_id", user_id.to_string()))
            .await
            .map_err(DbError::from)?;

        let rows: Vec<SessionRowWithId> = result.take(0).map_err(DbError::from)?;
        rows.into_iter()
            .map(|r| r.try_into_session().map_err(Into::into))
            .collect()
    }

    async fn mark_refresh_replay(
        &self,
        tenant_id: Uuid,
        session_id: Uuid,
        accepted_under_grace: bool,
    ) -> AxiamResult<()> {
        let (accepted_inc, refused_inc) = if accepted_under_grace { (1, 0) } else { (0, 1) };
        let session_id = session_id.to_string();
        let tenant_id = tenant_id.to_string();

        // One statement, incrementing in place. A SELECT-then-UPDATE would
        // lose increments under exactly the concurrency this exists to record
        // — several clients replaying one rotated token is the shape of the
        // event — and SEC-032 already settled that argument for the
        // failed-attempt counter.
        //
        // `(field OR 0) + $inc` rather than `+= $inc`: the column is
        // `option<int>` and absent on every row written before schema v60, and
        // adding to NONE yields NONE.
        //
        // Wrapped in `retry_on_write_conflict` because this is a write to the
        // busiest table in the deployment on a path several requests can reach
        // at once, and T-262 is what happens when a contended write surfaces
        // as something the caller does not recognise as a conflict.
        crate::helpers::retry_on_write_conflict(|| async {
            self.db
                .current()
                .query(
                    "UPDATE session SET \
                     refresh_replay_at = time::now(), \
                     refresh_replay_grace_accepted = \
                        (refresh_replay_grace_accepted OR 0) + $accepted_inc, \
                     refresh_replay_refused = (refresh_replay_refused OR 0) + $refused_inc \
                     WHERE tenant_id = $tenant_id \
                       AND meta::id(id) = $session_id",
                )
                .bind(("tenant_id", tenant_id.clone()))
                .bind(("session_id", session_id.clone()))
                .bind(("accepted_inc", accepted_inc))
                .bind(("refused_inc", refused_inc))
                .await
                .map_err(DbError::from)?
                .check()
                .map_err(|e| DbError::Migration(e.to_string()))?;
            Ok::<(), DbError>(())
        })
        .await?;

        // A session that no longer exists is `Ok(())`, not `NotFound`: the row
        // may have been reaped between the token being issued and the replay
        // arriving, and a refresh that works today must not begin to fail
        // because there was nothing left to mark.
        Ok(())
    }

    async fn cleanup_expired(&self, tenant_id: Uuid) -> AxiamResult<u64> {
        // Count expired sessions first, then delete.
        let mut count_result = self
            .db
            .current()
            .query(
                "SELECT count() AS total FROM session \
                 WHERE tenant_id = $tenant_id AND expires_at < time::now() \
                 GROUP ALL",
            )
            .bind(("tenant_id", tenant_id.to_string()))
            .await
            .map_err(DbError::from)?;
        let count_rows: Vec<CountRow> = count_result.take(0).map_err(DbError::from)?;
        let total = count_rows.first().map(|r| r.total).unwrap_or(0);

        let result = self
            .db
            .current()
            .query("DELETE session WHERE tenant_id = $tenant_id AND expires_at < time::now()")
            .bind(("tenant_id", tenant_id.to_string()))
            .await
            .map_err(DbError::from)?;

        // I6: this deletes by predicate, not by id, so the cache cannot know
        // which entries went. Dropping the whole tenant is the conservative
        // choice; entries for expired sessions could not have been served
        // anyway (`get` re-checks `expires_at`), so this only costs a few
        // avoidable re-reads on a periodic janitor run.
        //
        // ORDERING: above `.check()`, per residual 2.
        if let Some(cache) = &self.validation_cache {
            cache.invalidate_tenant(tenant_id);
        }

        // OBS-3: the janitor must not log "N sessions reaped" when the DELETE
        // statement failed. `total` is a pre-delete count, so returning it
        // after a failed DELETE would be doubly misleading.
        result
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;

        Ok(total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axiam_core::models::session::{CreateSession, RefreshReplayVerdict};
    use chrono::Duration;
    use surrealdb::Surreal;
    use surrealdb::engine::local::Mem;

    async fn setup_db() -> Surreal<surrealdb::engine::local::Db> {
        let db = Surreal::new::<Mem>(()).await.unwrap();
        db.use_ns("test").use_db("test").await.unwrap();
        crate::schema::run_migrations(&db).await.unwrap();
        db
    }

    /// W3 — the OP browser session, looked up by digest.
    ///
    /// Four cases, and three of them are refusals. The lookup is on the
    /// anonymous path of an unauthenticated endpoint, so what it must never do
    /// is return a principal it is not certain of.
    #[tokio::test]
    async fn the_op_browser_session_resolves_only_a_live_row_in_the_right_tenant() {
        let db = setup_db().await;
        let repo = SurrealSessionRepository::new(db);
        let tenant_id = Uuid::new_v4();
        let other_tenant = Uuid::new_v4();
        let user_id = Uuid::new_v4();

        let live = repo
            .create(CreateSession {
                tenant_id,
                user_id,
                token_hash: "op-live".into(),
                ip_address: None,
                user_agent: None,
                expires_at: Utc::now() + Duration::hours(1),
                authenticated_at: Utc::now(),
                amr: vec![Amr::Pwd],
                browser_token_hash: Some("digest-live".into()),
                lineage_id: None,
            })
            .await
            .unwrap();

        // 1. The happy path: the row, with its evidence intact.
        let found = repo
            .get_by_browser_token_hash(tenant_id, "digest-live")
            .await
            .unwrap()
            .expect("a live session");
        assert_eq!(found.id, live.id);
        assert_eq!(found.user_id, user_id);
        assert_eq!(found.amr, vec![Amr::Pwd]);

        // 2. Tenant scoping. The digest is the same; the tenant is not. A
        //    session in one tenant must not authorize a client in another.
        assert!(
            repo.get_by_browser_token_hash(other_tenant, "digest-live")
                .await
                .unwrap()
                .is_none()
        );

        // 3. An unknown digest, and the empty one a caller might reach here
        //    with if they ever forgot to hash an absent cookie.
        assert!(
            repo.get_by_browser_token_hash(tenant_id, "digest-nobody-has")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            repo.get_by_browser_token_hash(tenant_id, "")
                .await
                .unwrap()
                .is_none()
        );

        // 4. Expiry is filtered here, not by the caller — a check the caller
        //    must remember is a check the caller can forget.
        repo.create(CreateSession {
            tenant_id,
            user_id,
            token_hash: "op-expired".into(),
            ip_address: None,
            user_agent: None,
            expires_at: Utc::now() - Duration::hours(1),
            authenticated_at: Utc::now() - Duration::hours(9),
            amr: vec![Amr::Pwd],
            browser_token_hash: Some("digest-expired".into()),
            lineage_id: None,
        })
        .await
        .unwrap();
        assert!(
            repo.get_by_browser_token_hash(tenant_id, "digest-expired")
                .await
                .unwrap()
                .is_none(),
            "an expired session is not a principal"
        );
    }

    /// The column is written and read back as given — and a session created by
    /// a path that is not a browser sign-in leaves it unset, which is what the
    /// v56 index is deliberately not UNIQUE about.
    #[tokio::test]
    async fn many_sessions_may_carry_no_op_browser_session_digest_at_all() {
        let db = setup_db().await;
        let repo = SurrealSessionRepository::new(db);
        let tenant_id = Uuid::new_v4();

        for i in 0..3 {
            let created = repo
                .create(CreateSession {
                    tenant_id,
                    user_id: Uuid::new_v4(),
                    token_hash: format!("no-op-session-{i}"),
                    ip_address: None,
                    user_agent: None,
                    expires_at: Utc::now() + Duration::hours(1),
                    authenticated_at: Utc::now(),
                    amr: vec![],
                    browser_token_hash: None,
                    lineage_id: None,
                })
                .await
                .expect("a UNIQUE index over this column would have failed here");
            assert!(created.browser_token_hash.is_none());
        }
    }

    /// X7.2 — the evidence a login recorded survives a write/read round trip
    /// intact, in the order it was given.
    #[tokio::test]
    async fn a_sessions_authentication_evidence_round_trips() {
        let db = setup_db().await;
        let repo = SurrealSessionRepository::new(db);
        let tenant_id = Uuid::new_v4();
        let authenticated_at = Utc::now() - Duration::hours(6);

        let created = repo
            .create(CreateSession {
                tenant_id,
                user_id: Uuid::new_v4(),
                token_hash: "evidence-round-trip".into(),
                ip_address: None,
                user_agent: None,
                expires_at: Utc::now() + Duration::hours(1),
                authenticated_at,
                amr: vec![Amr::Pwd, Amr::Otp, Amr::Mfa],
                browser_token_hash: None,
                lineage_id: None,
            })
            .await
            .unwrap();

        assert_eq!(
            created.authenticated_at.timestamp(),
            authenticated_at.timestamp()
        );
        assert_eq!(created.amr, vec![Amr::Pwd, Amr::Otp, Amr::Mfa]);
        assert!(
            created.browser_token_hash.is_none(),
            "W3 writes this, not W2"
        );

        // …and again on the read paths, which use a different row type.
        let by_id = repo.get_by_id(tenant_id, created.id).await.unwrap();
        assert_eq!(
            by_id.authenticated_at.timestamp(),
            authenticated_at.timestamp()
        );
        assert_eq!(by_id.amr, created.amr);

        let by_hash = repo
            .get_by_token_hash(tenant_id, "evidence-round-trip")
            .await
            .unwrap();
        assert_eq!(
            by_hash.authenticated_at.timestamp(),
            authenticated_at.timestamp()
        );
        assert_eq!(by_hash.amr, created.amr);
    }

    // -----------------------------------------------------------------
    // T-254 — the refresh-replay marker
    // -----------------------------------------------------------------

    /// The two outcomes are counted separately and the last instant is
    /// stamped, so an operator can tell "a FAPI client retried a lost
    /// rotation" from "a rotated token was presented where no window would
    /// accept it" without reading the code.
    ///
    /// Incrementing rather than setting is the property that matters: the
    /// events this records arrive concurrently by nature, and a
    /// read-then-write would lose them.
    #[tokio::test]
    async fn mark_refresh_replay_counts_each_outcome_separately() {
        let db = setup_db().await;
        let repo = SurrealSessionRepository::new(db);
        let tenant_id = Uuid::new_v4();
        let created = repo
            .create(CreateSession {
                tenant_id,
                user_id: Uuid::new_v4(),
                token_hash: "t254-marker".into(),
                ip_address: None,
                user_agent: None,
                expires_at: Utc::now() + Duration::hours(1),
                authenticated_at: Utc::now(),
                amr: vec![Amr::Pwd],
                browser_token_hash: None,
                lineage_id: None,
            })
            .await
            .unwrap();

        assert_eq!(created.refresh_replay_grace_accepted, 0);
        assert_eq!(created.refresh_replay_refused, 0);
        assert!(created.refresh_replay_at.is_none());
        assert_eq!(
            created.refresh_replay_verdict(),
            RefreshReplayVerdict::None,
            "a fresh session has seen nothing"
        );

        repo.mark_refresh_replay(tenant_id, created.id, true)
            .await
            .unwrap();
        repo.mark_refresh_replay(tenant_id, created.id, true)
            .await
            .unwrap();

        let after_grace = repo.get_by_id(tenant_id, created.id).await.unwrap();
        assert_eq!(after_grace.refresh_replay_grace_accepted, 2, "increments");
        assert_eq!(after_grace.refresh_replay_refused, 0);
        assert!(after_grace.refresh_replay_at.is_some());
        assert_eq!(
            after_grace.refresh_replay_verdict(),
            RefreshReplayVerdict::FapiGraceRetry,
            "accepted grace retries alone read as the informational badge"
        );

        repo.mark_refresh_replay(tenant_id, created.id, false)
            .await
            .unwrap();

        let after_refusal = repo.get_by_id(tenant_id, created.id).await.unwrap();
        assert_eq!(after_refusal.refresh_replay_grace_accepted, 2);
        assert_eq!(after_refusal.refresh_replay_refused, 1);
        assert_eq!(
            after_refusal.refresh_replay_verdict(),
            RefreshReplayVerdict::Refused,
            "one refusal outranks any number of honest retries"
        );
    }

    /// A session written before schema v60 carries none of the three columns,
    /// and v60 deliberately does not backfill. It must still read — as zero,
    /// which is the same statement the migration declined to write into every
    /// row — and marking it must still work, adding to an absent counter
    /// rather than yielding NONE.
    #[tokio::test]
    async fn a_pre_v60_row_reads_as_unmarked_and_can_still_be_marked() {
        let db = setup_db().await;
        let tenant_id = Uuid::new_v4();
        let id = Uuid::new_v4();

        db.query(
            "CREATE type::record('session', $id) SET \
             tenant_id = $tenant_id, \
             user_id = $user_id, \
             token_hash = $token_hash, \
             ip_address = NONE, \
             user_agent = NONE, \
             expires_at = $expires_at, \
             created_at = time::now()",
        )
        .bind(("id", id.to_string()))
        .bind(("tenant_id", tenant_id.to_string()))
        .bind(("user_id", Uuid::new_v4().to_string()))
        .bind(("token_hash", "t254-pre-v60".to_owned()))
        .bind(("expires_at", Utc::now() + Duration::hours(1)))
        .await
        .unwrap()
        .check()
        .unwrap();

        let repo = SurrealSessionRepository::new(db);
        let before = repo.get_by_id(tenant_id, id).await.unwrap();
        assert_eq!(before.refresh_replay_grace_accepted, 0);
        assert_eq!(before.refresh_replay_refused, 0);
        assert_eq!(before.refresh_replay_verdict(), RefreshReplayVerdict::None);

        repo.mark_refresh_replay(tenant_id, id, false)
            .await
            .unwrap();
        let after = repo.get_by_id(tenant_id, id).await.unwrap();
        assert_eq!(
            after.refresh_replay_refused, 1,
            "`(field OR 0) + 1` must add to an absent column, not yield NONE"
        );
    }

    /// A session that no longer exists is not an error. The row may have been
    /// reaped between the token being issued and the replay arriving, and a
    /// refresh must not begin to fail because there was nothing left to mark.
    #[tokio::test]
    async fn marking_a_session_that_is_gone_is_not_an_error() {
        let db = setup_db().await;
        let repo = SurrealSessionRepository::new(db);
        repo.mark_refresh_replay(Uuid::new_v4(), Uuid::new_v4(), false)
            .await
            .expect("a missing session is Ok(()), not NotFound");
    }

    /// The pre-v55 decode path (plan §4.3), exercised against a row that
    /// genuinely lacks the columns rather than against a struct with `None` in
    /// it: schema v55 defines them but does not backfill, so this is the shape
    /// every session in an upgraded deployment has until it is replaced.
    ///
    /// Both defaults lean strict — `created_at` is never later than the real
    /// authentication, and an empty `amr` is evidence of nothing — so an old
    /// row can be judged staler and weaker than it was, never fresher and
    /// stronger.
    #[tokio::test]
    async fn a_pre_v55_row_decodes_to_created_at_and_no_methods() {
        let db = setup_db().await;
        let tenant_id = Uuid::new_v4();
        let id = Uuid::new_v4();
        let created_at = Utc::now() - Duration::days(3);

        // Written the way the pre-X7.2 repository wrote it: no
        // `authenticated_at`, no `amr`, no `browser_token_hash`.
        db.query(
            "CREATE type::record('session', $id) SET \
             tenant_id = $tenant_id, \
             user_id = $user_id, \
             token_hash = $token_hash, \
             ip_address = NONE, \
             user_agent = NONE, \
             expires_at = $expires_at, \
             created_at = $created_at",
        )
        .bind(("id", id.to_string()))
        .bind(("tenant_id", tenant_id.to_string()))
        .bind(("user_id", Uuid::new_v4().to_string()))
        .bind(("token_hash", "legacy-row".to_owned()))
        .bind(("expires_at", Utc::now() + Duration::hours(1)))
        .bind(("created_at", created_at))
        .await
        .unwrap()
        .check()
        .unwrap();

        let repo = SurrealSessionRepository::new(db);
        let session = repo.get_by_id(tenant_id, id).await.unwrap();

        assert_eq!(
            session.authenticated_at.timestamp(),
            created_at.timestamp(),
            "an absent authenticated_at reads as the row's created_at"
        );
        assert!(
            session.amr.is_empty(),
            "an absent amr is evidence of nothing, not evidence of a password"
        );
        assert!(session.browser_token_hash.is_none());

        // The same row through the other read path, which projects `*` into a
        // different struct — a decode that worked for one and not the other
        // would be a bug nobody found until a logout failed.
        let by_hash = repo
            .get_by_token_hash(tenant_id, "legacy-row")
            .await
            .unwrap();
        assert_eq!(by_hash.authenticated_at.timestamp(), created_at.timestamp());
        assert!(by_hash.amr.is_empty());
    }

    #[tokio::test]
    async fn list_by_user_returns_only_target_users_sessions() {
        let db = setup_db().await;
        let repo = SurrealSessionRepository::new(db);
        let tenant_id = Uuid::new_v4();
        let other_tenant_id = Uuid::new_v4();
        let target_user_id = Uuid::new_v4();
        let other_user_id = Uuid::new_v4();

        let expires = Utc::now() + Duration::hours(1);

        // 2 sessions for the target user in the target tenant.
        for i in 0..2 {
            repo.create(CreateSession {
                tenant_id,
                user_id: target_user_id,
                token_hash: format!("target-token-hash-{i}"),
                ip_address: Some("127.0.0.1".into()),
                user_agent: Some("test-agent".into()),
                expires_at: expires,
                authenticated_at: Utc::now(),
                amr: vec![],
                browser_token_hash: None,
                lineage_id: None,
            })
            .await
            .unwrap();
        }

        // 1 session for a different user in the same tenant.
        repo.create(CreateSession {
            tenant_id,
            user_id: other_user_id,
            token_hash: "other-user-token-hash".into(),
            ip_address: Some("127.0.0.1".into()),
            user_agent: Some("test-agent".into()),
            expires_at: expires,
            authenticated_at: Utc::now(),
            amr: vec![],
            browser_token_hash: None,
            lineage_id: None,
        })
        .await
        .unwrap();

        // 1 session for the target user but in a DIFFERENT tenant — must be
        // excluded (tenant isolation).
        repo.create(CreateSession {
            tenant_id: other_tenant_id,
            user_id: target_user_id,
            token_hash: "cross-tenant-token-hash".into(),
            ip_address: Some("127.0.0.1".into()),
            user_agent: Some("test-agent".into()),
            expires_at: expires,
            authenticated_at: Utc::now(),
            amr: vec![],
            browser_token_hash: None,
            lineage_id: None,
        })
        .await
        .unwrap();

        let sessions = repo.list_by_user(tenant_id, target_user_id).await.unwrap();
        assert_eq!(
            sessions.len(),
            2,
            "expected exactly the target user's 2 sessions"
        );
        for session in &sessions {
            assert_eq!(session.tenant_id, tenant_id);
            assert_eq!(session.user_id, target_user_id);
        }
    }

    // ------------------------------------------------------------------
    // OBS-3 — statement-level DELETE failures must propagate
    // (security-analysis-2026-08-02 §11.3)
    // ------------------------------------------------------------------

    /// Forces every `DELETE session` in this database to fail at the
    /// **statement** level, which is the exact failure mode OBS-3 is about:
    /// the `.await` still returns `Ok(Response)`, and only `.check()` (or a
    /// `take()`) surfaces the error.
    ///
    /// §10.7/residual 2 recorded that "the repository takes a concrete
    /// `Surreal<C>` rather than a mockable trait, so there is no seam". That
    /// is true of the *connection*, but SurrealDB provides one inside the
    /// database: a `DEFINE EVENT … THEN THROW` on the DELETE event makes the
    /// server itself fail the statement. No mock, no fake — the real embedded
    /// engine returns the real error shape.
    async fn poison_session_deletes(db: &Surreal<surrealdb::engine::local::Db>) {
        db.query(
            "DEFINE EVENT session_delete_poison ON TABLE session \
             WHEN $event = 'DELETE' THEN { THROW 'poisoned delete' }",
        )
        .await
        .expect("define poison event")
        .check()
        .expect("poison event definition must itself succeed");
    }

    async fn seed_session(
        repo: &SurrealSessionRepository<surrealdb::engine::local::Db>,
        tenant_id: Uuid,
        user_id: Uuid,
        suffix: &str,
    ) -> Session {
        repo.create(CreateSession {
            tenant_id,
            user_id,
            token_hash: format!("hash-{suffix}"),
            ip_address: None,
            user_agent: None,
            expires_at: Utc::now() + Duration::hours(1),
            authenticated_at: Utc::now(),
            amr: vec![],
            browser_token_hash: None,
            lineage_id: None,
        })
        .await
        .unwrap()
    }

    /// OBS-3: all five session-deleting methods must return `Err` when the
    /// DELETE statement fails, instead of reporting a revocation that never
    /// happened. Before the fix, `invalidate`, `invalidate_user_sessions` and
    /// `cleanup_expired` returned `Ok` here.
    #[tokio::test]
    async fn every_delete_path_propagates_a_statement_level_failure() {
        let tenant_id = Uuid::new_v4();
        let user_id = Uuid::new_v4();

        // `invalidate`
        let db = setup_db().await;
        let repo = SurrealSessionRepository::new(db.clone());
        let s = seed_session(&repo, tenant_id, user_id, "a").await;
        poison_session_deletes(&db).await;
        assert!(
            repo.invalidate(tenant_id, s.id).await.is_err(),
            "invalidate must not report success when the DELETE statement failed"
        );

        // `consume`
        let db = setup_db().await;
        let repo = SurrealSessionRepository::new(db.clone());
        let s = seed_session(&repo, tenant_id, user_id, "b").await;
        poison_session_deletes(&db).await;
        assert!(
            repo.consume(tenant_id, s.id).await.is_err(),
            "consume must not report `false` (lost the race) for a failed statement"
        );

        // `invalidate_user_sessions`
        let db = setup_db().await;
        let repo = SurrealSessionRepository::new(db.clone());
        seed_session(&repo, tenant_id, user_id, "c").await;
        poison_session_deletes(&db).await;
        assert!(
            repo.invalidate_user_sessions(tenant_id, user_id)
                .await
                .is_err(),
            "invalidate_user_sessions must not report success when the DELETE failed"
        );

        // `invalidate_user_sessions_except`
        let db = setup_db().await;
        let repo = SurrealSessionRepository::new(db.clone());
        let keep = seed_session(&repo, tenant_id, user_id, "d").await;
        seed_session(&repo, tenant_id, user_id, "e").await;
        poison_session_deletes(&db).await;
        assert!(
            repo.invalidate_user_sessions_except(tenant_id, user_id, keep.id)
                .await
                .is_err(),
            "invalidate_user_sessions_except must not report `0 deleted` for a failed statement"
        );

        // `cleanup_expired`
        let db = setup_db().await;
        let repo = SurrealSessionRepository::new(db.clone());
        repo.create(CreateSession {
            tenant_id,
            user_id,
            token_hash: "hash-expired".into(),
            ip_address: None,
            user_agent: None,
            expires_at: Utc::now() - Duration::hours(1),
            authenticated_at: Utc::now(),
            amr: vec![],
            browser_token_hash: None,
            lineage_id: None,
        })
        .await
        .unwrap();
        poison_session_deletes(&db).await;
        assert!(
            repo.cleanup_expired(tenant_id).await.is_err(),
            "cleanup_expired must not return a pre-delete count when the DELETE failed"
        );
    }

    /// Residual 2 (cache-invalidation ordering) must survive OBS-3 making
    /// these paths fallible: the cache entry is dropped **before** the newly
    /// added `.check()`, so an erroring DELETE can never leave a positive
    /// "still valid" entry behind.
    ///
    /// This is the regression test §10.7 could not write — the poison event
    /// above supplies the failing step that did not previously exist.
    #[tokio::test]
    async fn cache_is_invalidated_before_the_fallible_step_on_every_path() {
        let tenant_id = Uuid::new_v4();
        let user_id = Uuid::new_v4();

        /// Builds a repo whose cache holds a live positive entry for each of
        /// `n` fresh sessions, optionally adds `expired` already-expired rows
        /// (which `cleanup_expired` needs in order to delete anything at all,
        /// and which are never cached because the cache is positive-only),
        /// then poisons DELETE.
        async fn armed(
            tenant_id: Uuid,
            user_id: Uuid,
            n: usize,
            expired: usize,
        ) -> (
            SurrealSessionRepository<surrealdb::engine::local::Db>,
            Arc<SessionValidationCache>,
            Vec<Session>,
        ) {
            let db = setup_db().await;
            let cache = Arc::new(SessionValidationCache::new(std::time::Duration::from_secs(
                300,
            )));
            let repo =
                SurrealSessionRepository::new(db.clone()).with_validation_cache(cache.clone());
            let mut sessions = Vec::new();
            for i in 0..n {
                let s = seed_session(&repo, tenant_id, user_id, &format!("{i}")).await;
                assert!(
                    repo.is_session_active_checked(tenant_id, s.id, s.user_id)
                        .await,
                    "session must warm the cache before the delete path runs"
                );
                sessions.push(s);
            }
            for i in 0..expired {
                repo.create(CreateSession {
                    tenant_id,
                    user_id,
                    token_hash: format!("hash-expired-{i}"),
                    ip_address: None,
                    user_agent: None,
                    expires_at: Utc::now() - Duration::hours(1),
                    authenticated_at: Utc::now(),
                    amr: vec![],
                    browser_token_hash: None,
                    lineage_id: None,
                })
                .await
                .unwrap();
            }
            assert_eq!(cache.len(), n, "cache must be warm");
            poison_session_deletes(&db).await;
            (repo, cache, sessions)
        }

        // `invalidate`
        let (repo, cache, sessions) = armed(tenant_id, user_id, 1, 0).await;
        assert!(repo.invalidate(tenant_id, sessions[0].id).await.is_err());
        assert_eq!(
            cache.len(),
            0,
            "invalidate: cache entry must be dropped even though the DELETE failed"
        );

        // `consume`
        let (repo, cache, sessions) = armed(tenant_id, user_id, 1, 0).await;
        assert!(repo.consume(tenant_id, sessions[0].id).await.is_err());
        assert_eq!(cache.len(), 0, "consume: cache entry must be dropped");

        // `invalidate_user_sessions`
        let (repo, cache, _) = armed(tenant_id, user_id, 2, 0).await;
        assert!(
            repo.invalidate_user_sessions(tenant_id, user_id)
                .await
                .is_err()
        );
        assert_eq!(
            cache.len(),
            0,
            "invalidate_user_sessions: all of the user's entries must be dropped"
        );

        // `invalidate_user_sessions_except` — the kept session stays cached by
        // design; every other entry must go.
        let (repo, cache, sessions) = armed(tenant_id, user_id, 2, 0).await;
        assert!(
            repo.invalidate_user_sessions_except(tenant_id, user_id, sessions[0].id)
                .await
                .is_err()
        );
        assert_eq!(
            cache.len(),
            1,
            "invalidate_user_sessions_except: only the deliberately kept session may remain"
        );

        // `cleanup_expired`
        let (repo, cache, _) = armed(tenant_id, user_id, 2, 1).await;
        assert!(repo.cleanup_expired(tenant_id).await.is_err());
        assert_eq!(
            cache.len(),
            0,
            "cleanup_expired: the tenant's entries must be dropped"
        );
    }

    /// A2/J2: `consume_by_token_hash` must return the session it removed,
    /// remove it, and refuse to remove it twice — the single-use gate, with
    /// the read-then-delete window gone.
    #[tokio::test]
    async fn consume_by_token_hash_returns_the_row_and_is_single_use() {
        let tenant_id = Uuid::new_v4();
        let user_id = Uuid::new_v4();
        let db = setup_db().await;
        let repo = SurrealSessionRepository::new(db);

        let seeded = seed_session(&repo, tenant_id, user_id, "rotate").await;

        let consumed = repo
            .consume_by_token_hash(tenant_id, "hash-rotate")
            .await
            .unwrap()
            .expect("the live session must be returned");
        assert_eq!(consumed.id, seeded.id, "the before-image is the session");
        assert_eq!(consumed.user_id, user_id, "…with its fields intact");

        assert!(
            repo.consume_by_token_hash(tenant_id, "hash-rotate")
                .await
                .unwrap()
                .is_none(),
            "a second consume of the same token must find nothing — this is \
             the single-use rotation guarantee"
        );
        assert!(
            repo.get_by_id(tenant_id, seeded.id).await.is_err(),
            "the row is gone"
        );
    }

    /// An unknown token is `None`, not an error — the caller maps both to the
    /// same generic auth failure, and an error here would be indistinguishable
    /// from a datastore fault.
    #[tokio::test]
    async fn consume_by_token_hash_misses_cleanly() {
        let db = setup_db().await;
        let repo = SurrealSessionRepository::new(db);

        assert!(
            repo.consume_by_token_hash(Uuid::new_v4(), "never-issued")
                .await
                .unwrap()
                .is_none()
        );
    }

    /// Tenant isolation: the token hash alone must never be enough. A
    /// same-hash collision across tenants must not let tenant B consume
    /// tenant A's session.
    #[tokio::test]
    async fn consume_by_token_hash_is_tenant_scoped() {
        let tenant_a = Uuid::new_v4();
        let tenant_b = Uuid::new_v4();
        let db = setup_db().await;
        let repo = SurrealSessionRepository::new(db);

        let a = seed_session(&repo, tenant_a, Uuid::new_v4(), "shared").await;

        assert!(
            repo.consume_by_token_hash(tenant_b, "hash-shared")
                .await
                .unwrap()
                .is_none(),
            "another tenant must not consume this session"
        );
        assert!(
            repo.get_by_id(tenant_a, a.id).await.is_ok(),
            "…and must not have deleted it either"
        );
    }

    /// I6: consuming a session drops its cached validity entry, so a
    /// rotated-away session cannot keep validating for the cache TTL.
    #[tokio::test]
    async fn consume_by_token_hash_invalidates_the_validation_cache() {
        let tenant_id = Uuid::new_v4();
        let db = setup_db().await;
        let cache = Arc::new(SessionValidationCache::new(std::time::Duration::from_secs(
            300,
        )));
        let repo = SurrealSessionRepository::new(db).with_validation_cache(cache.clone());

        let s = seed_session(&repo, tenant_id, Uuid::new_v4(), "cached").await;
        assert!(
            repo.is_session_active_checked(tenant_id, s.id, s.user_id)
                .await
        );
        assert_eq!(cache.len(), 1, "the positive answer is cached");

        repo.consume_by_token_hash(tenant_id, "hash-cached")
            .await
            .unwrap()
            .expect("consumed");

        assert_eq!(
            cache.len(),
            0,
            "the cached 'still valid' answer must not outlive the row"
        );
    }

    /// N-104: a read that began before a revocation answers its own request,
    /// but does not put the ended session back into the cache behind the drop.
    #[tokio::test]
    async fn a_read_overtaken_by_a_revocation_does_not_refill_the_cache() {
        let (tenant_id, user_id) = (Uuid::new_v4(), Uuid::new_v4());
        let cache = Arc::new(SessionValidationCache::new(std::time::Duration::from_secs(
            300,
        )));
        let repo =
            SurrealSessionRepository::new(setup_db().await).with_validation_cache(cache.clone());

        for revocation in 0..5 {
            let token = revocation.to_string();
            let s = seed_session(&repo, tenant_id, user_id, &token).await;
            let read = async {
                let row = repo.get_by_id(tenant_id, s.id).await.ok()?;
                // The revocation commits and drops its entry while the row read
                // above is still on its way to the cache.
                match revocation {
                    0 => repo.invalidate(tenant_id, s.id).await.unwrap(),
                    1 => assert!(repo.consume(tenant_id, s.id).await.unwrap()),
                    2 => repo
                        .invalidate_user_sessions(tenant_id, user_id)
                        .await
                        .unwrap(),
                    3 => {
                        repo.consume_by_token_hash(tenant_id, &s.token_hash)
                            .await
                            .unwrap()
                            .expect("consumed");
                    }
                    _ => {
                        repo.delete_tenant_sessions(tenant_id).await.unwrap();
                    }
                }
                Some((row, ()))
            };
            let answered = repo.read_usable(tenant_id, s.id, user_id, read).await;
            assert!(answered.is_some(), "the read came first");
            assert_eq!(cache.get(tenant_id, s.id, user_id), None, "{revocation}");
            assert!(
                !repo
                    .is_session_active_checked(tenant_id, s.id, user_id)
                    .await
            );
        }
    }

    /// Expiry is NOT filtered by the statement: an expired token must still be
    /// consumed (leaving it behind would let it be replayed until cleanup
    /// ran), with the caller rejecting it on the returned `expires_at`.
    #[tokio::test]
    async fn consume_by_token_hash_also_consumes_an_expired_session() {
        let tenant_id = Uuid::new_v4();
        let db = setup_db().await;
        let repo = SurrealSessionRepository::new(db);

        let expired = repo
            .create(CreateSession {
                tenant_id,
                user_id: Uuid::new_v4(),
                token_hash: "hash-expired".into(),
                ip_address: None,
                user_agent: None,
                expires_at: Utc::now() - Duration::hours(1),
                authenticated_at: Utc::now(),
                amr: vec![],
                browser_token_hash: None,
                lineage_id: None,
            })
            .await
            .unwrap();

        let consumed = repo
            .consume_by_token_hash(tenant_id, "hash-expired")
            .await
            .unwrap()
            .expect("an expired session is still returned…");
        assert!(
            consumed.expires_at < Utc::now(),
            "…carrying the expiry the caller rejects it on"
        );
        assert!(
            repo.get_by_id(tenant_id, expired.id).await.is_err(),
            "…and is removed, not left replayable"
        );
    }

    /// The happy path is unchanged by OBS-3: every delete path still returns
    /// `Ok`, still removes the rows, and still clears the cache. Guards
    /// against a `.check()` that rejects an ordinary successful DELETE.
    #[tokio::test]
    async fn delete_paths_still_succeed_and_clear_the_cache() {
        let tenant_id = Uuid::new_v4();
        let user_id = Uuid::new_v4();
        let db = setup_db().await;
        let cache = Arc::new(SessionValidationCache::new(std::time::Duration::from_secs(
            300,
        )));
        let repo = SurrealSessionRepository::new(db).with_validation_cache(cache.clone());

        let a = seed_session(&repo, tenant_id, user_id, "1").await;
        let b = seed_session(&repo, tenant_id, user_id, "2").await;
        let c = seed_session(&repo, tenant_id, user_id, "3").await;
        for s in [&a, &b, &c] {
            assert!(
                repo.is_session_active_checked(tenant_id, s.id, s.user_id)
                    .await
            );
        }
        assert_eq!(cache.len(), 3);

        repo.invalidate(tenant_id, a.id).await.unwrap();
        assert!(repo.get_by_id(tenant_id, a.id).await.is_err());
        assert_eq!(cache.len(), 2);

        assert!(repo.consume(tenant_id, b.id).await.unwrap());
        assert!(
            !repo.consume(tenant_id, b.id).await.unwrap(),
            "second consume of the same session must lose the single-use race"
        );
        assert_eq!(cache.len(), 1);

        assert_eq!(
            repo.invalidate_user_sessions_except(tenant_id, user_id, c.id)
                .await
                .unwrap(),
            0,
            "c is the only session left and it is the one being kept"
        );
        repo.invalidate_user_sessions(tenant_id, user_id)
            .await
            .unwrap();
        assert!(repo.get_by_id(tenant_id, c.id).await.is_err());
        assert_eq!(cache.len(), 0);

        // `cleanup_expired` over an empty/all-fresh table still succeeds.
        assert_eq!(repo.cleanup_expired(tenant_id).await.unwrap(), 0);
    }

    // ------------------------------------------------------------------
    // SA-06 (N7, SR16-1) — the credential version a session is written under
    // ------------------------------------------------------------------

    async fn seed_user(db: &Surreal<surrealdb::engine::local::Db>, tenant_id: Uuid) -> Uuid {
        use axiam_core::models::user::CreateUser;
        use axiam_core::repository::UserRepository;
        crate::repository::user::SurrealUserRepository::new(db.clone())
            .create(CreateUser {
                tenant_id,
                username: "alice".into(),
                email: "alice@example.com".into(),
                password: axiam_test_support::test_password(),
                metadata: None,
            })
            .await
            .unwrap()
            .id
    }

    async fn change_credential(db: &Surreal<surrealdb::engine::local::Db>, t: Uuid, u: Uuid) {
        use axiam_core::models::user::UpdateUser;
        use axiam_core::repository::UserRepository;
        crate::repository::user::SurrealUserRepository::new(db.clone())
            .update(
                t,
                u,
                UpdateUser {
                    password_hash: Some("$argon2id$changed".into()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
    }

    fn input(tenant_id: Uuid, user_id: Uuid, suffix: &str) -> CreateSession {
        CreateSession {
            tenant_id,
            user_id,
            token_hash: format!("hash-{suffix}"),
            ip_address: None,
            user_agent: None,
            expires_at: Utc::now() + Duration::hours(1),
            authenticated_at: Utc::now(),
            amr: vec![],
            browser_token_hash: None,
            lineage_id: None,
        }
    }

    /// A version-checked write stores the version it checked, an unchecked one
    /// stores none, and a moved version is refused as invalid credentials with
    /// nothing written (the marker is recognised through `thrown`, QR16-3).
    #[tokio::test]
    async fn a_version_checked_session_stores_its_version_and_a_moved_one_is_refused() {
        let tenant_id = Uuid::new_v4();
        let db = setup_db().await;
        let user_id = seed_user(&db, tenant_id).await;
        let repo = SurrealSessionRepository::new(db.clone());

        let legacy = repo
            .create(input(tenant_id, user_id, "unchecked"))
            .await
            .unwrap();
        assert_eq!(legacy.credential_version, None);

        let first = repo
            .create_if_credential_version(input(tenant_id, user_id, "v0"), 0)
            .await
            .unwrap();
        assert_eq!(first.credential_version, Some(0));
        let read_back = repo.get_by_id(tenant_id, first.id).await.unwrap();
        assert_eq!(read_back.credential_version, Some(0));

        change_credential(&db, tenant_id, user_id).await;
        let err = repo
            .create_if_credential_version(input(tenant_id, user_id, "stale"), 0)
            .await
            .expect_err("the user's version moved");
        assert!(
            matches!(&err, AxiamError::AuthenticationFailed { reason } if reason == "invalid credentials"),
            "{err:?}"
        );
        assert!(
            repo.get_by_token_hash(tenant_id, "hash-stale")
                .await
                .is_err(),
            "nothing may be written for a refused version"
        );
        let second = repo
            .create_if_credential_version(input(tenant_id, user_id, "v1"), 1)
            .await
            .unwrap();
        assert_eq!(second.credential_version, Some(1));
    }

    /// The session a password change deliberately keeps takes the user's
    /// current version, in the same transaction that deletes the others, so it
    /// can still rotate; the others are gone.
    #[tokio::test]
    async fn invalidate_user_sessions_except_re_stamps_the_kept_session() {
        let tenant_id = Uuid::new_v4();
        let db = setup_db().await;
        let user_id = seed_user(&db, tenant_id).await;
        let repo = SurrealSessionRepository::new(db.clone());

        let kept = repo
            .create_if_credential_version(input(tenant_id, user_id, "kept"), 0)
            .await
            .unwrap();
        repo.create_if_credential_version(input(tenant_id, user_id, "other"), 0)
            .await
            .unwrap();
        change_credential(&db, tenant_id, user_id).await;

        let deleted = repo
            .invalidate_user_sessions_except(tenant_id, user_id, kept.id)
            .await
            .unwrap();
        assert_eq!(deleted, 1);
        let live = repo.list_by_user(tenant_id, user_id).await.unwrap();
        assert_eq!(live.len(), 1);
        assert_eq!(live[0].id, kept.id);
        assert_eq!(live[0].credential_version, Some(1));
    }

    /// QR16-3: a stored value echoed in an error must not read as the marker.
    #[test]
    fn the_credential_version_marker_is_matched_only_as_a_throw() {
        assert!(thrown(
            &format!("An error occurred: {CREDENTIAL_VERSION_MOVED}"),
            CREDENTIAL_VERSION_MOVED
        ));
        assert!(!thrown(
            &format!("Database index `x` already contains [{CREDENTIAL_VERSION_MOVED}]"),
            CREDENTIAL_VERSION_MOVED
        ));
    }
}
