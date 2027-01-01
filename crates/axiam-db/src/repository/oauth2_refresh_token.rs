//! SurrealDB implementation of [`RefreshTokenRepository`].

use axiam_core::error::AxiamResult;
use axiam_core::id::new_id;
use axiam_core::models::oauth2_client::{CreateRefreshToken, RefreshToken};
use axiam_core::models::session::Amr;
use axiam_core::repository::RefreshTokenRepository;
use chrono::{DateTime, Utc};
use surrealdb::Connection;
use surrealdb_types::SurrealValue;
use uuid::Uuid;

use crate::error::DbError;
use crate::handle::DbHandle;

/// Parse an optional stored session id.
///
/// Absent and empty both mean "no session": SurrealDB writes `NONE` as absent,
/// and a row migrated from the pre-v28 shape can carry `""`. Treating that as a
/// parse failure would make an old refresh token unreadable rather than merely
/// session-less.
fn parse_opt_session(raw: Option<&str>) -> Result<Option<Uuid>, DbError> {
    match raw {
        None | Some("") => Ok(None),
        Some(v) => Uuid::parse_str(v)
            .map(Some)
            .map_err(|e| DbError::Migration(format!("invalid session UUID: {e}"))),
    }
}
use crate::helpers::{retry_on_write_conflict, take_first_or_not_found};

/// The pre-v115 decode path for a refresh token's lineage (#844).
///
/// A stored lineage is taken as it is. An absent one is the row's
/// `session_id`: before v115 a grant belonged to exactly the session it was
/// issued under, and a new lineage is keyed by the id of the session that
/// starts it — so that is the lineage the row is in, the value rotation copies
/// forward, and the value [`RefreshTokenRepository::revoke_all_for_lineage`]
/// matches the row by.
fn decode_lineage(stored: Option<&str>, session_id: Option<Uuid>) -> Result<Option<Uuid>, DbError> {
    Ok(parse_opt_session(stored)?.or(session_id))
}

/// The family of a grant without a session (TA-08). A row written before v157
/// has none and reads as its `user_id`, the one value that all rows which could
/// be its successor share; [`RefreshToken::family_id`] says what that means.
fn decode_family(
    stored: Option<&str>,
    session_id: Option<Uuid>,
    user_id: Option<Uuid>,
) -> Result<Option<Uuid>, DbError> {
    let stored = parse_opt_session(stored)?;
    Ok(stored.or(user_id.filter(|_| session_id.is_none())))
}

/// The statement a new token's `$lineage` is resolved by, in the query that
/// creates it, when the caller did not supply one (#844).
///
/// In order: the live session's lineage (a row written before v115 is its
/// own); else the lineage the session's participant record captured when the
/// authorization code was issued — the case of a code redeemed after the
/// browser's session rotated, which is a minute's window by default; else the
/// session id itself, which is the pre-#844 scope and never wider.
const RESOLVE_LINEAGE: &str = "LET $lineage = \
     array::first((SELECT VALUE lineage_id ?? meta::id(id) \
         FROM type::record('session', $session_id) WHERE tenant_id = $tenant_id)) \
     ?? array::first((SELECT VALUE lineage_id FROM session_client \
         WHERE tenant_id = $tenant_id AND session_id = $session_id \
           AND lineage_id != NONE LIMIT 1)) \
     ?? $session_id;";

/// One row `delete_expired` removed; only its number is read.
#[derive(Debug, SurrealValue)]
struct RemovedRow {
    #[allow(dead_code)]
    record_id: String,
}

#[derive(Debug, SurrealValue)]
struct RefreshTokenRow {
    tenant_id: String,
    token_hash: String,
    client_id: String,
    user_id: Option<String>,
    scopes: Vec<String>,
    #[surreal(default)]
    session_id: Option<String>,
    expires_at: DateTime<Utc>,
    revoked: bool,
    created_at: DateTime<Utc>,
    /// T-254 — see [`RefreshToken::rotated_at`]. Absent on every row written
    /// before schema v60, and `#[surreal(default)]` is what lets such a row
    /// still decode.
    #[surreal(default)]
    rotated_at: Option<DateTime<Utc>>,
    /// T-241 — see [`RefreshToken::requested_userinfo_claims`]. Absent on
    /// every row written before schema v61; `None` decodes to the empty
    /// vector, which is a refreshed token with no `axiam_requested_claims` —
    /// exactly what such a row produced before the column existed.
    #[surreal(default)]
    requested_userinfo_claims: Option<Vec<String>>,
    /// T21.3 / RFC 8707 — see [`RefreshToken::resource`]. Absent on every row
    /// written before schema v63, which is the honest value: those grants
    /// named no resource, and a refresh of one mints `axiam:user` exactly as
    /// it always did.
    #[surreal(default)]
    resource: Option<String>,
    /// X7.2 / D-9 — see [`RefreshToken::auth_time`]. Absent on every row
    /// written before schema v68, which is how the refresh grant recognises a
    /// row it must fall back to the live-session lookup for.
    #[surreal(default)]
    auth_time: Option<DateTime<Utc>>,
    /// X7.2 / D-9 — see [`RefreshToken::acr`].
    #[surreal(default)]
    acr: Option<String>,
    /// X7.2 / D-9 — see [`RefreshToken::amr`]. `None` decodes to the empty
    /// list: no methods, the strict reading.
    #[surreal(default)]
    amr: Option<Vec<String>>,
    /// #681 — see [`RefreshToken::dpop_jkt`]. Absent on every row written
    /// before schema v109: such a token is bound to no key.
    #[surreal(default)]
    dpop_jkt: Option<String>,
    /// #844 — see [`RefreshToken::lineage_id`]. Absent on every row written
    /// before schema v115; [`decode_lineage`] reads that as `session_id`.
    #[surreal(default)]
    lineage_id: Option<String>,
    /// TA-08 — see [`decode_family`].
    #[surreal(default)]
    family_id: Option<String>,
    /// TA-19 — see [`RefreshToken::approved_singly`].
    #[surreal(default)]
    approved_singly: Option<bool>,
}

#[derive(Debug, SurrealValue)]
struct RefreshTokenRowWithId {
    record_id: String,
    tenant_id: String,
    token_hash: String,
    client_id: String,
    user_id: Option<String>,
    scopes: Vec<String>,
    #[surreal(default)]
    session_id: Option<String>,
    expires_at: DateTime<Utc>,
    revoked: bool,
    created_at: DateTime<Utc>,
    /// T-254 — see [`RefreshToken::rotated_at`].
    #[surreal(default)]
    rotated_at: Option<DateTime<Utc>>,
    /// T-241 — see [`RefreshToken::requested_userinfo_claims`].
    #[surreal(default)]
    requested_userinfo_claims: Option<Vec<String>>,
    /// T21.3 / RFC 8707 — see [`RefreshToken::resource`]. Absent on every row
    /// written before schema v63, which is the honest value: those grants
    /// named no resource, and a refresh of one mints `axiam:user` exactly as
    /// it always did.
    #[surreal(default)]
    resource: Option<String>,
    /// X7.2 / D-9 — see [`RefreshToken::auth_time`]. Absent on every row
    /// written before schema v68, which is how the refresh grant recognises a
    /// row it must fall back to the live-session lookup for.
    #[surreal(default)]
    auth_time: Option<DateTime<Utc>>,
    /// X7.2 / D-9 — see [`RefreshToken::acr`].
    #[surreal(default)]
    acr: Option<String>,
    /// X7.2 / D-9 — see [`RefreshToken::amr`]. `None` decodes to the empty
    /// list: no methods, the strict reading.
    #[surreal(default)]
    amr: Option<Vec<String>>,
    /// #681 — see [`RefreshToken::dpop_jkt`]. Absent on every row written
    /// before schema v109: such a token is bound to no key.
    #[surreal(default)]
    dpop_jkt: Option<String>,
    /// #844 — see [`RefreshToken::lineage_id`]. Absent on every row written
    /// before schema v115; [`decode_lineage`] reads that as `session_id`.
    #[surreal(default)]
    lineage_id: Option<String>,
    /// TA-08 — see [`decode_family`].
    #[surreal(default)]
    family_id: Option<String>,
    /// TA-19 — see [`RefreshToken::approved_singly`].
    #[surreal(default)]
    approved_singly: Option<bool>,
}

impl RefreshTokenRowWithId {
    fn try_into_refresh_token(self) -> Result<RefreshToken, DbError> {
        let id = Uuid::parse_str(&self.record_id)
            .map_err(|e| DbError::Migration(format!("invalid UUID: {e}")))?;
        let tenant_id = Uuid::parse_str(&self.tenant_id)
            .map_err(|e| DbError::Migration(format!("invalid tenant UUID: {e}")))?;
        let session_id = parse_opt_session(self.session_id.as_deref())?;
        let user_id = self
            .user_id
            .map(|uid| {
                Uuid::parse_str(&uid)
                    .map_err(|e| DbError::Migration(format!("invalid user UUID: {e}")))
            })
            .transpose()?;

        Ok(RefreshToken {
            id,
            tenant_id,
            token_hash: self.token_hash,
            client_id: self.client_id,
            user_id,
            scopes: self.scopes,
            session_id,
            lineage_id: decode_lineage(self.lineage_id.as_deref(), session_id)?,
            family_id: decode_family(self.family_id.as_deref(), session_id, user_id)?,
            approved_singly: self.approved_singly.unwrap_or(session_id.is_none()),
            expires_at: self.expires_at,
            revoked: self.revoked,
            created_at: self.created_at,
            rotated_at: self.rotated_at,
            requested_userinfo_claims: self.requested_userinfo_claims.unwrap_or_default(),
            resource: self.resource,
            auth_time: self.auth_time,
            acr: self.acr,
            amr: self
                .amr
                .map(|raw| Amr::decode_list(&raw))
                .unwrap_or_default(),
            dpop_jkt: self.dpop_jkt,
        })
    }
}

/// SurrealDB implementation of the RefreshToken repository.
pub struct SurrealRefreshTokenRepository<C: Connection> {
    db: DbHandle<C>,
}

// Manual Clone impl (not derive): avoids the spurious `C: Clone` bound that
// blocks cloning under generic `C: Connection` callers. Matches SurrealUserRepository.
impl<C: Connection> Clone for SurrealRefreshTokenRepository<C> {
    fn clone(&self) -> Self {
        Self {
            db: self.db.clone(),
        }
    }
}

impl<C: Connection> SurrealRefreshTokenRepository<C> {
    pub fn new(db: impl Into<DbHandle<C>>) -> Self {
        let db = db.into();
        Self { db }
    }
}

impl<C: Connection> SurrealRefreshTokenRepository<C> {
    /// TA-07 — delete grants that a redemption would still turn into a refresh
    /// token. Committed on its own, before the tokens are revoked: a redemption
    /// writes its token first and then looks for the grant, so it is found by
    /// one or the other. In one transaction with the revocation both could miss.
    async fn void_grants(
        &self,
        statements: &'static str,
        ids: &[(&'static str, String)],
    ) -> AxiamResult<()> {
        retry_on_write_conflict(|| async {
            let db = self.db.current();
            let mut query = db.query(statements);
            for (name, value) in ids {
                query = query.bind((*name, value.clone()));
            }
            query.await?.check()?;
            Ok::<(), DbError>(())
        })
        .await?;
        Ok(())
    }

    /// Run `UPDATE … RETURN AFTER` statements and count the rows they changed.
    ///
    /// N-097 — retried on a write conflict. A revocation collides with the
    /// rotation of a token it revokes, and giving up would leave the successor
    /// live: exactly the token it is after. A conflicted statement commits
    /// nothing, and the retry sees what the rotation wrote.
    async fn update_counting(
        &self,
        statements: &'static str,
        ids: &[(&'static str, String)],
    ) -> AxiamResult<u64> {
        let changed = retry_on_write_conflict(|| async {
            let db = self.db.current();
            let mut query = db.query(statements);
            for (name, value) in ids {
                query = query.bind((*name, value.clone()));
            }
            // Checked: a statement that failed must not count as "none to revoke".
            let mut result = query.await?.check()?;
            let mut changed = 0;
            for index in 0..result.num_statements() {
                let rows: Vec<RefreshTokenRow> = result.take(index)?;
                changed += rows.len() as u64;
            }
            Ok::<_, DbError>(changed)
        })
        .await?;
        Ok(changed)
    }

    /// [`Self::update_counting`] for one token: `NotFound` when no row matched.
    async fn retire(
        &self,
        statement: &'static str,
        tenant_id: Uuid,
        token_hash: &str,
        grace_until: Option<DateTime<Utc>>,
    ) -> AxiamResult<()> {
        let rows = retry_on_write_conflict(|| async {
            let mut result = self
                .db
                .current()
                .query(statement)
                .bind(("tenant_id", tenant_id.to_string()))
                .bind(("token_hash", token_hash.to_owned()))
                .bind(("grace_until", grace_until))
                .await?
                .check()?;
            let rows: Vec<RefreshTokenRow> = result.take(0)?;
            Ok::<_, DbError>(rows)
        })
        .await?;
        take_first_or_not_found(
            rows,
            "oauth2_refresh_token",
            &format!("token_hash={token_hash}"),
        )?;
        Ok(())
    }

    /// Revoke every refresh token of a tenant — with its sessions, the first
    /// step of a tenant deletion (#523, D-4) and of a suspension (SA-13).
    /// Returns how many were live.
    ///
    /// TA-07 — the tenant's device grants and sign-in handoff codes are deleted
    /// first: they name no session whose end would void them, and would be good
    /// again once the tenant is active again.
    ///
    /// # Errors
    ///
    /// A datastore failure, including a statement-level one.
    pub async fn revoke_all_for_tenant(&self, tenant_id: Uuid) -> AxiamResult<u64> {
        self.void_grants(
            "DELETE device_grant WHERE tenant_id = $tenant_id; \
             DELETE sso_handoff_code WHERE tenant_id = $tenant_id",
            &[("tenant_id", tenant_id.to_string())],
        )
        .await?;
        let revoked = retry_on_write_conflict(|| async {
            let mut result = self
                .db
                .current()
                .query(
                    "SELECT count() AS total FROM oauth2_refresh_token \
                         WHERE tenant_id = $tenant_id AND revoked = false GROUP ALL; \
                     UPDATE oauth2_refresh_token SET revoked = true \
                         WHERE tenant_id = $tenant_id AND revoked = false",
                )
                .bind(("tenant_id", tenant_id.to_string()))
                .await?
                .check()?;
            let counted: Vec<crate::helpers::CountRow> = result.take(0)?;
            Ok::<_, DbError>(counted.first().map_or(0, |r| r.total))
        })
        .await?;
        Ok(revoked)
    }

    /// TA-19 — end what one user granted to one client: delete the codes,
    /// device grants and CIBA requests, redeemed ones included, then revoke the
    /// refresh tokens. Returns how many of those were live. Idempotent.
    ///
    /// The order matters to a redemption in flight. It writes its refresh token
    /// and then looks for what it rests on (the consent record for a code, its
    /// own row for a device grant or a CIBA request), so either it finds that
    /// gone or the revocation here finds the token. The consent record must be
    /// gone before this is called.
    ///
    /// # Errors
    ///
    /// A datastore failure, including a statement-level one. What was ended
    /// until then stays ended; call again for the rest.
    pub async fn revoke_all_for_user_and_client(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        client_id: &str,
    ) -> AxiamResult<u64> {
        let ids = [
            ("tenant_id", tenant_id.to_string()),
            ("user_id", user_id.to_string()),
            ("client_id", client_id.to_owned()),
        ];
        self.void_grants(
            "DELETE oauth2_auth_code WHERE tenant_id = $tenant_id \
                 AND user_id = $user_id AND client_id = $client_id; \
             DELETE device_grant WHERE tenant_id = $tenant_id \
                 AND user_id = $user_id AND client_id = $client_id; \
             DELETE ciba_request WHERE tenant_id = $tenant_id \
                 AND user_id = $user_id AND client_id = $client_id",
            &ids,
        )
        .await?;
        // The index by name, as in `revoke_family`: the planner would also read
        // every token of the client.
        self.update_counting(
            "UPDATE oauth2_refresh_token WITH INDEX idx_refresh_token_user_client \
             SET revoked = true \
             WHERE tenant_id = $tenant_id \
               AND user_id = $user_id \
               AND client_id = $client_id \
               AND revoked = false \
             RETURN AFTER",
            &ids,
        )
        .await
    }
}

impl<C: Connection> RefreshTokenRepository for SurrealRefreshTokenRepository<C> {
    async fn create(&self, input: CreateRefreshToken) -> AxiamResult<RefreshToken> {
        let id = new_id();
        let id_str = id.to_string();

        let user_id_str = input.user_id.map(|u| u.to_string());

        // #844: the lineage is the caller's when it has one (rotation copies
        // the predecessor's), NONE for a grant with no session behind it, and
        // otherwise resolved from the session in this same query — so an
        // issue path costs no extra round trip and none of them has to know.
        let lineage = match (input.lineage_id, input.session_id) {
            (Some(_), _) => "LET $lineage = $lineage_in;",
            (None, None) => "LET $lineage = NONE;",
            (None, Some(_)) => RESOLVE_LINEAGE,
        };
        // TA-08: a grant without a session starts a family here, so no issue
        // path can forget it.
        let family_id = input
            .family_id
            .or_else(|| input.session_id.is_none().then(new_id));

        let result = self
            .db
            .current()
            .query(format!(
                "{lineage} \
                 CREATE type::record('oauth2_refresh_token', $id) SET \
                 tenant_id = $tenant_id, \
                 token_hash = $token_hash, \
                 client_id = $client_id, \
                 user_id = $user_id, \
                 scopes = $scopes, \
                 session_id = $session_id, \
                 requested_userinfo_claims = $requested_userinfo_claims, \
                 resource = $resource, \
                 auth_time = $auth_time, \
                 acr = $acr, \
                 amr = $amr, \
                 dpop_jkt = $dpop_jkt, \
                 lineage_id = $lineage, \
                 family_id = $family_id, \
                 approved_singly = $approved_singly, \
                 expires_at = $expires_at, \
                 revoked = false"
            ))
            .bind(("id", id_str.clone()))
            .bind(("lineage_in", input.lineage_id.map(|l| l.to_string())))
            .bind(("tenant_id", input.tenant_id.to_string()))
            .bind(("token_hash", input.token_hash.clone()))
            .bind(("client_id", input.client_id.clone()))
            .bind(("user_id", user_id_str))
            .bind(("scopes", input.scopes))
            .bind(("session_id", input.session_id.map(|id| id.to_string())))
            .bind(("requested_userinfo_claims", input.requested_userinfo_claims))
            .bind(("resource", input.resource))
            .bind(("auth_time", input.auth_time))
            .bind(("acr", input.acr))
            .bind(("amr", Amr::encode_list(&input.amr)))
            .bind(("dpop_jkt", input.dpop_jkt))
            .bind(("family_id", family_id.map(|f| f.to_string())))
            .bind(("approved_singly", input.approved_singly))
            .bind(("expires_at", input.expires_at))
            .await
            .map_err(DbError::from)?;

        let mut result = result
            .check()
            .map_err(|e| DbError::Migration(e.to_string()))?;

        // Statement index 1: the CREATE (index 0 is the `LET`).
        let rows: Vec<RefreshTokenRow> = result.take(1).map_err(DbError::from)?;
        let row = take_first_or_not_found(rows, "oauth2_refresh_token", &id_str)?;

        let tenant_id = Uuid::parse_str(&row.tenant_id)
            .map_err(|e| DbError::Migration(format!("invalid tenant UUID: {e}")))?;
        let session_id = parse_opt_session(row.session_id.as_deref())?;
        let user_id = row
            .user_id
            .map(|uid| {
                Uuid::parse_str(&uid)
                    .map_err(|e| DbError::Migration(format!("invalid user UUID: {e}")))
            })
            .transpose()?;

        Ok(RefreshToken {
            id,
            tenant_id,
            token_hash: row.token_hash,
            client_id: row.client_id,
            user_id,
            scopes: row.scopes,
            session_id,
            lineage_id: decode_lineage(row.lineage_id.as_deref(), session_id)?,
            family_id: decode_family(row.family_id.as_deref(), session_id, user_id)?,
            approved_singly: row.approved_singly.unwrap_or(session_id.is_none()),
            expires_at: row.expires_at,
            revoked: row.revoked,
            created_at: row.created_at,
            rotated_at: row.rotated_at,
            requested_userinfo_claims: row.requested_userinfo_claims.unwrap_or_default(),
            resource: row.resource,
            auth_time: row.auth_time,
            acr: row.acr,
            amr: row
                .amr
                .map(|raw| Amr::decode_list(&raw))
                .unwrap_or_default(),
            dpop_jkt: row.dpop_jkt,
        })
    }

    async fn get_by_token_hash(
        &self,
        tenant_id: Uuid,
        token_hash: &str,
    ) -> AxiamResult<RefreshToken> {
        let token_hash_owned = token_hash.to_string();
        let tenant_id_str = tenant_id.to_string();

        let mut result = self
            .db
            .current()
            .query(
                "SELECT *, meta::id(id) AS record_id \
                 FROM oauth2_refresh_token \
                 WHERE tenant_id = $tenant_id \
                   AND token_hash = $token_hash \
                   AND revoked = false \
                   AND expires_at > time::now() \
                 LIMIT 1",
            )
            .bind(("tenant_id", tenant_id_str))
            .bind(("token_hash", token_hash_owned.clone()))
            .await
            .map_err(DbError::from)?;

        let rows: Vec<RefreshTokenRowWithId> = result.take(0).map_err(DbError::from)?;
        let row = take_first_or_not_found(
            rows,
            "oauth2_refresh_token",
            &format!("token_hash={token_hash_owned}"),
        )?;

        row.try_into_refresh_token().map_err(Into::into)
    }

    async fn revoke(&self, tenant_id: Uuid, token_hash: &str) -> AxiamResult<()> {
        // Only revoke tokens that are not already revoked — this
        // provides atomic single-use semantics for refresh token
        // rotation.  If no rows are updated (token already revoked or
        // not found) we return NotFound so callers can detect
        // concurrent use.
        self.retire(
            "UPDATE oauth2_refresh_token SET revoked = true \
             WHERE tenant_id = $tenant_id \
               AND token_hash = $token_hash \
               AND revoked = false \
             RETURN AFTER",
            tenant_id,
            token_hash,
            None,
        )
        .await
    }

    async fn supersede(
        &self,
        tenant_id: Uuid,
        token_hash: &str,
        grace_until: chrono::DateTime<chrono::Utc>,
    ) -> AxiamResult<()> {
        // `expires_at < $grace_until` in the SET, not just in the WHERE: the
        // trait's one-way rule. The WHERE decides *whether* this token is still
        // live; the conditional in the SET decides that the write can only ever
        // bring the expiry forward, so a caller who passes a distant instant
        // shortens nothing and lengthens nothing either.
        //
        // `revoked = false` in the WHERE keeps the single-use race closed
        // exactly as `revoke` does: two concurrent rotations of the same token
        // cannot both find a live row, and the loser still gets NotFound.
        //
        // T-254: `rotated_at` is stamped in the SAME statement. The grace
        // window is the one case where a retired token stays redeemable, so
        // the only thing that tells the honest retry from a replay is that the
        // row records having a successor. A second write to set it could be
        // lost — and what it would leave behind is a rotated token that does
        // not say so, which is precisely the blind spot T-254 is about.
        //
        // Unconditional, unlike the expiry: a token rotated twice inside one
        // window was rotated most recently now, and that is the instant an
        // operator correlating an audit row wants.
        self.retire(
            "UPDATE oauth2_refresh_token SET \
             expires_at = IF expires_at < $grace_until THEN expires_at ELSE $grace_until END, \
             rotated_at = time::now() \
             WHERE tenant_id = $tenant_id \
               AND token_hash = $token_hash \
               AND revoked = false \
               AND expires_at > time::now() \
             RETURN AFTER",
            tenant_id,
            token_hash,
            Some(grace_until),
        )
        .await
    }

    async fn revoke_rotated(&self, tenant_id: Uuid, token_hash: &str) -> AxiamResult<()> {
        // The rotation path for every client that is not `fapi2` (T-254), and
        // the behaviour every client had before 065f37c: the predecessor is
        // revoked outright and a second presentation finds no live row.
        //
        // Two differences from `revoke`, both deliberate. `rotated_at` is
        // stamped, so `find_rotated` can later say that a refused presentation
        // was a *replay* rather than an ordinary stale credential. And the
        // WHERE carries `expires_at > time::now()` as `supersede`'s does: the
        // guard that keeps two concurrent rotations from both finding a live
        // row is the same guard on both lanes, so the loser gets NotFound and
        // the single-use race stays closed whichever profile the client is on.
        self.retire(
            "UPDATE oauth2_refresh_token SET \
             revoked = true, \
             rotated_at = time::now() \
             WHERE tenant_id = $tenant_id \
               AND token_hash = $token_hash \
               AND revoked = false \
               AND expires_at > time::now() \
             RETURN AFTER",
            tenant_id,
            token_hash,
            None,
        )
        .await
    }

    async fn find_rotated(
        &self,
        tenant_id: Uuid,
        token_hash: &str,
    ) -> AxiamResult<Option<RefreshToken>> {
        let token_hash_owned = token_hash.to_string();

        // Neither `revoked` nor `expires_at` is filtered — a replay of a token
        // that has since run out is still a replay — but `rotated_at` must be
        // set, which is what keeps a credential revoked at logout from being
        // filed as one.
        let mut result = self
            .db
            .current()
            .query(
                "SELECT *, meta::id(id) AS record_id \
                 FROM oauth2_refresh_token \
                 WHERE tenant_id = $tenant_id \
                   AND token_hash = $token_hash \
                   AND rotated_at != NONE \
                 LIMIT 1",
            )
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("token_hash", token_hash_owned))
            .await
            .map_err(DbError::from)?;

        let rows: Vec<RefreshTokenRowWithId> = result.take(0).map_err(DbError::from)?;
        rows.into_iter()
            .next()
            .map(|row| row.try_into_refresh_token().map_err(Into::into))
            .transpose()
    }

    async fn revoke_all_for_user(&self, tenant_id: Uuid, user_id: Uuid) -> AxiamResult<u64> {
        self.void_grants(
            "DELETE device_grant WHERE tenant_id = $tenant_id AND user_id = $user_id",
            &[
                ("tenant_id", tenant_id.to_string()),
                ("user_id", user_id.to_string()),
            ],
        )
        .await?;
        // Revoke all non-revoked tokens for the user atomically. Skip already-revoked
        // tokens so the returned count reflects only newly-revoked tokens.
        // RETURN AFTER gives us the updated rows for counting.
        self.update_counting(
            "UPDATE oauth2_refresh_token SET revoked = true \
             WHERE tenant_id = $tenant_id \
               AND user_id = $user_id \
               AND revoked = false \
             RETURN AFTER",
            &[
                ("tenant_id", tenant_id.to_string()),
                ("user_id", user_id.to_string()),
            ],
        )
        .await
    }

    async fn revoke_all_for_session(&self, tenant_id: Uuid, session_id: Uuid) -> AxiamResult<u64> {
        // G-C (#818): the family a refused replay revokes is the session's,
        // not the user's. One statement, so the count is what this call
        // revoked and a second call (a second replay) revokes none.
        // `rotated_at` is left as it is — see the trait.
        self.update_counting(
            "UPDATE oauth2_refresh_token SET revoked = true \
             WHERE tenant_id = $tenant_id \
               AND session_id = $session_id \
               AND revoked = false \
             RETURN AFTER",
            &[
                ("tenant_id", tenant_id.to_string()),
                ("session_id", session_id.to_string()),
            ],
        )
        .await
    }

    async fn revoke_family(&self, token: &RefreshToken) -> AxiamResult<u64> {
        let Some(family_id) = token.family_id else {
            return Ok(0);
        };
        let ids = [
            ("tenant_id", token.tenant_id.to_string()),
            ("client_id", token.client_id.clone()),
            ("family_id", family_id.to_string()),
        ];
        // Rows from before v157 first, the named family second. A rotation
        // turns the one into the other, so in the opposite order a token that
        // is rotated between the two statements would be seen by neither.
        let unnamed = if token.user_id == Some(family_id) {
            self.update_counting(
                "UPDATE oauth2_refresh_token SET revoked = true \
                 WHERE tenant_id = $tenant_id \
                   AND client_id = $client_id \
                   AND user_id = $family_id \
                   AND !session_id \
                   AND !family_id \
                   AND revoked = false \
                 RETURN AFTER",
                &ids,
            )
            .await?
        } else {
            0
        };
        // The index by name: left alone, the planner also reads every token
        // of the client, and a client can cause replays.
        let named = self
            .update_counting(
                "UPDATE oauth2_refresh_token WITH INDEX idx_refresh_token_family \
                 SET revoked = true \
                 WHERE tenant_id = $tenant_id \
                   AND family_id = $family_id \
                   AND client_id = $client_id \
                   AND revoked = false \
                 RETURN AFTER",
                &ids,
            )
            .await?;
        Ok(unnamed + named)
    }

    async fn revoke_all_for_lineage(
        &self,
        tenant_id: Uuid,
        lineage_id: Uuid,
        session_id: Uuid,
    ) -> AxiamResult<u64> {
        // #844 (D-N43): two statements, one round trip, each on an index —
        // `(tenant_id, lineage_id)` and `(tenant_id, session_id)` — rather than
        // one `OR` the planner may answer with a scan.
        //
        // The second covers what the first cannot see: rows written before
        // v115 (and by an older binary during a rolling upgrade) carry no
        // lineage, and theirs is their `session_id` — so a row issued under
        // the lineage's first session matches `session_id = $lineage_id`, and
        // one issued under the session being logged out matches
        // `session_id = $session_id`. Every row either clause reaches is in
        // this lineage, so neither widens the scope beyond it.
        //
        // `update_counting` also checks each statement: a logout told "revoked"
        // when nothing was is the half-ended state D-N43 refuses.
        self.update_counting(
            "UPDATE oauth2_refresh_token SET revoked = true \
             WHERE tenant_id = $tenant_id \
               AND lineage_id = $lineage_id \
               AND revoked = false \
             RETURN AFTER; \
             UPDATE oauth2_refresh_token SET revoked = true \
             WHERE tenant_id = $tenant_id \
               AND session_id IN [$lineage_id, $session_id] \
               AND revoked = false \
             RETURN AFTER",
            &[
                ("tenant_id", tenant_id.to_string()),
                ("lineage_id", lineage_id.to_string()),
                ("session_id", session_id.to_string()),
            ],
        )
        .await
    }

    async fn revoke_all_for_client(&self, tenant_id: Uuid, client_id: &str) -> AxiamResult<u64> {
        self.update_counting(
            "UPDATE oauth2_refresh_token SET revoked = true \
             WHERE tenant_id = $tenant_id \
               AND client_id = $client_id \
               AND revoked = false \
             RETURN AFTER",
            &[
                ("tenant_id", tenant_id.to_string()),
                ("client_id", client_id.to_string()),
            ],
        )
        .await
    }

    async fn delete_all_for_user(&self, tenant_id: Uuid, user_id: Uuid) -> AxiamResult<u64> {
        // Art. 17: the rows carry `user_id`, `client_id`, the scopes and the
        // DPoP thumbprint. One statement, so the count is the rows this call
        // removed, and a second call (the erasure re-entered) removes none.
        let mut result = self
            .db
            .current()
            .query(
                "DELETE oauth2_refresh_token \
                 WHERE tenant_id = $tenant_id AND user_id = $user_id \
                 RETURN BEFORE",
            )
            .bind(("tenant_id", tenant_id.to_string()))
            .bind(("user_id", user_id.to_string()))
            .await
            .map_err(DbError::from)?;

        let rows: Vec<RefreshTokenRow> = result.take(0).map_err(DbError::from)?;
        Ok(rows.len() as u64)
    }

    async fn delete_expired(&self, before: DateTime<Utc>, limit: u32) -> AxiamResult<u64> {
        // Keyed on `expires_at` alone, revoked or not: a rotated or logged-out
        // token stays readable by `find_rotated` until its expiry has passed
        // by the caller's retention, which is what keeps a replay of it
        // detectable (T-254). No index on `expires_at` (it would take a
        // migration): a call is one scan that stops at `limit` rows, and the
        // sweep's batch bound keeps a tick from running more than a few.
        //
        // The batch is chosen first and deleted by id, so `LIMIT` bounds the
        // write, as in the certificate retention sweep. Counted from what
        // `DELETE … RETURN BEFORE` returns, i.e. what this call removed: a
        // replica that lost the race for a row deletes nothing and counts
        // nothing. Two replicas choosing overlapping batches conflict on the
        // rows they both delete and the datastore aborts one transaction
        // having committed nothing; replaying it re-chooses its batch from
        // what is left, so a conflict is retried rather than failing the
        // sweep.
        let removed = retry_on_write_conflict(|| async {
            let mut result = self
                .db
                .current()
                .query(
                    "LET $doomed = (SELECT VALUE id FROM oauth2_refresh_token \
                         WHERE expires_at < $before LIMIT $limit); \
                     LET $removed = (DELETE $doomed RETURN BEFORE); \
                     SELECT meta::id(id) AS record_id FROM $removed",
                )
                .bind(("before", before))
                .bind(("limit", limit))
                .await
                .map_err(DbError::from)?
                .check()
                .map_err(DbError::from)?;
            // LET, LET, SELECT.
            let rows: Vec<RemovedRow> = result.take(2).map_err(DbError::from)?;
            Ok::<_, DbError>(rows.len() as u64)
        })
        .await?;
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use surrealdb::Surreal;
    use surrealdb::engine::local::Mem;

    async fn setup_db() -> Surreal<surrealdb::engine::local::Db> {
        let db = Surreal::new::<Mem>(()).await.unwrap();
        db.use_ns("test").use_db("test").await.unwrap();
        crate::schema::run_migrations(&db).await.unwrap();
        db
    }

    async fn issue(
        repo: &SurrealRefreshTokenRepository<surrealdb::engine::local::Db>,
        tenant_id: Uuid,
        token_hash: &str,
    ) -> RefreshToken {
        repo.create(CreateRefreshToken {
            tenant_id,
            token_hash: token_hash.to_owned(),
            client_id: "oa_test".into(),
            user_id: Some(Uuid::new_v4()),
            scopes: vec!["openid".into()],
            session_id: Some(Uuid::new_v4()),
            requested_userinfo_claims: Vec::new(),
            dpop_jkt: None,
            expires_at: Utc::now() + chrono::Duration::days(30),
            resource: None,
            auth_time: None,
            acr: None,
            amr: Vec::new(),
            lineage_id: None,
            family_id: None,
            approved_singly: false,
        })
        .await
        .unwrap()
    }

    // -----------------------------------------------------------------
    // T-241 — the claims request on the refresh token (schema v61)
    // -----------------------------------------------------------------

    /// Round-trip: what `create` was handed is what `get_by_token_hash`
    /// returns, in order. Order matters because the list is minted verbatim
    /// into `axiam_requested_claims`, which a relying party reads.
    #[tokio::test]
    async fn the_claims_request_round_trips_through_the_row() {
        let db = setup_db().await;
        let repo = SurrealRefreshTokenRepository::new(db);
        let tenant_id = Uuid::new_v4();

        let created = repo
            .create(CreateRefreshToken {
                tenant_id,
                token_hash: "t241-roundtrip".into(),
                client_id: "oa_test".into(),
                user_id: Some(Uuid::new_v4()),
                scopes: vec!["openid".into()],
                session_id: None,
                requested_userinfo_claims: vec!["email".into(), "name".into()],
                dpop_jkt: None,
                expires_at: Utc::now() + chrono::Duration::days(30),
                resource: None,
                auth_time: None,
                acr: None,
                amr: Vec::new(),
                lineage_id: None,
                family_id: None,
                approved_singly: false,
            })
            .await
            .unwrap();
        assert_eq!(
            created.requested_userinfo_claims,
            vec!["email".to_owned(), "name".to_owned()]
        );

        let read = repo
            .get_by_token_hash(tenant_id, "t241-roundtrip")
            .await
            .unwrap();
        assert_eq!(
            read.requested_userinfo_claims,
            vec!["email".to_owned(), "name".to_owned()]
        );
    }

    /// **I4 twin.** A row written before v61 has no column at all. It must
    /// still decode — every refresh token in flight across the migration is
    /// one of these — and it must decode to the empty list, which mints a
    /// token with no `axiam_requested_claims`: exactly what such a row
    /// produced before the column existed.
    ///
    /// The row is written with `UNSET` rather than by omitting the field from
    /// a `CREATE`, because `create` now always writes the column; removing it
    /// afterwards is the only way to reproduce the pre-migration shape against
    /// a migrated schema.
    #[tokio::test]
    async fn a_row_written_before_v61_decodes_to_no_claims() {
        let db = setup_db().await;
        let repo = SurrealRefreshTokenRepository::new(db.clone());
        let tenant_id = Uuid::new_v4();
        repo.create(CreateRefreshToken {
            tenant_id,
            token_hash: "t241-premigration".into(),
            client_id: "oa_test".into(),
            user_id: Some(Uuid::new_v4()),
            scopes: vec!["openid".into()],
            session_id: None,
            requested_userinfo_claims: vec!["email".into()],
            dpop_jkt: None,
            expires_at: Utc::now() + chrono::Duration::days(30),
            resource: None,
            auth_time: None,
            acr: None,
            amr: Vec::new(),
            lineage_id: None,
            family_id: None,
            approved_singly: false,
        })
        .await
        .unwrap();

        db.query(
            "UPDATE oauth2_refresh_token UNSET requested_userinfo_claims \
             WHERE token_hash = $h",
        )
        .bind(("h", "t241-premigration"))
        .await
        .unwrap()
        .check()
        .unwrap();

        let read = repo
            .get_by_token_hash(tenant_id, "t241-premigration")
            .await
            .expect("a pre-v61 row must still decode, not error");
        assert!(
            read.requested_userinfo_claims.is_empty(),
            "absent means the grant named no claims, which is today's behaviour"
        );
    }

    // -----------------------------------------------------------------
    // X7.2 / D-9 — the authentication evidence on the refresh token
    // (schema v68)
    // -----------------------------------------------------------------

    /// The snapshot round-trips through the row on both read paths, in the
    /// units it was written in, with order preserved.
    #[tokio::test]
    async fn the_authentication_evidence_round_trips_through_the_row() {
        let db = setup_db().await;
        let repo = SurrealRefreshTokenRepository::new(db);
        let tenant_id = Uuid::new_v4();
        let authenticated_at = Utc::now() - chrono::Duration::hours(4);
        let amr = vec![Amr::Pwd, Amr::Otp, Amr::Mfa];

        let created = repo
            .create(CreateRefreshToken {
                tenant_id,
                token_hash: "d9-roundtrip".into(),
                client_id: "oa_test".into(),
                user_id: Some(Uuid::new_v4()),
                scopes: vec!["openid".into()],
                session_id: Some(Uuid::new_v4()),
                requested_userinfo_claims: Vec::new(),
                dpop_jkt: None,
                expires_at: Utc::now() + chrono::Duration::days(30),
                resource: None,
                auth_time: Some(authenticated_at),
                acr: Some("urn:axiam:acr:mfa".into()),
                amr: amr.clone(),
                lineage_id: None,
                family_id: None,
                approved_singly: false,
            })
            .await
            .unwrap();
        assert_eq!(
            created.auth_time.map(|t| t.timestamp()),
            Some(authenticated_at.timestamp())
        );
        assert_eq!(created.acr.as_deref(), Some("urn:axiam:acr:mfa"));
        assert_eq!(created.amr, amr);

        let read = repo
            .get_by_token_hash(tenant_id, "d9-roundtrip")
            .await
            .unwrap();
        assert_eq!(
            read.auth_time.map(|t| t.timestamp()),
            Some(authenticated_at.timestamp()),
            "the authentication instant, not the row's own created_at"
        );
        assert_eq!(read.acr.as_deref(), Some("urn:axiam:acr:mfa"));
        assert_eq!(read.amr, amr);
    }

    /// **Pre-migration decode.** A row written before v68 has none of the three
    /// columns. It must still decode — every refresh token in flight across the
    /// migration is one of these — to the value that tells the refresh grant to
    /// fall back to the live-session lookup: no `auth_time`, no `acr`, no `amr`.
    ///
    /// Reproduced with `UNSET` for the reason `a_row_written_before_v61_…`
    /// gives: `create` always writes the columns now.
    #[tokio::test]
    async fn a_row_written_before_v68_decodes_to_no_evidence() {
        let db = setup_db().await;
        let repo = SurrealRefreshTokenRepository::new(db.clone());
        let tenant_id = Uuid::new_v4();
        repo.create(CreateRefreshToken {
            tenant_id,
            token_hash: "d9-premigration".into(),
            client_id: "oa_test".into(),
            user_id: Some(Uuid::new_v4()),
            scopes: vec!["openid".into()],
            session_id: Some(Uuid::new_v4()),
            requested_userinfo_claims: Vec::new(),
            dpop_jkt: None,
            expires_at: Utc::now() + chrono::Duration::days(30),
            resource: None,
            auth_time: Some(Utc::now()),
            acr: Some("urn:axiam:acr:1fa".into()),
            amr: vec![Amr::Pwd],
            lineage_id: None,
            family_id: None,
            approved_singly: false,
        })
        .await
        .unwrap();

        db.query(
            "UPDATE oauth2_refresh_token UNSET auth_time, acr, amr \
             WHERE token_hash = $h",
        )
        .bind(("h", "d9-premigration"))
        .await
        .unwrap()
        .check()
        .unwrap();

        let read = repo
            .get_by_token_hash(tenant_id, "d9-premigration")
            .await
            .expect("a pre-v68 row must still decode, not error");
        assert!(read.auth_time.is_none());
        assert!(read.acr.is_none());
        assert!(
            read.amr.is_empty(),
            "an absent amr is evidence of nothing, never evidence of a password"
        );
    }

    /// #681 — the DPoP key a public client's refresh token is bound to
    /// survives the row (schema v109), and a row written before v109 — which
    /// has no such column — decodes to no binding rather than failing.
    #[tokio::test]
    async fn the_dpop_binding_round_trips_and_a_pre_v109_row_has_none() {
        let db = setup_db().await;
        let repo = SurrealRefreshTokenRepository::new(db.clone());
        let tenant_id = Uuid::new_v4();
        let mut input = CreateRefreshToken {
            tenant_id,
            token_hash: "bound".into(),
            client_id: "oa_test".into(),
            user_id: Some(Uuid::new_v4()),
            scopes: vec!["openid".into()],
            session_id: None,
            requested_userinfo_claims: Vec::new(),
            dpop_jkt: Some("jkt-of-the-device-key".into()),
            expires_at: Utc::now() + chrono::Duration::days(30),
            resource: None,
            auth_time: None,
            acr: None,
            amr: Vec::new(),
            lineage_id: None,
            family_id: None,
            approved_singly: false,
        };
        let created = repo.create(input.clone()).await.unwrap();
        assert_eq!(created.dpop_jkt.as_deref(), Some("jkt-of-the-device-key"));
        let read = repo.get_by_token_hash(tenant_id, "bound").await.unwrap();
        assert_eq!(read.dpop_jkt.as_deref(), Some("jkt-of-the-device-key"));

        input.token_hash = "pre-v109".into();
        repo.create(input).await.unwrap();
        db.query("UPDATE oauth2_refresh_token UNSET dpop_jkt WHERE token_hash = $h")
            .bind(("h", "pre-v109"))
            .await
            .unwrap()
            .check()
            .unwrap();
        let read = repo
            .get_by_token_hash(tenant_id, "pre-v109")
            .await
            .expect("a pre-v109 row must still decode, not error");
        assert!(read.dpop_jkt.is_none());
    }

    // -----------------------------------------------------------------
    // T-254 — the two rotation lanes, and what each leaves behind
    // -----------------------------------------------------------------

    /// The FAPI lane. The predecessor stays redeemable on the grace clock —
    /// thirty days brought forward to sixty seconds — and it records having a
    /// successor, which is the only thing that distinguishes the honest retry
    /// the window exists for from a replay.
    #[tokio::test]
    async fn supersede_keeps_the_row_live_on_the_grace_clock_and_stamps_it() {
        let db = setup_db().await;
        let repo = SurrealRefreshTokenRepository::new(db);
        let tenant_id = Uuid::new_v4();
        let issued = issue(&repo, tenant_id, "t254-supersede").await;
        assert!(
            issued.rotated_at.is_none(),
            "a fresh token has no successor"
        );

        repo.supersede(
            tenant_id,
            "t254-supersede",
            Utc::now() + chrono::Duration::seconds(60),
        )
        .await
        .unwrap();

        let live = repo
            .get_by_token_hash(tenant_id, "t254-supersede")
            .await
            .expect("inside the window the predecessor is still redeemable");
        let remaining = (live.expires_at - Utc::now()).num_seconds();
        assert!(
            (0..=60).contains(&remaining),
            "thirty days must have become sixty seconds; {remaining}s remain"
        );
        assert!(
            live.rotated_at.is_some(),
            "the same statement must record that a successor was issued"
        );
    }

    /// The one-way rule the trait states: a caller passing a distant instant
    /// lengthens nothing.
    #[tokio::test]
    async fn supersede_can_only_ever_bring_the_expiry_forward() {
        let db = setup_db().await;
        let repo = SurrealRefreshTokenRepository::new(db);
        let tenant_id = Uuid::new_v4();
        issue(&repo, tenant_id, "t254-one-way").await;

        repo.supersede(
            tenant_id,
            "t254-one-way",
            Utc::now() + chrono::Duration::days(3650),
        )
        .await
        .unwrap();

        let live = repo
            .get_by_token_hash(tenant_id, "t254-one-way")
            .await
            .unwrap();
        assert!(
            live.expires_at < Utc::now() + chrono::Duration::days(31),
            "a distant grace instant must not extend the token's life"
        );
    }

    /// Every other profile's lane. The predecessor is revoked outright — no
    /// window — and it too records having a successor, so the refusal that
    /// follows can be recognised as a replay.
    #[tokio::test]
    async fn revoke_rotated_kills_the_row_and_still_stamps_it() {
        let db = setup_db().await;
        let repo = SurrealRefreshTokenRepository::new(db);
        let tenant_id = Uuid::new_v4();
        issue(&repo, tenant_id, "t254-revoke-rotated").await;

        repo.revoke_rotated(tenant_id, "t254-revoke-rotated")
            .await
            .unwrap();

        assert!(
            repo.get_by_token_hash(tenant_id, "t254-revoke-rotated")
                .await
                .is_err(),
            "there is no window on this lane"
        );
        let rotated = repo
            .find_rotated(tenant_id, "t254-revoke-rotated")
            .await
            .unwrap()
            .expect("the row is still there and says it was rotated");
        assert!(rotated.revoked);
        assert!(rotated.rotated_at.is_some());
    }

    /// The single-use race, on both lanes. The loser of two concurrent
    /// rotations gets `NotFound`, which is what the token endpoint turns into
    /// "already consumed".
    #[tokio::test]
    async fn both_rotation_lanes_report_not_found_to_the_loser() {
        let db = setup_db().await;
        let repo = SurrealRefreshTokenRepository::new(db);
        let tenant_id = Uuid::new_v4();

        issue(&repo, tenant_id, "t254-race-fapi").await;
        repo.supersede(
            tenant_id,
            "t254-race-fapi",
            Utc::now() + chrono::Duration::seconds(60),
        )
        .await
        .unwrap();
        // A second supersede inside the window still finds a live row — that
        // is the window working — so the race this asserts is the one that
        // matters: once revoked, nothing wins.
        repo.revoke(tenant_id, "t254-race-fapi").await.unwrap();
        assert!(
            matches!(
                repo.supersede(
                    tenant_id,
                    "t254-race-fapi",
                    Utc::now() + chrono::Duration::seconds(60)
                )
                .await,
                Err(axiam_core::error::AxiamError::NotFound { .. })
            ),
            "a revoked row is not live, and supersede must say so"
        );

        issue(&repo, tenant_id, "t254-race-standard").await;
        repo.revoke_rotated(tenant_id, "t254-race-standard")
            .await
            .unwrap();
        assert!(
            matches!(
                repo.revoke_rotated(tenant_id, "t254-race-standard").await,
                Err(axiam_core::error::AxiamError::NotFound { .. })
            ),
            "two concurrent rotations cannot both find a live row"
        );
    }

    /// A credential revoked at logout is a stale credential, not a replay.
    /// `find_rotated` must not blur the two, or every signed-out client that
    /// retries would be filed as a security event.
    #[tokio::test]
    async fn find_rotated_ignores_a_token_that_was_merely_revoked() {
        let db = setup_db().await;
        let repo = SurrealRefreshTokenRepository::new(db);
        let tenant_id = Uuid::new_v4();
        issue(&repo, tenant_id, "t254-logout").await;

        repo.revoke(tenant_id, "t254-logout").await.unwrap();

        assert!(
            repo.find_rotated(tenant_id, "t254-logout")
                .await
                .unwrap()
                .is_none(),
            "nothing rotated it, so nothing replayed it"
        );
        assert!(
            repo.find_rotated(tenant_id, "t254-never-existed")
                .await
                .unwrap()
                .is_none(),
            "an unknown hash is Ok(None), never an error: the token endpoint \
             answers invalid_grant either way, so this cannot become an oracle"
        );
    }

    /// A row written before schema v60 carries no `rotated_at`, and v60
    /// deliberately does not backfill. It must decode, and it must not be
    /// mistaken for a rotated token.
    #[tokio::test]
    async fn a_pre_v60_refresh_token_row_is_readable_and_is_not_a_replay() {
        let db = setup_db().await;
        let tenant_id = Uuid::new_v4();
        db.query(
            "CREATE type::record('oauth2_refresh_token', $id) SET \
             tenant_id = $tenant_id, \
             token_hash = $token_hash, \
             client_id = 'oa_legacy', \
             user_id = NONE, \
             scopes = ['openid'], \
             expires_at = $expires_at, \
             revoked = false",
        )
        .bind(("id", Uuid::new_v4().to_string()))
        .bind(("tenant_id", tenant_id.to_string()))
        .bind(("token_hash", "t254-pre-v60".to_owned()))
        .bind(("expires_at", Utc::now() + chrono::Duration::days(30)))
        .await
        .unwrap()
        .check()
        .unwrap();

        let repo = SurrealRefreshTokenRepository::new(db);
        let live = repo
            .get_by_token_hash(tenant_id, "t254-pre-v60")
            .await
            .expect("a pre-v60 row must still be redeemable");
        assert!(live.rotated_at.is_none());
        assert!(
            repo.find_rotated(tenant_id, "t254-pre-v60")
                .await
                .unwrap()
                .is_none(),
            "absent must not be read as 'rotated'; nothing recorded that it was"
        );
    }

    // -----------------------------------------------------------------
    // G-C (#818) — a refused replay revokes its session's refresh tokens
    // -----------------------------------------------------------------

    /// One token of `session_id`, issued to `client_id` for `user_id`.
    async fn issue_in_session(
        repo: &SurrealRefreshTokenRepository<surrealdb::engine::local::Db>,
        tenant_id: Uuid,
        token_hash: &str,
        user_id: Uuid,
        client_id: &str,
        session_id: Uuid,
    ) {
        repo.create(CreateRefreshToken {
            tenant_id,
            token_hash: token_hash.to_owned(),
            client_id: client_id.into(),
            user_id: Some(user_id),
            scopes: vec!["openid".into()],
            session_id: Some(session_id),
            requested_userinfo_claims: Vec::new(),
            dpop_jkt: None,
            expires_at: Utc::now() + chrono::Duration::days(30),
            resource: None,
            auth_time: None,
            acr: None,
            amr: Vec::new(),
            lineage_id: None,
            family_id: None,
            approved_singly: false,
        })
        .await
        .unwrap();
    }

    /// The session's family is revoked — the rotated predecessor's live
    /// successor and a sibling grant of the same session alike — and nothing
    /// else: not another session of the same user and client, not the same
    /// session id in another tenant. Idempotent: a second replay revokes none.
    #[tokio::test]
    async fn revoke_all_for_session_revokes_that_session_and_nothing_else() {
        let db = setup_db().await;
        let repo = SurrealRefreshTokenRepository::new(db);
        let tenant_id = Uuid::new_v4();
        let other_tenant = Uuid::new_v4();
        let user_id = Uuid::new_v4();
        let replayed_session = Uuid::new_v4();
        let other_session = Uuid::new_v4();

        // The replayed token, already rotated, and its live successor.
        issue_in_session(
            &repo,
            tenant_id,
            "gc-pred",
            user_id,
            "oa_a",
            replayed_session,
        )
        .await;
        repo.revoke_rotated(tenant_id, "gc-pred").await.unwrap();
        issue_in_session(
            &repo,
            tenant_id,
            "gc-succ",
            user_id,
            "oa_a",
            replayed_session,
        )
        .await;
        // A second client's grant under the same browser session.
        issue_in_session(
            &repo,
            tenant_id,
            "gc-sibling",
            user_id,
            "oa_b",
            replayed_session,
        )
        .await;
        // The same user and client, signed in on another device.
        issue_in_session(&repo, tenant_id, "gc-other", user_id, "oa_a", other_session).await;
        // The same session id in another tenant.
        issue_in_session(
            &repo,
            other_tenant,
            "gc-foreign",
            user_id,
            "oa_a",
            replayed_session,
        )
        .await;

        let revoked = repo
            .revoke_all_for_session(tenant_id, replayed_session)
            .await
            .unwrap();
        assert_eq!(
            revoked, 2,
            "the successor and the sibling; the already-revoked predecessor is not counted"
        );

        for hash in ["gc-succ", "gc-sibling"] {
            assert!(
                repo.get_by_token_hash(tenant_id, hash).await.is_err(),
                "a refresh token of the replayed session must now be refused ({hash})"
            );
        }
        repo.get_by_token_hash(tenant_id, "gc-other")
            .await
            .expect("another session of the same user and client is untouched");
        repo.get_by_token_hash(other_tenant, "gc-foreign")
            .await
            .expect("the same session id in another tenant is untouched");

        // The family was ended, not rotated: a later presentation of the
        // successor is a stale credential, not a second replay.
        assert!(
            repo.find_rotated(tenant_id, "gc-succ")
                .await
                .unwrap()
                .is_none(),
            "revoke_all_for_session must not stamp rotated_at"
        );
        // The replayed predecessor is still recognisable as a replay.
        assert!(
            repo.find_rotated(tenant_id, "gc-pred")
                .await
                .unwrap()
                .is_some()
        );

        assert_eq!(
            repo.revoke_all_for_session(tenant_id, replayed_session)
                .await
                .unwrap(),
            0,
            "idempotent: nothing left to revoke"
        );
    }

    /// #844 — a code issued under a session that has already rotated once
    /// (`second`, lineage `first`) and is redeemed after it rotated again: the
    /// row the code names is gone, so the lineage comes from the participant
    /// record written at `/oauth2/authorize`. Without that fallback the grant
    /// would land in a lineage of its own, `second`, that no logout of the
    /// live row ever names. A lineage logout then revokes it; the pre-v115
    /// shape (no lineage on the row) is matched by its `session_id`.
    #[tokio::test]
    async fn a_code_redeemed_after_a_rotation_joins_the_lineage_it_was_issued_in() {
        use crate::repository::session::SurrealSessionRepository;
        use crate::repository::session_client::SurrealSessionClientRepository;
        use axiam_core::models::oauth2_client::CreateSessionClient;
        use axiam_core::models::session::CreateSession;
        use axiam_core::repository::{SessionClientRepository, SessionRepository};

        let db = setup_db().await;
        let repo = SurrealRefreshTokenRepository::new(db.clone());
        let sessions = SurrealSessionRepository::new(db.clone());
        let participants = SurrealSessionClientRepository::new(db.clone());
        let (tenant_id, user_id) = (Uuid::new_v4(), Uuid::new_v4());
        let session = |lineage_id| CreateSession {
            tenant_id,
            user_id,
            token_hash: Uuid::new_v4().to_string(),
            ip_address: None,
            user_agent: None,
            expires_at: Utc::now() + chrono::Duration::hours(1),
            authenticated_at: Utc::now(),
            amr: Vec::new(),
            browser_token_hash: None,
            lineage_id,
        };

        let first = sessions.create(session(None)).await.unwrap();
        assert_eq!(
            first.lineage_id, first.id,
            "a new lineage is keyed by its first row"
        );
        assert!(sessions.consume(tenant_id, first.id).await.unwrap());
        let second = sessions.create(session(Some(first.id))).await.unwrap();
        assert_eq!(second.lineage_id, first.id, "rotation keeps the lineage");

        // The client joins under `second`, then the console refreshes again.
        let joined = participants
            .record(CreateSessionClient {
                tenant_id,
                session_id: second.id,
                client_id: "oa_rp".into(),
                user_id,
                issuer: None,
            })
            .await
            .unwrap();
        assert_eq!(
            joined.lineage_id, first.id,
            "the participant captured the lineage"
        );
        assert!(sessions.consume(tenant_id, second.id).await.unwrap());
        let live = sessions.create(session(Some(first.id))).await.unwrap();

        issue_in_session(&repo, tenant_id, "late-code", user_id, "oa_rp", second.id).await;
        let grant = repo
            .get_by_token_hash(tenant_id, "late-code")
            .await
            .unwrap();
        assert_eq!(
            grant.session_id,
            Some(second.id),
            "the sid is the one the code named"
        );
        assert_eq!(
            grant.lineage_id,
            Some(first.id),
            "and the lineage is the sign-in's"
        );
        assert_eq!(
            sessions
                .lineage_of(tenant_id, second.id)
                .await
                .unwrap()
                .map(|l| (l.lineage_id, l.user_id)),
            Some((first.id, user_id)),
            "a rotated-away id resolves to its lineage and its user"
        );

        // A row of the lineage's first session written before v115.
        issue_in_session(&repo, tenant_id, "legacy", user_id, "oa_old", first.id).await;
        db.query("UPDATE oauth2_refresh_token SET lineage_id = NONE WHERE token_hash = 'legacy'")
            .await
            .unwrap()
            .check()
            .unwrap();
        // And a grant of another sign-in of the same user, untouched below.
        let other = sessions.create(session(None)).await.unwrap();
        issue_in_session(&repo, tenant_id, "other", user_id, "oa_rp", other.id).await;

        let revoked = repo
            .revoke_all_for_lineage(tenant_id, first.id, live.id)
            .await
            .unwrap();
        assert_eq!(revoked, 2, "the late code's grant and the pre-v115 row");
        assert!(repo.get_by_token_hash(tenant_id, "other").await.is_ok());
        assert_eq!(
            repo.revoke_all_for_lineage(tenant_id, first.id, live.id)
                .await
                .unwrap(),
            0,
            "idempotent"
        );

        let ended = sessions
            .invalidate_lineage(tenant_id, first.id, user_id, None)
            .await
            .unwrap();
        assert_eq!(ended, 1, "the lineage's one live row");
        assert!(sessions.get_by_id(tenant_id, live.id).await.is_err());
        assert!(sessions.get_by_id(tenant_id, other.id).await.is_ok());
        assert_eq!(
            sessions
                .invalidate_lineage(tenant_id, other.id, Uuid::new_v4(), None)
                .await
                .unwrap(),
            0,
            "never another user's session"
        );
        assert!(sessions.get_by_id(tenant_id, other.id).await.is_ok());

        assert_eq!(
            participants
                .delete_for_lineage(tenant_id, first.id)
                .await
                .unwrap(),
            1
        );
        assert!(
            participants
                .list_for_lineage(tenant_id, first.id)
                .await
                .unwrap()
                .is_empty()
        );
    }
}
