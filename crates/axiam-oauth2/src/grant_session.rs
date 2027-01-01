//! A grant approved in a session mints nothing once that session has ended
//! (TA-07, F-15).
//!
//! A logout, an MFA reset, a revocation by an administrator and a tenant
//! suspension end sessions and revoke refresh tokens. An authorization code or
//! a CIBA approval that is not redeemed yet is neither. Both therefore record
//! the **lineage** of the session they were approved in, and their redemption
//! asks for a live session of it, twice:
//!
//! 1. **Before minting** ([`require_live`]).
//! 2. **After the refresh token is written** ([`recheck_after_mint`]). The
//!    session can end in between, with the revocation already run. Whoever ends
//!    a session revokes the refresh tokens after the session is gone, so either
//!    that revocation finds the new token or this check finds no session.
//!
//! The lineage and not the session id, because a console refresh replaces the
//! row under a new id and the user is still signed in. A row written before
//! 1.10.0 has no lineage; it is looked up through
//! [`SessionRepository::lineage_of`]. A datastore error refuses.
//!
//! A native sign-in creates its session itself, so it makes only the second
//! check (TA-61).
//!
//! The device grant names no session. Its row is deleted by the revocations
//! instead, and `DeviceAuthorizationService::poll_at` looks for the row again
//! after the write. An approval under way meanwhile is recorded only while the
//! approver's session is live (`DeviceGrantRepository::approve_in_session`).

use std::time::Duration;

use axiam_core::error::AxiamResult;
use axiam_core::repository::{RefreshTokenRepository, SessionRepository};
use uuid::Uuid;

use crate::error::OAuth2Error;

/// The `invalid_grant` description for a grant whose session has ended.
pub(crate) const REFUSED: &str = "the session this grant was approved in has ended";

/// A console refresh deletes the old session row and then writes the new one,
/// so for a moment the lineage of a signed-in user has no row. Before a grant is
/// refused, it is looked for again after each of these pauses.
const ROTATION_PAUSES: [Duration; 3] = [
    Duration::from_millis(50),
    Duration::from_millis(150),
    Duration::from_millis(300),
];

/// Refuse unless the session behind a grant is live; otherwise return its
/// lineage, for the refresh token. `lineage_id` and `session_id` are what the
/// grant recorded. A grant that names no session at all is refused: none is
/// issued like that.
pub(crate) async fn require_live<SR: SessionRepository>(
    sessions: &SR,
    tenant_id: Uuid,
    user_id: Uuid,
    lineage_id: Option<Uuid>,
    session_id: Option<Uuid>,
) -> Result<Uuid, OAuth2Error> {
    let server_error = |e: axiam_core::error::AxiamError| OAuth2Error::ServerError(e.to_string());
    let lineage = match (lineage_id, session_id) {
        (Some(lineage), _) => Some(lineage),
        (None, Some(session)) => Some(
            sessions
                .lineage_of(tenant_id, session)
                .await
                .map_err(server_error)?
                .map_or(session, |l| l.lineage_id),
        ),
        (None, None) => None,
    };
    if let Some(lineage) = lineage
        && is_live(sessions, tenant_id, lineage, user_id)
            .await
            .map_err(server_error)?
    {
        return Ok(lineage);
    }
    tracing::info!(
        %tenant_id,
        %user_id,
        "refusing a grant: the session it was approved in has ended"
    );
    Err(OAuth2Error::InvalidGrant(REFUSED.into()))
}

/// The second check, after the refresh token `minted_hash` was written: revoke
/// it and refuse if the session has ended or cannot be read.
pub(crate) async fn recheck_after_mint<SR, RT>(
    sessions: &SR,
    refresh_tokens: &RT,
    tenant_id: Uuid,
    user_id: Uuid,
    lineage_id: Uuid,
    minted_hash: &str,
) -> Result<(), OAuth2Error>
where
    SR: SessionRepository,
    RT: RefreshTokenRepository,
{
    let refusal = match is_live(sessions, tenant_id, lineage_id, user_id).await {
        Ok(true) => return Ok(()),
        Ok(false) => OAuth2Error::InvalidGrant(REFUSED.into()),
        Err(e) => OAuth2Error::ServerError(e.to_string()),
    };
    revoke_minted(refresh_tokens, tenant_id, minted_hash).await;
    Err(refusal)
}

/// Revoke a refresh token whose grant is refused after the write. The caller
/// refuses whatever happens here, so the token never reaches the client.
pub(crate) async fn revoke_minted<RT: RefreshTokenRepository>(
    refresh_tokens: &RT,
    tenant_id: Uuid,
    minted_hash: &str,
) {
    if let Err(e) = refresh_tokens.revoke(tenant_id, minted_hash).await {
        tracing::warn!(
            error = %e,
            "grant: failed to revoke a refresh token refused by a re-check; token may linger"
        );
    }
}

async fn is_live<SR: SessionRepository>(
    sessions: &SR,
    tenant_id: Uuid,
    lineage_id: Uuid,
    user_id: Uuid,
) -> AxiamResult<bool> {
    for pause in ROTATION_PAUSES {
        if sessions
            .lineage_is_live(tenant_id, lineage_id, user_id)
            .await?
        {
            return Ok(true);
        }
        tokio::time::sleep(pause).await;
    }
    sessions
        .lineage_is_live(tenant_id, lineage_id, user_id)
        .await
}

#[cfg(test)]
mod tests {
    use axiam_core::models::oauth2_client::CreateRefreshToken;
    use axiam_core::models::session::{Amr, CreateSession, Session};
    use axiam_db::repository::{SurrealRefreshTokenRepository, SurrealSessionRepository};
    use chrono::Utc;
    use surrealdb::Surreal;
    use surrealdb::engine::local::{Db, Mem};

    use super::*;

    struct Rig {
        db: Surreal<Db>,
        sessions: SurrealSessionRepository<Db>,
        tokens: SurrealRefreshTokenRepository<Db>,
        session: Session,
    }

    async fn rig() -> Rig {
        let db = Surreal::new::<Mem>(()).await.unwrap();
        db.use_ns("test").use_db("test").await.unwrap();
        axiam_db::run_migrations(&db).await.unwrap();
        let sessions = SurrealSessionRepository::new(db.clone());
        let tokens = SurrealRefreshTokenRepository::new(db.clone());
        let session = sessions
            .create(CreateSession {
                tenant_id: Uuid::new_v4(),
                user_id: Uuid::new_v4(),
                token_hash: Uuid::new_v4().to_string(),
                ip_address: None,
                user_agent: None,
                expires_at: Utc::now() + chrono::Duration::hours(1),
                authenticated_at: Utc::now(),
                amr: vec![Amr::Pwd],
                browser_token_hash: None,
                lineage_id: None,
            })
            .await
            .unwrap();
        tokens
            .create(CreateRefreshToken {
                tenant_id: session.tenant_id,
                token_hash: "minted".into(),
                client_id: "client".into(),
                user_id: Some(session.user_id),
                scopes: Vec::new(),
                session_id: Some(session.id),
                requested_userinfo_claims: Vec::new(),
                resource: None,
                auth_time: None,
                acr: None,
                amr: Vec::new(),
                dpop_jkt: None,
                expires_at: Utc::now() + chrono::Duration::days(1),
                lineage_id: Some(session.lineage_id),
                family_id: None,
                approved_singly: false,
            })
            .await
            .unwrap();
        Rig {
            db,
            sessions,
            tokens,
            session,
        }
    }

    impl Rig {
        async fn check(&self) -> Result<Uuid, OAuth2Error> {
            let s = &self.session;
            require_live(
                &self.sessions,
                s.tenant_id,
                s.user_id,
                Some(s.lineage_id),
                Some(s.id),
            )
            .await
        }

        async fn recheck(&self) -> Result<(), OAuth2Error> {
            let s = &self.session;
            recheck_after_mint(
                &self.sessions,
                &self.tokens,
                s.tenant_id,
                s.user_id,
                s.lineage_id,
                "minted",
            )
            .await
        }

        async fn token_is_live(&self) -> bool {
            self.tokens
                .get_by_token_hash(self.session.tenant_id, "minted")
                .await
                .is_ok()
        }
    }

    #[tokio::test]
    async fn a_live_session_passes_both_checks() {
        let r = rig().await;
        assert_eq!(r.check().await.unwrap(), r.session.lineage_id);
        r.recheck().await.unwrap();
        assert!(r.token_is_live().await);
    }

    #[tokio::test]
    async fn an_ended_session_is_invalid_grant_and_revokes_the_token() {
        let r = rig().await;
        r.sessions
            .invalidate(r.session.tenant_id, r.session.id)
            .await
            .unwrap();
        assert!(matches!(r.check().await, Err(OAuth2Error::InvalidGrant(_))));
        assert!(matches!(
            r.recheck().await,
            Err(OAuth2Error::InvalidGrant(_))
        ));
        assert!(!r.token_is_live().await);
    }

    /// A datastore error never passes a grant.
    #[tokio::test]
    async fn a_failed_read_refuses_and_revokes_the_token() {
        let r = rig().await;
        r.db.query("DEFINE FIELD boom ON session COMPUTED (THROW 'session read failed')")
            .await
            .unwrap()
            .check()
            .unwrap();
        assert!(matches!(r.check().await, Err(OAuth2Error::ServerError(_))));
        assert!(matches!(
            r.recheck().await,
            Err(OAuth2Error::ServerError(_))
        ));
        assert!(!r.token_is_live().await);
    }

    #[tokio::test]
    async fn a_grant_that_names_no_session_is_refused() {
        let r = rig().await;
        let s = &r.session;
        assert!(matches!(
            require_live(&r.sessions, s.tenant_id, s.user_id, None, None).await,
            Err(OAuth2Error::InvalidGrant(_))
        ));
    }
}
