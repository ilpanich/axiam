//! A session row behind an access token that a test mints itself: an
//! authorization code is redeemed only while the session it was issued in is
//! live (TA-07).

use axiam_core::models::session::{Amr, CreateSession};
use axiam_core::repository::SessionRepository;
use axiam_db::repository::SurrealSessionRepository;
use chrono::{Duration, Utc};
use surrealdb::Surreal;
use surrealdb::engine::local::Db;
use uuid::Uuid;

/// Create the session; its id goes into the token.
pub async fn live_session(db: &Surreal<Db>, tenant_id: Uuid, user_id: Uuid) -> Uuid {
    SurrealSessionRepository::new(db.clone())
        .create(CreateSession {
            tenant_id,
            user_id,
            token_hash: Uuid::new_v4().to_string(),
            ip_address: None,
            user_agent: None,
            expires_at: Utc::now() + Duration::hours(1),
            authenticated_at: Utc::now(),
            amr: vec![Amr::Pwd],
            browser_token_hash: None,
            lineage_id: None,
        })
        .await
        .expect("session")
        .id
}
