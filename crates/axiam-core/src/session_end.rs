//! What the end of a session tells others (M-5).
//!
//! `SessionRepository` ends sessions; the relying parties that joined one learn
//! of it through [`BackchannelLogoutSink`], which the composition root binds.

use std::future::Future;
use std::pin::Pin;

use uuid::Uuid;

use crate::models::oauth2_client::SessionClient;

/// Why a session ends, as far as its relying parties are concerned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionEnd {
    /// A logout or a revocation. Relying parties are told.
    Revoked,
    /// A sign-out confirmed on the cookie hop. It proves the session to this
    /// browser only, so nobody else is told (D-16: logout CSRF).
    CookieHopSignOut,
    /// A refused refresh-token replay. Whoever holds a copy of a rotated token
    /// can cause one, so it sends nothing beyond AXIAM.
    RefreshTokenReplay,
}

impl SessionEnd {
    /// Whether relying parties receive a back-channel logout.
    #[must_use]
    pub fn tells_relying_parties(self) -> bool {
        self == Self::Revoked
    }
}

/// A session row that is gone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndedSession {
    pub session_id: Uuid,
    /// See [`Session::lineage_id`](crate::models::session::Session::lineage_id).
    pub lineage_id: Uuid,
    pub user_id: Uuid,
}

/// The session ids under which others know the ended sessions of one user: the
/// live ids and, after a console refresh, the older ones that relying parties
/// joined under and hold as `sid`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokedSessions {
    pub user_id: Uuid,
    pub session_ids: Vec<Uuid>,
}

/// Sends the back-channel logouts of ended sessions.
///
/// Called after the sessions are gone, with participation records that were
/// removed for this call: a record reaches the sink once, so two passes over the
/// same sessions send one logout. An implementation must return without waiting
/// for a relying party, and it cannot fail the revocation.
pub trait BackchannelLogoutSink: Send + Sync {
    /// The clients that had joined the ended sessions, each with its `sid`.
    fn sessions_ended<'a>(
        &'a self,
        tenant_id: Uuid,
        participants: Vec<SessionClient>,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>>;
}
