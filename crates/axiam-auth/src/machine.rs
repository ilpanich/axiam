//! Whether the principal behind a machine token may still act (H-026).
//!
//! A machine token (a service account's, an OAuth2 client's) names no session,
//! so nothing revokes it: a disabled or deleted account's token stayed good
//! until its `exp`. Every place that admits such a token asks here instead:
//! the REST machine extractors, the UMA Protection API, the SSF receiver API,
//! the gRPC listener, introspection, and the token exchange. The one that does
//! not is the gRPC `ValidateToken`, for the token it is asked about: it is a
//! signature-and-claims check that reads nothing, so it answers `valid: true`
//! for a disabled account's token until its `exp`. `IntrospectToken` asks.
//!
//! The reads go through the record caches (`axiam_db::record_cache`), so the
//! cost is one map lookup per request and one datastore read per principal per
//! TTL (5 s by default). A disable or delete through this replica's API drops
//! the entry in the same call; it takes effect within the TTL, on this replica
//! and on the others.

use std::future::Future;
use std::pin::Pin;

use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::models::user::UserStatus;
use axiam_core::repository::{OAuth2ClientRepository, ServiceAccountRepository};
use uuid::Uuid;

use crate::token::SubjectKind;

/// Refuses a machine token whose principal no longer exists or is disabled.
///
/// Object-safe, for the connection-agnostic extractors and the gRPC layer.
pub trait MachineAdmission: Send + Sync {
    /// `Ok` when the principal `subject` (a token's `sub`) of `tenant_id` may
    /// act; see [`machine_may_act`] for the refusals.
    fn admit<'a>(
        &'a self,
        tenant_id: Uuid,
        kind: SubjectKind,
        subject: &'a str,
    ) -> Pin<Box<dyn Future<Output = AxiamResult<()>> + Send + 'a>>;
}

/// The one refusal for a disabled, deleted or unknown machine principal: which
/// of them it was is not the caller's business.
fn refused() -> AxiamError {
    AxiamError::AuthenticationFailed {
        reason: "the token's principal may not act".into(),
    }
}

/// The rule: a service account exists in `tenant_id` and is `Active`; an OAuth2
/// client is still registered there (a client has no disabled state). A user's
/// token is not a machine token, and is admitted: its session and account are
/// checked elsewhere.
///
/// `Err(AuthenticationFailed)` is the refusal. A datastore error is returned as
/// it is, so "could not tell" never reads as an admission.
pub async fn machine_may_act<SA, OC>(
    service_accounts: &SA,
    clients: &OC,
    tenant_id: Uuid,
    kind: SubjectKind,
    subject: &str,
) -> AxiamResult<()>
where
    SA: ServiceAccountRepository,
    OC: OAuth2ClientRepository,
{
    let active = match kind {
        SubjectKind::User => return Ok(()),
        SubjectKind::ServiceAccount => {
            let id = Uuid::parse_str(subject).map_err(|_| refused())?;
            service_accounts
                .get_by_id_cached(tenant_id, id)
                .await
                .map(|account| account.status == UserStatus::Active)
        }
        SubjectKind::OAuth2Client => clients
            .get_by_client_id_cached(tenant_id, subject)
            .await
            .map(|_| true),
    };
    match active {
        Ok(true) => Ok(()),
        Ok(false) | Err(AxiamError::NotFound { .. }) => Err(refused()),
        Err(error) => Err(error),
    }
}

/// [`MachineAdmission`] over the two repositories machine principals live in.
/// Give it the instances that share the process's record caches.
pub struct MachinePrincipals<SA, OC> {
    service_accounts: SA,
    clients: OC,
}

impl<SA, OC> MachinePrincipals<SA, OC> {
    pub fn new(service_accounts: SA, clients: OC) -> Self {
        Self {
            service_accounts,
            clients,
        }
    }
}

impl<SA, OC> MachineAdmission for MachinePrincipals<SA, OC>
where
    SA: ServiceAccountRepository,
    OC: OAuth2ClientRepository,
{
    fn admit<'a>(
        &'a self,
        tenant_id: Uuid,
        kind: SubjectKind,
        subject: &'a str,
    ) -> Pin<Box<dyn Future<Output = AxiamResult<()>> + Send + 'a>> {
        Box::pin(machine_may_act(
            &self.service_accounts,
            &self.clients,
            tenant_id,
            kind,
            subject,
        ))
    }
}
