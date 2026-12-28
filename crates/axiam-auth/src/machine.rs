//! Whether the machine principals a token names may still act (H-026, #1112).
//!
//! A machine token (a service account's, an OAuth2 client's) names no session,
//! so nothing revokes it: a disabled or deleted account's token stayed good
//! until its `exp`. The same held for a user's token issued through an OAuth2
//! client that was deleted since, and for a service account's token after its
//! secret was rotated. Every place that admits a token asks here instead: the
//! REST extractors, the UMA Protection API and grant, the SSF receiver API, the
//! gRPC listener, introspection, and the token exchange. The one that does not
//! is the gRPC `ValidateToken`, for the token it is asked about: it is a
//! signature-and-claims check that reads nothing, so it answers `valid: true`
//! for such a token until its `exp`. `IntrospectToken` asks.
//!
//! **The tenant** is the one the token was issued in (its `tenant_id` claim),
//! never one a request acts on: the client is registered there.
//!
//! The reads go through the record caches (`axiam_db::record_cache`), so the
//! cost is one map lookup per request and one datastore read per principal per
//! TTL (5 s by default). A disable, delete or rotation through this replica's
//! API drops the entry in the same call; it takes effect within the TTL, on this
//! replica and on the others. A user's token that names no client costs nothing.
//!
//! # Tokens from before a secret rotation
//!
//! `iat` is a whole second, so a token issued in the second of the rotation
//! cannot be dated against it. It is refused: a token is admitted only when its
//! `iat` lies in a later second than [`ServiceAccount::tokens_valid_after`].
//! That instant is set one second after the rotation, for a sign-in with the old
//! secret that is under way during it and for replicas whose clocks differ
//! slightly. So that a sign-in right after a rotation does not get a token that
//! is refused, the two places that sign a service account in wait until that
//! second has passed ([`await_token_validity`], at most about two seconds).

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use chrono::{DateTime, Utc};

use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::models::oauth2_client::ManagedBy;
use axiam_core::models::service_account::ServiceAccount;
use axiam_core::models::user::UserStatus;
use axiam_core::repository::{OAuth2ClientRepository, ServiceAccountRepository};
use uuid::Uuid;

use crate::token::{AccessTokenClaims, SubjectKind};

/// What the check reads from a token.
#[derive(Debug, Clone, Copy)]
pub struct TokenPrincipal<'a> {
    pub kind: SubjectKind,
    /// The token's `sub`.
    pub subject: &'a str,
    /// The OAuth2 client the token was issued through (its `client_id` claim).
    pub client_id: Option<&'a str>,
    /// The token's `iat`.
    pub issued_at: i64,
}

impl<'a> TokenPrincipal<'a> {
    pub fn of(claims: &'a AccessTokenClaims) -> Self {
        Self {
            kind: claims.sub_kind,
            subject: &claims.sub,
            client_id: claims.client_id.as_deref(),
            issued_at: claims.iat,
        }
    }
}

/// Refuses a token that names a machine principal which may no longer act.
///
/// Object-safe, for the connection-agnostic extractors and the gRPC layer.
pub trait MachineAdmission: Send + Sync {
    /// `Ok` when what `principal` names in `tenant_id`, the tenant the token was
    /// issued in, may act; see [`machine_may_act`] for the refusals.
    fn admit<'a>(
        &'a self,
        tenant_id: Uuid,
        principal: TokenPrincipal<'a>,
    ) -> Pin<Box<dyn Future<Output = AxiamResult<()>> + Send + 'a>>;
}

/// How long after a rotation tokens stay refused; see the module docs.
const ROTATION_MARGIN: chrono::Duration = chrono::Duration::seconds(1);

/// How old the account read behind a sign-in or an exchange may be when the
/// token is issued. Older, and the account is read again: a rotation in between
/// is then seen, and one after the read is covered by the rest of the margin.
pub const ACCOUNT_READ_VALID_FOR: Duration = Duration::from_millis(500);

/// How much earlier than its client's row a token may be dated: the row carries
/// the datastore's clock, the token this process's.
const REGISTRATION_LEEWAY_SECS: i64 = 5;

/// The longest a sign-in waits for a rotation's second to pass. Beyond it the
/// clocks of two replicas disagree by seconds, and waiting would hide that.
const MAX_ROTATION_WAIT_MS: i64 = 3_000;

/// The `tokens_valid_after` of a secret rotated now.
///
/// From the application clock, as every token's `iat` is.
pub fn tokens_valid_after() -> DateTime<Utc> {
    Utc::now() + ROTATION_MARGIN
}

/// Whether a rotation that is committed by now, with this cut-off, ends all that
/// the old secret can still buy: a sign-in that read the account just before the
/// commit issues its token up to [`ACCOUNT_READ_VALID_FOR`] later.
pub fn covers_sign_ins_under_way(tokens_valid_after: DateTime<Utc>) -> bool {
    Utc::now() + ACCOUNT_READ_VALID_FOR <= tokens_valid_after
}

/// Wait until a token issued now is one the account's last rotation admits.
/// Returns at once unless the secret was rotated in the last two seconds.
pub async fn await_token_validity(account: &ServiceAccount) -> AxiamResult<()> {
    let Some(valid_after) = account.tokens_valid_after else {
        return Ok(());
    };
    // The first instant of the next second, in milliseconds.
    let valid_from_ms = (valid_after.timestamp() + 1) * 1_000;
    loop {
        let wait_ms = valid_from_ms - Utc::now().timestamp_millis();
        if wait_ms <= 0 {
            return Ok(());
        }
        if wait_ms > MAX_ROTATION_WAIT_MS {
            tracing::error!(
                service_account_id = %account.id,
                wait_ms,
                "a service account's secret was rotated in the future of this \
                 replica's clock; refusing its sign-in, check the clocks"
            );
            return Err(AxiamError::ServiceUnavailable(
                "the service account's secret was just rotated; try again".into(),
            ));
        }
        tokio::time::sleep(Duration::from_millis(wait_ms.unsigned_abs())).await;
    }
}

/// The one refusal for a disabled, deleted or unknown machine principal: which
/// of them it was is not the caller's business.
fn refused() -> AxiamError {
    AxiamError::AuthenticationFailed {
        reason: "the token's principal may not act".into(),
    }
}

/// The rule: the OAuth2 client a token names, as its `client_id` or as its
/// subject, is still registered in `tenant_id` (a client has no disabled state)
/// and was not deleted and registered again since the token was issued; and a
/// service account exists there, is `Active`, and had its secret last rotated
/// before the token was issued. A user is not a machine principal: the session
/// and the account of a user's token are checked elsewhere.
///
/// `Err(AuthenticationFailed)` is the refusal. A datastore error is returned as
/// it is, so "could not tell" never reads as an admission.
pub async fn machine_may_act<SA, OC>(
    service_accounts: &SA,
    clients: &OC,
    tenant_id: Uuid,
    principal: TokenPrincipal<'_>,
) -> AxiamResult<()>
where
    SA: ServiceAccountRepository,
    OC: OAuth2ClientRepository,
{
    let gone = |error| match error {
        AxiamError::NotFound { .. } => refused(),
        other => other,
    };
    let client = match principal.kind {
        SubjectKind::OAuth2Client => Some(principal.subject),
        _ => None,
    };
    for client_id in principal.client_id.into_iter().chain(client) {
        let client = clients
            .get_by_client_id_cached(tenant_id, client_id)
            .await
            .map_err(gone)?;
        // A metadata-document client is identified by its URL and registered
        // again under the same id after a deletion. What the deleted row was
        // granted must not come back with it. Other ids are never reused.
        if client.managed_by == ManagedBy::Cimd
            && principal.issued_at + REGISTRATION_LEEWAY_SECS < client.created_at.timestamp()
        {
            return Err(refused());
        }
    }
    if principal.kind == SubjectKind::ServiceAccount {
        let id = Uuid::parse_str(principal.subject).map_err(|_| refused())?;
        let account = service_accounts
            .get_by_id_cached(tenant_id, id)
            .await
            .map_err(gone)?;
        // `<=`: a token of the same second may be the older one (module docs).
        let ended = account
            .tokens_valid_after
            .is_some_and(|after| principal.issued_at <= after.timestamp());
        if account.status != UserStatus::Active || ended {
            return Err(refused());
        }
    }
    Ok(())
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
        principal: TokenPrincipal<'a>,
    ) -> Pin<Box<dyn Future<Output = AxiamResult<()>> + Send + 'a>> {
        Box::pin(machine_may_act(
            &self.service_accounts,
            &self.clients,
            tenant_id,
            principal,
        ))
    }
}
