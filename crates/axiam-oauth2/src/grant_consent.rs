//! A client that no administrator created acts for a user only while that user's
//! consent stands (TA-19, F-07).
//!
//! `crate::external_consent` decides whether an authorization may start. This
//! module keeps what came out of it in step with the record: an authorization
//! code, a native sign-in and a refresh ask for a live record of the client and
//! user, twice.
//!
//! 1. **Before minting** ([`require_live`]), for a code before it is spent.
//! 2. **After the refresh token is written** ([`recheck_after_mint`]).
//!
//! The withdrawal deletes the records, then the codes, device grants and CIBA
//! requests, then revokes the refresh tokens, each step committed on its own.
//! If the second check still finds the record, the withdrawal had not deleted it
//! when the token was already written, so its revocation finds the token. If it
//! finds none, the token is revoked here. The second check accepts only a record
//! that the first one saw: a user who withdraws and consents again while the
//! request runs has consented to a new grant and not to this one.
//!
//! Any record of the pair counts, whatever its scopes: each is a consent that
//! the client may act for the user, and a withdrawal deletes all of them.
//!
//! Exempt is an administrator's client, and a grant the user approved on its own
//! with a device code or a CIBA request, which writes no record
//! ([`RefreshToken::approved_singly`]). Their redemption looks for the grant's
//! own row after the write instead; the withdrawal deletes that too.
//!
//! [`RefreshToken::approved_singly`]: axiam_core::models::oauth2_client::RefreshToken::approved_singly

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::models::oauth2_client::OAuth2Client;
use axiam_core::repository::{ConsentRepository, RefreshTokenRepository};
use uuid::Uuid;

use crate::error::OAuth2Error;
use crate::external_consent;

/// The `invalid_grant` description for a grant whose consent is gone.
pub(crate) const REFUSED: &str = "the user's consent to this application has been withdrawn";

/// Where the consent records of externally registered clients are read from. A
/// port for the reason [`crate::scope_ceiling::ExternalClientScopePolicy`] is
/// one.
pub trait ClientConsents: Send + Sync {
    /// The ids of the live records by which `user_id` lets `client_id` act for
    /// them. An `Err` is a failed read, never "none": the caller refuses.
    fn live<'a>(
        &'a self,
        tenant_id: Uuid,
        user_id: Uuid,
        client_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = AxiamResult<Vec<Uuid>>> + Send + 'a>>;
}

/// The shared form the token service holds.
pub type SharedClientConsents = Arc<dyn ClientConsents>;

/// [`ClientConsents`] over the consent repository.
#[derive(Debug, Clone)]
pub struct RepositoryClientConsents<CR>(pub CR);

impl<CR: ConsentRepository> ClientConsents for RepositoryClientConsents<CR> {
    fn live<'a>(
        &'a self,
        tenant_id: Uuid,
        user_id: Uuid,
        client_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = AxiamResult<Vec<Uuid>>> + Send + 'a>> {
        Box::pin(async move {
            let consent_type = external_consent::consent_type(client_id);
            Ok(self
                .0
                .list_by_user(tenant_id, user_id)
                .await?
                .into_iter()
                .filter(|c| {
                    c.consent_type == consent_type
                        && c.version.starts_with(external_consent::VERSION_PREFIX)
                })
                .map(|c| c.id)
                .collect())
        })
    }
}

struct Unwired;

impl ClientConsents for Unwired {
    fn live<'a>(
        &'a self,
        _: Uuid,
        _: Uuid,
        _: &'a str,
    ) -> Pin<Box<dyn Future<Output = AxiamResult<Vec<Uuid>>> + Send + 'a>> {
        Box::pin(async {
            Err(AxiamError::Internal(
                "no client-consent source is wired into this service".into(),
            ))
        })
    }
}

/// The source a service holds until its composition root wires a real one. It
/// refuses every read, so an external client gets `server_error`; an
/// administrator's client never reads it.
pub fn unwired() -> SharedClientConsents {
    Arc::new(Unwired)
}

/// The records a grant rests on, for [`recheck_after_mint`]. `None` when it
/// needs none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Standing(Option<Vec<Uuid>>);

impl Standing {
    /// For a grant that needs no consent record.
    pub(crate) const EXEMPT: Self = Self(None);
}

/// Refuse unless `user_id` has consented to an externally registered `client`.
/// No read for an administrator's client.
pub(crate) async fn require_live(
    consents: &dyn ClientConsents,
    client: &OAuth2Client,
    user_id: Uuid,
) -> Result<Standing, OAuth2Error> {
    if !external_consent::applies_to(client.managed_by) {
        return Ok(Standing::EXEMPT);
    }
    let live = consents
        .live(client.tenant_id, user_id, &client.client_id)
        .await
        .map_err(|e| OAuth2Error::ServerError(e.to_string()))?;
    if live.is_empty() {
        tracing::info!(
            tenant_id = %client.tenant_id,
            client_id = %client.client_id,
            %user_id,
            "refusing a grant: the user's consent to the client is withdrawn"
        );
        return Err(OAuth2Error::InvalidGrant(REFUSED.into()));
    }
    Ok(Standing(Some(live)))
}

/// The second check, after the refresh token `minted_hash` was written: revoke
/// it and refuse if every record in `standing` is gone or cannot be read.
pub(crate) async fn recheck_after_mint<RT: RefreshTokenRepository>(
    consents: &dyn ClientConsents,
    refresh_tokens: &RT,
    client: &OAuth2Client,
    user_id: Uuid,
    standing: &Standing,
    minted_hash: &str,
) -> Result<(), OAuth2Error> {
    let Standing(Some(before)) = standing else {
        return Ok(());
    };
    let refusal = match consents
        .live(client.tenant_id, user_id, &client.client_id)
        .await
    {
        Ok(now) if now.iter().any(|id| before.contains(id)) => return Ok(()),
        Ok(_) => OAuth2Error::InvalidGrant(REFUSED.into()),
        Err(e) => OAuth2Error::ServerError(e.to_string()),
    };
    crate::grant_session::revoke_minted(refresh_tokens, client.tenant_id, minted_hash).await;
    Err(refusal)
}
