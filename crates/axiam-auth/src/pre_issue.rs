//! The `token.pre_issue` question, as a function of the gate (X1, SB-18,
//! H-152).
//!
//! One payload builder and one verdict `match` for every door that mints an
//! access token: the OAuth2 grants of `axiam-oauth2`, which answer a refusal as
//! `invalid_grant`, and the first-party doors of [`crate::service`] and
//! `POST /auth/device`, which answer `401`.

use std::collections::BTreeMap;

use axiam_core::models::reactor::{
    ReactorGate, ReactorOutcome, SharedReactorGate, events as reactor_events,
};
use uuid::Uuid;

use crate::error::AuthError;
use crate::token::ext_claims_from_patch;

/// The `ext` claim of an access token, as a reactor's patch renders to it.
pub type ExtClaims = BTreeMap<String, String>;

/// What `client_id` says for a token no OAuth2 client asked for. Generated
/// client ids begin `oa_` or `sa_`, so none is mistaken for it.
pub const FIRST_PARTY_CLIENT_ID: &str = "axiam:first-party";

/// The longest `ext` claim, serialized, of a console access token. That token
/// travels in a cookie, and browsers drop a cookie above 4096 bytes.
pub const MAX_CONSOLE_EXT_BYTES: usize = 2048;

/// The door a first-party access token leaves by; the payload's `door`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirstPartyDoor {
    /// A completed console sign-in, whatever the credential.
    Login,
    /// `POST /auth/refresh`.
    Refresh,
    /// `POST /auth/device`.
    DeviceCertificate,
}

impl FirstPartyDoor {
    /// The name in an event's payload.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Login => "first_party_login",
            Self::Refresh => "first_party_refresh",
            Self::DeviceCertificate => "device_certificate",
        }
    }
}

/// The members only some tokens add to the `token.pre_issue` payload. An absent
/// one is not sent.
#[derive(Debug, Clone, Copy, Default)]
pub struct PreIssueExtra<'a> {
    /// The door of a token issued outside OAuth2. A grant's payload has none:
    /// its `client_id` is a real one.
    pub door: Option<FirstPartyDoor>,
    /// The end user's address as the calling backend of a token exchange named
    /// it (H-149). Nobody checked it.
    pub client_ip_unverified: Option<&'a str>,
}

impl From<FirstPartyDoor> for PreIssueExtra<'_> {
    fn from(door: FirstPartyDoor) -> Self {
        Self {
            door: Some(door),
            client_ip_unverified: None,
        }
    }
}

/// Ask `token.pre_issue` about the access token that is about to be minted for
/// `subject`, and return the `ext` claims to mint it with.
///
/// `door` is `None` for an OAuth2 grant, whose payload does not carry the
/// member.
///
/// # Errors
///
/// [`AuthError::ReactorDenied`] on a veto. Its reason is third-party text the
/// gate has already audited; it is never echoed to the caller.
pub async fn pre_issue_verdict(
    gate: &SharedReactorGate,
    tenant_id: Uuid,
    subject: &str,
    subject_kind: &'static str,
    client_id: &str,
    scopes: &[String],
    extra: PreIssueExtra<'_>,
) -> Result<Option<ExtClaims>, AuthError> {
    // No token, no credential, no signing key (§22.3): the reactor is told what
    // is about to be minted, not handed the means to mint it.
    let mut payload = serde_json::json!({
        "sub": subject,
        "sub_kind": subject_kind,
        "client_id": client_id,
        "tenant_id": tenant_id,
        "scopes": scopes,
    });
    if let Some(door) = extra.door {
        payload["door"] = door.as_str().into();
    }
    if let Some(ip) = extra.client_ip_unverified {
        payload["client_ip_unverified"] = ip.into();
    }
    match gate
        .intercept(tenant_id, reactor_events::TOKEN_PRE_ISSUE, payload)
        .await
    {
        ReactorOutcome::Allow => Ok(None),
        ReactorOutcome::Mutate { patch } => Ok(ext_claims_from_patch(&patch)),
        ReactorOutcome::Deny { reason } => {
            tracing::info!(
                target: "axiam::reactor",
                tenant_id = %tenant_id,
                client_id,
                door = extra.door.map(FirstPartyDoor::as_str),
                "token issuance vetoed by a reactor on token.pre_issue"
            );
            debug_assert!(!reason.is_empty());
            Err(AuthError::ReactorDenied { reason })
        }
        // `require_mfa` is a `login.post_auth` answer. The reply validator
        // refuses it on any other event, so this arm is unreachable through
        // the wire path; and if it were reachable, there is no step-up to
        // perform here, so proceeding "as if allowed" would be silently
        // discarding a security demand.
        ReactorOutcome::RequireMfa => {
            tracing::error!(
                target: "axiam::reactor",
                tenant_id = %tenant_id,
                "a reactor demanded step-up on token.pre_issue, which has no \
                 step-up to perform — refusing the token"
            );
            Err(AuthError::ReactorDenied {
                reason: "reactor required step-up MFA on token.pre_issue".into(),
            })
        }
    }
}

/// The `ext` claim of a console token: all of it, or none when it is longer
/// than [`MAX_CONSOLE_EXT_BYTES`].
pub(crate) fn console_ext(tenant_id: Uuid, ext: Option<ExtClaims>) -> Option<ExtClaims> {
    let ext = ext?;
    let bytes = serde_json::to_vec(&ext).map_or(usize::MAX, |json| json.len());
    if bytes > MAX_CONSOLE_EXT_BYTES {
        tracing::error!(
            target: "axiam::reactor",
            tenant_id = %tenant_id,
            bytes,
            limit = MAX_CONSOLE_EXT_BYTES,
            "a token.pre_issue patch is too large for the access-token cookie; \
             issuing the console token without any of it"
        );
        return None;
    }
    Some(ext)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `{"k":"xxx"}` of exactly `bytes` bytes.
    fn ext_of(bytes: usize) -> ExtClaims {
        BTreeMap::from([("k".into(), "x".repeat(bytes - r#"{"k":""}"#.len()))])
    }

    #[test]
    fn a_console_ext_claim_is_kept_whole_or_dropped_whole() {
        let fits = ext_of(MAX_CONSOLE_EXT_BYTES);
        assert_eq!(
            serde_json::to_vec(&fits).unwrap().len(),
            MAX_CONSOLE_EXT_BYTES
        );
        assert_eq!(console_ext(Uuid::nil(), Some(fits.clone())), Some(fits));

        let mut too_long = ext_of(MAX_CONSOLE_EXT_BYTES - 8);
        too_long.insert("other".into(), "small".into());
        assert_eq!(console_ext(Uuid::nil(), Some(too_long)), None);
        assert_eq!(
            console_ext(Uuid::nil(), Some(ext_of(MAX_CONSOLE_EXT_BYTES + 1))),
            None
        );
        assert_eq!(console_ext(Uuid::nil(), None), None);
    }
}
