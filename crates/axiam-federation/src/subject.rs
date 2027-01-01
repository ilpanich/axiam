//! Which subject a federated person is linked under: the one answer that every
//! door reads (TA-24, N-073).
//!
//! The browser sign-in, native sign-in, the links a person makes, and the
//! external token exchange all resolve a provider's claims through
//! [`identify`]. The provider's own `sub` is a different key from the subject
//! its `attribute_map` names, and no door looks a link up under it once the
//! mapping names another claim.
//!
//! Up to 1.9.0 the token exchange did: it linked people under the raw `sub`
//! whatever the mapping said. Those links are still stored, in the same table
//! and without a mark, and replicas of an earlier release add more during a
//! rolling upgrade. [`made_under_raw_subject`] recognises the accounts they
//! belong to, so that none of them is taken for the account of whoever has that
//! value as mapped subject.

use axiam_core::models::federation::{FederationConfig, FederationLink};
use axiam_core::models::federation_claims::{MappedIdentity, claim_path, map_identity};
use axiam_core::models::user::{SUBJECT_CLAIM_METADATA_KEY, User};
use serde_json::Value;

use crate::oidc::unmapped_username;

/// The person a provider's verified claims name, or `None` when the claim its
/// mapping takes the subject from is missing, empty or no scalar. There is no
/// falling back to `sub`.
pub(crate) fn identify(config: &FederationConfig, claims: &Value) -> Option<MappedIdentity> {
    let mut identity = map_identity(config.provider_kind, &config.attribute_map, claims)?;
    let raw = claims.get("sub").and_then(Value::as_str);
    if raw.is_some_and(|raw| raw != identity.external_subject) {
        identity.subject_claim = claim_path(
            config.provider_kind,
            &config.attribute_map,
            "external_subject",
        )
        .map(str::to_owned);
        // Only the token exchange ever linked under `sub`.
        identity.raw_links = !config.token_exchange.accepted_audiences.is_empty();
    }
    Some(identity)
}

/// Whether an account is one that the token exchange of an earlier release made
/// for the raw `sub` in `link`: named after the link, without an address of the
/// provider, and without the mark that accounts of a mapped subject get today.
///
/// A browser sign-in of an earlier release left the same account where the
/// provider sent neither a name nor an address, so the callers weigh that.
pub(crate) fn made_under_raw_subject(link: &FederationLink, user: &User) -> bool {
    link.external_email.is_none()
        && user.username == unmapped_username(link.federation_config_id, &link.external_subject)
        && user.metadata.get(SUBJECT_CLAIM_METADATA_KEY).is_none()
}
