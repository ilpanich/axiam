//! `id_token_signed_response_alg` (OIDC Dynamic Client Registration §2): which
//! algorithm signs a client's ID tokens, and its logout tokens (#1109).
//!
//! A client registers only what a key of the deployment signs today. The admin
//! API refuses anything else; a client that registers itself (DCR, a client ID
//! metadata document) has it dropped and gets the default (TA-68). When the
//! operator later takes the key away, the client's grants are refused and name
//! the reason: a token of another algorithm would be one the client did not
//! agree to, and one it may not be able to check. An update or a refetch of the
//! registration drops the algorithm like a first registration does.

use axiam_auth::config::AuthConfig;
use axiam_core::models::oauth2_client::{OAuth2Client, TokenSigningAlg};

use crate::error::OAuth2Error;

/// The names of `algs`, as discovery and the refusals list them.
fn names(algs: &[TokenSigningAlg]) -> String {
    let names: Vec<&str> = algs.iter().map(|alg| alg.as_str()).collect();
    names.join(", ")
}

/// Read a registered value. Blank is absent.
///
/// # Errors
///
/// A sentence for the caller when it names anything AXIAM never signs with,
/// `none`, `HS256` and `RS256` included.
pub fn parse(raw: Option<&str>) -> Result<Option<TokenSigningAlg>, String> {
    let Some(raw) = raw.map(str::trim).filter(|raw| !raw.is_empty()) else {
        return Ok(None);
    };
    TokenSigningAlg::from_wire(raw).map(Some).ok_or_else(|| {
        format!(
            "id_token_signed_response_alg {raw:?} is not supported: this server signs ID tokens \
             with {}",
            names(&TokenSigningAlg::ALL)
        )
    })
}

/// Read the value of a client that registers itself (DCR, a client ID metadata
/// document). One AXIAM never signs with, `none` included, reads as absent.
/// What the deployment signs is then decided by [`keep_available`].
#[must_use]
pub fn parse_self_registered(raw: Option<&str>) -> Option<TokenSigningAlg> {
    parse(raw).ok().flatten()
}

/// Whether a key of this deployment signs `alg`. `None` is always available.
///
/// # Errors
///
/// A sentence for the caller that lists what is available.
pub fn ensure_available(alg: Option<TokenSigningAlg>, config: &AuthConfig) -> Result<(), String> {
    let Some(alg) = alg else { return Ok(()) };
    let available = config
        .keyring()
        .map(|ring| ring.signing_algs())
        .unwrap_or_default();
    if available.contains(&alg) {
        return Ok(());
    }
    Err(format!(
        "id_token_signed_response_alg {alg} is not available: this deployment has no key that \
         signs it (available: {})",
        names(&available)
    ))
}

/// What a client that registers itself keeps of the algorithm it asked for:
/// that one if a key of the deployment signs it, otherwise none, which gets the
/// default key. Such clients sent values while the member was ignored, and
/// RFC 7591 §3.2.1 lets the server answer with what it registered instead.
#[must_use]
pub fn keep_available(
    alg: Option<TokenSigningAlg>,
    config: &AuthConfig,
) -> Option<TokenSigningAlg> {
    alg.filter(|alg| ensure_available(Some(*alg), config).is_ok())
}

/// Refuse a grant to a client whose algorithm the deployment no longer signs.
///
/// Called once the client is authenticated and before its code, refresh token or
/// request is spent, so that nothing is lost when the operator puts the key back.
///
/// # Errors
///
/// [`OAuth2Error::UnauthorizedClient`], which says what is missing.
pub(crate) fn ensure_client_served(
    client: &OAuth2Client,
    config: &AuthConfig,
) -> Result<(), OAuth2Error> {
    ensure_available(client.id_token_signed_response_alg, config).map_err(|reason| {
        tracing::warn!(
            client_id = %client.client_id,
            tenant_id = %client.tenant_id,
            %reason,
            "grant refused: the client's ID token algorithm is no longer available"
        );
        OAuth2Error::UnauthorizedClient(reason)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_algorithms_axiam_signs_with_can_be_registered() {
        assert_eq!(parse(None), Ok(None));
        assert_eq!(parse(Some(" ")), Ok(None));
        assert_eq!(parse(Some("EdDSA")), Ok(Some(TokenSigningAlg::EdDsa)));
        assert_eq!(parse(Some("ES384")), Ok(Some(TokenSigningAlg::Es384)));
        for bad in [
            "none", "HS256", "HS384", "RS256", "ES256", "es384", "Ed25519",
        ] {
            assert!(
                parse(Some(bad)).unwrap_err().contains("EdDSA, ES384"),
                "{bad}"
            );
        }
    }

    #[test]
    fn an_algorithm_without_a_key_is_not_available() {
        let config = AuthConfig {
            jwt_public_key_pem: "-----BEGIN PUBLIC KEY-----\n\
                MCowBQYDK2VwAyEAcweT2rPwpUxadO56wIhW1XBoMF63aWOE2UMAVsRudhs=\n\
                -----END PUBLIC KEY-----"
                .into(),
            ..Default::default()
        };
        assert_eq!(ensure_available(None, &config), Ok(()));
        assert_eq!(
            ensure_available(Some(TokenSigningAlg::EdDsa), &config),
            Ok(())
        );
        let refusal = ensure_available(Some(TokenSigningAlg::Es384), &config).unwrap_err();
        assert!(refusal.contains("available: EdDSA"), "{refusal}");
    }
}
