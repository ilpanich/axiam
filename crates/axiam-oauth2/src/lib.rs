//! AXIAM OAuth2 — Authorization server and OpenID Connect provider.

pub mod acr;
pub mod authn_params;
pub mod authorize;
pub mod ciba;
pub mod ciba_notifier;
pub mod ciba_ping;
pub mod ciba_signed_request;
pub mod cimd;
pub mod claims_request;
pub mod client_grants;
pub mod client_secret_basic;
pub(crate) mod credential_epoch;
pub mod dcr;
pub mod device;
pub mod device_service;
pub mod dpop;
pub mod error;
pub mod external_consent;
pub mod fapi;
pub mod grant_consent;
mod grant_session;
pub mod honour;
pub mod id_token_alg;
pub mod jose;
pub mod jwks_cache;
#[cfg(test)]
#[path = "../../axiam-auth/tests/support/jwt_forgeries.rs"]
mod jwt_forgeries;
pub mod locale;
pub mod login_hop;
pub mod logout;
pub mod mtls;
pub mod oidc;
pub mod par;
pub mod pkce;
pub mod private_key_jwt;
pub use token::provider_id_token;
pub mod redirect_uri;
pub mod refresh_reuse;
pub mod resource;
pub mod roles_claim;
pub mod scope_ceiling;
pub mod sensitive;
pub mod ssf;
pub mod ssf_delivery;
pub mod token;
pub mod token_exchange;
pub mod uma;

#[cfg(test)]
mod redaction_tests;
