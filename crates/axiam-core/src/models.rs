//! Domain models for AXIAM.
//!
//! All tenant-scoped models include a `tenant_id` field.
//! Organization and Tenant are the top-level multi-tenancy types.

pub mod account_lock_report;
pub mod account_lockout;
pub mod audit;
pub mod certificate;
pub mod ciba;
pub mod deployment;
pub mod directory;
pub mod directory_profile;
pub mod directory_sync;
pub mod email;
pub mod email_address;
pub mod email_template;
pub mod email_verification;
pub mod federation;
pub mod federation_claims;
pub mod gdpr;
pub mod group;
pub mod login_hop;
pub mod mail;
pub mod mds;
pub mod mfa_method;
pub mod network;
pub mod notification_rule;
pub mod oauth2_client;
/// RFC 7591 initial access tokens (T21.4).
pub mod oauth2_registration_token;
pub mod opaque;
pub mod organization;
pub mod password_history;
pub mod password_reset;
pub mod permission;
pub mod pgp_key;
pub mod radius_reply;
pub mod reactor;
pub mod resource;
pub mod role;
pub mod saml_authn_request;
pub mod saml_idp_credential;
pub mod saml_slo;
pub mod saml_sp;
pub mod scim_target;
pub mod scim_token;
pub mod scope;
pub mod server_names;
pub mod service_account;
pub mod session;
pub mod settings;
pub mod sign_in_refusal;
pub mod ssf;
pub mod tenant;
pub mod tenant_settings;
pub mod uma;
pub mod user;
pub mod webauthn_credential;
pub mod webauthn_policy;
pub mod webhook;
