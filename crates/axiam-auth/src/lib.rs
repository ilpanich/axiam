//! AXIAM Auth — Password authentication, JWT issuance/validation,
//! and MFA (TOTP).

pub mod attestation;
pub mod audit_keys;
pub mod carrier;
pub mod client_secret;
pub mod config;
pub mod crypto;
pub mod crypto_gate;
pub mod error;
pub mod hibp_breaker;
#[cfg(test)]
mod jwt_algorithm_tests;
pub mod keyring;
pub mod lockout;
pub mod machine;
pub mod mfa_methods;
pub mod new_account;
pub mod opaque;
pub(crate) mod open_questions;
pub mod password;
pub mod password_reset;
pub mod policy;
pub mod pre_issue;
pub mod secrets;
pub mod service;
pub mod sign_in_refusal;
pub mod tenant_config;
pub mod token;
pub mod totp;
pub mod unknown_name_lockout;
pub mod verification;
pub mod webauthn;

pub use attestation::{AttestationCaCache, ComplianceStatus, evaluate_credential_compliance};
pub use client_secret::{ClientSecretHasher, ClientSecretVerdict};
pub use config::AuthConfig;
pub use error::AuthError;
pub use hibp_breaker::HibpBreaker;
pub use mfa_methods::MfaMethodService;
pub use opaque::{OpaqueEnrolled, OpaqueRejection, OpaqueServer, OpaqueServerKeys, OpaqueVerified};
pub use password_reset::PasswordResetService;
pub use service::{
    AuthService, EnrollMfaOutput, LoginInput, LoginOutput, LoginResult, MfaChallengeOutput,
    MfaSetupOutput, RefreshInput, RefreshOutput, VerifyMfaInput,
};
pub use token::{AccessTokenClaims, ValidatedClaims};
pub use verification::EmailVerificationService;
pub use webauthn::WebauthnService;

#[cfg(test)]
mod redaction_tests;
