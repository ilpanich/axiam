//! Unified MFA method view model.
//!
//! Provides a single type that represents any registered MFA method
//! (TOTP, passkey, or hardware security key) without exposing secrets.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

/// Type of MFA method.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub enum MfaMethodType {
    Totp,
    Passkey,
    SecurityKey,
}

/// A registered MFA method — unified view across TOTP and WebAuthn.
///
/// No secrets are exposed; this is safe to return in API responses.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct MfaMethod {
    /// `"totp"` for TOTP, or a UUID string for WebAuthn credentials.
    pub method_id: String,
    pub method_type: MfaMethodType,
    /// Human-readable name (e.g. "TOTP Authenticator", "My YubiKey").
    pub name: String,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
    /// The signature algorithm of a passkey or security key; `None` for TOTP
    /// and while unrecorded.
    pub algorithm: Option<String>,
}

/// A second factor to remove ([`crate::repository::UserRepository::remove_mfa_factor`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MfaFactor {
    /// The TOTP secret.
    Totp,
    /// The passkey or security key with this record id.
    Webauthn(Uuid),
}

/// What became of a request to remove a second factor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MfaFactorRemoval {
    Removed,
    /// Refused: MFA is on and this is the account's last factor.
    LastFactor,
    /// The user has no such passkey or security key.
    NotFound,
}

/// What became of a request to require a second factor after an enrolment
/// ([`crate::repository::UserRepository::enable_mfa`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MfaActivation {
    Enabled,
    /// MFA was on before; nothing was written.
    AlreadyOn,
    /// Refused: the enrolled factor is gone.
    NoFactor,
}
