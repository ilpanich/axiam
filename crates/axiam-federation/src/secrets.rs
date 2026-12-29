//! Federation client-secret encryption helpers (D-10..D-13).
//!
//! The secret is stored in two columns, `client_secret_nonce` and
//! `client_secret_ciphertext` (D-11), sealed by [`AtRestKeyring`] for the row it
//! belongs to.

use axiam_core::at_rest::{
    AT_REST_FORMAT_VAR, AtRestFormat, AtRestKeyring, Location, SealedSplit, Stored,
};
use axiam_core::models::audit::{ActorType, AuditOutcome, CreateAuditLogEntry};
use axiam_core::repository::{AuditLogRepository, FederationConfigRepository};
use tracing::{error, warn};
use uuid::Uuid;

use crate::error::FederationError;

// ---------------------------------------------------------------------------
// Key versioning
// ---------------------------------------------------------------------------

/// Returns the current key version for newly encrypted secrets.
///
/// Used by `migrate_plaintext_federation_secrets` and by
/// `encrypt_client_secret` callers. Enables future key rotation without
/// re-encrypting all secrets at once.
pub fn current_key_version() -> i64 {
    1
}

// ---------------------------------------------------------------------------
// Encrypt / decrypt
// ---------------------------------------------------------------------------

/// Seal a federation `client_secret` for the two columns of the row `at` (D-11).
pub fn encrypt_client_secret(
    keyring: &AtRestKeyring,
    at: &Location,
    plaintext: &str,
) -> Result<SealedSplit, FederationError> {
    keyring
        .seal_split(at, plaintext.as_bytes())
        .map_err(|e| FederationError::CryptoError(e.to_string()))
}

/// Open the `client_secret` stored in the two columns of the row `at` (D-11).
pub fn decrypt_client_secret(
    keyring: &AtRestKeyring,
    at: &Location,
    nonce: Option<&str>,
    ciphertext: &str,
) -> Result<String, FederationError> {
    let bytes = keyring
        .open(at, Stored::Split { nonce, ciphertext })
        .map_err(|e| FederationError::CryptoError(e.to_string()))?;
    std::str::from_utf8(&bytes)
        .map(str::to_owned)
        .map_err(|e| FederationError::CryptoError(format!("UTF-8 decode: {e}")))
}

/// Resolve the effective `client_secret` for a federation config, with
/// automatic fallback for the brief rolling-deploy window during the
/// boot backfill (RESEARCH §8 risk #5).
///
/// Resolution order:
///
/// 1. If `client_secret_ciphertext` is present → decrypt and return. The nonce
///    column does not decide: beside an envelope it is empty.
/// 2. If only the legacy plaintext `client_secret` is present (pre-backfill
///    row still in flight) → return as-is (fallback for deploy window), except
///    under `envelope_only`: anybody who can write to the database can write
///    such a secret, without any key.
/// 3. Otherwise → `Err(FederationError::ConfigIncomplete)`.
pub fn decrypt_client_secret_or_legacy(
    keyring: &AtRestKeyring,
    at: &Location,
    nonce: Option<&str>,
    ciphertext: Option<&str>,
    legacy_plaintext: &str,
) -> Result<String, FederationError> {
    match ciphertext {
        Some(ciphertext) => decrypt_client_secret(keyring, at, nonce, ciphertext),
        None if !legacy_plaintext.is_empty() && keyring.format() == AtRestFormat::EnvelopeOnly => {
            Err(FederationError::CryptoError(format!(
                "{at}: an unencrypted value, refused by {AT_REST_FORMAT_VAR}=envelope_only"
            )))
        }
        None if !legacy_plaintext.is_empty() => {
            // Decrypt-or-legacy fallback: backfill has not run yet for this row.
            // This code path is only active during the brief boot window between
            // DB migration and the backfill task completing.
            Ok(legacy_plaintext.to_string())
        }
        None => Err(FederationError::ConfigIncomplete),
    }
}

// ---------------------------------------------------------------------------
// Boot backfill
// ---------------------------------------------------------------------------

/// Encrypt any remaining plaintext `client_secret` rows in `federation_config`.
///
/// Called once at server startup after schema migrations (D-12). The predicate
/// `client_secret_ciphertext IS NONE AND client_secret IS NOT NONE AND
/// client_secret != ""` is self-clearing: once a row is migrated it no longer
/// matches the query, making repeated calls safe.
///
/// Per-row errors are logged and skipped — the loop continues to the next row.
/// The failed rows will be retried on the next boot.
///
/// Under `envelope_only` no row is migrated: an encrypted value would be
/// accepted from then on, whoever wrote it. The rows are named in a warning.
///
/// Returns the number of rows successfully migrated.
pub async fn migrate_plaintext_federation_secrets<FR, AR>(
    fed_repo: &FR,
    audit_repo: &AR,
    keyring: &AtRestKeyring,
) -> Result<usize, axiam_core::error::AxiamError>
where
    FR: FederationConfigRepository,
    AR: AuditLogRepository,
{
    let rows = fed_repo.list_with_legacy_plaintext_secret().await?;
    let mut migrated = 0usize;

    for config in rows {
        let plaintext = &config.client_secret;
        if plaintext.is_empty() {
            continue;
        }

        if keyring.format() == AtRestFormat::EnvelopeOnly {
            warn!(
                config_id = %config.id,
                tenant_id = %config.tenant_id,
                "this federation configuration has an unencrypted client secret, which \
                 {AT_REST_FORMAT_VAR}=envelope_only refuses. Enter the secret again. If the \
                 stored one is genuine, start the server once with \
                 {AT_REST_FORMAT_VAR}=envelope instead, which encrypts it"
            );
            continue;
        }

        let at = Location::federation_client_secret(config.tenant_id, config.id);
        let sealed = match encrypt_client_secret(keyring, &at, plaintext) {
            Ok(sealed) => sealed,
            Err(e) => {
                error!(
                    config_id = %config.id,
                    tenant_id = %config.tenant_id,
                    error = %e,
                    "federation secret backfill: encrypt failed — skipping row"
                );
                continue;
            }
        };

        if let Err(e) = fed_repo
            .set_encrypted_secret(
                config.tenant_id,
                config.id,
                sealed.nonce,
                sealed.ciphertext,
                current_key_version(),
            )
            .await
        {
            error!(
                config_id = %config.id,
                tenant_id = %config.tenant_id,
                error = %e,
                "federation secret backfill: DB write failed — skipping row"
            );
            continue;
        }

        // Emit one audit entry per migrated row (D-12 auditability).
        let audit_entry = CreateAuditLogEntry {
            tenant_id: config.tenant_id,
            actor_id: Uuid::nil(), // system actor
            actor_type: ActorType::System,
            action: "federation_secret_migrated".to_string(),
            resource_id: Some(config.id),
            outcome: AuditOutcome::Success,
            ip_address: None,
            metadata: Some(serde_json::json!({
                "event": "federation_secret_migrated",
                "config_id": config.id.to_string(),
                "tenant_id": config.tenant_id.to_string(),
                "key_version": current_key_version(),
            })),
            organization_id: None,
        };

        if let Err(e) = audit_repo.append(audit_entry).await {
            // Audit failure is non-fatal — the secret is already encrypted.
            error!(
                config_id = %config.id,
                error = %e,
                "federation secret backfill: audit log write failed (non-fatal)"
            );
        }

        migrated += 1;
    }

    Ok(migrated)
}
