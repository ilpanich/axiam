//! Unit tests for federation client-secret encryption (`secrets`), the
//! `FederationError` → `AxiamError` mapping (`error`), and the boot backfill
//! migration. No external services required — repositories are mocked.

use std::sync::Mutex;

use axiam_core::at_rest::{AtRestFormat, AtRestKeyring, Location};
use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::models::audit::{AuditLogEntry, CreateAuditLogEntry};
use axiam_core::models::federation::{
    CreateFederationConfig, FederationConfig, FederationProtocol, UpdateFederationConfig,
};
use axiam_core::repository::{
    AuditLogFilter, AuditLogRepository, FederationConfigRepository, PaginatedResult, Pagination,
};
use axiam_federation::error::FederationError;
use axiam_federation::secrets::{
    current_key_version, decrypt_client_secret, decrypt_client_secret_or_legacy,
    encrypt_client_secret, migrate_plaintext_federation_secrets,
};
use chrono::Utc;
use uuid::Uuid;

const KEY: [u8; 32] = [7u8; 32];

// ---------------------------------------------------------------------------
// encrypt / decrypt
// ---------------------------------------------------------------------------

fn row() -> Location {
    Location::federation_client_secret(Uuid::new_v4(), Uuid::new_v4())
}

#[test]
fn encrypt_then_decrypt_roundtrips() {
    let at = row();
    let sealed = encrypt_client_secret(&KEY.into(), &at, "super-secret").unwrap();
    let nonce = sealed.nonce.as_deref();
    assert!(nonce.is_some_and(|nonce| !nonce.is_empty()));
    let out = decrypt_client_secret(&KEY.into(), &at, nonce, &sealed.ciphertext).unwrap();
    assert_eq!(out, "super-secret");
}

/// An envelope leaves the nonce column empty and is the secret all the same,
/// also beside a plaintext that a crash left behind. It opens for its row only.
#[test]
fn an_envelope_is_found_without_a_nonce_and_only_in_its_row() {
    let keyring = AtRestKeyring::new(&KEY, None, AtRestFormat::Envelope);
    let at = row();
    let sealed = encrypt_client_secret(&keyring, &at, "super-secret").unwrap();
    assert_eq!(sealed.nonce, None);
    let read = |at: &Location| {
        decrypt_client_secret_or_legacy(&keyring, at, None, Some(&sealed.ciphertext), "plain")
    };
    assert_eq!(read(&at).unwrap(), "super-secret");
    assert!(matches!(
        read(&row()).unwrap_err(),
        FederationError::CryptoError(_)
    ));
}

#[test]
fn decrypt_with_wrong_key_fails() {
    let at = row();
    let sealed = encrypt_client_secret(&KEY.into(), &at, "secret").unwrap();
    let wrong = [9u8; 32].into();
    let err = decrypt_client_secret(&wrong, &at, sealed.nonce.as_deref(), &sealed.ciphertext)
        .unwrap_err();
    assert!(matches!(err, FederationError::CryptoError(_)));
}

#[test]
fn decrypt_with_garbage_ciphertext_fails() {
    let err = decrypt_client_secret(&KEY.into(), &row(), Some("bad-nonce"), "bad-ct").unwrap_err();
    assert!(matches!(err, FederationError::CryptoError(_)));
}

#[test]
fn key_version_is_one() {
    assert_eq!(current_key_version(), 1);
}

// ---------------------------------------------------------------------------
// decrypt_client_secret_or_legacy
// ---------------------------------------------------------------------------

#[test]
fn or_legacy_prefers_encrypted_columns() {
    let at = row();
    let sealed = encrypt_client_secret(&KEY.into(), &at, "encrypted-val").unwrap();
    let out = decrypt_client_secret_or_legacy(
        &KEY.into(),
        &at,
        sealed.nonce.as_deref(),
        Some(&sealed.ciphertext),
        "legacy-plain",
    )
    .unwrap();
    assert_eq!(out, "encrypted-val");
}

#[test]
fn or_legacy_falls_back_to_plaintext() {
    let out =
        decrypt_client_secret_or_legacy(&KEY.into(), &row(), None, None, "legacy-plain").unwrap();
    assert_eq!(out, "legacy-plain");
}

/// Whoever can write to the database could otherwise set a secret of their own
/// without any key.
#[test]
fn a_plaintext_secret_is_refused_under_envelope_only() {
    let at = row();
    let plaintext = Uuid::new_v4().to_string();
    let read = |format| {
        let keyring = AtRestKeyring::new(&KEY, None, format);
        decrypt_client_secret_or_legacy(&keyring, &at, None, None, &plaintext)
    };
    for format in [AtRestFormat::Compat18, AtRestFormat::Envelope] {
        assert!(read(format).is_ok_and(|secret| secret == plaintext));
    }
    let Err(refused) = read(AtRestFormat::EnvelopeOnly) else {
        panic!("the plain text was accepted");
    };
    assert!(matches!(refused, FederationError::CryptoError(_)));
    assert!(!refused.to_string().contains(&plaintext));
}

#[test]
fn or_legacy_config_incomplete_when_nothing_present() {
    let err = decrypt_client_secret_or_legacy(&KEY.into(), &row(), None, None, "").unwrap_err();
    assert!(matches!(err, FederationError::ConfigIncomplete));
}

// ---------------------------------------------------------------------------
// FederationError → AxiamError mapping
// ---------------------------------------------------------------------------

type ErrorCase = (FederationError, fn(&AxiamError) -> bool);

#[test]
fn error_maps_to_expected_axiam_variants() {
    let cases: Vec<ErrorCase> = vec![
        (
            FederationError::ConfigNotFound("cfg".into()),
            (|e| matches!(e, AxiamError::NotFound { .. })) as fn(&AxiamError) -> bool,
        ),
        (FederationError::ConfigDisabled, |e| {
            matches!(e, AxiamError::Validation { .. })
        }),
        (FederationError::ProtocolMismatch("m".into()), |e| {
            matches!(e, AxiamError::Validation { .. })
        }),
        (FederationError::InvalidMetadataUrl("m".into()), |e| {
            matches!(e, AxiamError::Validation { .. })
        }),
        (FederationError::IdTokenValidationFailed("m".into()), |e| {
            matches!(e, AxiamError::AuthenticationFailed { .. })
        }),
        (FederationError::SamlResponseFailed("m".into()), |e| {
            matches!(e, AxiamError::AuthenticationFailed { .. })
        }),
        (FederationError::JwtSignatureInvalid, |e| {
            matches!(e, AxiamError::AuthenticationFailed { .. })
        }),
        (FederationError::JwtClaimRejected("m".into()), |e| {
            matches!(e, AxiamError::AuthenticationFailed { .. })
        }),
        (FederationError::AlgorithmNotAllowed("m".into()), |e| {
            matches!(e, AxiamError::AuthenticationFailed { .. })
        }),
        (FederationError::JwksKidUnknown, |e| {
            matches!(e, AxiamError::AuthenticationFailed { .. })
        }),
        (FederationError::SamlSignatureInvalid("m".into()), |e| {
            matches!(e, AxiamError::AuthenticationFailed { .. })
        }),
        (FederationError::AssertionReplay, |e| {
            matches!(e, AxiamError::AuthenticationFailed { .. })
        }),
        (FederationError::InvalidIdpCert("m".into()), |e| {
            matches!(e, AxiamError::Validation { .. })
        }),
        (FederationError::DiscoveryFailed("m".into()), |e| {
            matches!(e, AxiamError::ServiceUnavailable(_))
        }),
        (FederationError::TokenExchangeFailed("m".into()), |e| {
            matches!(e, AxiamError::ServiceUnavailable(_))
        }),
        (FederationError::JwksFetchFailed("m".into()), |e| {
            matches!(e, AxiamError::ServiceUnavailable(_))
        }),
        (FederationError::ConfigIncomplete, |e| {
            matches!(e, AxiamError::Internal(_))
        }),
        (FederationError::CryptoError("m".into()), |e| {
            matches!(e, AxiamError::Internal(_))
        }),
        (FederationError::Internal("m".into()), |e| {
            matches!(e, AxiamError::Internal(_))
        }),
        (FederationError::SamlMetadataFailed("m".into()), |e| {
            matches!(e, AxiamError::Internal(_))
        }),
        (FederationError::ProvisioningFailed("m".into()), |e| {
            matches!(e, AxiamError::Internal(_))
        }),
        // U-2a: an existing local account is a 409 the person can act on.
        (
            FederationError::ProvisioningConflict {
                reason: "m".into(),
                candidate: None,
            },
            |e| {
                matches!(e, AxiamError::Conflict { reason }
                if reason == axiam_federation::error::UNLINKED_ACCOUNT_MESSAGE)
            },
        ),
        (FederationError::TenantSuspended, |e| {
            matches!(e, AxiamError::TenantSuspended)
        }),
        // SB-03 review: a tenant deleted mid-sign-in is the uniform 401.
        (FederationError::TenantGone, |e| {
            matches!(e, AxiamError::AuthenticationFailed { reason }
                if reason == "invalid federation request")
        }),
    ];
    for (fed_err, check) in cases {
        // Display must be non-empty.
        assert!(!fed_err.to_string().is_empty());
        let axiam: AxiamError = fed_err.into();
        assert!(check(&axiam), "unexpected mapping: {axiam:?}");
    }
}

// ---------------------------------------------------------------------------
// Mock repositories for migrate_plaintext_federation_secrets
// ---------------------------------------------------------------------------

fn make_config(plaintext: &str) -> FederationConfig {
    FederationConfig {
        id: Uuid::new_v4(),
        tenant_id: Uuid::new_v4(),
        provider: "okta".into(),
        protocol: FederationProtocol::OidcConnect,
        metadata_url: Some("https://idp.example.com/.well-known".into()),
        client_id: "cid".into(),
        client_secret: plaintext.into(),
        attribute_map: serde_json::Value::Null,
        enabled: true,
        allowed_algorithms: vec!["RS256".into()],
        idp_signing_cert_pem: None,
        client_secret_ciphertext: None,
        client_secret_nonce: None,
        client_secret_key_version: None,
        native_login: Default::default(),
        token_exchange: Default::default(),
        created_at: Utc::now(),
        updated_at: Utc::now(),
        provider_kind: axiam_core::models::federation::ProviderKind::GenericOidc,
        provider_slug: None,
        allow_tenant_inheritance: false,
        scopes: Vec::new(),
        authorization_endpoint: None,
        token_endpoint: None,
        userinfo_endpoint: None,
        allowed_issuer_tenants: Vec::new(),
        apple_team_id: None,
        apple_key_id: None,
        require_pkce: false,
        button_icon: None,
        allow_sha1_signatures: false,
        manages_accounts: false,
        callback_url_mode: Default::default(),
        idp_metadata_signing_cert_pem: None,
        idp_entity_id: None,
        enforce_idp_issuer: false,
        extra_acs_urls: Vec::new(),
    }
}

struct MockFedRepo {
    rows: Vec<FederationConfig>,
    set_calls: Mutex<usize>,
    fail_set: bool,
}

impl FederationConfigRepository for MockFedRepo {
    async fn set_idp_entity_id_if_unset(&self, _: Uuid, _: Uuid, _: &str) -> AxiamResult<()> {
        Ok(())
    }

    async fn create(&self, _i: CreateFederationConfig) -> AxiamResult<FederationConfig> {
        unimplemented!()
    }
    async fn get_by_id(&self, _t: Uuid, _i: Uuid) -> AxiamResult<FederationConfig> {
        unimplemented!()
    }
    async fn update(
        &self,
        _t: Uuid,
        _i: Uuid,
        _u: UpdateFederationConfig,
    ) -> AxiamResult<FederationConfig> {
        unimplemented!()
    }
    async fn delete(&self, _t: Uuid, _i: Uuid) -> AxiamResult<()> {
        unimplemented!()
    }
    async fn list(
        &self,
        _t: Uuid,
        _p: Pagination,
    ) -> AxiamResult<PaginatedResult<FederationConfig>> {
        unimplemented!()
    }
    async fn list_token_exchange_enabled(
        &self,
        _tenant_id: Uuid,
    ) -> AxiamResult<Vec<FederationConfig>> {
        Ok(Vec::new())
    }
    async fn list_all(&self, _tenant_id: Uuid) -> AxiamResult<Vec<FederationConfig>> {
        Ok(Vec::new())
    }
    async fn list_with_legacy_plaintext_secret(&self) -> AxiamResult<Vec<FederationConfig>> {
        Ok(self.rows.clone())
    }
    async fn set_encrypted_secret(
        &self,
        _t: Uuid,
        _c: Uuid,
        _n: Option<String>,
        _ct: String,
        _v: i64,
    ) -> AxiamResult<()> {
        *self.set_calls.lock().unwrap() += 1;
        if self.fail_set {
            Err(AxiamError::Database("write failed".into()))
        } else {
            Ok(())
        }
    }
}

struct MockAuditRepo {
    appends: Mutex<usize>,
    fail_append: bool,
}

impl AuditLogRepository for MockAuditRepo {
    async fn datastore_now(&self) -> axiam_core::error::AxiamResult<chrono::DateTime<chrono::Utc>> {
        Ok(chrono::Utc::now())
    }
    async fn append(&self, input: CreateAuditLogEntry) -> AxiamResult<AuditLogEntry> {
        *self.appends.lock().unwrap() += 1;
        if self.fail_append {
            return Err(AxiamError::Database("audit failed".into()));
        }
        Ok(AuditLogEntry {
            id: Uuid::new_v4(),
            tenant_id: input.tenant_id,
            actor_id: input.actor_id,
            actor_type: input.actor_type,
            action: input.action,
            resource_id: input.resource_id,
            outcome: input.outcome,
            ip_address: input.ip_address,
            metadata: input.metadata.unwrap_or(serde_json::Value::Null),
            timestamp: Utc::now(),
            organization_id: None,
        })
    }
    async fn list(
        &self,
        _t: Uuid,
        _f: AuditLogFilter,
        _p: Pagination,
    ) -> AxiamResult<PaginatedResult<AuditLogEntry>> {
        unimplemented!()
    }
    async fn list_system(
        &self,
        _organization_id: uuid::Uuid,
        _f: AuditLogFilter,
        _p: Pagination,
    ) -> AxiamResult<PaginatedResult<AuditLogEntry>> {
        unimplemented!()
    }
    async fn get_by_ids(&self, _t: Uuid, _ids: &[Uuid]) -> AxiamResult<Vec<AuditLogEntry>> {
        unimplemented!()
    }
    async fn pseudonymize_actor(&self, _t: Uuid, _u: Uuid, _p: &str) -> AxiamResult<u64> {
        unimplemented!()
    }
    async fn prune_older_than(&self, _cutoff: chrono::DateTime<chrono::Utc>) -> AxiamResult<u64> {
        unimplemented!()
    }
}

#[tokio::test]
async fn migrate_encrypts_plaintext_rows_and_audits() {
    let fed = MockFedRepo {
        rows: vec![make_config("secret-a"), make_config("secret-b")],
        set_calls: Mutex::new(0),
        fail_set: false,
    };
    let audit = MockAuditRepo {
        appends: Mutex::new(0),
        fail_append: false,
    };
    let migrated = migrate_plaintext_federation_secrets(&fed, &audit, &KEY.into())
        .await
        .unwrap();
    assert_eq!(migrated, 2);
    assert_eq!(*fed.set_calls.lock().unwrap(), 2);
    assert_eq!(*audit.appends.lock().unwrap(), 2);
}

/// Sealing it would make the servers accept what they refuse.
#[tokio::test]
async fn migrate_leaves_plaintext_rows_alone_under_envelope_only() {
    let fed = MockFedRepo {
        rows: vec![make_config("secret-a")],
        set_calls: Mutex::new(0),
        fail_set: false,
    };
    let audit = MockAuditRepo {
        appends: Mutex::new(0),
        fail_append: false,
    };
    let keyring = AtRestKeyring::new(&KEY, None, AtRestFormat::EnvelopeOnly);
    let migrated = migrate_plaintext_federation_secrets(&fed, &audit, &keyring)
        .await
        .unwrap();
    assert_eq!(migrated, 0);
    assert_eq!(*fed.set_calls.lock().unwrap(), 0);
}

#[tokio::test]
async fn migrate_skips_empty_plaintext_rows() {
    let fed = MockFedRepo {
        rows: vec![make_config(""), make_config("real")],
        set_calls: Mutex::new(0),
        fail_set: false,
    };
    let audit = MockAuditRepo {
        appends: Mutex::new(0),
        fail_append: false,
    };
    let migrated = migrate_plaintext_federation_secrets(&fed, &audit, &KEY.into())
        .await
        .unwrap();
    assert_eq!(migrated, 1);
    assert_eq!(*fed.set_calls.lock().unwrap(), 1);
}

#[tokio::test]
async fn migrate_continues_when_db_write_fails() {
    let fed = MockFedRepo {
        rows: vec![make_config("a"), make_config("b")],
        set_calls: Mutex::new(0),
        fail_set: true,
    };
    let audit = MockAuditRepo {
        appends: Mutex::new(0),
        fail_append: false,
    };
    // All set_encrypted_secret calls fail → 0 migrated, but no panic and both attempted.
    let migrated = migrate_plaintext_federation_secrets(&fed, &audit, &KEY.into())
        .await
        .unwrap();
    assert_eq!(migrated, 0);
    assert_eq!(*fed.set_calls.lock().unwrap(), 2);
    assert_eq!(*audit.appends.lock().unwrap(), 0);
}

#[tokio::test]
async fn migrate_audit_failure_is_non_fatal() {
    let fed = MockFedRepo {
        rows: vec![make_config("a")],
        set_calls: Mutex::new(0),
        fail_set: false,
    };
    let audit = MockAuditRepo {
        appends: Mutex::new(0),
        fail_append: true,
    };
    // Audit append fails but the secret is already encrypted → still counts as migrated.
    let migrated = migrate_plaintext_federation_secrets(&fed, &audit, &KEY.into())
        .await
        .unwrap();
    assert_eq!(migrated, 1);
}

#[tokio::test]
async fn migrate_empty_row_set_yields_zero() {
    let fed = MockFedRepo {
        rows: vec![],
        set_calls: Mutex::new(0),
        fail_set: false,
    };
    let audit = MockAuditRepo {
        appends: Mutex::new(0),
        fail_append: false,
    };
    let migrated = migrate_plaintext_federation_secrets(&fed, &audit, &KEY.into())
        .await
        .unwrap();
    assert_eq!(migrated, 0);
}
