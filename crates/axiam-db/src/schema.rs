//! Schema definitions and migration runner for SurrealDB.
//!
//! All table definitions use SCHEMAFULL mode for data integrity.
//! UUIDs are stored as strings. Enums are stored as strings with
//! ASSERT constraints for validation.

use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use axiam_core::at_rest::AtRestFormat;
use surrealdb::{Connection, Surreal};
use surrealdb_types::SurrealValue;

use tracing::{info, warn};

use crate::error::DbError;
use crate::helpers::{is_unique_violation, is_write_conflict, retry_on_write_conflict};

// -----------------------------------------------------------------------
// Migration tracking
// -----------------------------------------------------------------------

/// DDL for the migration-tracking tables (idempotent — all IF NOT EXISTS).
///
/// It runs on every start, **before** the startup lease is taken and before
/// any listed migration, which is why the lease's `holder` and `expires`
/// columns (#755) are defined here and not by a numbered migration: a
/// migration is applied under the lease, so it cannot define the columns the
/// lease is written with. Both are `option<…>` so that a 1.1.1 binary — whose
/// runner `UPSERT`s `locked_at` alone — still boots against a datastore this
/// release has started (a rollback), and so that a lock row such a binary left
/// behind reads as stale rather than failing the read.
const MIGRATION_TABLE_DDL: &str = "\
DEFINE TABLE IF NOT EXISTS _migration SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS version ON TABLE _migration TYPE int;
DEFINE FIELD IF NOT EXISTS name ON TABLE _migration TYPE string;
DEFINE FIELD IF NOT EXISTS applied_at ON TABLE _migration TYPE datetime \
    DEFAULT time::now();
DEFINE INDEX IF NOT EXISTS idx_migration_version ON TABLE _migration \
    COLUMNS version UNIQUE;
DEFINE TABLE IF NOT EXISTS _migration_lock SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS locked_at ON TABLE _migration_lock TYPE datetime \
    DEFAULT time::now();
DEFINE FIELD IF NOT EXISTS holder ON TABLE _migration_lock TYPE option<string>;
DEFINE FIELD IF NOT EXISTS expires ON TABLE _migration_lock TYPE option<datetime>;
DEFINE FIELD IF NOT EXISTS resume_after ON TABLE _migration_lock TYPE option<string>;
DEFINE TABLE IF NOT EXISTS _installation SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS at_rest_format ON TABLE _installation TYPE string;
";

struct Migration {
    version: u32,
    name: &'static str,
    sql: &'static str,
}

static MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        name: "initial_schema",
        sql: SCHEMA_V1,
    },
    Migration {
        version: 2,
        name: "cert_binding",
        sql: SCHEMA_V2,
    },
    Migration {
        version: 3,
        name: "pgp_keys",
        sql: SCHEMA_V3,
    },
    Migration {
        version: 4,
        name: "oauth2_auth_codes",
        sql: SCHEMA_V4,
    },
    Migration {
        version: 5,
        name: "oauth2_refresh_tokens",
        sql: SCHEMA_V5,
    },
    Migration {
        version: 6,
        name: "oauth2_auth_code_nonce",
        sql: SCHEMA_V6,
    },
    Migration {
        version: 7,
        name: "federation_links",
        sql: SCHEMA_V7,
    },
    Migration {
        version: 8,
        name: "security_settings",
        sql: SCHEMA_V8,
    },
    Migration {
        version: 9,
        name: "password_history",
        sql: SCHEMA_V9,
    },
    Migration {
        version: 10,
        name: "email_templates",
        sql: SCHEMA_V10,
    },
    Migration {
        version: 11,
        name: "email_verification_tokens",
        sql: SCHEMA_V11,
    },
    Migration {
        version: 12,
        name: "password_reset_tokens",
        sql: SCHEMA_V12,
    },
    Migration {
        version: 13,
        name: "notification_rules",
        sql: SCHEMA_V13,
    },
    Migration {
        version: 14,
        name: "webauthn_credentials",
        sql: SCHEMA_V14,
    },
    Migration {
        version: 15,
        name: "phase5_email_gdpr",
        sql: SCHEMA_V15,
    },
    Migration {
        version: 16,
        name: "sparse_tenant_settings",
        sql: SCHEMA_V16,
    },
    Migration {
        version: 17,
        name: "totp_replay_prevention",
        sql: SCHEMA_V17,
    },
    Migration {
        version: 18,
        name: "federation_login_state_request_id",
        sql: SCHEMA_V18,
    },
    Migration {
        version: 19,
        name: "edge_unique_indexes",
        sql: SCHEMA_V19,
    },
    Migration {
        version: 20,
        name: "seeder_state",
        sql: SCHEMA_V20,
    },
    Migration {
        version: 21,
        name: "rate_limit_bucket",
        sql: SCHEMA_V21,
    },
    Migration {
        version: 22,
        name: "bootstrap_atomicity_gate",
        sql: SCHEMA_V22,
    },
    Migration {
        version: 23,
        name: "email_config_provider_kind_optional",
        sql: SCHEMA_V23,
    },
    Migration {
        version: 24,
        name: "tenant_status_and_sa_description",
        sql: SCHEMA_V24,
    },
    Migration {
        version: 25,
        name: "grant_effect_deny_override",
        sql: SCHEMA_V25,
    },
    Migration {
        version: 26,
        name: "device_grant_rfc8628",
        sql: SCHEMA_V26,
    },
    Migration {
        version: 27,
        name: "oidc_logout_and_par",
        sql: SCHEMA_V27,
    },
    Migration {
        version: 28,
        name: "session_client_participation",
        sql: SCHEMA_V28,
    },
    Migration {
        version: 29,
        name: "reactor_registrations",
        sql: SCHEMA_V29,
    },
    Migration {
        version: 30,
        name: "uma_permission_tickets",
        sql: SCHEMA_V30,
    },
    Migration {
        version: 31,
        name: "uma_permission_ticket_redemption_nonce",
        sql: SCHEMA_V31,
    },
    Migration {
        version: 32,
        name: "single_use_redemption_nonce_device_grant_and_par",
        sql: SCHEMA_V32,
    },
    Migration {
        version: 33,
        name: "uma_resource_registration_provenance",
        sql: SCHEMA_V33,
    },
    Migration {
        version: 34,
        name: "resource_child_epoch_delete_race",
        sql: SCHEMA_V34,
    },
    Migration {
        version: 35,
        name: "webauthn_attestation_policy_and_mds",
        sql: SCHEMA_V35,
    },
    Migration {
        version: 36,
        name: "federation_external_token_exchange_trust",
        sql: SCHEMA_V36,
    },
    Migration {
        version: 37,
        name: "authorization_code_redemption_nonce",
        sql: SCHEMA_V37,
    },
    Migration {
        version: 38,
        name: "fapi2_client_profile_and_mtls_client_auth",
        sql: SCHEMA_V38,
    },
    Migration {
        version: 39,
        name: "private_key_jwt_dpop_and_proof_replay",
        sql: SCHEMA_V39,
    },
    Migration {
        version: 40,
        name: "scim_provisioning_tokens",
        sql: SCHEMA_V40,
    },
    Migration {
        version: 41,
        name: "srp_credentials_and_policy",
        sql: SCHEMA_V41,
    },
    Migration {
        version: 42,
        name: "opaque_replaces_srp",
        sql: SCHEMA_V42,
    },
    Migration {
        version: 43,
        name: "email_config_tenant_override_tristate",
        sql: SCHEMA_V43,
    },
    Migration {
        version: 44,
        name: "configurable_deletion_grace_period",
        sql: SCHEMA_V44,
    },
    Migration {
        version: 45,
        name: "ca_key_custody",
        sql: SCHEMA_V45,
    },
    Migration {
        version: 46,
        name: "ca_key_custody_vault_pki",
        sql: SCHEMA_V46,
    },
    Migration {
        version: 47,
        name: "tenant_signing_cas",
        sql: SCHEMA_V47,
    },
    Migration {
        version: 48,
        name: "user_status_deleted",
        sql: SCHEMA_V48,
    },
    Migration {
        version: 49,
        name: "ca_mtls_trust_anchor",
        sql: SCHEMA_V49,
    },
    Migration {
        version: 50,
        name: "tenant_kind_organization_scope",
        sql: SCHEMA_V50,
    },
    Migration {
        version: 51,
        name: "role_assignment_tenant_scope",
        sql: SCHEMA_V51,
    },
    Migration {
        version: 52,
        name: "federation_login_providers",
        sql: SCHEMA_V52,
    },
    Migration {
        version: 53,
        name: "webauthn_user_verification_policy",
        sql: SCHEMA_V53,
    },
    Migration {
        version: 54,
        name: "oidc_authn_request_params_and_browser_sso",
        sql: SCHEMA_V54,
    },
    Migration {
        version: 55,
        name: "session_authentication_evidence",
        sql: SCHEMA_V55,
    },
    Migration {
        version: 56,
        name: "op_browser_session_lookup",
        sql: SCHEMA_V56,
    },
    Migration {
        version: 57,
        name: "oidc_sensitive_scopes_and_tenant_locale",
        sql: SCHEMA_V57,
    },
    Migration {
        version: 58,
        name: "dpop_authorization_code_key_binding",
        sql: SCHEMA_V58,
    },
    Migration {
        version: 59,
        name: "oidc_requested_userinfo_claims",
        sql: SCHEMA_V59,
    },
    Migration {
        version: 60,
        name: "refresh_rotation_replay_marker",
        sql: SCHEMA_V60,
    },
    Migration {
        version: 61,
        name: "oidc_requested_claims_on_refresh",
        sql: SCHEMA_V61,
    },
    Migration {
        version: 62,
        name: "session_revocation_feed",
        sql: SCHEMA_V62,
    },
    Migration {
        version: 63,
        name: "rfc8707_resource_indicators",
        sql: SCHEMA_V63,
    },
    Migration {
        version: 64,
        name: "dynamic_client_registration",
        sql: SCHEMA_V64,
    },
    Migration {
        version: 65,
        name: "client_id_metadata_documents",
        sql: SCHEMA_V65,
    },
    Migration {
        version: 66,
        name: "role_assignment_inherit",
        sql: SCHEMA_V66,
    },
    Migration {
        version: 67,
        name: "server_certificates",
        sql: SCHEMA_V67,
    },
    Migration {
        version: 68,
        name: "refresh_token_authentication_evidence",
        sql: SCHEMA_V68,
    },
    Migration {
        version: 69,
        name: "oauth2_client_registration_access_token",
        sql: SCHEMA_V69,
    },
    Migration {
        version: 70,
        name: "directory_config",
        sql: SCHEMA_V70,
    },
    Migration {
        version: 71,
        name: "user_directory_external_id",
        sql: SCHEMA_V71,
    },
    Migration {
        version: 72,
        name: "saml_identity_provider",
        sql: SCHEMA_V72,
    },
    Migration {
        version: 73,
        name: "saml_pending_authn_request",
        sql: SCHEMA_V73,
    },
    Migration {
        version: 74,
        name: "directory_group_mapping",
        sql: SCHEMA_V74,
    },
    Migration {
        version: 75,
        name: "directory_sync_state",
        sql: SCHEMA_V75,
    },
    Migration {
        version: 76,
        name: "saml_single_logout",
        sql: SCHEMA_V76,
    },
    Migration {
        version: 77,
        name: "ssf_transmitter",
        sql: SCHEMA_V77,
    },
    Migration {
        version: 78,
        name: "ssf_step_up",
        sql: SCHEMA_V78,
    },
    Migration {
        version: 79,
        name: "scim_target",
        sql: SCHEMA_V79,
    },
    Migration {
        version: 80,
        name: "ciba_backchannel_authentication",
        sql: SCHEMA_V80,
    },
    Migration {
        version: 81,
        name: "ciba_signed_authentication_requests",
        sql: SCHEMA_V81,
    },
    Migration {
        version: 82,
        name: "ciba_approval_email_template",
        sql: SCHEMA_V82,
    },
    Migration {
        version: 83,
        name: "minimal_profile_lease",
        sql: SCHEMA_V83,
    },
    Migration {
        version: 84,
        name: "scim_failure_notification_claim",
        sql: SCHEMA_V84,
    },
    Migration {
        version: 85,
        name: "notification_rule_window",
        sql: SCHEMA_V85,
    },
    Migration {
        version: 90,
        name: "certificate_revocation_date",
        sql: SCHEMA_V90,
    },
    Migration {
        version: 91,
        name: "tenant_tombstone",
        sql: SCHEMA_V91,
    },
    Migration {
        version: 92,
        name: "federation_allow_sha1_signatures",
        sql: SCHEMA_V92,
    },
    Migration {
        version: 93,
        name: "federation_idp_metadata_signing_cert",
        sql: SCHEMA_V93,
    },
    Migration {
        version: 94,
        name: "certificate_vault_revocation",
        sql: SCHEMA_V94,
    },
    Migration {
        version: 95,
        name: "certificate_vault_forward_backoff",
        sql: SCHEMA_V95,
    },
    Migration {
        version: 96,
        name: "ca_certificate_vault_revocation",
        sql: SCHEMA_V96,
    },
    Migration {
        version: 97,
        name: "tenant_purge_claim",
        sql: SCHEMA_V97,
    },
    Migration {
        version: 98,
        name: "certificate_user_binding",
        sql: SCHEMA_V98,
    },
    Migration {
        version: 99,
        name: "certificate_serial_index",
        sql: SCHEMA_V99,
    },
    Migration {
        version: 100,
        name: "network_segments_reply_profiles",
        sql: SCHEMA_V100,
    },
    Migration {
        version: 101,
        name: "role_grant_holder_epochs",
        sql: SCHEMA_V101,
    },
    Migration {
        version: 102,
        name: "single_use_bindings",
        sql: SCHEMA_V102,
    },
    Migration {
        version: 103,
        name: "tenant_client_quota_epoch",
        sql: SCHEMA_V103,
    },
    Migration {
        version: 104,
        name: "user_mail_epoch",
        sql: SCHEMA_V104,
    },
    Migration {
        version: 105,
        name: "tenant_hierarchy_epoch",
        sql: SCHEMA_V105,
    },
    Migration {
        version: 106,
        name: "tenant_opaque_directory_epoch",
        sql: SCHEMA_V106,
    },
    Migration {
        version: 107,
        name: "account_deletion_purge_claim",
        sql: SCHEMA_V107,
    },
    Migration {
        version: 108,
        name: "pending_record_markers",
        sql: SCHEMA_V108,
    },
    Migration {
        version: 109,
        name: "rate_limit_bucket_updated_at_index",
        sql: SCHEMA_V109,
    },
    Migration {
        version: 110,
        name: "refresh_reuse_response",
        sql: SCHEMA_V110,
    },
    Migration {
        version: 111,
        name: "federation_native_login_trust",
        sql: SCHEMA_V111,
    },
    Migration {
        version: 112,
        name: "federation_id_token_replay",
        sql: SCHEMA_V112,
    },
    Migration {
        version: 113,
        name: "oauth2_client_default_idp",
        sql: SCHEMA_V113,
    },
    Migration {
        version: 114,
        name: "federation_browser_binding",
        sql: SCHEMA_V114,
    },
    Migration {
        version: 115,
        name: "session_lineage",
        sql: SCHEMA_V115,
    },
    Migration {
        version: 116,
        name: "audit_log_system_organization",
        sql: SCHEMA_V116,
    },
    Migration {
        version: 117,
        name: "user_credential_changed_at",
        sql: SCHEMA_V117,
    },
    Migration {
        version: 118,
        name: "user_credential_version",
        sql: SCHEMA_V118,
    },
    Migration {
        version: 119,
        name: "session_credential_version",
        sql: SCHEMA_V119,
    },
    Migration {
        version: 120,
        name: "account_deletion_prior_status",
        sql: SCHEMA_V120,
    },
    Migration {
        version: 121,
        name: "user_mfa_pending_secret",
        sql: SCHEMA_V121,
    },
    Migration {
        version: 122,
        name: "key_algorithm_ecdsa_p384_p521",
        sql: SCHEMA_V122,
    },
    Migration {
        version: 123,
        name: "oauth2_client_registered_with_initial_access_token",
        sql: SCHEMA_V123,
    },
    Migration {
        version: 124,
        name: "email_change_notice_and_account_lock_report",
        sql: SCHEMA_V124,
    },
    Migration {
        version: 125,
        name: "account_lock_report_lock_state_and_outcome",
        sql: SCHEMA_V125,
    },
    Migration {
        version: 126,
        name: "organization_deleting_at_and_tenants_created",
        sql: SCHEMA_V126,
    },
    Migration {
        version: 127,
        name: "federation_account_linking",
        sql: SCHEMA_V127,
    },
    Migration {
        version: 128,
        name: "federation_provisioned_marker_and_invitation_revocation",
        sql: SCHEMA_V128,
    },
    Migration {
        version: 129,
        name: "external_token_exchange_clients_and_single_use",
        sql: SCHEMA_V129,
    },
    Migration {
        version: 130,
        name: "role_assignment_scope_key",
        sql: SCHEMA_V130,
    },
    Migration {
        version: 131,
        name: "role_assignment_unique_per_scope",
        sql: SCHEMA_V131,
    },
    Migration {
        version: 132,
        name: "federation_provisioned_backfill",
        sql: SCHEMA_V132,
    },
    Migration {
        version: 133,
        name: "oauth2_login_hop",
        sql: SCHEMA_V133,
    },
    Migration {
        version: 134,
        name: "directory_withdrawn_at",
        sql: SCHEMA_V134,
    },
    Migration {
        version: 135,
        name: "scim_external_id_index",
        sql: SCHEMA_V135,
    },
    Migration {
        version: 136,
        name: "erasure_proof_user_index",
        sql: SCHEMA_V136,
    },
    Migration {
        version: 137,
        name: "bootstrap_admin_user",
        sql: SCHEMA_V137,
    },
    Migration {
        version: 138,
        name: "federation_link_step_up",
        sql: SCHEMA_V138,
    },
    Migration {
        version: 139,
        name: "federation_link_offer",
        sql: SCHEMA_V139,
    },
    Migration {
        version: 140,
        name: "webhook_previous_secret",
        sql: SCHEMA_V140,
    },
    Migration {
        version: 141,
        name: "registration_token_revocation",
        sql: SCHEMA_V141,
    },
    Migration {
        version: 142,
        name: "federation_manages_accounts",
        sql: SCHEMA_V142,
    },
    Migration {
        version: 143,
        name: "login_state_purpose_user",
        sql: SCHEMA_V143,
    },
    Migration {
        version: 144,
        name: "lock_report_previous_status",
        sql: SCHEMA_V144,
    },
    Migration {
        version: 145,
        name: "user_no_password_version",
        sql: SCHEMA_V145,
    },
    Migration {
        version: 146,
        name: "service_account_tokens_valid_after",
        sql: SCHEMA_V146,
    },
    Migration {
        version: 147,
        name: "required_columns_backfill",
        sql: SCHEMA_V147,
    },
    Migration {
        version: 148,
        name: "lock_report_address_history",
        sql: SCHEMA_V148,
    },
    Migration {
        version: 149,
        name: "lock_report_enabled_signal",
        sql: SCHEMA_V149,
    },
    Migration {
        version: 150,
        name: "directory_link_deletion_grace",
        sql: SCHEMA_V150,
    },
    Migration {
        version: 151,
        name: "webauthn_credential_algorithm",
        sql: SCHEMA_V151,
    },
    Migration {
        version: 152,
        name: "email_template_all_kinds",
        sql: SCHEMA_V152,
    },
    Migration {
        version: 153,
        name: "user_email_provenance",
        sql: SCHEMA_V153,
    },
    Migration {
        version: EMAIL_KEY_VERSION,
        name: "user_email_unique_without_case",
        sql: SCHEMA_V154,
    },
    Migration {
        version: 155,
        name: "grant_session_lineage",
        sql: SCHEMA_V155,
    },
    Migration {
        version: 156,
        name: "federation_callback_url_mode",
        sql: SCHEMA_V156,
    },
    Migration {
        version: 157,
        name: "refresh_token_family",
        sql: SCHEMA_V157,
    },
    Migration {
        version: USERNAME_FOLD_VERSION,
        name: "user_name_without_case",
        sql: SCHEMA_V158,
    },
    Migration {
        version: ERASED_AUDIT_VERSION,
        name: "erased_accounts_audit_identifiers",
        sql: SCHEMA_V159,
    },
    Migration {
        version: 160,
        name: "federation_saml_issuer_and_acs",
        sql: SCHEMA_V160,
    },
    Migration {
        version: 161,
        name: "session_client_issuer",
        sql: SCHEMA_V161,
    },
    Migration {
        version: 162,
        name: "refresh_token_approved_singly",
        sql: SCHEMA_V162,
    },
    Migration {
        version: 163,
        name: "oauth2_client_es384",
        sql: SCHEMA_V163,
    },
    Migration {
        version: 164,
        name: "settings_switches_take_effect",
        sql: SCHEMA_V164,
    },
    Migration {
        version: 165,
        name: "device_grant_replay_recorded",
        sql: SCHEMA_V165,
    },
    Migration {
        version: 166,
        name: "audit_signature_chain",
        sql: SCHEMA_V166,
    },
    Migration {
        version: ERASED_ACTION_VERSION,
        name: "erased_accounts_audit_actions",
        sql: SCHEMA_V167,
    },
    Migration {
        version: 168,
        name: "first_run_lifetimes_marked",
        sql: SCHEMA_V168,
    },
    Migration {
        version: 169,
        name: "single_use_claims",
        sql: SCHEMA_V169,
    },
    Migration {
        version: 170,
        name: "email_template_kind_sign_in_factor_changed",
        sql: SCHEMA_V170,
    },
    Migration {
        version: 171,
        name: "password_failures",
        sql: SCHEMA_V171,
    },
];

/// The migration that needs [`crate::email_backfill`] to have run.
const EMAIL_KEY_VERSION: u32 = 154;

/// The migration that records that the audit log's rows about accounts erased
/// earlier have been cleaned up (TA-14).
const ERASED_AUDIT_VERSION: u32 = 159;

/// The migration that records that their ids have left the actions (TA-65).
const ERASED_ACTION_VERSION: u32 = 167;

// -----------------------------------------------------------------------
// Schema v1 — initial table definitions
// -----------------------------------------------------------------------

const SCHEMA_V1: &str = "\
-- =======================================================================
-- Organizations (global scope)
-- =======================================================================
DEFINE TABLE organization SCHEMAFULL;
DEFINE FIELD name ON TABLE organization TYPE string;
DEFINE FIELD slug ON TABLE organization TYPE string;
DEFINE FIELD metadata ON TABLE organization TYPE object FLEXIBLE \
    DEFAULT {};
DEFINE FIELD created_at ON TABLE organization TYPE datetime \
    DEFAULT time::now();
DEFINE FIELD updated_at ON TABLE organization TYPE datetime \
    DEFAULT time::now();
DEFINE INDEX idx_organization_slug ON TABLE organization \
    COLUMNS slug UNIQUE;

-- =======================================================================
-- Tenants (global scope, scoped to organization)
-- =======================================================================
DEFINE TABLE tenant SCHEMAFULL;
DEFINE FIELD organization_id ON TABLE tenant TYPE string;
DEFINE FIELD name ON TABLE tenant TYPE string;
DEFINE FIELD slug ON TABLE tenant TYPE string;
DEFINE FIELD metadata ON TABLE tenant TYPE object FLEXIBLE DEFAULT {};
DEFINE FIELD created_at ON TABLE tenant TYPE datetime \
    DEFAULT time::now();
DEFINE FIELD updated_at ON TABLE tenant TYPE datetime \
    DEFAULT time::now();
DEFINE INDEX idx_tenant_org_slug ON TABLE tenant \
    COLUMNS organization_id, slug UNIQUE;

-- =======================================================================
-- CA Certificates (organization scope)
-- =======================================================================
DEFINE TABLE ca_certificate SCHEMAFULL;
DEFINE FIELD organization_id ON TABLE ca_certificate TYPE string;
DEFINE FIELD subject ON TABLE ca_certificate TYPE string;
DEFINE FIELD public_cert_pem ON TABLE ca_certificate TYPE string;
DEFINE FIELD fingerprint ON TABLE ca_certificate TYPE string;
DEFINE FIELD key_algorithm ON TABLE ca_certificate TYPE string \
    ASSERT $value IN ['Rsa4096', 'Ed25519'];
DEFINE FIELD not_before ON TABLE ca_certificate TYPE datetime;
DEFINE FIELD not_after ON TABLE ca_certificate TYPE datetime;
DEFINE FIELD status ON TABLE ca_certificate TYPE string \
    ASSERT $value IN ['Active', 'Revoked', 'Expired'];
DEFINE FIELD encrypted_private_key ON TABLE ca_certificate \
    TYPE option<bytes>;
DEFINE FIELD created_at ON TABLE ca_certificate TYPE datetime \
    DEFAULT time::now();
DEFINE INDEX idx_ca_cert_org_fingerprint ON TABLE ca_certificate \
    COLUMNS organization_id, fingerprint UNIQUE;

-- =======================================================================
-- Users (tenant scope)
-- =======================================================================
DEFINE TABLE user SCHEMAFULL;
DEFINE FIELD tenant_id ON TABLE user TYPE string;
DEFINE FIELD username ON TABLE user TYPE string;
DEFINE FIELD email ON TABLE user TYPE string;
DEFINE FIELD password_hash ON TABLE user TYPE string;
DEFINE FIELD status ON TABLE user TYPE string \
    ASSERT $value IN ['Active', 'Inactive', 'Locked', \
    'PendingVerification'];
DEFINE FIELD mfa_enabled ON TABLE user TYPE bool DEFAULT false;
DEFINE FIELD mfa_secret ON TABLE user TYPE option<string>;
DEFINE FIELD failed_login_attempts ON TABLE user TYPE int DEFAULT 0;
DEFINE FIELD last_failed_login_at ON TABLE user TYPE option<datetime>;
DEFINE FIELD locked_until ON TABLE user TYPE option<datetime>;
DEFINE FIELD metadata ON TABLE user TYPE object FLEXIBLE DEFAULT {};
DEFINE FIELD created_at ON TABLE user TYPE datetime \
    DEFAULT time::now();
DEFINE FIELD updated_at ON TABLE user TYPE datetime \
    DEFAULT time::now();
DEFINE INDEX idx_user_tenant_username ON TABLE user \
    COLUMNS tenant_id, username UNIQUE;
DEFINE INDEX idx_user_tenant_email ON TABLE user \
    COLUMNS tenant_id, email UNIQUE;

-- =======================================================================
-- Roles (tenant scope)
-- =======================================================================
DEFINE TABLE role SCHEMAFULL;
DEFINE FIELD tenant_id ON TABLE role TYPE string;
DEFINE FIELD name ON TABLE role TYPE string;
DEFINE FIELD description ON TABLE role TYPE string;
DEFINE FIELD is_global ON TABLE role TYPE bool DEFAULT false;
DEFINE FIELD created_at ON TABLE role TYPE datetime \
    DEFAULT time::now();
DEFINE FIELD updated_at ON TABLE role TYPE datetime \
    DEFAULT time::now();
DEFINE INDEX idx_role_tenant_name ON TABLE role \
    COLUMNS tenant_id, name UNIQUE;

-- =======================================================================
-- Permissions (tenant scope)
-- =======================================================================
DEFINE TABLE permission SCHEMAFULL;
DEFINE FIELD tenant_id ON TABLE permission TYPE string;
DEFINE FIELD action ON TABLE permission TYPE string;
DEFINE FIELD description ON TABLE permission TYPE string;
DEFINE FIELD created_at ON TABLE permission TYPE datetime \
    DEFAULT time::now();
DEFINE FIELD updated_at ON TABLE permission TYPE datetime \
    DEFAULT time::now();
DEFINE INDEX idx_permission_tenant_action ON TABLE permission \
    COLUMNS tenant_id, action UNIQUE;

-- =======================================================================
-- Resources (tenant scope, hierarchical)
-- =======================================================================
DEFINE TABLE resource SCHEMAFULL;
DEFINE FIELD tenant_id ON TABLE resource TYPE string;
DEFINE FIELD name ON TABLE resource TYPE string;
DEFINE FIELD resource_type ON TABLE resource TYPE string;
DEFINE FIELD parent_id ON TABLE resource TYPE option<string>;
DEFINE FIELD metadata ON TABLE resource TYPE object FLEXIBLE DEFAULT {};
DEFINE FIELD created_at ON TABLE resource TYPE datetime \
    DEFAULT time::now();
DEFINE FIELD updated_at ON TABLE resource TYPE datetime \
    DEFAULT time::now();

-- =======================================================================
-- Scopes (tenant scope, per-resource)
-- =======================================================================
DEFINE TABLE scope SCHEMAFULL;
DEFINE FIELD tenant_id ON TABLE scope TYPE string;
DEFINE FIELD resource_id ON TABLE scope TYPE string;
DEFINE FIELD name ON TABLE scope TYPE string;
DEFINE FIELD description ON TABLE scope TYPE string;
DEFINE FIELD created_at ON TABLE scope TYPE datetime \
    DEFAULT time::now();
DEFINE FIELD updated_at ON TABLE scope TYPE datetime \
    DEFAULT time::now();
DEFINE INDEX idx_scope_resource_name ON TABLE scope \
    COLUMNS tenant_id, resource_id, name UNIQUE;

-- =======================================================================
-- Service Accounts (tenant scope)
-- =======================================================================
DEFINE TABLE service_account SCHEMAFULL;
DEFINE FIELD tenant_id ON TABLE service_account TYPE string;
DEFINE FIELD name ON TABLE service_account TYPE string;
DEFINE FIELD client_id ON TABLE service_account TYPE string;
DEFINE FIELD client_secret_hash ON TABLE service_account TYPE string;
DEFINE FIELD status ON TABLE service_account TYPE string \
    ASSERT $value IN ['Active', 'Inactive', 'Locked', \
    'PendingVerification'];
DEFINE FIELD created_at ON TABLE service_account TYPE datetime \
    DEFAULT time::now();
DEFINE FIELD updated_at ON TABLE service_account TYPE datetime \
    DEFAULT time::now();
DEFINE INDEX idx_sa_tenant_client_id ON TABLE service_account \
    COLUMNS tenant_id, client_id UNIQUE;

-- =======================================================================
-- Groups (tenant scope)
-- =======================================================================
DEFINE TABLE group SCHEMAFULL;
DEFINE FIELD tenant_id ON TABLE group TYPE string;
DEFINE FIELD name ON TABLE group TYPE string;
DEFINE FIELD description ON TABLE group TYPE string;
DEFINE FIELD metadata ON TABLE group TYPE object FLEXIBLE DEFAULT {};
DEFINE FIELD created_at ON TABLE group TYPE datetime \
    DEFAULT time::now();
DEFINE FIELD updated_at ON TABLE group TYPE datetime \
    DEFAULT time::now();
DEFINE INDEX idx_group_tenant_name ON TABLE group \
    COLUMNS tenant_id, name UNIQUE;

-- =======================================================================
-- Sessions (tenant scope)
-- =======================================================================
DEFINE TABLE session SCHEMAFULL;
DEFINE FIELD tenant_id ON TABLE session TYPE string;
DEFINE FIELD user_id ON TABLE session TYPE string;
DEFINE FIELD token_hash ON TABLE session TYPE string;
DEFINE FIELD ip_address ON TABLE session TYPE option<string>;
DEFINE FIELD user_agent ON TABLE session TYPE option<string>;
DEFINE FIELD expires_at ON TABLE session TYPE datetime;
DEFINE FIELD created_at ON TABLE session TYPE datetime \
    DEFAULT time::now();
DEFINE INDEX idx_session_token ON TABLE session \
    COLUMNS tenant_id, token_hash UNIQUE;
DEFINE INDEX idx_session_user ON TABLE session \
    COLUMNS tenant_id, user_id;

-- =======================================================================
-- Audit Log (tenant scope, append-only)
-- =======================================================================
DEFINE TABLE audit_log SCHEMAFULL
    PERMISSIONS
        FOR create FULL
        FOR select FULL
        FOR update NONE
        FOR delete NONE;
DEFINE FIELD tenant_id ON TABLE audit_log TYPE string;
DEFINE FIELD actor_id ON TABLE audit_log TYPE string;
DEFINE FIELD actor_type ON TABLE audit_log TYPE string \
    ASSERT $value IN ['User', 'ServiceAccount', 'System'];
DEFINE FIELD action ON TABLE audit_log TYPE string;
DEFINE FIELD resource_id ON TABLE audit_log TYPE option<string>;
DEFINE FIELD outcome ON TABLE audit_log TYPE string \
    ASSERT $value IN ['Success', 'Failure', 'Denied'];
DEFINE FIELD ip_address ON TABLE audit_log TYPE option<string>;
DEFINE FIELD metadata ON TABLE audit_log TYPE object FLEXIBLE \
    DEFAULT {};
DEFINE FIELD timestamp ON TABLE audit_log TYPE datetime \
    DEFAULT time::now();
DEFINE INDEX idx_audit_tenant_time ON TABLE audit_log \
    COLUMNS tenant_id, timestamp;
DEFINE INDEX idx_audit_tenant_actor ON TABLE audit_log \
    COLUMNS tenant_id, actor_id;

-- =======================================================================
-- OAuth2 Clients (tenant scope)
-- =======================================================================
DEFINE TABLE oauth2_client SCHEMAFULL;
DEFINE FIELD tenant_id ON TABLE oauth2_client TYPE string;
DEFINE FIELD client_id ON TABLE oauth2_client TYPE string;
DEFINE FIELD client_secret_hash ON TABLE oauth2_client TYPE string;
DEFINE FIELD name ON TABLE oauth2_client TYPE string;
DEFINE FIELD redirect_uris ON TABLE oauth2_client TYPE array;
DEFINE FIELD redirect_uris.* ON TABLE oauth2_client TYPE string;
DEFINE FIELD grant_types ON TABLE oauth2_client TYPE array;
DEFINE FIELD grant_types.* ON TABLE oauth2_client TYPE string;
DEFINE FIELD scopes ON TABLE oauth2_client TYPE array;
DEFINE FIELD scopes.* ON TABLE oauth2_client TYPE string;
DEFINE FIELD created_at ON TABLE oauth2_client TYPE datetime \
    DEFAULT time::now();
DEFINE FIELD updated_at ON TABLE oauth2_client TYPE datetime \
    DEFAULT time::now();
DEFINE INDEX idx_oauth2_tenant_client_id ON TABLE oauth2_client \
    COLUMNS tenant_id, client_id UNIQUE;

-- =======================================================================
-- Federation Config (tenant scope)
-- =======================================================================
DEFINE TABLE federation_config SCHEMAFULL;
DEFINE FIELD tenant_id ON TABLE federation_config TYPE string;
DEFINE FIELD provider ON TABLE federation_config TYPE string;
DEFINE FIELD protocol ON TABLE federation_config TYPE string \
    ASSERT $value IN ['OidcConnect', 'Saml'];
DEFINE FIELD metadata_url ON TABLE federation_config \
    TYPE option<string>;
DEFINE FIELD client_id ON TABLE federation_config TYPE string;
DEFINE FIELD client_secret ON TABLE federation_config TYPE string;
DEFINE FIELD attribute_map ON TABLE federation_config \
    TYPE object FLEXIBLE DEFAULT {};
DEFINE FIELD enabled ON TABLE federation_config TYPE bool \
    DEFAULT true;
DEFINE FIELD created_at ON TABLE federation_config TYPE datetime \
    DEFAULT time::now();
DEFINE FIELD updated_at ON TABLE federation_config TYPE datetime \
    DEFAULT time::now();
-- Phase 4 additions: encrypted client secret columns + algorithm allow-list
-- (legacy client_secret column is kept for back-compat; nulled by plan 04-02 backfill)
DEFINE FIELD IF NOT EXISTS allowed_algorithms ON TABLE federation_config \
    TYPE array<string> DEFAULT [];
DEFINE FIELD IF NOT EXISTS idp_signing_cert_pem ON TABLE federation_config \
    TYPE option<string>;
DEFINE FIELD IF NOT EXISTS client_secret_ciphertext ON TABLE federation_config \
    TYPE option<string>;
DEFINE FIELD IF NOT EXISTS client_secret_nonce ON TABLE federation_config \
    TYPE option<string>;
DEFINE FIELD IF NOT EXISTS client_secret_key_version ON TABLE federation_config \
    TYPE option<int>;

-- =======================================================================
-- SAML Assertion Replay Table (D-09)
-- =======================================================================
DEFINE TABLE IF NOT EXISTS saml_assertion_replay SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS tenant_id ON TABLE saml_assertion_replay TYPE string;
DEFINE FIELD IF NOT EXISTS assertion_id ON TABLE saml_assertion_replay TYPE string;
DEFINE FIELD IF NOT EXISTS expires_at ON TABLE saml_assertion_replay TYPE datetime;
DEFINE FIELD IF NOT EXISTS created_at ON TABLE saml_assertion_replay TYPE datetime \
    DEFAULT time::now();
DEFINE INDEX IF NOT EXISTS idx_replay_uniq ON TABLE saml_assertion_replay \
    COLUMNS tenant_id, assertion_id UNIQUE;
DEFINE INDEX IF NOT EXISTS idx_replay_expires_at ON TABLE saml_assertion_replay \
    COLUMNS expires_at;

-- =======================================================================
-- AMQP Nonce Replay Table (NEW-4)
-- =======================================================================
-- Durable per-tenant nonce store for AMQP message replay protection. The
-- authz/audit consumers insert (tenant_id, nonce) after a valid HMAC + fresh
-- issued_at; the UNIQUE index turns a replayed nonce into a conflict that the
-- repository maps to ReplayDetected. Rows expire at issued_at + skew and are
-- swept by the periodic cleanup task (no native SurrealDB TTL, RESEARCH §7).
DEFINE TABLE IF NOT EXISTS amqp_nonce_replay SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS tenant_id ON TABLE amqp_nonce_replay TYPE string;
DEFINE FIELD IF NOT EXISTS nonce ON TABLE amqp_nonce_replay TYPE string;
DEFINE FIELD IF NOT EXISTS expires_at ON TABLE amqp_nonce_replay TYPE datetime;
DEFINE FIELD IF NOT EXISTS created_at ON TABLE amqp_nonce_replay TYPE datetime \
    DEFAULT time::now();
DEFINE INDEX IF NOT EXISTS idx_amqp_nonce_uniq ON TABLE amqp_nonce_replay \
    COLUMNS tenant_id, nonce UNIQUE;
DEFINE INDEX IF NOT EXISTS idx_amqp_nonce_expires_at ON TABLE amqp_nonce_replay \
    COLUMNS expires_at;

-- =======================================================================
-- Federation Login State Table (D-24)
-- =======================================================================
DEFINE TABLE IF NOT EXISTS federation_login_state SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS state ON TABLE federation_login_state TYPE string;
DEFINE FIELD IF NOT EXISTS nonce ON TABLE federation_login_state TYPE string;
DEFINE FIELD IF NOT EXISTS tenant_id ON TABLE federation_login_state TYPE string;
DEFINE FIELD IF NOT EXISTS federation_config_id ON TABLE federation_login_state TYPE string;
DEFINE FIELD IF NOT EXISTS redirect_uri ON TABLE federation_login_state TYPE string;
DEFINE FIELD IF NOT EXISTS expires_at ON TABLE federation_login_state TYPE datetime;
DEFINE FIELD IF NOT EXISTS created_at ON TABLE federation_login_state TYPE datetime \
    DEFAULT time::now();
DEFINE INDEX IF NOT EXISTS idx_login_state_uniq ON TABLE federation_login_state \
    COLUMNS state UNIQUE;
DEFINE INDEX IF NOT EXISTS idx_login_state_expires_at ON TABLE federation_login_state \
    COLUMNS expires_at;

-- =======================================================================
-- Certificates (tenant scope)
-- =======================================================================
DEFINE TABLE certificate SCHEMAFULL;
DEFINE FIELD tenant_id ON TABLE certificate TYPE string;
DEFINE FIELD issuer_ca_id ON TABLE certificate TYPE string;
DEFINE FIELD subject ON TABLE certificate TYPE string;
DEFINE FIELD public_cert_pem ON TABLE certificate TYPE string;
DEFINE FIELD fingerprint ON TABLE certificate TYPE string;
DEFINE FIELD cert_type ON TABLE certificate TYPE string \
    ASSERT $value IN ['User', 'Service', 'Device'];
DEFINE FIELD key_algorithm ON TABLE certificate TYPE string \
    ASSERT $value IN ['Rsa4096', 'Ed25519'];
DEFINE FIELD not_before ON TABLE certificate TYPE datetime;
DEFINE FIELD not_after ON TABLE certificate TYPE datetime;
DEFINE FIELD status ON TABLE certificate TYPE string \
    ASSERT $value IN ['Active', 'Revoked', 'Expired'];
DEFINE FIELD metadata ON TABLE certificate TYPE object FLEXIBLE \
    DEFAULT {};
DEFINE FIELD created_at ON TABLE certificate TYPE datetime \
    DEFAULT time::now();
DEFINE INDEX idx_cert_tenant_fingerprint ON TABLE certificate \
    COLUMNS tenant_id, fingerprint UNIQUE;

-- =======================================================================
-- Webhooks (tenant scope)
-- =======================================================================
DEFINE TABLE webhook SCHEMAFULL;
DEFINE FIELD tenant_id ON TABLE webhook TYPE string;
DEFINE FIELD url ON TABLE webhook TYPE string;
DEFINE FIELD events ON TABLE webhook TYPE array;
DEFINE FIELD events.* ON TABLE webhook TYPE string;
DEFINE FIELD secret ON TABLE webhook TYPE string;
DEFINE FIELD enabled ON TABLE webhook TYPE bool DEFAULT true;
DEFINE FIELD max_retries ON TABLE webhook TYPE int DEFAULT 5;
DEFINE FIELD initial_delay_secs ON TABLE webhook TYPE int DEFAULT 10;
DEFINE FIELD backoff_multiplier ON TABLE webhook TYPE float DEFAULT 2.0;
DEFINE FIELD created_at ON TABLE webhook TYPE datetime \
    DEFAULT time::now();
DEFINE FIELD updated_at ON TABLE webhook TYPE datetime \
    DEFAULT time::now();

-- =======================================================================
-- Graph Edge Tables (relations)
-- =======================================================================

-- Organization -> Tenant membership
DEFINE TABLE has_tenant TYPE RELATION SCHEMAFULL;

-- User -> Group membership
DEFINE TABLE member_of TYPE RELATION SCHEMAFULL;

-- User/ServiceAccount/Group -> Role assignment (optionally scoped to resource)
DEFINE TABLE has_role TYPE RELATION SCHEMAFULL;
DEFINE FIELD resource_id ON TABLE has_role TYPE option<string>;

-- Role -> Permission grants
DEFINE TABLE grants TYPE RELATION SCHEMAFULL;
DEFINE FIELD scope_ids ON TABLE grants TYPE option<array<string>>;

-- Permission -> Resource association
DEFINE TABLE on_resource TYPE RELATION SCHEMAFULL;

-- Resource -> Resource parent/child hierarchy
DEFINE TABLE child_of TYPE RELATION SCHEMAFULL;

-- Certificate -> CA Certificate signing chain
DEFINE TABLE signed_by TYPE RELATION SCHEMAFULL;
";

// -----------------------------------------------------------------------
// Schema v2 — certificate binding
// -----------------------------------------------------------------------

const SCHEMA_V2: &str = "\
-- Certificate -> ServiceAccount binding for mTLS device auth
DEFINE TABLE cert_bound_to TYPE RELATION SCHEMAFULL;
DEFINE FIELD created_at ON TABLE cert_bound_to TYPE datetime \
    DEFAULT time::now();

-- Each certificate can be bound to at most one service account
DEFINE INDEX idx_cert_bound_unique ON TABLE cert_bound_to \
    COLUMNS in UNIQUE;

-- Global fingerprint index for cross-tenant cert lookup
DEFINE INDEX idx_cert_fingerprint_global ON TABLE certificate \
    COLUMNS fingerprint UNIQUE;
";

// -----------------------------------------------------------------------
// Schema v3 — PGP keys and audit signatures
// -----------------------------------------------------------------------

const SCHEMA_V3: &str = "\
-- =======================================================================
-- PGP Keys (tenant scope)
-- =======================================================================
DEFINE TABLE pgp_key SCHEMAFULL;
DEFINE FIELD tenant_id ON TABLE pgp_key TYPE string;
DEFINE FIELD name ON TABLE pgp_key TYPE string;
DEFINE FIELD purpose ON TABLE pgp_key TYPE string \
    ASSERT $value IN ['AuditSigning', 'Export'];
DEFINE FIELD public_key_armored ON TABLE pgp_key TYPE string;
DEFINE FIELD fingerprint ON TABLE pgp_key TYPE string;
DEFINE FIELD algorithm ON TABLE pgp_key TYPE string \
    ASSERT $value IN ['Rsa4096', 'Ed25519'];
DEFINE FIELD status ON TABLE pgp_key TYPE string \
    ASSERT $value IN ['Active', 'Revoked'];
DEFINE FIELD encrypted_private_key ON TABLE pgp_key \
    TYPE option<bytes>;
DEFINE FIELD created_at ON TABLE pgp_key TYPE datetime \
    DEFAULT time::now();
DEFINE INDEX idx_pgp_key_tenant_fingerprint ON TABLE pgp_key \
    COLUMNS tenant_id, fingerprint UNIQUE;

-- =======================================================================
-- Audit Signatures (tenant scope, append-only)
-- =======================================================================
DEFINE TABLE audit_signature SCHEMAFULL \
    PERMISSIONS \
        FOR create FULL \
        FOR select FULL \
        FOR update NONE \
        FOR delete NONE;
DEFINE FIELD tenant_id ON TABLE audit_signature TYPE string;
DEFINE FIELD signing_key_id ON TABLE audit_signature TYPE string;
DEFINE FIELD entry_ids ON TABLE audit_signature TYPE array;
DEFINE FIELD entry_ids.* ON TABLE audit_signature TYPE string;
DEFINE FIELD signature_armored ON TABLE audit_signature TYPE string;
DEFINE FIELD signed_at ON TABLE audit_signature TYPE datetime \
    DEFAULT time::now();
DEFINE INDEX idx_audit_sig_tenant ON TABLE audit_signature \
    COLUMNS tenant_id, signed_at;
";

// -----------------------------------------------------------------------
// Schema v4 — OAuth2 authorization codes
// -----------------------------------------------------------------------

const SCHEMA_V4: &str = "\
-- =======================================================================
-- OAuth2 Authorization Codes (tenant scope, short-lived)
-- =======================================================================
DEFINE TABLE oauth2_auth_code SCHEMAFULL;
DEFINE FIELD tenant_id ON TABLE oauth2_auth_code TYPE string;
DEFINE FIELD client_id ON TABLE oauth2_auth_code TYPE string;
DEFINE FIELD user_id ON TABLE oauth2_auth_code TYPE string;
DEFINE FIELD code_hash ON TABLE oauth2_auth_code TYPE string;
DEFINE FIELD redirect_uri ON TABLE oauth2_auth_code TYPE string;
DEFINE FIELD scopes ON TABLE oauth2_auth_code TYPE array;
DEFINE FIELD scopes.* ON TABLE oauth2_auth_code TYPE string;
DEFINE FIELD code_challenge ON TABLE oauth2_auth_code TYPE option<string>;
DEFINE FIELD code_challenge_method ON TABLE oauth2_auth_code TYPE option<string>;
DEFINE FIELD expires_at ON TABLE oauth2_auth_code TYPE datetime;
DEFINE FIELD used ON TABLE oauth2_auth_code TYPE bool DEFAULT false;
DEFINE FIELD created_at ON TABLE oauth2_auth_code TYPE datetime \
    DEFAULT time::now();
DEFINE INDEX idx_auth_code_hash ON TABLE oauth2_auth_code \
    COLUMNS tenant_id, code_hash UNIQUE;
";

// -----------------------------------------------------------------------
// Schema v5 — OAuth2 refresh tokens
// -----------------------------------------------------------------------

const SCHEMA_V5: &str = "\
-- =======================================================================
-- OAuth2 Refresh Tokens (tenant scope)
-- =======================================================================
DEFINE TABLE oauth2_refresh_token SCHEMAFULL;
DEFINE FIELD tenant_id ON TABLE oauth2_refresh_token TYPE string;
DEFINE FIELD token_hash ON TABLE oauth2_refresh_token TYPE string;
DEFINE FIELD client_id ON TABLE oauth2_refresh_token TYPE string;
DEFINE FIELD user_id ON TABLE oauth2_refresh_token TYPE option<string>;
DEFINE FIELD scopes ON TABLE oauth2_refresh_token TYPE array;
DEFINE FIELD scopes.* ON TABLE oauth2_refresh_token TYPE string;
DEFINE FIELD expires_at ON TABLE oauth2_refresh_token TYPE datetime;
DEFINE FIELD revoked ON TABLE oauth2_refresh_token TYPE bool DEFAULT false;
DEFINE FIELD created_at ON TABLE oauth2_refresh_token TYPE datetime \
    DEFAULT time::now();
DEFINE INDEX idx_refresh_token_hash ON TABLE oauth2_refresh_token \
    COLUMNS tenant_id, token_hash UNIQUE;
DEFINE INDEX idx_refresh_token_client ON TABLE oauth2_refresh_token \
    COLUMNS tenant_id, client_id;
";

// -----------------------------------------------------------------------
// Schema v6 — OIDC nonce on authorization codes
// -----------------------------------------------------------------------

const SCHEMA_V6: &str = "\
DEFINE FIELD nonce ON TABLE oauth2_auth_code TYPE option<string>;
";

// -----------------------------------------------------------------------
// Schema v7 — Federation links (external IdP user binding)
// -----------------------------------------------------------------------

const SCHEMA_V7: &str = "\
-- =======================================================================
-- Federation Links (tenant scope)
-- =======================================================================
DEFINE TABLE federation_link SCHEMAFULL;
DEFINE FIELD tenant_id ON TABLE federation_link TYPE string;
DEFINE FIELD user_id ON TABLE federation_link TYPE string;
DEFINE FIELD federation_config_id ON TABLE federation_link TYPE string;
DEFINE FIELD external_subject ON TABLE federation_link TYPE string;
DEFINE FIELD external_email ON TABLE federation_link TYPE option<string>;
DEFINE FIELD created_at ON TABLE federation_link TYPE datetime \
    DEFAULT time::now();
DEFINE FIELD updated_at ON TABLE federation_link TYPE datetime \
    DEFAULT time::now();
DEFINE INDEX idx_fed_link_subject ON TABLE federation_link \
    COLUMNS tenant_id, federation_config_id, external_subject UNIQUE;
DEFINE INDEX idx_fed_link_user ON TABLE federation_link \
    COLUMNS tenant_id, user_id;
";

// -----------------------------------------------------------------------
// Schema v8 — Security settings (org/tenant scope)
// -----------------------------------------------------------------------

const SCHEMA_V8: &str = "\
-- =======================================================================
-- Security Settings (org or tenant scope)
-- =======================================================================
DEFINE TABLE security_settings SCHEMAFULL;
DEFINE FIELD scope ON TABLE security_settings TYPE string \
    ASSERT $value IN ['org', 'tenant'];
DEFINE FIELD scope_id ON TABLE security_settings TYPE string;
-- Password policy (pw_ prefix)
DEFINE FIELD pw_min_length ON TABLE security_settings TYPE int;
DEFINE FIELD pw_require_uppercase ON TABLE security_settings TYPE bool;
DEFINE FIELD pw_require_lowercase ON TABLE security_settings TYPE bool;
DEFINE FIELD pw_require_digits ON TABLE security_settings TYPE bool;
DEFINE FIELD pw_require_symbols ON TABLE security_settings TYPE bool;
DEFINE FIELD pw_history_count ON TABLE security_settings TYPE int;
DEFINE FIELD pw_hibp_check ON TABLE security_settings TYPE bool;
-- MFA policy (mfa_ prefix)
DEFINE FIELD mfa_enforced ON TABLE security_settings TYPE bool;
DEFINE FIELD mfa_challenge_lifetime ON TABLE security_settings TYPE int;
-- Lockout policy (lockout_ prefix)
DEFINE FIELD lockout_max_attempts ON TABLE security_settings TYPE int;
DEFINE FIELD lockout_duration ON TABLE security_settings TYPE int;
DEFINE FIELD lockout_backoff ON TABLE security_settings TYPE float;
DEFINE FIELD lockout_max_duration ON TABLE security_settings TYPE int;
-- Token policy (token_ prefix)
DEFINE FIELD token_access_lifetime ON TABLE security_settings TYPE int;
DEFINE FIELD token_refresh_lifetime ON TABLE security_settings TYPE int;
-- Email policy (email_ prefix)
DEFINE FIELD email_verification_required ON TABLE security_settings TYPE bool;
DEFINE FIELD email_grace_period_hours ON TABLE security_settings TYPE int;
-- Certificate policy (cert_ prefix)
DEFINE FIELD cert_default_validity ON TABLE security_settings TYPE int;
DEFINE FIELD cert_max_validity ON TABLE security_settings TYPE int;
-- Notification policy (notif_ prefix)
DEFINE FIELD notif_admin_enabled ON TABLE security_settings TYPE bool;
-- Timestamps
DEFINE FIELD created_at ON TABLE security_settings TYPE datetime \
    DEFAULT time::now();
DEFINE FIELD updated_at ON TABLE security_settings TYPE datetime \
    DEFAULT time::now();
-- Unique index on (scope, scope_id) — one settings row per scope target
DEFINE INDEX idx_settings_scope ON TABLE security_settings \
    COLUMNS scope, scope_id UNIQUE;
";

// -----------------------------------------------------------------------
// Schema v9 — Password history for reuse prevention
// -----------------------------------------------------------------------

const SCHEMA_V9: &str = "\
-- =======================================================================
-- Password History (tenant scope, for reuse detection)
-- =======================================================================
DEFINE TABLE password_history SCHEMAFULL;
DEFINE FIELD tenant_id ON TABLE password_history TYPE string;
DEFINE FIELD user_id ON TABLE password_history TYPE string;
DEFINE FIELD password_hash ON TABLE password_history TYPE string;
DEFINE FIELD created_at ON TABLE password_history TYPE datetime \
    DEFAULT time::now();
DEFINE INDEX idx_pw_history_user ON TABLE password_history \
    COLUMNS tenant_id, user_id;
";

// -----------------------------------------------------------------------
// Schema v10 — Email templates (org/tenant scope)
// -----------------------------------------------------------------------

const SCHEMA_V10: &str = "\
-- =======================================================================
-- Email Templates (org or tenant scope)
-- =======================================================================
DEFINE TABLE email_template SCHEMAFULL;
DEFINE FIELD scope ON TABLE email_template TYPE string \
    ASSERT $value IN ['org', 'tenant'];
DEFINE FIELD scope_id ON TABLE email_template TYPE string;
DEFINE FIELD kind ON TABLE email_template TYPE string \
    ASSERT $value IN ['activation', 'password_reset', \
                       'mfa_setup_reminder', 'admin_notification'];
DEFINE FIELD subject ON TABLE email_template TYPE string;
DEFINE FIELD html_body ON TABLE email_template TYPE string;
DEFINE FIELD text_body ON TABLE email_template TYPE string;
DEFINE FIELD created_at ON TABLE email_template TYPE datetime \
    DEFAULT time::now();
DEFINE FIELD updated_at ON TABLE email_template TYPE datetime \
    DEFAULT time::now();
-- One template per (scope, scope_id, kind)
DEFINE INDEX idx_email_template_scope_kind ON TABLE email_template \
    COLUMNS scope, scope_id, kind UNIQUE;
";

// -----------------------------------------------------------------------
// Schema v11 — Email verification tokens
// -----------------------------------------------------------------------

const SCHEMA_V11: &str = "\
-- =======================================================================
-- Email Verification Tokens (tenant scope)
-- =======================================================================
DEFINE TABLE email_verification_token SCHEMAFULL;
DEFINE FIELD tenant_id ON TABLE email_verification_token TYPE string;
DEFINE FIELD user_id ON TABLE email_verification_token TYPE string;
DEFINE FIELD token_hash ON TABLE email_verification_token TYPE string;
DEFINE FIELD expires_at ON TABLE email_verification_token TYPE datetime;
DEFINE FIELD consumed_at ON TABLE email_verification_token \
    TYPE option<datetime>;
DEFINE FIELD created_at ON TABLE email_verification_token TYPE datetime \
    DEFAULT time::now();
DEFINE INDEX idx_evtoken_hash ON TABLE email_verification_token \
    COLUMNS tenant_id, token_hash UNIQUE;
DEFINE INDEX idx_evtoken_user ON TABLE email_verification_token \
    COLUMNS tenant_id, user_id;

-- Add email_verified_at to user table
DEFINE FIELD email_verified_at ON TABLE user TYPE option<datetime>;
";

// -----------------------------------------------------------------------
// Schema v12 — Password reset tokens
// -----------------------------------------------------------------------

const SCHEMA_V12: &str = "\
-- =======================================================================
-- Password Reset Tokens (tenant scope)
-- =======================================================================
DEFINE TABLE password_reset_token SCHEMAFULL;
DEFINE FIELD tenant_id ON TABLE password_reset_token TYPE string;
DEFINE FIELD user_id ON TABLE password_reset_token TYPE string;
DEFINE FIELD token_hash ON TABLE password_reset_token TYPE string;
DEFINE FIELD expires_at ON TABLE password_reset_token TYPE datetime;
DEFINE FIELD consumed_at ON TABLE password_reset_token \
    TYPE option<datetime>;
DEFINE FIELD created_at ON TABLE password_reset_token TYPE datetime \
    DEFAULT time::now();
DEFINE INDEX idx_prtoken_hash ON TABLE password_reset_token \
    COLUMNS tenant_id, token_hash UNIQUE;
DEFINE INDEX idx_prtoken_user ON TABLE password_reset_token \
    COLUMNS tenant_id, user_id;
";

// -----------------------------------------------------------------------
// Schema v13 — Notification rules (tenant scope)
// -----------------------------------------------------------------------

const SCHEMA_V13: &str = "\
-- =======================================================================
-- Notification Rules (tenant scope)
-- =======================================================================
DEFINE TABLE notification_rule SCHEMAFULL;
DEFINE FIELD tenant_id ON TABLE notification_rule TYPE string;
DEFINE FIELD name ON TABLE notification_rule TYPE string;
DEFINE FIELD description ON TABLE notification_rule TYPE string;
DEFINE FIELD events ON TABLE notification_rule TYPE array;
DEFINE FIELD events.* ON TABLE notification_rule TYPE string;
DEFINE FIELD recipient_emails ON TABLE notification_rule TYPE array;
DEFINE FIELD recipient_emails.* ON TABLE notification_rule TYPE string;
DEFINE FIELD enabled ON TABLE notification_rule TYPE bool DEFAULT true;
DEFINE FIELD created_at ON TABLE notification_rule TYPE datetime \
    DEFAULT time::now();
DEFINE FIELD updated_at ON TABLE notification_rule TYPE datetime \
    DEFAULT time::now();
DEFINE INDEX idx_notification_rule_tenant ON TABLE notification_rule \
    COLUMNS tenant_id;
";

// -----------------------------------------------------------------------
// Schema v14 — WebAuthn credentials
// -----------------------------------------------------------------------

const SCHEMA_V14: &str = "\
-- =======================================================================
-- WebAuthn Credentials (tenant scope)
-- =======================================================================
DEFINE TABLE webauthn_credential SCHEMAFULL;
DEFINE FIELD tenant_id ON TABLE webauthn_credential TYPE string;
DEFINE FIELD user_id ON TABLE webauthn_credential TYPE string;
DEFINE FIELD credential_id ON TABLE webauthn_credential TYPE string;
DEFINE FIELD name ON TABLE webauthn_credential TYPE string;
DEFINE FIELD credential_type ON TABLE webauthn_credential TYPE string \
    ASSERT $value IN ['Passkey', 'SecurityKey'];
DEFINE FIELD passkey_json ON TABLE webauthn_credential TYPE string;
DEFINE FIELD created_at ON TABLE webauthn_credential TYPE datetime \
    DEFAULT time::now();
DEFINE FIELD last_used_at ON TABLE webauthn_credential TYPE option<datetime>;
DEFINE INDEX idx_webauthn_cred_tenant_user ON TABLE webauthn_credential \
    COLUMNS tenant_id, user_id;
DEFINE INDEX idx_webauthn_cred_id ON TABLE webauthn_credential \
    COLUMNS tenant_id, credential_id UNIQUE;
";

// -----------------------------------------------------------------------
// Schema v15 — Phase 5: email delivery & GDPR compliance
// -----------------------------------------------------------------------

const SCHEMA_V15: &str = "\
-- =======================================================================
-- Email Config (org/tenant scope) — provider secrets stored encrypted
-- =======================================================================
DEFINE TABLE IF NOT EXISTS email_config SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS scope ON TABLE email_config TYPE string
    ASSERT $value IN ['org', 'tenant'];
DEFINE FIELD IF NOT EXISTS scope_id ON TABLE email_config TYPE string;
DEFINE FIELD IF NOT EXISTS enabled ON TABLE email_config TYPE bool
    DEFAULT true;
DEFINE FIELD IF NOT EXISTS from_name ON TABLE email_config TYPE string;
DEFINE FIELD IF NOT EXISTS from_email ON TABLE email_config TYPE string;
DEFINE FIELD IF NOT EXISTS reply_to ON TABLE email_config TYPE option<string>;
DEFINE FIELD IF NOT EXISTS provider_kind ON TABLE email_config TYPE string
    ASSERT $value IN ['smtp', 'send_grid', 'postmark', 'resend', 'brevo'];
DEFINE FIELD IF NOT EXISTS smtp_host ON TABLE email_config TYPE option<string>;
DEFINE FIELD IF NOT EXISTS smtp_port ON TABLE email_config TYPE option<int>;
DEFINE FIELD IF NOT EXISTS smtp_username ON TABLE email_config TYPE option<string>;
DEFINE FIELD IF NOT EXISTS smtp_starttls ON TABLE email_config TYPE option<bool>;
DEFINE FIELD IF NOT EXISTS smtp_password_ciphertext ON TABLE email_config
    TYPE option<string>;
DEFINE FIELD IF NOT EXISTS smtp_password_nonce ON TABLE email_config
    TYPE option<string>;
DEFINE FIELD IF NOT EXISTS api_url ON TABLE email_config TYPE option<string>;
DEFINE FIELD IF NOT EXISTS api_key_ciphertext ON TABLE email_config
    TYPE option<string>;
DEFINE FIELD IF NOT EXISTS api_key_nonce ON TABLE email_config
    TYPE option<string>;
DEFINE FIELD IF NOT EXISTS secret_key_version ON TABLE email_config
    TYPE option<int>;
DEFINE FIELD IF NOT EXISTS created_at ON TABLE email_config TYPE datetime
    DEFAULT time::now();
DEFINE FIELD IF NOT EXISTS updated_at ON TABLE email_config TYPE datetime
    DEFAULT time::now();
DEFINE INDEX IF NOT EXISTS idx_email_config_scope ON TABLE email_config
    COLUMNS scope, scope_id UNIQUE;

-- =======================================================================
-- Consent (tenant scope, immutable records — append-only)
-- =======================================================================
DEFINE TABLE IF NOT EXISTS consent SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS tenant_id ON TABLE consent TYPE string;
DEFINE FIELD IF NOT EXISTS user_id ON TABLE consent TYPE string;
DEFINE FIELD IF NOT EXISTS consent_type ON TABLE consent TYPE string;
DEFINE FIELD IF NOT EXISTS version ON TABLE consent TYPE string;
DEFINE FIELD IF NOT EXISTS accepted_at ON TABLE consent TYPE datetime
    DEFAULT time::now();
DEFINE FIELD IF NOT EXISTS ip_address ON TABLE consent TYPE option<string>;
DEFINE FIELD IF NOT EXISTS user_agent ON TABLE consent TYPE option<string>;
DEFINE INDEX IF NOT EXISTS idx_consent_tenant_user_type ON TABLE consent
    COLUMNS tenant_id, user_id, consent_type, version UNIQUE;

-- =======================================================================
-- Account Deletion Requests (tenant scope)
-- =======================================================================
DEFINE TABLE IF NOT EXISTS account_deletion SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS tenant_id ON TABLE account_deletion TYPE string;
DEFINE FIELD IF NOT EXISTS user_id ON TABLE account_deletion TYPE string;
DEFINE FIELD IF NOT EXISTS cancel_token_hash ON TABLE account_deletion TYPE string;
DEFINE FIELD IF NOT EXISTS scheduled_purge_at ON TABLE account_deletion
    TYPE datetime;
DEFINE FIELD IF NOT EXISTS status ON TABLE account_deletion TYPE string
    ASSERT $value IN ['pending', 'cancelled', 'completed'];
DEFINE FIELD IF NOT EXISTS created_at ON TABLE account_deletion TYPE datetime
    DEFAULT time::now();
DEFINE INDEX IF NOT EXISTS idx_account_deletion_tenant_user ON TABLE account_deletion
    COLUMNS tenant_id, user_id;
DEFINE INDEX IF NOT EXISTS idx_account_deletion_token ON TABLE account_deletion
    COLUMNS tenant_id, cancel_token_hash;

-- =======================================================================
-- Export Jobs (tenant scope)
-- =======================================================================
DEFINE TABLE IF NOT EXISTS export_job SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS tenant_id ON TABLE export_job TYPE string;
DEFINE FIELD IF NOT EXISTS user_id ON TABLE export_job TYPE string;
DEFINE FIELD IF NOT EXISTS status ON TABLE export_job TYPE string
    ASSERT $value IN ['queued', 'ready', 'downloaded', 'expired'];
DEFINE FIELD IF NOT EXISTS encrypted_blob ON TABLE export_job
    TYPE option<string>;
DEFINE FIELD IF NOT EXISTS file_path ON TABLE export_job TYPE option<string>;
DEFINE FIELD IF NOT EXISTS blob_nonce ON TABLE export_job TYPE option<string>;
DEFINE FIELD IF NOT EXISTS download_token_hash ON TABLE export_job
    TYPE option<string>;
DEFINE FIELD IF NOT EXISTS expires_at ON TABLE export_job TYPE option<datetime>;
DEFINE FIELD IF NOT EXISTS created_at ON TABLE export_job TYPE datetime
    DEFAULT time::now();
DEFINE INDEX IF NOT EXISTS idx_export_job_tenant_user ON TABLE export_job
    COLUMNS tenant_id, user_id;
DEFINE INDEX IF NOT EXISTS idx_export_job_token ON TABLE export_job
    COLUMNS tenant_id, download_token_hash;

-- =======================================================================
-- Erasure Proof (PII-free record proving erasure happened)
-- =======================================================================
DEFINE TABLE IF NOT EXISTS erasure_proof SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS pseudonym ON TABLE erasure_proof TYPE string;
DEFINE FIELD IF NOT EXISTS tenant_id ON TABLE erasure_proof TYPE string;
DEFINE FIELD IF NOT EXISTS user_id ON TABLE erasure_proof TYPE string;
DEFINE FIELD IF NOT EXISTS erased_at ON TABLE erasure_proof TYPE datetime
    DEFAULT time::now();
DEFINE INDEX IF NOT EXISTS idx_erasure_proof_tenant ON TABLE erasure_proof
    COLUMNS tenant_id;
-- Erasure proofs are tenant-scoped (like every other domain entity in this
-- codebase — e.g. idx_user_tenant_username above), so uniqueness is defined
-- on (tenant_id, user_id) rather than a bare user_id: a retried erasure's
-- duplicate proof CREATE for the same user in the same tenant no-ops/fails
-- idempotently at the schema level (D-03b/SECHRD-06).
DEFINE INDEX IF NOT EXISTS idx_erasure_proof_tenant_user ON TABLE erasure_proof
    COLUMNS tenant_id, user_id UNIQUE;

-- =======================================================================
-- ALTER user table: add GDPR deletion fields
-- =======================================================================
DEFINE FIELD IF NOT EXISTS deletion_pending ON TABLE user TYPE bool
    DEFAULT false;
DEFINE FIELD IF NOT EXISTS scheduled_purge_at ON TABLE user
    TYPE option<datetime>;

-- Re-DEFINE user.status ASSERT to include 'Anonymized' (OVERWRITE extends the ASSERT)
DEFINE FIELD OVERWRITE status ON TABLE user TYPE string
    ASSERT $value IN ['Active', 'Inactive', 'Locked', 'PendingVerification',
                      'Anonymized'];

-- =======================================================================
-- ALTER audit_log permissions: add gdpr_pseudonymizer UPDATE path (D-04)
-- Note: FOR delete stays NONE. True enforcement is the single repo method.
-- =======================================================================
DEFINE TABLE OVERWRITE audit_log SCHEMAFULL
    PERMISSIONS
        FOR create FULL
        FOR select FULL
        FOR update WHERE $auth.role = 'gdpr_pseudonymizer'
        FOR delete NONE;

-- =======================================================================
-- ALTER email_template.kind ASSERT: add deletion_scheduled, export_ready
-- =======================================================================
DEFINE FIELD OVERWRITE kind ON TABLE email_template TYPE string
    ASSERT $value IN ['activation', 'password_reset', 'mfa_setup_reminder',
                      'admin_notification', 'deletion_scheduled', 'export_ready'];
";

// -----------------------------------------------------------------------
// Schema v16 — sparse tenant settings (CQ-B03 / REQ-14 AC-3)
// -----------------------------------------------------------------------
//
// Adds an `overrides_json` column to `security_settings` to persist only
// the fields explicitly overridden by a tenant.  Org rows leave this
// column `NONE`.  The repository uses it at read time instead of
// diff-against-org so that an org baseline change propagates correctly to
// tenants that did not explicitly override that field.

const SCHEMA_V16: &str = "\
-- Add sparse override mask to security_settings (CQ-B03 / REQ-14 AC-3).
DEFINE FIELD IF NOT EXISTS overrides_json ON TABLE security_settings \
    TYPE option<string>;
-- Extend export_job status ASSERT to include 'failed' (CQ-B38 / REQ-14 AC-5).
DEFINE FIELD OVERWRITE status ON TABLE export_job TYPE string \
    ASSERT $value IN ['queued', 'ready', 'downloaded', 'expired', 'failed'];
";

// -----------------------------------------------------------------------
// Schema v17 — TOTP replay prevention (SEC-008 / REQ-14 AC-5)
// -----------------------------------------------------------------------
//
// Adds `totp_last_used_step` to the `user` table.  The field records the
// last TOTP time-step that was accepted so that codes cannot be replayed
// within the same 30-second window.

const SCHEMA_V17: &str = "\
-- Add TOTP replay prevention step counter to user table (SEC-008/REQ-14 AC-5).
DEFINE FIELD IF NOT EXISTS totp_last_used_step ON TABLE user \
    TYPE option<int>;
";

// -----------------------------------------------------------------------
// Schema v18 — SAML InResponseTo / Destination tracking (SEC-005/REQ-14 AC-5)
// -----------------------------------------------------------------------
//
// Adds `request_id` to `federation_login_state` to track the SAML
// AuthnRequest ID so the ACS handler can verify InResponseTo.

const SCHEMA_V18: &str = "\
-- Add SAML AuthnRequest ID to federation_login_state (SEC-005/REQ-14 AC-5).
DEFINE FIELD IF NOT EXISTS request_id ON TABLE federation_login_state \
    TYPE option<string>;
";

// -----------------------------------------------------------------------
// Schema v19 — unique (in, out) indexes on edge tables (CQ-B17)
// (`has_role` alone moved on: v130 and v131 key it on the resource as well)
// -----------------------------------------------------------------------
//
// Without unique constraints, duplicate edges (e.g. user → role assigned
// twice) could be silently inserted.  A duplicate edge now surfaces as a
// SurrealDB unique-index violation which the repository layer maps to
// DbError::AlreadyExists → AxiamError::AlreadyExists → HTTP 409 (ASVS V5).

const SCHEMA_V19: &str = "\
-- Unique (in, out) composite indexes for all edge tables (CQ-B17).
-- IF NOT EXISTS guards idempotent re-runs.
DEFINE INDEX IF NOT EXISTS idx_has_tenant_unique \
    ON TABLE has_tenant FIELDS in, out UNIQUE;
DEFINE INDEX IF NOT EXISTS idx_member_of_unique \
    ON TABLE member_of FIELDS in, out UNIQUE;
DEFINE INDEX IF NOT EXISTS idx_has_role_unique \
    ON TABLE has_role FIELDS in, out UNIQUE;
DEFINE INDEX IF NOT EXISTS idx_grants_unique \
    ON TABLE grants FIELDS in, out UNIQUE;
DEFINE INDEX IF NOT EXISTS idx_on_resource_unique \
    ON TABLE on_resource FIELDS in, out UNIQUE;
DEFINE INDEX IF NOT EXISTS idx_child_of_unique \
    ON TABLE child_of FIELDS in, out UNIQUE;
DEFINE INDEX IF NOT EXISTS idx_signed_by_unique \
    ON TABLE signed_by FIELDS in, out UNIQUE;
";

// -----------------------------------------------------------------------
// Schema v20 — seeder_state (CQ-B42 hash-guard skip)
// -----------------------------------------------------------------------
//
// Persists the sha256 hash of the permission registry per tenant so that
// repeated restarts with an unchanged registry skip the UPSERT storm.

const SCHEMA_V20: &str = "\
-- =======================================================================
-- Seeder state (tenant scope) — hash-guard for permission seeder (CQ-B42)
-- =======================================================================
DEFINE TABLE IF NOT EXISTS seeder_state SCHEMAFULL TYPE NORMAL;
DEFINE FIELD IF NOT EXISTS tenant_id ON TABLE seeder_state TYPE string;
DEFINE FIELD IF NOT EXISTS hash ON TABLE seeder_state TYPE string;
DEFINE FIELD IF NOT EXISTS updated_at ON TABLE seeder_state TYPE datetime
    DEFAULT time::now();
";

// -----------------------------------------------------------------------
// Schema v21 — rate_limit_bucket (SECHRD-03 / D-01a shared rate-limit store)
// -----------------------------------------------------------------------
//
// Backs the multi-replica shared rate-limit counter (windowed CAS via
// UPSERT ... RETURN AFTER). Record IDs are `format!("{endpoint}:{ip}")` so
// per-endpoint limits are preserved across replicas under HPA. This table
// is read/written ONLY by the REST shared-store pre-check middleware
// (`axiam-api-rest::middleware::rate_limit_shared`), which fails OPEN to
// the existing per-replica in-memory Governor on any error (D-01b) — never
// a hard block on auth traffic.

const SCHEMA_V21: &str = "\
-- =======================================================================
-- Rate limit bucket (global scope) — shared multi-replica counter
-- =======================================================================
DEFINE TABLE IF NOT EXISTS rate_limit_bucket SCHEMAFULL TYPE NORMAL;
DEFINE FIELD IF NOT EXISTS count ON TABLE rate_limit_bucket TYPE int DEFAULT 0;
DEFINE FIELD IF NOT EXISTS window_start ON TABLE rate_limit_bucket TYPE datetime;
DEFINE FIELD IF NOT EXISTS updated_at ON TABLE rate_limit_bucket TYPE datetime
    DEFAULT time::now();
";

// -----------------------------------------------------------------------
// Schema v22 — bootstrap atomicity + mandatory gate (SECHRD-04 / SEC-049)
// -----------------------------------------------------------------------
//
// Three additive tables backing the atomic single-super-admin invariant
// and the mandatory first-run gate:
//
// - `bootstrap_lock`: record ID = tenant_id. The bootstrap transaction
//   CREATEs a lock record for the target tenant; a concurrent second
//   request racing on the SAME tenant_id hits a UNIQUE-index violation on
//   this CREATE (the record ID itself IS the uniqueness constraint) and
//   its whole transaction rolls back — no partial admin, no orphan role
//   RELATE (D-03c).
// - `bootstrap_setup_token`: record ID = sha256(token) hex. Stores ONLY
//   the token hash — the plaintext token is never persisted, only logged
//   once at first boot (D-03b).
// - `bootstrap_setup_token_consumed`: record ID = sha256(token) hex.
//   Consumption-by-existence: the bootstrap transaction CREATEs this
//   record in the SAME transaction as the admin user, so a replay of the
//   same token also loses to the same UNIQUE-index violation.

const SCHEMA_V22: &str = "\
-- =======================================================================
-- Bootstrap atomicity + mandatory gate (SECHRD-04 / SEC-049)
-- =======================================================================
DEFINE TABLE IF NOT EXISTS bootstrap_lock SCHEMAFULL TYPE NORMAL;
DEFINE FIELD IF NOT EXISTS locked_at ON TABLE bootstrap_lock TYPE datetime
    DEFAULT time::now();

DEFINE TABLE IF NOT EXISTS bootstrap_setup_token SCHEMAFULL TYPE NORMAL;
DEFINE FIELD IF NOT EXISTS created_at ON TABLE bootstrap_setup_token TYPE datetime
    DEFAULT time::now();

DEFINE TABLE IF NOT EXISTS bootstrap_setup_token_consumed SCHEMAFULL TYPE NORMAL;
DEFINE FIELD IF NOT EXISTS consumed_at ON TABLE bootstrap_setup_token_consumed TYPE datetime
    DEFAULT time::now();
";

// -----------------------------------------------------------------------
// Schema v23 — email_config.provider_kind becomes optional (28-04/FUNC-03)
// -----------------------------------------------------------------------
//
// `SurrealEmailConfigRepository::set_tenant_override` has always written
// `provider_kind = ''` when the caller's override does not touch the
// provider (a tenant may override only `from_name`/`enabled`, leaving the
// provider inherited from the org baseline — `get_tenant_override` already
// treats an empty `provider_kind` as "no provider override" on the read
// side). The original v15 ASSERT only allowed the five real provider-kind
// values, so this legitimate partial-override write path always violated
// the schema constraint. `OVERWRITE` extends the ASSERT to also accept the
// empty-string sentinel, matching the read-side contract, without touching
// scope='org' rows (org config always sets a real provider_kind).

const SCHEMA_V23: &str = "\
-- Allow empty provider_kind (sentinel: tenant override does not touch the
-- provider) alongside the five real provider kinds (28-04).
DEFINE FIELD OVERWRITE provider_kind ON TABLE email_config TYPE string
    ASSERT $value IN ['', 'smtp', 'send_grid', 'postmark', 'resend', 'brevo'];
";

// -----------------------------------------------------------------------
// Schema v24 — tenant.status + service_account.description
// -----------------------------------------------------------------------
//
// Two additive fields flagged as pre-MVP polish:
//
// - `tenant.status`: a lifecycle enum (Active/Suspended) mirroring the
//   existing `service_account.status` string-enum pattern. `tenant` is
//   SCHEMAFULL and this field is a required `string`, so any pre-existing
//   tenant row (which physically lacks the column) would fail read-side
//   deserialization; the backfill UPDATE sets every existing row to
//   'Active' before it can be read. New rows created by the repository set
//   status = 'Active' explicitly.
// - `service_account.description`: an OPTIONAL free-text field
//   (`option<string>`), so absent rows simply read back as NONE and need
//   no backfill.
//
// `IF NOT EXISTS` keeps both DEFINE FIELDs idempotent.

const SCHEMA_V24: &str = "\
-- Tenant lifecycle status (new required field; backfill existing rows).
DEFINE FIELD IF NOT EXISTS status ON TABLE tenant TYPE string
    ASSERT $value IN ['Active', 'Suspended'] DEFAULT 'Active';
UPDATE tenant SET status = 'Active' WHERE status = NONE;
-- Service account optional description (no backfill: option<string> reads
-- back as NONE when absent).
DEFINE FIELD IF NOT EXISTS description ON TABLE service_account TYPE option<string>;
";

// -----------------------------------------------------------------------
// Schema v25 — grants.effect (B1, deny-override)
// -----------------------------------------------------------------------
//
// `grants` is the role->permission edge and is SCHEMAFULL, so the new
// `effect` column has to be declared before the repository can project it —
// SurrealDB rejects an unknown field on a SCHEMAFULL table outright, which is
// exactly what this migration exists to stop.
//
// **`option<string>`, and therefore no backfill.** An absent effect reads back
// as NONE, which the row mapper turns into `PermissionEffect::Allow` — the
// meaning every pre-B1 grant already had. Making the field required and
// backfilling it would work too, but it would touch every grant edge in the
// deployment to write a value that changes nothing, and a migration that
// rewrites the authorization tables is a migration that can fail halfway
// through the authorization tables.
//
// The ASSERT is the load-bearing half. `effect` decides whether a grant
// permits or refuses, so a value that is neither 'allow' nor 'deny' has no
// defined meaning; the read path defaults such a value to 'allow' rather than
// erroring (it must not take authorization down over one bad row), which means
// the *write* path is the only place that can keep the column honest. Rejecting
// it here makes "a grant edge always says allow, deny, or nothing" an invariant
// of the datastore rather than a convention of the code above it.
const SCHEMA_V25: &str = "\
DEFINE FIELD IF NOT EXISTS effect ON TABLE grants TYPE option<string>
    ASSERT $value = NONE OR $value IN ['allow', 'deny'];
";

// -----------------------------------------------------------------------
// Schema v26 — device_grant (B2, RFC 8628 Device Authorization Grant)
// -----------------------------------------------------------------------
//
// SCHEMAFULL like every other table, so the shape is enforced rather than
// conventional.
//
// Two indexes, and both are load-bearing rather than merely helpful:
//
// - `idx_device_grant_user_code` is UNIQUE per tenant. The user code is the
//   short string a human types on a second device, so it is *guessable* by
//   construction — 8 characters from a 20-letter alphabet. A collision would
//   mean one user's approval landing on another user's device, which is the
//   worst failure this feature can have, so uniqueness is a datastore
//   invariant rather than a retry loop's good intentions.
// - `idx_device_grant_code_hash` is UNIQUE globally. The device code is a
//   256-bit CSPRNG value stored as a SHA-256 hash; the index exists so the
//   poll path — which runs every few seconds per device, forever, by design —
//   is an index lookup rather than a scan over every pending grant in the
//   deployment.
//
// `status` is ASSERTed to the four states rather than left free-form. The read
// path refuses to deserialize an unrecognised status (guessing which state a
// row is in is the one unacceptable answer when the states differ by whether
// they grant access), so the ASSERT is what stops such a row existing.
const SCHEMA_V26: &str = "\
DEFINE TABLE IF NOT EXISTS device_grant SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS tenant_id ON TABLE device_grant TYPE string;
DEFINE FIELD IF NOT EXISTS client_id ON TABLE device_grant TYPE string;
DEFINE FIELD IF NOT EXISTS device_code_hash ON TABLE device_grant TYPE string;
DEFINE FIELD IF NOT EXISTS user_code ON TABLE device_grant TYPE string;
DEFINE FIELD IF NOT EXISTS scopes ON TABLE device_grant TYPE array<string> DEFAULT [];
DEFINE FIELD IF NOT EXISTS status ON TABLE device_grant TYPE string
    ASSERT $value IN ['pending', 'approved', 'denied', 'redeemed'] DEFAULT 'pending';
DEFINE FIELD IF NOT EXISTS user_id ON TABLE device_grant TYPE option<string>;
DEFINE FIELD IF NOT EXISTS expires_at ON TABLE device_grant TYPE datetime;
DEFINE FIELD IF NOT EXISTS interval_secs ON TABLE device_grant TYPE int DEFAULT 5;
DEFINE FIELD IF NOT EXISTS last_polled_at ON TABLE device_grant TYPE option<datetime>;
DEFINE FIELD IF NOT EXISTS created_at ON TABLE device_grant TYPE datetime DEFAULT time::now();
DEFINE INDEX IF NOT EXISTS idx_device_grant_user_code
    ON TABLE device_grant FIELDS tenant_id, user_code UNIQUE;
DEFINE INDEX IF NOT EXISTS idx_device_grant_code_hash
    ON TABLE device_grant FIELDS device_code_hash UNIQUE;
";

// -----------------------------------------------------------------------
// Schema v27 — RP-initiated logout, back-channel logout, PAR (B5)
// -----------------------------------------------------------------------
//
// Three additive client-registration fields and one new table. Every
// existing client keeps working: the two arrays default empty, the URI is
// optional, and `require_par` defaults false, so a registration that
// predates this migration behaves exactly as it did.
//
// `post_logout_redirect_uris` is deliberately a SEPARATE list from
// `redirect_uris` rather than a reuse of it. They are allow-lists for
// different things — one receives an authorization code, the other receives
// a browser after a session ended — and deployments routinely want the
// second to be a marketing page that must never be a code destination.
// Reusing one list would silently widen the code allow-list the first time
// an operator added a post-logout landing page.
//
// `pushed_auth_request` mirrors `device_grant`'s shape for the same reasons:
// the lookup key is a hash of a 256-bit CSPRNG value (the `request_uri` is a
// bearer credential for the 60 s it lives, so the plaintext is never
// stored), and the index on it is UNIQUE globally because the authorize
// path resolves it on every PAR-initiated login.
//
// `consumed` exists rather than deleting the row on use: RFC 9126 requires
// single-use, and the difference between "never existed" and "already used"
// is worth having in an audit trail even though both answer
// `invalid_request` on the wire.
const SCHEMA_V27: &str = "\
DEFINE FIELD IF NOT EXISTS post_logout_redirect_uris ON TABLE oauth2_client
    TYPE array DEFAULT [];
DEFINE FIELD IF NOT EXISTS post_logout_redirect_uris.* ON TABLE oauth2_client TYPE string;
DEFINE FIELD IF NOT EXISTS backchannel_logout_uri ON TABLE oauth2_client TYPE option<string>;
DEFINE FIELD IF NOT EXISTS require_par ON TABLE oauth2_client TYPE bool DEFAULT false;

DEFINE TABLE IF NOT EXISTS pushed_auth_request SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS tenant_id ON TABLE pushed_auth_request TYPE string;
DEFINE FIELD IF NOT EXISTS client_id ON TABLE pushed_auth_request TYPE string;
DEFINE FIELD IF NOT EXISTS request_uri_hash ON TABLE pushed_auth_request TYPE string;
DEFINE FIELD IF NOT EXISTS params ON TABLE pushed_auth_request TYPE object FLEXIBLE DEFAULT {};
DEFINE FIELD IF NOT EXISTS consumed ON TABLE pushed_auth_request TYPE bool DEFAULT false;
DEFINE FIELD IF NOT EXISTS expires_at ON TABLE pushed_auth_request TYPE datetime;
DEFINE FIELD IF NOT EXISTS created_at ON TABLE pushed_auth_request TYPE datetime DEFAULT time::now();
DEFINE INDEX IF NOT EXISTS idx_pushed_auth_request_uri_hash
    ON TABLE pushed_auth_request FIELDS request_uri_hash UNIQUE;
";

// -----------------------------------------------------------------------
// Schema v28 — session/client participation for back-channel logout (B5)
// -----------------------------------------------------------------------
//
// Back-channel logout notifies "every client that participated in the session
// that just ended". Two things have to exist for that sentence to be
// implementable, and neither did.
//
// **`session_client` is a table, not a column on `session`.** One AXIAM
// session serves many relying parties — that is what SSO *is* — so a single
// `client_id` on the session would record only whichever RP happened to log
// in last, and back-channel logout would silently skip every other RP the
// user was signed into. The row is written when an authorization code is
// issued, which is the moment a client actually joins the session.
//
// The index is on `(tenant_id, session_id)` rather than UNIQUE across the
// triple: a client legitimately re-authorizes within one session (a second
// tab, a refreshed consent), and making that a constraint violation would
// turn a normal flow into an error. Duplicates are deduplicated at fan-out
// time, where the cost is a small in-memory set rather than a write failure.
//
// **`oauth2_auth_code.session_id`** carries the session through to the
// token endpoint so the ID token can assert `sid`. Without it the ID token
// names a user but not a session, and both halves of B5 need session
// precision: RP-initiated logout must end *one* session (a user with a phone
// and a laptop expects the other to survive), and a logout token carrying
// only `sub` tells an RP to end every session it holds for that user, which
// is not what happened.
//
// `option<string>` rather than a required field: codes issued before this
// migration have no session, and a device-grant or client-credentials path
// legitimately has none either.
const SCHEMA_V28: &str = "\
DEFINE FIELD IF NOT EXISTS session_id ON TABLE oauth2_auth_code TYPE option<string>;
DEFINE FIELD IF NOT EXISTS session_id ON TABLE oauth2_refresh_token TYPE option<string>;

DEFINE TABLE IF NOT EXISTS session_client SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS tenant_id ON TABLE session_client TYPE string;
DEFINE FIELD IF NOT EXISTS session_id ON TABLE session_client TYPE string;
DEFINE FIELD IF NOT EXISTS client_id ON TABLE session_client TYPE string;
DEFINE FIELD IF NOT EXISTS user_id ON TABLE session_client TYPE string;
DEFINE FIELD IF NOT EXISTS created_at ON TABLE session_client TYPE datetime DEFAULT time::now();
DEFINE INDEX IF NOT EXISTS idx_session_client_session
    ON TABLE session_client FIELDS tenant_id, session_id;
";

// -----------------------------------------------------------------------
// Schema v29 — reactor registrations (X1)
// -----------------------------------------------------------------------
//
// A `reactor` row is a registration, not a secret: it says which events an
// external actor subscribes to and what happens when it does not answer. The
// signing key it authenticates with is the tenant's existing AMQP subkey
// (HKDF-derived per §8), so nothing key-shaped is stored here.
//
// Two ASSERTs are load-bearing, for the same reason the v25 `effect` ASSERT
// is. `mode` and `failure_policy` both decide behaviour on the security path —
// whether a reply can veto, and whether an unreachable veto passes — and the
// read path defaults an unparseable value to the *safe* side rather than
// erroring (it must not take token issuance down over one bad row). That makes
// the write path the only place the column can be kept honest.
//
// `timeout_ms` is asserted at the same 5000 ms ceiling `MAX_TIMEOUT_MS`
// enforces in `axiam-core`, so a row written outside the API cannot make the
// dispatcher wait longer than the API would ever allow. The two constants have
// to move together; the repository tests pin that.
//
// `events` is NOT constrained here. The valid set lives in `EVENT_REGISTRY`
// and grows with the code; encoding it in an ASSERT would mean a schema
// migration every time a hook is added, and a mismatch between the two would
// be resolved in favour of whichever was edited last. The registry validates
// on write and the dispatcher ignores an unknown name on read.
const SCHEMA_V29: &str = "\
DEFINE TABLE IF NOT EXISTS reactor SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS tenant_id ON TABLE reactor TYPE string;
DEFINE FIELD IF NOT EXISTS name ON TABLE reactor TYPE string;
DEFINE FIELD IF NOT EXISTS description ON TABLE reactor TYPE string DEFAULT '';
DEFINE FIELD IF NOT EXISTS events ON TABLE reactor TYPE array<string>;
DEFINE FIELD IF NOT EXISTS mode ON TABLE reactor TYPE string
    ASSERT $value IN ['intercept', 'listen'];
DEFINE FIELD IF NOT EXISTS priority ON TABLE reactor TYPE int DEFAULT 0;
DEFINE FIELD IF NOT EXISTS timeout_ms ON TABLE reactor TYPE int
    ASSERT $value > 0 AND $value <= 5000;
DEFINE FIELD IF NOT EXISTS failure_policy ON TABLE reactor TYPE string
    ASSERT $value IN ['fail_open', 'fail_closed'];
DEFINE FIELD IF NOT EXISTS enabled ON TABLE reactor TYPE bool DEFAULT true;
DEFINE FIELD IF NOT EXISTS created_at ON TABLE reactor TYPE datetime DEFAULT time::now();
DEFINE FIELD IF NOT EXISTS updated_at ON TABLE reactor TYPE datetime DEFAULT time::now();
DEFINE FIELD IF NOT EXISTS last_seen_at ON TABLE reactor TYPE option<datetime>;
-- The dispatcher's hot lookup is 'the enabled reactors for this tenant',
-- resolved once per interceptable event and then held in the routing table.
DEFINE INDEX IF NOT EXISTS idx_reactor_tenant_enabled
    ON TABLE reactor FIELDS tenant_id, enabled;
-- A tenant's reactor names are unique, so a re-registration updates rather
-- than silently doubling the interceptor chain for an event.
DEFINE INDEX IF NOT EXISTS idx_reactor_tenant_name
    ON TABLE reactor FIELDS tenant_id, name UNIQUE;
";

// -----------------------------------------------------------------------
// Schema v30 — UMA 2.0 permission tickets (X2)
// -----------------------------------------------------------------------
//
// A permission ticket is a short-lived, single-use bearer credential, so the
// table mirrors `pushed_auth_request` rather than inventing a shape: only the
// SHA-256 of the handle is stored, `consumed` marks redemption instead of
// deleting the row, and expiry is a column the consuming statement can test.
//
// `consumed` is marked rather than the row deleted for the same reason PAR
// does it: "already used" and "never existed" both answer `invalid_grant` on
// the wire, and the audit trail is the only place the difference survives.
//
// The unique index is on `ticket_hash` alone, not (tenant, hash). The handle
// carries 256 bits of entropy, so a collision across tenants is not a
// practical event — but if one ever occurred, a per-tenant index would let the
// same handle exist twice and the `consume` statement would then depend on
// which row the planner reached first. A global unique makes that
// unrepresentable.
//
// `permissions` is FLEXIBLE for the same reason PAR's `params` is: it is an
// array of `(resource_id, resource_scopes)` objects whose shape belongs to the
// domain model, and pinning it here would mean a migration to add a field the
// engine already validates on write.
//
// No ASSERT constrains the scope names. Which names are legal is a property of
// the resource's declared `scope` rows, which change at runtime; an ASSERT
// would freeze that into the schema and be resolved in favour of whichever was
// edited last.
const SCHEMA_V30: &str = "\
DEFINE TABLE IF NOT EXISTS permission_ticket SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS tenant_id ON TABLE permission_ticket TYPE string;
DEFINE FIELD IF NOT EXISTS client_id ON TABLE permission_ticket TYPE string;
DEFINE FIELD IF NOT EXISTS ticket_hash ON TABLE permission_ticket TYPE string;
DEFINE FIELD IF NOT EXISTS permissions ON TABLE permission_ticket TYPE array<object> FLEXIBLE DEFAULT [];
DEFINE FIELD IF NOT EXISTS consumed ON TABLE permission_ticket TYPE bool DEFAULT false;
DEFINE FIELD IF NOT EXISTS expires_at ON TABLE permission_ticket TYPE datetime;
DEFINE FIELD IF NOT EXISTS created_at ON TABLE permission_ticket TYPE datetime DEFAULT time::now();
DEFINE INDEX IF NOT EXISTS idx_permission_ticket_hash
    ON TABLE permission_ticket FIELDS ticket_hash UNIQUE;
-- The sweeper deletes by (tenant, expiry); without this it is a table scan on
-- the one table that turns over fastest.
DEFINE INDEX IF NOT EXISTS idx_permission_ticket_tenant_expiry
    ON TABLE permission_ticket FIELDS tenant_id, expires_at;
";

// -----------------------------------------------------------------------
// Schema v31 — redemption nonce, so single-use stops depending on the engine
// -----------------------------------------------------------------------
//
// READ THE TWO ADDENDA AT THE END OF THIS COMMENT FIRST — the 2026-08
// re-measurement, then the X6 note, which is the current state. The premise
// below — "SurrealDB does not detect the write-write conflict" — was measured
// on `kv-mem`, which is the TEST engine and not one AXIAM deploys. On the two
// persistent engines the conflict IS detected, and this mechanism is now
// layered ON TOP of an explicit transaction rather than instead of one.
//
// v30 relied on SurrealDB detecting the write-write conflict between two
// concurrent redemptions. Measured, it does not: 8 rounds in 1200 (8 racers
// each) saw two transactions both commit, with zero errors, both returning the
// pre-transition row — two RPTs from one authorization decision.
//
// Three repairs were measured before this one, and the two obvious ones are
// worse than the bug they fix:
//
//   mechanism                                    wrong (this consume path)
//   ------------------------------------------   -------------------------
//   v30: transaction + WHERE consumed = false     1 / 320
//   claim keyed on a record ID                   30 / 1200  (isolated probe)
//   claim on a UNIQUE INDEX, in a transaction     3 / 320
//   this: per-attempt nonce, write then read      1 / 640
//
// Read that table honestly: only the UNIQUE-index result is clearly bad. One
// failure in 640 against one in 320 is a single event either way, and does
// **not** establish that the nonce is less likely to double-redeem than what it
// replaces. What it does establish is that the nonce is not *worse*, and the
// reason to prefer it is mechanical rather than statistical.
//
// The nonce does not ask the engine to arbitrate. Every racer writes its own;
// the last write persists; each racer reads the row back and only the one whose
// nonce survived reports a redemption. Nothing depends on conflict detection or
// constraint enforcement — the two guarantees this engine was measured not to
// provide — and the one remaining window is at least nameable: a racer's write
// can land after another racer's read-back. An opaque failure to detect a
// conflict is not analysable in that way.
//
// No mechanism tested at this layer reaches zero, and closing the window needs
// a guarantee from below it — a storage engine that serialises, or
// single-writer serialisation in front of it. (X6 took the first of those; see
// the second addendum.)
//
// The read-back is deliberately NOT inside a transaction. Under snapshot
// isolation a racer would see its own write and every racer would believe it
// won — the failure would be total rather than occasional.
//
// -----------------------------------------------------------------------
// ADDENDUM, 2026-08 — everything above was measured on the wrong engine
// -----------------------------------------------------------------------
//
// The measurements above, and the ones in #302, were taken against `kv-mem`.
// Every integration test in this crate opened `Surreal::new::<Mem>(())`, so
// `kv-mem` is what "measured" meant. AXIAM does not deploy it: dev and prod
// compose run `surrealkv:`, and so does the k8s StatefulSet.
//
// Re-measured with `tools/surreal-race-probe` on SurrealDB 3.2.3, running the
// v30 shape (one guarded UPDATE inside BEGIN/COMMIT) with 8 racers released
// through a barrier:
//
//   engine          rounds x racers   admitted two winners   attempts aborted
//   -------------   ---------------   --------------------   ----------------
//   kv-mem          1200 x 8          23  (10 on a re-run)   5229 / 9600
//   kv-surrealkv    5000 x 8           0                     21613 / 40000
//   kv-rocksdb      1200 x 8           0                     8154 / 9600
//
// The abort column matters more than the winners column. `kv-mem` is not
// failing to arbitrate — it aborts contended attempts at 54%, the same rate
// `surrealkv` does. It arbitrates and then occasionally misses, silently, both
// callers receiving the pre-transition row. The persistent engines did not miss
// once, so on the engine AXIAM ships, v30 was already correct.
//
// What that means for this mechanism, and what it does not:
//
//   * The nonce is KEPT. It costs one extra write and one extra read on a rare
//     operation, it measured no worse than v30 on every engine, and conflict
//     detection is not a documented SurrealDB guarantee — so a version bump
//     could take it away silently. Removing working defence to reclaim two
//     statements is a bad trade.
//   * The nonce is NOT the thing standing between AXIAM and a double
//     redemption on a deployed system. The engine is. Do not read the presence
//     of this field as licence to run `memory` anywhere real; `kv-mem` leaks
//     with the nonce in place too (6 rounds in 1200).
//   * "Single-use is not guaranteed" above is still the correct posture, but
//     for a narrower reason than it says: 0 in 40 000 is strong evidence, not
//     proof, and no probe run reproduces the coverage-instrumented, saturated
//     conditions #302 describes.
//
// `WHERE consumed = false` is still required: it is what makes a later,
// non-concurrent redemption match nothing and leave the first winner's nonce
// undisturbed.
//
// -----------------------------------------------------------------------
// ADDENDUM 2, X6 (#302 closed) — the current state of this mechanism
// -----------------------------------------------------------------------
//
// Everything above describes a choice between the transaction and the nonce.
// X6 stopped choosing. All three consume paths now run BOTH:
//
//   1. the guarded `UPDATE` inside an explicit `BEGIN`/`COMMIT`, so the
//      deployed engine arbitrates and aborts the loser (54% of contended
//      attempts on `surrealkv`, 0 double winners in 40 000); and
//   2. the per-attempt nonce, read back in a SEPARATE QUERY AFTER THE COMMIT,
//      which asks the engine for nothing and therefore still catches a
//      conflict the engine silently missed.
//
// The read-back's position is the load-bearing detail and the reason this is
// two queries rather than one transaction: inside the transaction, snapshot
// isolation shows every racer its own write, so every racer reads back its own
// nonce and believes it won. Folding the read-back inside would convert an
// occasional double redemption into a certain one. Do not "simplify" it.
//
// So the posture changes, and this is the wording #302 was holding open until
// the fix landed: **single-use is guaranteed, conditional on an attested
// persistent storage engine** — the transaction arbitrating, the nonce
// auditing. A double redemption now requires two independent failures rather
// than one. On `kv-mem` it remains explicitly NOT guaranteed (the nonce leaks
// there too, 6 rounds in 1200), which is why `axiam-server` attests the engine
// at startup and refuses a positively-identified `memory` datastore unless
// `AXIAM__DB__ALLOW_MEMORY_ENGINE=true` — see
// `crate::engine_attestation`, including its finding that SurrealDB 3.2.4
// exposes no engine identity over the wire, so today that attestation is a
// WARN plus a MUST-level operator requirement in `docs/deployment/README.md`.
//
// The escalation path if a future engine bump breaks this, recorded and
// deliberately NOT built: single-writer serialisation in front of the
// datastore via a RabbitMQ single-active-consumer redemption queue. It is
// disproportionate against 0/40 000 plus a layered mechanism; build it when
// the measurement says to.
//
// Re-run the probe on any SurrealDB bump — README.md in that directory says
// why and how, `RESULTS.md` records what each pinned version measured, and
// `.github/workflows/surreal-race-probe.yml` makes it a required check
// whenever `Cargo.lock` moves `surrealdb`, `surrealdb-core` or `surrealkv`, so
// a bump can no longer change this silently.
const SCHEMA_V31: &str = "\
DEFINE FIELD IF NOT EXISTS redemption_id ON TABLE permission_ticket TYPE option<string>;
";

// -----------------------------------------------------------------------
// Schema v32 — the same nonce for the other two single-use consumes
// -----------------------------------------------------------------------
//
// v31 fixed `permission_ticket.consume`. `device_grant.redeem` and
// `pushed_auth_request.consume` were written in the same shape, at the same
// time, on the same understanding — that `BEGIN`/`COMMIT` makes SurrealDB
// detect the write-write conflict and abort every loser. On `kv-mem` it does
// not, so on that engine those two carried the same defect.
//
// They were not measured failing. That is not evidence they are sound: the
// permission-ticket race needed coverage instrumentation *plus* a saturated
// machine to show up at roughly 1 in 320, and these two are tested exactly the
// same way the ticket was when its own test was passing. "Not yet observed" and
// "cannot happen" are different statements, and the mechanism is shared.
//
// What each protects, if it does fail:
//
//   device_grant.redeem          — one user approval minting two token sets
//                                  (RFC 8628 §3.4 polls on a short interval and
//                                  retries, so concurrency here is the normal
//                                  shape of the flow, not an exotic case)
//   pushed_auth_request.consume  — a replayable RFC 9126 `request_uri`, which
//                                  is a replayable authorization request
//
// See `SCHEMA_V31` for the mechanism and the measurements behind choosing it,
// including the two repairs that turned out worse than the defect; its 2026-08
// addendum, which re-measured all of it on the engine AXIAM actually deploys
// and found the premise engine-specific; and its X6 addendum, which is the
// current state. The short version: these two paths are in exactly the same
// position as the ticket. All three now run the transaction AND the nonce, and
// single-use is guaranteed on an attested persistent engine — not on `kv-mem`,
// which `axiam-server` refuses when it can identify it.
const SCHEMA_V32: &str = "\
DEFINE FIELD IF NOT EXISTS redemption_id ON TABLE device_grant TYPE option<string>;
DEFINE FIELD IF NOT EXISTS redemption_id ON TABLE pushed_auth_request TYPE option<string>;
";

// -----------------------------------------------------------------------
// Schema v33 — which client registered a resource through the UMA
// Protection API (X2)
// -----------------------------------------------------------------------
//
// X2 asks for a read-only "UMA" badge on resources registered via the
// Protection API. The obvious place to put that is `metadata`, which already
// exists on `resource` and is already returned by the API — no migration, no
// new field.
//
// It is the wrong place. `metadata` is writable through the ordinary resource
// endpoints, so any caller who may edit a resource could set the marker on a
// resource the Protection API never touched. A badge that asserts provenance
// and can be written by anyone is not a provenance record; it is decoration
// that reads like evidence.
//
// So it is its own field, written only by the resource-registration handler
// and never by `UpdateResource`. `None` means "not registered through UMA",
// which is also what every pre-existing row means — the migration adds a field
// rather than backfilling a claim about resources nobody registered.
const SCHEMA_V33: &str = "\
DEFINE FIELD IF NOT EXISTS uma_registered_by ON TABLE resource TYPE option<string>;
";

// -----------------------------------------------------------------------
// Schema v34 — a key for resource-delete and child-create to collide on (#308)
// -----------------------------------------------------------------------
//
// `resource.delete` refuses to delete a resource that has children, and folds
// the check into its own transaction:
//
//     BEGIN;
//     LET $children = (SELECT VALUE id FROM child_of WHERE out = resource:<id>);
//     IF array::len($children) > 0 { THROW ... };
//     DELETE ...; DELETE type::record('resource', $id) ...;
//     COMMIT;
//
// D-13/CQ-B46 introduced that shape to close a TOCTOU window and described it
// as making the read-then-decide-then-delete atomic. It does make the
// statements atomic. That is not the property the guard needs, and #308 is the
// proof: on `surrealkv` a concurrent child-create beats it on trial 0 of every
// run, leaving a deleted parent with a live `child_of` edge pointing at it.
//
// The guard is a RANGE READ — every edge whose `out` is this parent — and the
// racing create INSERTS INTO THAT RANGE. Excluding that is the definition of a
// phantom, and preventing phantoms takes serialisable isolation. These engines
// give snapshot isolation: they detect write-write conflicts on the same key
// (measured doing exactly that, 21613 aborts in 40000 contended attempts — see
// `tools/surreal-race-probe`), and they let this through because the two
// transactions have no key in common. The delete writes the parent row and the
// edges it could see; the create writes a NEW edge the delete never saw.
//
// No query can fix that, because the guard cannot read a row that does not
// exist yet. What fixes it is giving the two transactions a shared key, so the
// conflict the engine already detects reliably is the one that decides the
// race. That is what this field is for:
//
//   * `resource.delete` already writes the parent row — it deletes it.
//   * Every path that adds a child edge now also writes the parent row, by
//     bumping `child_epoch`, inside the same transaction as the RELATE.
//
// One of the two must now lose. If the create commits first, the delete's write
// to the parent conflicts and it aborts, leaving parent and child intact. If
// the delete commits first, the create's bump matches no row, its guard throws,
// and no edge is written. Neither order produces an orphan.
//
// The counter's VALUE is not used for anything and deliberately so — reading it
// would be a second way to get this wrong. Its only job is to be a write to the
// parent's key. It is `option<int>` rather than `int DEFAULT 0` so that rows
// predating this migration need no backfill: `child_epoch ?? 0` treats absent
// and zero alike, and nothing distinguishes "never had a child" from "has had
// exactly zero".
const SCHEMA_V34: &str = "\
DEFINE FIELD IF NOT EXISTS child_epoch ON TABLE resource TYPE option<int>;
";

// -----------------------------------------------------------------------
// Schema v35 — WebAuthn attestation policy + FIDO MDS3 storage (X3 wave 2)
// -----------------------------------------------------------------------
//
// Three additive, brand-new tables — no existing table's shape changes here
// except the additive `webauthn_credential` columns at the bottom (D6), which
// are all `option<..>`/`DEFAULT false` so every pre-X3 row keeps reading back
// unchanged (no backfill, same reasoning as v25's `grants.effect`).
//
// - `webauthn_attestation_policy` (D5): tenant-scoped, **one row per tenant**.
//   `idx_webauthn_attestation_policy_tenant` is UNIQUE on `tenant_id` so a
//   double-write can never leave two rows for the same tenant (the repository
//   upserts via a v5-UUID deterministic record id derived from tenant_id, the
//   same pattern `security_settings` already uses — this index is the
//   datastore-level backstop, not the only guard). An absent row means
//   `WebauthnAttestationPolicy::default()` (D5) — there is no "empty policy"
//   row ever written for that case, so the table only ever holds tenants that
//   explicitly opted into a non-default policy.
// - `mds_entry` (D10): **server-global**, not tenant-scoped — every tenant
//   looks up the same AAGUID against the same FIDO Alliance BLOB. Keyed by a
//   generated record id (house convention — every other table in this schema
//   uses a generated id rather than a domain value as the primary key), with
//   `aaguid` as an indexed, UNIQUE field so the registration-time lookup
//   (`MdsRepository::get_by_aaguid`) is a single index seek. `status_reports`
//   is stored as a JSON string (`status_reports_json`) rather than a nested
//   SurrealDB array-of-objects — it is opaque, read-only-as-a-whole audit/
//   policy data (never queried by sub-field), so a JSON blob column avoids
//   modelling FIDO's `StatusReport` schema a second time in DDL.
// - `mds_blob_meta` (D10): **server-global, single row**. Record id is the
//   fixed sentinel `mds_blob_meta:singleton` — the same "deterministic
//   record id as the uniqueness constraint" pattern `_migration_lock:startup`
//   already uses, so there is structurally never more than one row.
//
// `min_certification` and `unknown_aaguid` follow v25's `option<string>
// ASSERT $value = NONE OR $value IN [...]` pattern for an optional enum-like
// column.
const SCHEMA_V35: &str = "\
-- =======================================================================
-- WebAuthn attestation policy (tenant scope, one row per tenant) — D5
-- =======================================================================
DEFINE TABLE webauthn_attestation_policy SCHEMAFULL;
DEFINE FIELD tenant_id ON TABLE webauthn_attestation_policy TYPE string;
DEFINE FIELD mode ON TABLE webauthn_attestation_policy TYPE string
    ASSERT $value IN ['none', 'indirect', 'direct_required'];
DEFINE FIELD require_fido_certified ON TABLE webauthn_attestation_policy TYPE bool
    DEFAULT false;
DEFINE FIELD min_certification ON TABLE webauthn_attestation_policy TYPE option<string>
    ASSERT $value = NONE OR $value IN ['L1', 'L1plus', 'L2', 'L2plus', 'L3', 'L3plus'];
DEFINE FIELD allowed_aaguids ON TABLE webauthn_attestation_policy TYPE option<array<string>>;
DEFINE FIELD blocked_aaguids ON TABLE webauthn_attestation_policy TYPE array<string>
    DEFAULT [];
DEFINE FIELD block_revoked_status ON TABLE webauthn_attestation_policy TYPE bool
    DEFAULT true;
DEFINE FIELD unknown_aaguid ON TABLE webauthn_attestation_policy TYPE option<string>
    ASSERT $value = NONE OR $value IN ['allow', 'deny'];
DEFINE FIELD created_at ON TABLE webauthn_attestation_policy TYPE datetime
    DEFAULT time::now();
DEFINE FIELD updated_at ON TABLE webauthn_attestation_policy TYPE datetime
    DEFAULT time::now();
DEFINE INDEX idx_webauthn_attestation_policy_tenant
    ON TABLE webauthn_attestation_policy COLUMNS tenant_id UNIQUE;

-- =======================================================================
-- FIDO MDS3 metadata (server-global, NOT tenant-scoped) — D10
-- =======================================================================
DEFINE TABLE mds_entry SCHEMAFULL;
DEFINE FIELD aaguid ON TABLE mds_entry TYPE string;
DEFINE FIELD description ON TABLE mds_entry TYPE option<string>;
DEFINE FIELD attestation_root_certificates ON TABLE mds_entry TYPE array<string>
    DEFAULT [];
DEFINE FIELD status_reports_json ON TABLE mds_entry TYPE string DEFAULT '[]';
DEFINE FIELD time_of_last_status_change ON TABLE mds_entry TYPE option<string>;
DEFINE INDEX idx_mds_entry_aaguid ON TABLE mds_entry COLUMNS aaguid UNIQUE;

DEFINE TABLE mds_blob_meta SCHEMAFULL;
DEFINE FIELD no ON TABLE mds_blob_meta TYPE int;
DEFINE FIELD next_update ON TABLE mds_blob_meta TYPE string;
DEFINE FIELD entry_count ON TABLE mds_blob_meta TYPE int;
DEFINE FIELD last_refreshed_at ON TABLE mds_blob_meta TYPE datetime;
DEFINE FIELD stale ON TABLE mds_blob_meta TYPE bool DEFAULT false;

-- =======================================================================
-- WebAuthn credential attestation metadata (additive, no migration) — D6
-- =======================================================================
DEFINE FIELD IF NOT EXISTS aaguid ON TABLE webauthn_credential TYPE option<string>;
DEFINE FIELD IF NOT EXISTS attestation_format ON TABLE webauthn_credential TYPE option<string>;
DEFINE FIELD IF NOT EXISTS attested ON TABLE webauthn_credential TYPE bool DEFAULT false;
DEFINE FIELD IF NOT EXISTS authenticator_name ON TABLE webauthn_credential TYPE option<string>;
";

// -----------------------------------------------------------------------
// Schema v36 — external-IdP token-exchange trust on federation providers (X4)
// -----------------------------------------------------------------------
//
// Purely additive columns on the existing `federation_config` table. Every
// pre-X4 row reads back as `TokenExchangeTrust::default()` — the repository
// maps a missing/NONE column to the default rather than relying on a DB
// DEFAULT, so there is no backfill and no window in which a row is half-X4.
//
// `token_exchange_enabled` DEFAULTs to **false**, which is the whole safety
// story of this migration: turning on X4 for a provider is an explicit act,
// never a consequence of upgrading. An operator who configured Okta for login
// did not thereby agree to accept Okta tokens as API credentials.
//
// `token_exchange_scope_map` is a JSON string rather than a nested SurrealDB
// object, for the same reason `mds_entry.status_reports_json` is (v35): it is
// read and written whole, never queried by sub-field, and modelling a
// map-of-arrays in DDL a second time buys nothing. `accepted_audiences` IS a
// native array — it is a list of scalars, and an operator reading the row
// should be able to see at a glance which audiences a provider trusts.
//
// `subject_mapping` follows v25/v35's `option<string> ASSERT $value = NONE OR
// $value IN [...]` pattern for an optional enum-like column; NONE means
// `linked_only`, the stricter of the two.
const SCHEMA_V36: &str = "\
DEFINE FIELD IF NOT EXISTS token_exchange_enabled ON TABLE federation_config
    TYPE bool DEFAULT false;
DEFINE FIELD IF NOT EXISTS token_exchange_accepted_audiences ON TABLE federation_config
    TYPE array<string> DEFAULT [];
DEFINE FIELD IF NOT EXISTS token_exchange_subject_mapping ON TABLE federation_config
    TYPE option<string>
    ASSERT $value = NONE OR $value IN ['linked_only', 'jit_provision'];
DEFINE FIELD IF NOT EXISTS token_exchange_scope_map_json ON TABLE federation_config
    TYPE string DEFAULT '{}';
DEFINE FIELD IF NOT EXISTS token_exchange_max_token_age_secs ON TABLE federation_config
    TYPE option<int>;
DEFINE FIELD IF NOT EXISTS token_exchange_max_lifetime_secs ON TABLE federation_config
    TYPE option<int>;
DEFINE INDEX IF NOT EXISTS idx_federation_config_tenant_tx ON TABLE federation_config
    COLUMNS tenant_id, token_exchange_enabled;
";

// -----------------------------------------------------------------------
// Schema v37 — the fourth single-use consume joins the layered mechanism
// -----------------------------------------------------------------------
//
// v31 and v32 gave `permission_ticket.consume`, `device_grant.redeem` and
// `pushed_auth_request.consume` a per-attempt redemption nonce, and X6 layered
// an explicit transaction underneath all three. `oauth2_auth_code.consume` is
// the fourth single-use consume in this crate and did not get either.
//
// It was never in #302's scope, and it is not broken: its redemption is ONE
// statement, so it already runs in the engine's own transaction and two
// concurrent callers conflict on one key. That is the same first layer the
// other three now have — it just arrives implicitly rather than by writing
// `BEGIN`/`COMMIT`.
//
// What it did not have is the second layer. Every argument in `SCHEMA_V31`'s
// X6 addendum for keeping the nonce applies here unchanged: conflict detection
// is not a documented SurrealDB guarantee, a version bump could take it away
// silently, and the cost is one extra write and one extra read on an operation
// that happens once per login. A code redeemed twice is two token pairs from
// one authorization — the same class of outcome as the ticket path's two RPTs,
// and the reason T-54/T-164 in the threat model rate it High.
//
// So this field is the ticket's `redemption_id` for authorization codes, and
// `consume` is rewritten to the same shape as the other three: guarded UPDATE
// inside an explicit transaction, nonce read back in a SEPARATE QUERY AFTER
// THE COMMIT. The read-back's position is load-bearing for the same reason it
// is there — inside the transaction, snapshot isolation shows every racer its
// own write and every racer believes it won.
//
// `option<string>` rather than `string DEFAULT ''` so rows predating this
// migration need no backfill: an authorization code created before v37 and
// redeemed after it simply has no prior nonce to disturb.
const SCHEMA_V37: &str = "\
DEFINE FIELD IF NOT EXISTS redemption_id ON TABLE oauth2_auth_code TYPE option<string>;
";

// -----------------------------------------------------------------------
// Schema v38 — FAPI 2.0 client profile and mTLS client credentials (X5.1)
// -----------------------------------------------------------------------
//
// Seven additive client-registration fields, and every one of them defaults to
// the behaviour a pre-v38 client already had. That is the whole point of the
// design: the FAPI posture is ONE switch (`profile`), and a deployment that
// never touches it cannot be changed by this migration.
//
// - `profile` defaults to `'standard'`, so every existing row keeps the exact
//   constraint set it was registered under. It is a string rather than a bool
//   because the next profile (FAPI Message Signing, or a national variant)
//   should be a new value here, not a second boolean that can contradict the
//   first.
// - `token_endpoint_auth_method` defaults to `'client_secret_post'`, which is
//   what every client did before this migration and what the discovery
//   document advertised.
// - The three `tls_client_auth_*` fields are `option<string>` and mutually
//   exclusive per RFC 8705 §2.1.2. The exclusivity is enforced in the
//   application layer (`OAuth2Client::mtls_binding_count`) rather than by a
//   SurrealDB assertion, because the check spans three fields and needs to
//   produce a caller-facing error message naming which ones collided.
// - `self_signed_tls_client_auth_thumbprints` defaults to `[]`, which reads
//   correctly as "no self-signed certificate is accepted for this client" —
//   the same fail-closed reading as an empty `post_logout_redirect_uris`.
// - `tls_client_certificate_bound_access_tokens` defaults false, so no
//   existing token gains a `cnf` claim and no existing resource server starts
//   seeing a confirmation it does not know how to check.
//
// No backfill and no index. These fields are read on the client-authentication
// path, which already loads the whole row by `(tenant_id, client_id)` through
// `idx_oauth2_tenant_client_id`; indexing a field that is only ever read
// alongside that lookup would cost writes and buy nothing.
const SCHEMA_V38: &str = "\
DEFINE FIELD IF NOT EXISTS profile ON TABLE oauth2_client TYPE string DEFAULT 'standard';
DEFINE FIELD IF NOT EXISTS token_endpoint_auth_method ON TABLE oauth2_client
    TYPE string DEFAULT 'client_secret_post';
DEFINE FIELD IF NOT EXISTS tls_client_auth_subject_dn ON TABLE oauth2_client
    TYPE option<string>;
DEFINE FIELD IF NOT EXISTS tls_client_auth_san_dns ON TABLE oauth2_client TYPE option<string>;
DEFINE FIELD IF NOT EXISTS tls_client_auth_san_uri ON TABLE oauth2_client TYPE option<string>;
DEFINE FIELD IF NOT EXISTS self_signed_tls_client_auth_thumbprints ON TABLE oauth2_client
    TYPE array DEFAULT [];
DEFINE FIELD IF NOT EXISTS self_signed_tls_client_auth_thumbprints.* ON TABLE oauth2_client
    TYPE string;
DEFINE FIELD IF NOT EXISTS tls_client_certificate_bound_access_tokens ON TABLE oauth2_client
    TYPE bool DEFAULT false;
";

// -----------------------------------------------------------------------
// Schema v39 — private_key_jwt client auth and DPoP binding (X5.1)
// -----------------------------------------------------------------------
//
// The second half of two X5.1 rows: the `private_key_jwt` client-authentication
// family (RFC 7523 §2.2) and DPoP sender-constraining (RFC 9449). Same rule v38
// set and this migration keeps: **every new field defaults to pre-v39
// behaviour.**
//
// - `jwks` / `jwks_uri` are `option<string>`, absent for every existing row.
//   Mutually exclusive per RFC 7591 §2, enforced in the application layer
//   (`OAuth2Client::jwks_source_count`) for the same reason the
//   `tls_client_auth_*` exclusivity is: the check spans two fields and owes the
//   caller an error naming which ones collided.
// - `jwks` holds the raw JSON document rather than a parsed structure. A client
//   may legitimately publish a key type this build does not implement, and the
//   right place to discover that is the authentication path — where it is one
//   client failing to authenticate — not row decoding, where it is a client
//   that cannot be read at all.
// - `dpop_bound_access_tokens` defaults false, so no existing token gains a
//   `cnf.jkt` and no resource server starts seeing a confirmation it cannot
//   check.
// - `dpop_require_nonce` defaults false, so enabling DPoP does not silently
//   turn every first request into two round trips.
//
// The replay table is new, and is the reason this migration is not purely
// additive-to-`oauth2_client`. It carries a UNIQUE index over
// `(tenant_id, kind, scope, jti)` and that index is the entire replay
// mechanism: `CREATE` either succeeds — first sighting — or violates the index,
// which the repository reads as `ReplayDetected`. There is deliberately no
// SELECT anywhere in that path. A read-then-write check would leave a window in
// which two concurrent copies of one proof both pass, which is the race #316
// and #318 closed for authorization codes and which a proof-of-possession
// credential can afford even less.
//
// `idx_proof_replay_expires_at` exists for the cleanup sweep only. Without it
// the sweep is a full table scan over a table whose whole purpose is to be
// written to on every authenticated request.
const SCHEMA_V39: &str = "\
DEFINE FIELD IF NOT EXISTS jwks ON TABLE oauth2_client TYPE option<string>;
DEFINE FIELD IF NOT EXISTS jwks_uri ON TABLE oauth2_client TYPE option<string>;
DEFINE FIELD IF NOT EXISTS dpop_bound_access_tokens ON TABLE oauth2_client
    TYPE bool DEFAULT false;
DEFINE FIELD IF NOT EXISTS dpop_require_nonce ON TABLE oauth2_client
    TYPE bool DEFAULT false;
DEFINE TABLE IF NOT EXISTS oauth2_proof_replay SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS tenant_id ON TABLE oauth2_proof_replay TYPE string;
DEFINE FIELD IF NOT EXISTS kind ON TABLE oauth2_proof_replay TYPE string
    ASSERT $value IN ['client_assertion', 'dpop_proof'];
DEFINE FIELD IF NOT EXISTS scope ON TABLE oauth2_proof_replay TYPE string;
DEFINE FIELD IF NOT EXISTS jti ON TABLE oauth2_proof_replay TYPE string;
DEFINE FIELD IF NOT EXISTS expires_at ON TABLE oauth2_proof_replay TYPE datetime;
DEFINE FIELD IF NOT EXISTS created_at ON TABLE oauth2_proof_replay TYPE datetime \
    DEFAULT time::now();
DEFINE INDEX IF NOT EXISTS idx_proof_replay_uniq ON TABLE oauth2_proof_replay \
    COLUMNS tenant_id, kind, scope, jti UNIQUE;
DEFINE INDEX IF NOT EXISTS idx_proof_replay_expires_at ON TABLE oauth2_proof_replay \
    COLUMNS expires_at;
";

// -----------------------------------------------------------------------
// Schema v40 — SCIM provisioning tokens
// -----------------------------------------------------------------------
//
// The long-lived credential an IdP pastes into its SCIM connector — see
// `claude_dev/scim-provisioning-token-design.md`.
//
// `idx_scim_token_hash` is the one index that is not optional. A presented
// handle is looked up by hash on **every** `/scim/v2/*` request, and it is
// looked up without a tenant (there is no authenticated tenant yet — the row
// is what establishes one), so without this the hot authentication path is a
// full scan of every token in the deployment. UNIQUE additionally makes a hash
// collision a write error rather than an ambiguous lookup that silently
// resolves to whichever row came back first.
//
// `idx_scim_token_tenant` serves the admin list, and `idx_scim_token_user`
// serves the delete-on-user-deletion sweep — without it, removing one user's
// tokens scans the table.
//
// `revoked_at` and `last_used_at` are `option<datetime>` rather than nullable
// datetimes with a sentinel: "never used" and "used at the epoch" are
// different facts, and a sentinel would make them the same one.
const SCHEMA_V40: &str = "\
DEFINE TABLE IF NOT EXISTS scim_token SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS tenant_id ON TABLE scim_token TYPE string;
DEFINE FIELD IF NOT EXISTS user_id ON TABLE scim_token TYPE string;
DEFINE FIELD IF NOT EXISTS name ON TABLE scim_token TYPE string;
DEFINE FIELD IF NOT EXISTS token_hash ON TABLE scim_token TYPE string;
DEFINE FIELD IF NOT EXISTS created_by ON TABLE scim_token TYPE string;
DEFINE FIELD IF NOT EXISTS expires_at ON TABLE scim_token TYPE datetime;
DEFINE FIELD IF NOT EXISTS last_used_at ON TABLE scim_token TYPE option<datetime>;
DEFINE FIELD IF NOT EXISTS revoked_at ON TABLE scim_token TYPE option<datetime>;
DEFINE FIELD IF NOT EXISTS created_at ON TABLE scim_token TYPE datetime \
    DEFAULT time::now();
DEFINE INDEX IF NOT EXISTS idx_scim_token_hash ON TABLE scim_token \
    COLUMNS token_hash UNIQUE;
DEFINE INDEX IF NOT EXISTS idx_scim_token_tenant ON TABLE scim_token \
    COLUMNS tenant_id;
DEFINE INDEX IF NOT EXISTS idx_scim_token_user ON TABLE scim_token \
    COLUMNS tenant_id, user_id;
";

// -----------------------------------------------------------------------
// Additive migrations (#729)
// -----------------------------------------------------------------------

/// The statements of a migration as SurrealDB parses them: comments dropped
/// (`--`, `//` and `#` to the end of the line, `/* … */`, none of them inside
/// a string literal), a backslash inside a string escaping the next character,
/// split at every `;` that is outside a string literal and outside a
/// `{ … }`, `( … )` or `[ … ]` group, each trimmed, empty ones dropped.
///
/// `None` when the scan cannot be trusted (R112-14, #807), so the caller
/// treats the migration as non-additive: a `⟨…⟩` identifier or a `/…/` regex
/// literal (the scanner reads neither, and a quote or `#` inside them would
/// desynchronise it), an ASCII `<` that is not a type argument, cast or
/// comparison, an unterminated comment, a scan that ends inside a quote, or
/// one that ends with a group still open.
fn migration_statements(sql: &str) -> Option<Vec<String>> {
    let mut statements = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut depth = 0u32;
    let mut chars = sql.chars().peekable();
    while let Some(c) = chars.next() {
        if let Some(q) = quote {
            current.push(c);
            if c == '\\' {
                current.extend(chars.next());
            } else if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '#' => skip_line(&mut chars),
            '-' if chars.peek() == Some(&'-') => skip_line(&mut chars),
            '/' if chars.peek() == Some(&'/') => skip_line(&mut chars),
            '/' if chars.peek() == Some(&'*') => {
                chars.next();
                let mut prev = '\0';
                let mut closed = false;
                for n in chars.by_ref() {
                    if prev == '*' && n == '/' {
                        closed = true;
                        break;
                    }
                    prev = n;
                }
                if !closed {
                    return None;
                }
                // A comment separates tokens, as whitespace does.
                current.push(' ');
            }
            // A bare `/` is a regex literal (or division): not read, so refused.
            '/' | '\u{27e8}' | '\u{27e9}' => return None,
            '<' if !chars
                .peek()
                .is_some_and(|n| n.is_alphanumeric() || " =$(_".contains(*n)) =>
            {
                return None;
            }
            '\'' | '"' | '`' => {
                quote = Some(c);
                current.push(c);
            }
            ';' if depth == 0 => statements.push(std::mem::take(&mut current)),
            _ => {
                match c {
                    '{' | '(' | '[' => depth += 1,
                    '}' | ')' | ']' => depth = depth.checked_sub(1)?,
                    _ => {}
                }
                current.push(c);
            }
        }
    }
    if quote.is_some() || depth != 0 {
        return None;
    }
    statements.push(current);
    Some(
        statements
            .into_iter()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect(),
    )
}

/// Consume up to, not including, the next newline (the comment's end).
fn skip_line(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    while chars.next_if(|&n| n != '\n').is_some() {}
}

/// Whether a migration only **adds** schema: every statement is
/// `DEFINE <kind> IF NOT EXISTS …` (#729).
///
/// That is the class a late, out-of-order application cannot harm: it
/// creates what is missing and leaves what exists — rows and definitions —
/// as it is. Everything else is not additive: `UPDATE`, `DELETE`, `REMOVE`,
/// `DEFINE … OVERWRITE`, a plain `DEFINE` (which fails, or on some kinds
/// replaces, when the object exists), and any other data statement
/// (`CREATE`, `UPSERT`, `INSERT`, `RELATE`). The rule is a whitelist on
/// purpose: a statement form it does not recognise is refused, not trusted.
fn is_additive(sql: &str) -> bool {
    let Some(statements) = migration_statements(sql) else {
        return false;
    };
    statements.iter().all(|statement| {
        let words: Vec<String> = statement
            .split_whitespace()
            .take(5)
            .map(str::to_ascii_uppercase)
            .collect();
        words.len() == 5 && words[0] == "DEFINE" && words[2..5] == ["IF", "NOT", "EXISTS"]
    })
}

// -----------------------------------------------------------------------
// Public API
// -----------------------------------------------------------------------

/// How long the startup lease lives without a refresh, how often its holder
/// refreshes it, and how often a starter that finds it held looks again.
///
/// [`run_migrations`] uses [`MigrationLease::default`]; the intervals are a
/// parameter only so that the lease's tests can run in milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MigrationLease {
    /// Lifetime of the lease from its last write. A holder that dies leaves a
    /// lease that the next starter takes over once this has passed.
    pub ttl: Duration,
    /// How often the holder pushes `expires` forward while it migrates. Must
    /// be well under `ttl`.
    pub refresh_every: Duration,
    /// How often a starter that finds a live lease tries again.
    pub poll_every: Duration,
}

impl Default for MigrationLease {
    /// Five minutes, refreshed every minute, polled every second.
    fn default() -> Self {
        Self {
            ttl: Duration::from_secs(300),
            refresh_every: Duration::from_secs(60),
            poll_every: Duration::from_secs(1),
        }
    }
}

/// Run all pending migrations against the given SurrealDB client.
///
/// Creates the `_migration` and `_migration_lock` tracking tables on first
/// run, takes the startup lease (below), then applies, in ascending version
/// order, **every listed migration whose version is not recorded** — not
/// merely those above the highest recorded one (#704, R110W6-07). A datastore
/// that recorded v100 without v99 (one that ran a build carrying v100 but not
/// v99) therefore applies v99 on its next start instead of skipping it for
/// ever; such an out-of-order application is logged at `warn`.
///
/// Applying a migration late is safe only when it is **additive** — every
/// statement a `DEFINE … IF NOT EXISTS` — and the list holds many that are
/// not: plain `DEFINE`s (v1 … v14), `UPDATE` backfills (v43 rewrites every
/// tenant's mail override), v42's `REMOVE` of the SRP schema, and fields
/// `OVERWRITE`n twice, whose older definition re-narrows the newer `ASSERT`
/// (#729, R111W4-05). The runner therefore **refuses to boot**, naming the
/// version, rather than apply a non-additive migration below the highest
/// recorded one; an operator resolves that gap by hand. A released build
/// never leaves such a gap — every migration added since 1.1.0 is additive but
/// v122, v131, v132, v147, v152, v163, v164, v168 and v170, which a unit test over [`MIGRATIONS`] holds — so the
/// refusal is reached only by a datastore that ran a branch build. Each pending
/// migration is applied atomically: the schema DDL and the version-record
/// `CREATE` are wrapped in a single `BEGIN TRANSACTION … COMMIT TRANSACTION`
/// so that a mid-step failure leaves the row re-selectable (CQ-B06 / REQ-14
/// AC-5).
///
/// # The startup lease (#755, R111-05)
///
/// `_migration_lock:startup` is a lease on the datastore's clock (one clock for
/// the shipped single-node SurrealDB; a clustered SurrealDB evaluates
/// `time::now()` on whichever node runs each statement, so the lease excludes
/// only while the skew between nodes stays under the TTL less one refresh, about
/// four minutes, and past that the tolerance below keeps the outcome correct): a starter
/// `CREATE`s it with its own random `holder` and `expires = time::now() +
/// ttl`, in a transaction that first deletes the row only if it has expired
/// (or carries no `expires`, as a 1.1.1 binary's leftover does). A live row
/// makes the `CREATE` fail, and the starter waits [`MigrationLease::poll_every`]
/// and tries again — for as long as the holder keeps the row live. The holder
/// pushes `expires` forward every [`MigrationLease::refresh_every`] while it
/// migrates and runs the organization-tenant backfill, and on the way out,
/// whether it succeeded or failed, deletes the row **only if it is still its
/// own**. A holder that dies leaves a row that expires after
/// [`MigrationLease::ttl`] (five minutes) and is then taken over.
///
/// So two replicas starting together do not both migrate: the second waits,
/// then reads the versions the first recorded and has nothing to apply.
///
/// # When the lease is not enough
///
/// A lease on a clock is not mutual exclusion against a holder that stalls
/// past its TTL without dying. The runner therefore also tolerates the one
/// collision that case can produce: when a migration's transaction fails and
/// `_migration` now records that version, another starter applied it — the
/// failure is the unique version index refusing a second record, the
/// transaction rolled back whole, and the runner logs it and continues.
pub async fn run_migrations<C: Connection>(db: &Surreal<C>) -> Result<(), DbError> {
    run_migrations_with_lease(db, MigrationLease::default()).await
}

/// The at-rest format recorded when this database was created (P-9): `None` for
/// one that an earlier release set up, which keeps the configured default.
///
/// Read after [`run_migrations`]. The explicit setting, where there is one,
/// wins over this.
pub async fn installation_at_rest_format<C: Connection>(
    db: &Surreal<C>,
) -> Result<Option<AtRestFormat>, DbError> {
    let read = db
        .query("SELECT VALUE at_rest_format FROM _installation:at_rest")
        .await?
        .check();
    let mut response = match read {
        Ok(response) => response,
        // `rekey` may run beside an earlier release, which has no such table.
        Err(e) if e.to_string().contains("does not exist") => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    response
        .take::<Vec<String>>(0)?
        .first()
        .map(|format| format.parse().map_err(DbError::Migration))
        .transpose()
}

/// [`run_migrations`] with explicit lease timings. Production calls
/// [`run_migrations`]; this exists for the lease's tests.
#[doc(hidden)]
pub async fn run_migrations_with_lease<C: Connection>(
    db: &Surreal<C>,
    lease: MigrationLease,
) -> Result<(), DbError> {
    run_migrations_under_lease(db, lease, |migrate| migrate).await
}

/// The migrations, as the lease holder runs them, handed to a test.
#[doc(hidden)]
pub type PendingMigrations<'a> = Pin<Box<dyn Future<Output = Result<(), DbError>> + Send + 'a>>;

/// [`run_migrations_with_lease`] with a test seam: `in_lease` receives the
/// migrations future and runs inside the lease — after it is taken, while it
/// is refreshed, before it is released — so a test can record when it entered
/// and left the critical section, or hold it past a TTL. Code only; nothing in
/// configuration reaches it. Production passes the future through unchanged.
#[doc(hidden)]
pub async fn run_migrations_under_lease<'a, C, F, Fut>(
    db: &'a Surreal<C>,
    lease: MigrationLease,
    in_lease: F,
) -> Result<(), DbError>
where
    C: Connection,
    F: FnOnce(PendingMigrations<'a>) -> Fut,
    Fut: Future<Output = Result<(), DbError>>,
{
    // Ensure migration-tracking tables exist (all DDL is IF NOT EXISTS). Two
    // starters defining the same catalogue entries at once can lose a write
    // conflict; it commits nothing and is retried.
    let mut attempt = 0;
    loop {
        let defined = db.query(MIGRATION_TABLE_DDL).await?.check();
        match defined {
            Ok(_) => break,
            Err(e) if is_write_conflict(&e.to_string()) && attempt < 4 => attempt += 1,
            Err(e) => return Err(DbError::Migration(e.to_string())),
        }
    }

    let holder = uuid::Uuid::new_v4().to_string();
    acquire_lease(db, &holder, &lease).await?;

    // The refresher never completes on its own (`Infallible`); it is dropped
    // when the migrations finish, whichever way they finish.
    let outcome = tokio::select! {
        biased;
        outcome = in_lease(Box::pin(apply_pending_migrations(db))) => outcome,
        never = refresh_lease(db, &holder, &lease) => match never {},
    };

    // Release on success and on failure alike, so that a starter waiting
    // behind a failed one does not sit out the TTL. Only our own row: a lease
    // that expired under us and was taken over belongs to someone else now.
    let released = db
        .query("DELETE _migration_lock:`startup` WHERE holder = $holder")
        .bind(("holder", holder))
        .await
        .map_err(DbError::from)
        .and_then(|r| {
            r.check()
                .map(|_| ())
                .map_err(|e| DbError::Migration(format!("failed to release migration lock: {e}")))
        });
    outcome?;
    released
}

/// Take `_migration_lock:startup` for `holder`, waiting while another starter
/// holds a live lease.
async fn acquire_lease<C: Connection>(
    db: &Surreal<C>,
    holder: &str,
    lease: &MigrationLease,
) -> Result<(), DbError> {
    // The TTL is formatted into the statement as a SurrealQL duration literal:
    // it is a `u128` the caller's code chose, never input.
    let take = format!(
        "BEGIN TRANSACTION; \
         DELETE _migration_lock:`startup` WHERE expires = NONE OR expires <= time::now(); \
         CREATE _migration_lock:`startup` SET holder = $holder, \
             locked_at = time::now(), expires = time::now() + {}ms; \
         COMMIT TRANSACTION",
        lease.ttl.as_millis()
    );
    let mut announced: Option<String> = None;
    // Consecutive refusals while no live lease was visible. A refusal with a
    // live holder is waiting and may go on for as long as that holder works;
    // a refusal with nobody holding is a race that settles within a retry or
    // two, or a fault that retrying will not cure.
    let mut unexplained = 0u32;
    loop {
        let taken = db
            .query(take.as_str())
            .bind(("holder", holder.to_owned()))
            .await?
            .check();
        let e = match taken {
            Ok(_) => return Ok(()),
            Err(e) => e.to_string(),
        };
        // A live row refuses the CREATE (a unique violation); a starter racing
        // us to an empty or expired row loses a write conflict. Both mean
        // "someone else has it": look again later. Anything else is a fault.
        if !is_unique_violation(&e) && !is_write_conflict(&e) {
            return Err(DbError::Migration(format!(
                "failed to acquire _migration_lock: {e}"
            )));
        }
        let mut current = db
            .query(
                "SELECT VALUE holder FROM _migration_lock:`startup` \
                 WHERE expires != NONE AND expires > time::now()",
            )
            .await?;
        let live: Option<String> = current
            .take::<Vec<Option<String>>>(0)?
            .into_iter()
            .flatten()
            .next();
        match live {
            Some(other) => {
                unexplained = 0;
                if announced.as_deref() != Some(other.as_str()) {
                    info!(
                        holder = %other,
                        "Another instance holds the migration lease; waiting for it"
                    );
                    announced = Some(other);
                }
            }
            None => {
                unexplained += 1;
                if unexplained > 8 {
                    return Err(DbError::Migration(format!(
                        "failed to acquire _migration_lock: {e}"
                    )));
                }
            }
        }
        tokio::time::sleep(lease.poll_every).await;
    }
}

/// Push the lease's `expires` forward every `refresh_every`, for as long as
/// the caller polls this future. A refresh that finds the row is not ours any
/// more logs it once and stops refreshing: the migrations in flight are each
/// one transaction and tolerate another starter's record (see
/// [`run_migrations`]), so losing the lease is not a reason to abort them.
async fn refresh_lease<C: Connection>(
    db: &Surreal<C>,
    holder: &str,
    lease: &MigrationLease,
) -> std::convert::Infallible {
    let refresh = format!(
        "UPDATE _migration_lock:`startup` SET expires = time::now() + {}ms \
         WHERE holder = $holder RETURN VALUE holder",
        lease.ttl.as_millis()
    );
    loop {
        tokio::time::sleep(lease.refresh_every).await;
        let refreshed = match db
            .query(refresh.as_str())
            .bind(("holder", holder.to_owned()))
            .await
        {
            Ok(mut r) => r.take::<Vec<String>>(0).map(|rows| !rows.is_empty()),
            Err(e) => Err(e),
        };
        match refreshed {
            Ok(true) => {}
            Ok(false) => {
                warn!(
                    "The migration lease expired and was taken over or removed; \
                     continuing without it"
                );
                // Park forever: the caller drops this future when the
                // migrations finish. `pending::<()>` rather than an
                // `Infallible` await, which rustc flags as unreachable code.
                std::future::pending::<()>().await;
            }
            // A transient failure: the next tick tries again, well inside the TTL.
            Err(e) => warn!(error = %e, "Failed to refresh the migration lease"),
        }
    }
}

/// Apply every listed migration that is not recorded, then the
/// organization-tenant backfill. Runs under the startup lease.
async fn apply_pending_migrations<C: Connection>(db: &Surreal<C>) -> Result<(), DbError> {
    // Every recorded version, not just the highest: a gap below the highest
    // (v100 recorded, v99 not) is a migration still to apply (#704). Read
    // under the lease, so a starter that waited sees what the holder recorded.
    let mut result = db.query("SELECT VALUE version FROM _migration").await?;
    let recorded: HashSet<u32> = result.take::<Vec<u32>>(0)?.into_iter().collect();
    let highest_recorded = recorded.iter().copied().max().unwrap_or(0);

    // P-9: no version at all means that nothing is stored yet, so there is no
    // value in the 1.8 form to keep reading. Recorded before the first
    // migration, so that an interrupted first start does not lose it; carried
    // by backups; never written for a database that has a version.
    if recorded.is_empty() {
        db.query("UPSERT _installation:at_rest SET at_rest_format = 'envelope_only'")
            .await?
            .check()
            .map_err(|e| DbError::Migration(format!("failed to record the installation: {e}")))?;
    }

    for migration in MIGRATIONS {
        if !recorded.contains(&migration.version) {
            if migration.version < highest_recorded {
                // Late is safe only for a migration that adds and touches no
                // row (#729): a backfill, a REMOVE or an older OVERWRITE run
                // after its successors would undo them.
                if !is_additive(migration.sql) {
                    return Err(DbError::Migration(format!(
                        "Migration v{} '{}' is not recorded but v{highest_recorded} is, and \
                         v{} is not additive (it updates, deletes, removes or overwrites, or \
                         defines without IF NOT EXISTS): refusing to apply it out of order. \
                         The datastore ran a build that skipped v{}; resolve the gap by hand, \
                         as docs/deployment/README.md#recovering-from-a-refused-migration-gap \
                         describes",
                        migration.version, migration.name, migration.version, migration.version,
                    )));
                }
                warn!(
                    version = migration.version,
                    name = migration.name,
                    highest_recorded,
                    "Applying migration out of order: a later version is already recorded"
                );
            } else {
                info!(
                    version = migration.version,
                    name = migration.name,
                    "Applying migration"
                );
            }

            // Data that v154 builds on, and that v154's record marks as done.
            if migration.version == EMAIL_KEY_VERSION {
                crate::email_backfill::run(db).await?;
            }
            // Likewise for v158, whose own statements stay additive (#729):
            // they run here first, so that the update has the column to fill,
            // and again below, where they change nothing.
            if migration.version == USERNAME_FOLD_VERSION {
                retry_on_write_conflict(|| async {
                    db.query(format!("{}{USERNAME_FOLD_BACKFILL}", migration.sql))
                        .await?
                        .check()
                })
                .await?;
            }
            if migration.version == ERASED_AUDIT_VERSION {
                crate::repository::clear_identifiers_of_erased(db).await?;
            }
            if migration.version == ERASED_ACTION_VERSION {
                crate::repository::clear_action_ids_of_erased(db).await?;
            }

            // Wrap the schema DDL and the version-record CREATE in a single
            // transaction (CQ-B06).  If the DDL succeeds but the CREATE
            // fails, the whole block is rolled back and the migration will
            // be retried on the next startup.
            //
            // SurrealDB v3 transaction slot offset: BEGIN = slot 0, first
            // statement = slot 1, … (MEMORY.md).  We don't take() from the
            // result; we only call .check() to surface errors.
            let txn = format!(
                "BEGIN TRANSACTION;\n\
                 {};\n\
                 CREATE _migration SET version = {v}, name = '{n}';\n\
                 COMMIT TRANSACTION",
                migration.sql,
                v = migration.version,
                n = migration.name,
            );
            // A write conflict rolled the transaction back and may mean another
            // starter is applying this version but has not committed, so the
            // version is not recorded yet and the check below would call it a
            // failure. Retry: either this attempt lands, or the other starter's
            // record refuses it and that check sees the version.
            let apply = || retry_on_write_conflict(|| async { db.query(&txn).await?.check() });
            let mut applied = apply().await;
            if migration.version == EMAIL_KEY_VERSION
                && applied
                    .as_ref()
                    .is_err_and(|e| is_unique_violation(&e.to_string()))
            {
                // A replica of the previous release wrote a colliding address
                // since the data step looked: look again.
                crate::email_backfill::run(db).await?;
                applied = apply().await;
            }
            if let Err(e) = applied {
                // The transaction rolled back whole. If the version is
                // recorded now, another starter applied it (the unique
                // version index refused our record): not a failure (#755).
                if version_is_recorded(db, migration.version).await? {
                    info!(
                        version = migration.version,
                        name = migration.name,
                        "Migration was applied by another instance meanwhile"
                    );
                    continue;
                }
                return Err(DbError::Migration(format!(
                    "Migration v{} '{}' failed (transaction rolled back): {}",
                    migration.version, migration.name, e,
                )));
            }

            info!(
                version = migration.version,
                "Migration applied successfully"
            );
        }
    }

    // Data, not schema: every organization needs the reserved tenant that
    // organization-level principals live in, and an organization created before
    // v50 has none. Runs under the startup lease, after the DDL that defines
    // `kind`, and is idempotent — a deployment that is already migrated does
    // one SELECT and stops.
    backfill_organization_tenants(db).await
}

/// Whether `_migration` records `version`.
async fn version_is_recorded<C: Connection>(
    db: &Surreal<C>,
    version: u32,
) -> Result<bool, DbError> {
    let mut result = db
        .query("SELECT VALUE version FROM _migration WHERE version = $version")
        .bind(("version", version))
        .await?;
    Ok(!result.take::<Vec<u32>>(0)?.is_empty())
}

/// Give every organization the reserved tenant its organization-level
/// principals live in.
///
/// # What this does not do
///
/// It creates the scope and moves **nobody into it**. An existing deployment's
/// users stay in the tenants they are in, holding the grants they hold, and
/// nothing about who can reach what changes on upgrade. Promoting an existing
/// super-admin to organization level is a deliberate act performed through the
/// API, because relocating accounts between tenants is not something a version
/// upgrade should decide on an operator's behalf — and the deployment that most
/// needs the promotion is exactly the one where a human should look at it
/// first.
///
/// # Idempotency
///
/// Keyed on `kind = 'organization'`, which the v50 unique index makes singular.
/// A second concurrent starter racing this loses on that index, and losing is
/// the correct outcome: the row it wanted already exists.
async fn backfill_organization_tenants<C: Connection>(db: &Surreal<C>) -> Result<(), DbError> {
    #[derive(Debug, SurrealValue)]
    struct IdRow {
        record_id: String,
    }

    // Two flat reads and a set difference, rather than one correlated
    // subquery. The organizations in a deployment number in the tens, the
    // query is unambiguous in a way a nested `WHERE !(SELECT …)` is not, and it
    // runs once per boot.
    let mut orgs = db
        .query("SELECT meta::id(id) AS record_id FROM organization")
        .await?;
    let orgs: Vec<IdRow> = orgs.take(0)?;

    let mut scoped = db
        .query("SELECT organization_id AS record_id FROM tenant WHERE kind = 'organization'")
        .await?;
    let scoped: Vec<IdRow> = scoped.take(0)?;
    let have: std::collections::HashSet<&str> =
        scoped.iter().map(|r| r.record_id.as_str()).collect();

    for org in orgs.iter().filter(|o| !have.contains(o.record_id.as_str())) {
        let tenant_id = axiam_core::id::new_id().to_string();
        // `IF NOT EXISTS` cannot guard a CREATE, so the v50 unique index is the
        // guard: a racing starter's CREATE fails, and that failure means the
        // row it wanted now exists — which is the desired state, not an error.
        let created = db
            .query(
                "CREATE type::record('tenant', $id) SET \
                 organization_id = $org_id, \
                 name = 'Organization', slug = 'organization', \
                 status = 'Active', kind = 'organization', \
                 metadata = {}; \
                 CREATE type::record('organization_scope', $org_id) \
                 SET tenant_id = $id;",
            )
            .bind(("id", tenant_id.clone()))
            .bind(("org_id", org.record_id.clone()))
            .await;

        let outcome = match created {
            Ok(r) => r.check().map(|_| ()).map_err(|e| e.to_string()),
            Err(e) => Err(e.to_string()),
        };

        match outcome {
            Ok(()) => info!(
                organization_id = %org.record_id,
                tenant_id = %tenant_id,
                "created organization tenant"
            ),
            Err(e) => {
                // Re-read rather than parse the error text: if the scope exists
                // now, someone else created it and there is nothing to do.
                let mut check = db
                    .query(
                        "SELECT meta::id(id) AS record_id FROM tenant \
                         WHERE organization_id = $org_id AND kind = 'organization'",
                    )
                    .bind(("org_id", org.record_id.clone()))
                    .await?;
                let existing: Vec<IdRow> = check.take(0)?;
                if existing.is_empty() {
                    return Err(DbError::Migration(format!(
                        "failed to create organization tenant for {}: {e}",
                        org.record_id
                    )));
                }
            }
        }
    }

    Ok(())
}

/// Returns the raw schema DDL for version 1.
///
/// Exposed for testing with in-memory SurrealDB instances that
/// bypass the migration runner.
pub fn schema_v1() -> &'static str {
    SCHEMA_V1
}

// -----------------------------------------------------------------------
// Schema v41 — Secure Remote Password (SRP-6a)
// -----------------------------------------------------------------------
//
// Two additions:
//
// 1. `srp_credential` — at most one verifier per user. There is deliberately
//    no history table: a verifier is a password equivalent under a slow KDF,
//    and keeping superseded ones would keep superseded passwords crackable for
//    no operational benefit.
//
// 2. Three columns on `security_settings`. They carry `DEFAULT` values *and*
//    an explicit backfill, because a SCHEMAFULL SELECT over a row written
//    before this migration would otherwise yield NONE for them. The Rust side
//    also treats them as optional (see `decode_srp`), so a partially applied
//    migration degrades to "SRP disabled" rather than to a settings read that
//    fails for the whole organization.

const SCHEMA_V41: &str = "\
-- =======================================================================
-- SRP verifiers (tenant scope)
-- =======================================================================
DEFINE TABLE srp_credential SCHEMAFULL;
DEFINE FIELD tenant_id ON TABLE srp_credential TYPE string;
DEFINE FIELD user_id ON TABLE srp_credential TYPE string;
-- The canonical identity bound into the client-side KDF that derives x.
-- Always the
-- username; a user may sign in with their email but only one string can be
-- inside the KDF input.
DEFINE FIELD identity ON TABLE srp_credential TYPE string;
DEFINE FIELD srp_group ON TABLE srp_credential TYPE string \
    ASSERT $value IN ['rfc5054_2048', 'rfc5054_3072', 'rfc5054_4096'];
DEFINE FIELD kdf ON TABLE srp_credential TYPE string \
    ASSERT $value IN ['argon2id', 'pbkdf2_sha256'];
DEFINE FIELD kdf_memory_kib ON TABLE srp_credential TYPE option<int>;
DEFINE FIELD kdf_iterations ON TABLE srp_credential TYPE int;
DEFINE FIELD kdf_parallelism ON TABLE srp_credential TYPE option<int>;
DEFINE FIELD salt ON TABLE srp_credential TYPE string;
DEFINE FIELD verifier ON TABLE srp_credential TYPE string;
DEFINE FIELD created_at ON TABLE srp_credential TYPE datetime \
    DEFAULT time::now();
DEFINE FIELD updated_at ON TABLE srp_credential TYPE datetime \
    DEFAULT time::now();
-- One verifier per user. UNIQUE is what makes upsert-by-user safe under
-- concurrent password changes.
DEFINE INDEX idx_srp_cred_user ON TABLE srp_credential \
    COLUMNS tenant_id, user_id UNIQUE;

-- =======================================================================
-- SRP policy on security_settings
-- =======================================================================
DEFINE FIELD IF NOT EXISTS srp_mode ON TABLE security_settings TYPE string \
    DEFAULT 'disabled' ASSERT $value IN ['disabled', 'optional', 'required'];
DEFINE FIELD IF NOT EXISTS srp_group ON TABLE security_settings TYPE string \
    DEFAULT 'rfc5054_4096' \
    ASSERT $value IN ['rfc5054_2048', 'rfc5054_3072', 'rfc5054_4096'];
DEFINE FIELD IF NOT EXISTS srp_kdf ON TABLE security_settings TYPE string \
    DEFAULT 'argon2id' ASSERT $value IN ['argon2id', 'pbkdf2_sha256'];
-- Backfill rows that predate the columns. DEFAULT only applies on write.
UPDATE security_settings SET srp_mode = 'disabled' WHERE srp_mode = NONE;
UPDATE security_settings SET srp_group = 'rfc5054_4096' WHERE srp_group = NONE;
UPDATE security_settings SET srp_kdf = 'argon2id' WHERE srp_kdf = NONE;
";

// -----------------------------------------------------------------------
// Schema v42 — OPAQUE (RFC 9807) replaces SRP-6a
// -----------------------------------------------------------------------
//
// v41 is left exactly as it was rather than rewritten in place. Migration
// history is linear and every developer and CI database that has already run
// v41 is sitting at that version; editing it would leave those databases with
// SRP tables and no path forward, because the migration runner would consider
// v41 already applied. A fresh install therefore creates the SRP table and
// drops it moments later, which is a small, one-off cost for a history that is
// true.
//
// Nothing is preserved across the change and nothing needs to be. An SRP
// verifier cannot be converted into an OPAQUE registration record — both are
// sealed against the plaintext password, which the server has never had — and
// AXIAM is unreleased, so no deployment holds verifiers worth carrying.
//
// Three parts:
//
// 1. Drop `srp_credential`, and the three SRP columns on `security_settings`.
//
// 2. `opaque_credential` — at most one record per user. There is deliberately
//    no history table: a record is a password equivalent, and keeping
//    superseded ones would keep superseded passwords attackable for no
//    operational benefit. Note the absence of an `identity` column, which
//    `srp_credential` had: OPAQUE binds to a random `credential_identifier`
//    instead, so renaming a user no longer invalidates their credential.
//
// 3. `opaque_server_setup` — per-tenant OPRF seed and AKE keypair, encrypted
//    at rest. One row per (tenant, suite), UNIQUE, which is what makes
//    `get_or_create` idempotent under two concurrent first logins.

const SCHEMA_V42: &str = "\
-- =======================================================================
-- Remove SRP
-- =======================================================================
REMOVE TABLE IF EXISTS srp_credential;
REMOVE FIELD IF EXISTS srp_mode ON TABLE security_settings;
REMOVE FIELD IF EXISTS srp_group ON TABLE security_settings;
REMOVE FIELD IF EXISTS srp_kdf ON TABLE security_settings;

-- =======================================================================
-- OPAQUE registration records (tenant scope)
-- =======================================================================
DEFINE TABLE opaque_credential SCHEMAFULL;
DEFINE FIELD tenant_id ON TABLE opaque_credential TYPE string;
DEFINE FIELD user_id ON TABLE opaque_credential TYPE string;
-- Random 32 bytes, hex. Keys the server's OPRF and is bound into the record.
-- Deliberately unrelated to the username: that is what makes a rename free,
-- where SRP's equivalent binding was the username itself.
DEFINE FIELD credential_identifier ON TABLE opaque_credential TYPE string;
DEFINE FIELD suite ON TABLE opaque_credential TYPE string \
    ASSERT $value IN ['ristretto255_sha512'];
DEFINE FIELD ksf ON TABLE opaque_credential TYPE string \
    ASSERT $value IN ['argon2id', 'scrypt'];
-- Argon2id costs.
DEFINE FIELD ksf_memory_kib ON TABLE opaque_credential TYPE option<int>;
DEFINE FIELD ksf_iterations ON TABLE opaque_credential TYPE option<int>;
DEFINE FIELD ksf_parallelism ON TABLE opaque_credential TYPE option<int>;
-- scrypt costs.
DEFINE FIELD ksf_log_n ON TABLE opaque_credential TYPE option<int>;
DEFINE FIELD ksf_r ON TABLE opaque_credential TYPE option<int>;
DEFINE FIELD ksf_p ON TABLE opaque_credential TYPE option<int>;
-- Serialized RFC 9807 RegistrationRecord, hex.
DEFINE FIELD record ON TABLE opaque_credential TYPE string;
DEFINE FIELD created_at ON TABLE opaque_credential TYPE datetime \
    DEFAULT time::now();
DEFINE FIELD updated_at ON TABLE opaque_credential TYPE datetime \
    DEFAULT time::now();
-- One record per user. UNIQUE is what makes upsert-by-user safe under
-- concurrent password changes.
DEFINE INDEX idx_opaque_cred_user ON TABLE opaque_credential \
    COLUMNS tenant_id, user_id UNIQUE;

-- =======================================================================
-- OPAQUE server key material (tenant scope)
-- =======================================================================
DEFINE TABLE opaque_server_setup SCHEMAFULL;
DEFINE FIELD tenant_id ON TABLE opaque_server_setup TYPE string;
DEFINE FIELD suite ON TABLE opaque_server_setup TYPE string \
    ASSERT $value IN ['ristretto255_sha512'];
-- AES-256-GCM sealed. A database dump alone must not hand over the OPRF seed,
-- because that seed is the thing standing between a stolen record and an
-- offline dictionary attack.
DEFINE FIELD sealed_setup ON TABLE opaque_server_setup TYPE string;
DEFINE FIELD sealed_decoy_key ON TABLE opaque_server_setup TYPE string;
DEFINE FIELD created_at ON TABLE opaque_server_setup TYPE datetime \
    DEFAULT time::now();
-- One setup per (tenant, suite). UNIQUE is load-bearing: it is what decides
-- the race between two concurrent first logins, so a tenant cannot end up
-- with two seeds and records that only sometimes open.
DEFINE INDEX idx_opaque_setup_tenant ON TABLE opaque_server_setup \
    COLUMNS tenant_id, suite UNIQUE;

-- =======================================================================
-- OPAQUE policy on security_settings
-- =======================================================================
DEFINE FIELD IF NOT EXISTS opaque_mode ON TABLE security_settings TYPE string \
    DEFAULT 'disabled' ASSERT $value IN ['disabled', 'optional', 'required'];
DEFINE FIELD IF NOT EXISTS opaque_suite ON TABLE security_settings TYPE string \
    DEFAULT 'ristretto255_sha512' \
    ASSERT $value IN ['ristretto255_sha512'];
DEFINE FIELD IF NOT EXISTS opaque_ksf ON TABLE security_settings TYPE string \
    DEFAULT 'argon2id' ASSERT $value IN ['argon2id', 'scrypt'];
-- Backfill rows that predate the columns. DEFAULT only applies on write.
UPDATE security_settings SET opaque_mode = 'disabled' WHERE opaque_mode = NONE;
UPDATE security_settings SET opaque_suite = 'ristretto255_sha512' \
    WHERE opaque_suite = NONE;
UPDATE security_settings SET opaque_ksf = 'argon2id' WHERE opaque_ksf = NONE;
";

// -----------------------------------------------------------------------
// Schema v43 — a tenant email override says *which* fields it overrides
// -----------------------------------------------------------------------
//
// The tenant row reused the org row's columns, which have no way to say
// "inherit this one". `enabled` is the clearest case: every tenant write
// stored a bool, so the read path handed back `Some(..)` for a field the
// operator never touched and the merge treated it as a deliberate override.
// `reply_to` had the opposite problem — no tenant column at all, so a tenant
// could not override it even deliberately.
//
// Two columns, both meaningful only on `scope = 'tenant'` rows:
//
//   * `enabled_override` — NONE inherits the org's delivery switch.
//   * `reply_to_overridden` — when true, this row's `reply_to` is
//     authoritative, *including* a NONE that clears the org's reply-to.
//     Without the flag those two states are the same value.

const SCHEMA_V43: &str = "\
DEFINE FIELD IF NOT EXISTS enabled_override ON TABLE email_config \
    TYPE option<bool>;
DEFINE FIELD IF NOT EXISTS reply_to_overridden ON TABLE email_config \
    TYPE bool DEFAULT false;
-- Existing tenant rows stored `enabled` from `input.enabled.unwrap_or(true)`,
-- so an explicit override and an untouched field are indistinguishable now.
-- Carry the stored value forward as explicit: reading it as \"inherit\" would
-- silently switch delivery off for a tenant that had deliberately turned it on
-- while the organization's own switch was off.
UPDATE email_config SET enabled_override = enabled WHERE scope = 'tenant';
";

// -----------------------------------------------------------------------
// Schema v44 — the erasure grace window becomes a setting
// -----------------------------------------------------------------------
//
// `POST /api/v1/auth/account/delete` hard-coded 30 days, which made the admin
// UI's "cancel a pending deletion" control refer to a duration no operator
// could see, let alone change. It is now an org baseline a tenant may only
// lower — shorter is more restrictive, being less time holding data the
// subject has already asked to have erased.
//
// The DEFAULT is the same 30 days the handler used, and the backfill applies
// it to rows that predate the column, so an upgrade changes nothing anywhere.

const SCHEMA_V44: &str = "\
DEFINE FIELD IF NOT EXISTS privacy_deletion_grace_days ON TABLE \
    security_settings TYPE int DEFAULT 30 \
    ASSERT $value >= 1 AND $value <= 90;
-- DEFAULT only applies on write, so rows written before this migration need
-- the value put there explicitly.
UPDATE security_settings SET privacy_deletion_grace_days = 30 \
    WHERE privacy_deletion_grace_days = NONE;
";

// -----------------------------------------------------------------------
// Schema v45 — a CA row records who holds its key
// -----------------------------------------------------------------------
//
// Until now there was one answer: AES-256-GCM ciphertext in the row itself,
// under the process-wide `pki_encryption_key`. That is a real control with a
// bounded reach — the key and what opens it are in the same blast radius, and
// nothing records a read.
//
// `key_custody` names the custodian per CA rather than letting configuration
// imply it, which is what lets a deployment adopt Vault without stranding the
// CAs it already has: those rows still say `database`, and the signing path
// asks the row, not the environment.
//
// The backfill distinguishes the two states an existing row can be in. One
// holding ciphertext is `database`; one holding none never had a key here at
// all and is `external` — a trust anchor AXIAM cannot issue against. Calling
// the second `database` would produce a CA that claims a key it does not have,
// failing at issuance with a decryption error instead of a sentence saying it
// has no key.

const SCHEMA_V45: &str = "\
DEFINE FIELD IF NOT EXISTS key_custody ON TABLE ca_certificate TYPE string \
    DEFAULT 'database' ASSERT $value IN ['database', 'vault', 'external'];
DEFINE FIELD IF NOT EXISTS key_locator ON TABLE ca_certificate \
    TYPE option<string>;
-- DEFAULT only applies on write, so pre-existing rows need this explicitly.
UPDATE ca_certificate SET key_custody = 'database' \
    WHERE key_custody = NONE AND encrypted_private_key != NONE;
UPDATE ca_certificate SET key_custody = 'external' \
    WHERE key_custody = NONE AND encrypted_private_key = NONE;
";

// -----------------------------------------------------------------------
// Schema v46 — a CA whose key was never here, and the chain that proves it
// -----------------------------------------------------------------------
//
// Two changes, both consequences of Vault's PKI secrets engine becoming a
// custodian.
//
// `vault_pki` joins the `key_custody` assertion. It is not a fourth place to
// keep a key so much as the absence of keeping: Vault generates the key inside
// itself, exposes no API that exports it, and signs on AXIAM's behalf. The
// v45 assertion listed three values and would reject the row outright.
//
// `chain_pem` exists because such a CA is an *intermediate*. The root that
// signed it lives only in Vault, and `root/generate/internal` returns its
// certificate exactly once — so unless AXIAM keeps that copy, nothing outside
// Vault can ever validate a chain to it again. `option<string>` because every
// CA AXIAM generated before this is self-signed and its chain is itself.
//
// SurrealDB rewrites an existing DEFINE FIELD rather than merging, so the
// assertion is restated in full rather than extended; `IF NOT EXISTS` would
// leave the v45 three-value form in place and the new custody unwritable.

const SCHEMA_V46: &str = "\
DEFINE FIELD OVERWRITE key_custody ON TABLE ca_certificate TYPE string \
    DEFAULT 'database' \
    ASSERT $value IN ['database', 'vault', 'vault_pki', 'external'];
DEFINE FIELD IF NOT EXISTS chain_pem ON TABLE ca_certificate \
    TYPE option<string>;
";

// -----------------------------------------------------------------------
// Schema v47 — a CA that belongs to a tenant, and the CA above it
// -----------------------------------------------------------------------
//
// Until now every CA was the organization's: a trust anchor, self-signed or
// imported, with nothing above it inside AXIAM. A tenant signing CA is neither.
// It is an intermediate created beneath one of those anchors so that a tenant's
// user, service and device certificates chain through a CA that can be revoked
// and replaced without redistributing the anchor the rest of the estate trusts.
//
// Two nullable columns rather than a second table, because a tenant signing CA
// *is* a CA: it is listed, revoked, has custody recorded and signs leaves
// through exactly the same code. A parallel table would have duplicated all of
// that and then had to be joined back together at every read.
//
// `tenant_id` NONE means an organization CA — which is every row written before
// this migration, so there is no backfill to do. `parent_ca_id` records which
// CA signed it, so revoking an anchor can name what depended on it.
//
// The index mirrors the organization one: the tenant view lists by
// (organization, tenant), and without it that list is a table scan on the one
// table certificate issuance reads on every request.

const SCHEMA_V47: &str =
    "DEFINE FIELD IF NOT EXISTS tenant_id ON TABLE ca_certificate TYPE option<string>;
DEFINE FIELD IF NOT EXISTS parent_ca_id ON TABLE ca_certificate TYPE option<string>;
DEFINE INDEX IF NOT EXISTS idx_ca_cert_org_tenant ON TABLE ca_certificate \
    COLUMNS organization_id, tenant_id;
";

// -----------------------------------------------------------------------
// Schema v48 — `Deleted` becomes a user status
// -----------------------------------------------------------------------
//
// `DELETE /api/v1/users/{id}` used to set `status = 'Inactive'` — the same
// value the admin UI's Active/Inactive toggle writes — so a deleted user stayed
// in the list, indistinguishable from a suspended one, and Delete appeared to do
// nothing.
//
// The row itself is still not removed: audit entries are append-only and name
// their actor by id, so dropping the row would leave every entry the user ever
// produced pointing at nothing. `Deleted` is the tombstone marker the listing
// and credential-lookup queries filter on, and `UserRepository::delete` blanks
// the credential columns and overwrites `username`, `email` and `metadata`
// alongside it — the tombstone carries no personal data, and the identifiers it
// gives up are freed from their unique indexes so the person can register again.
//
// `OVERWRITE` extends the ASSERT the way v-with-Anonymized did; no rows are
// rewritten, because no row can already hold a value the old ASSERT forbade.
const SCHEMA_V48: &str = "\
DEFINE FIELD OVERWRITE status ON TABLE user TYPE string
    ASSERT $value IN ['Active', 'Inactive', 'Locked', 'PendingVerification',
                      'Anonymized', 'Deleted'];
";

// -----------------------------------------------------------------------
// Schema v49 — an organization CA can be an mTLS trust anchor
// -----------------------------------------------------------------------
//
// Opt-in per CA. When set, the server exports that CA's PUBLIC certificate to
// the client-CA bundle at startup and enables client-certificate
// authentication, so an IoT device or service account holding a certificate
// this CA issued is verified by the TLS layer itself.
//
// The private key is not involved and is never copied out of its custodian — a
// trust anchor is the certificate, which the server already hands to every
// client during the handshake.
//
// `DEFAULT false` with no backfill: every CA that already exists is not an
// anchor, which is exactly the posture the deployment has today.
//
// The index makes the startup read — "every anchor, across all organizations" —
// a lookup rather than a scan of every CA in the deployment.
const SCHEMA_V49: &str = "\
DEFINE FIELD IF NOT EXISTS mtls_trust_anchor ON TABLE ca_certificate TYPE bool
    DEFAULT false;
DEFINE INDEX IF NOT EXISTS idx_ca_cert_mtls_anchor ON TABLE ca_certificate \
    COLUMNS mtls_trust_anchor;
";

// -----------------------------------------------------------------------
// Schema v50 — organization scope
// -----------------------------------------------------------------------
//
// One reserved tenant per organization holds the principals that operate
// across every tenant in it. See `claude_dev/organization-scope-design.md`.
//
// `kind` defaults to `standard`, so every tenant row that exists today reads
// back as exactly what it is and every grant keeps meaning what it meant. The
// organization tenants themselves are created by `backfill_organization_tenants`
// after the DDL runs — a row per organization is data, not schema, and it has
// to be idempotent against a deployment that is already partly migrated.
const SCHEMA_V50: &str = "\
DEFINE FIELD IF NOT EXISTS kind ON TABLE tenant TYPE string
    DEFAULT 'standard'
    ASSERT $value IN ['standard', 'organization'];
DEFINE INDEX IF NOT EXISTS idx_tenant_org_kind ON TABLE tenant \
    COLUMNS organization_id, kind;
-- One organization tenant per organization, enforced rather than assumed.
--
-- A partial UNIQUE index would say this directly, and SurrealDB has no such
-- thing: `DEFINE INDEX ... UNIQUE WHERE ...` does not parse. A plain UNIQUE on
-- (organization_id, kind) is not the constraint wanted either — it would allow
-- one *standard* tenant per organization, which is the opposite of the point.
--
-- So the record id is the constraint, the same way `bootstrap_lock` is: one row
-- per organization, whose id IS the organization id. A second organization
-- tenant means a second CREATE of the same record, which fails. Written in the
-- same statement batch as the tenant it marks.
DEFINE TABLE IF NOT EXISTS organization_scope SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS tenant_id ON TABLE organization_scope TYPE string;
DEFINE FIELD IF NOT EXISTS created_at ON TABLE organization_scope
    TYPE datetime DEFAULT time::now();
";

// -----------------------------------------------------------------------
// Schema v51 — a role assignment can name the tenants it reaches
// -----------------------------------------------------------------------
//
// `resource_id` says which resources an assignment covers. It could not say
// which *tenants*, because until organization scope existed there was only one:
// the tenant the role lives in.
//
// An organization-level principal's global assignments carry into every tenant
// of the organization. That is right for an organization administrator and
// wrong for an organization-level account meant to administer two of the
// organization's tenants and no others — there was no way to write that down.
// `tenant_scope` is that list.
//
// `option<array<string>>`, exactly the shape `grants.scope_ids` already uses
// for the same kind of question ("everything, or these"), and read the same
// way: NONE means unrestricted, a list means only those. So every `has_role`
// edge that already exists reads back as unrestricted — which is precisely what
// it has always meant — and no row is rewritten.
//
// There is deliberately no index. The field is only ever read as part of an
// assignment already being fetched by subject, never searched across.
const SCHEMA_V51: &str = "\
DEFINE FIELD IF NOT EXISTS tenant_scope ON TABLE has_role TYPE option<array<string>>;
";

// -----------------------------------------------------------------------
// Schema v52 — "Sign in with X": provider kind, inheritance, OAuth2, handoff
// -----------------------------------------------------------------------
//
// Every column here is additive and every one reads back, on a row written
// before this migration, as the value that preserves that row's existing
// behaviour. Nothing is backfilled and no row is rewritten — an operator who
// upgrades and changes nothing has the deployment they had.
//
// The single exception is `protocol`'s ASSERT, which cannot be added to.
// SurrealDB *replaces* a field definition rather than merging it, so the new
// assertion restates 'OidcConnect' and 'Saml' alongside 'OAuth2'. Dropping
// either would strand every row that already holds one; a test says so.
//
// See `claude_dev/federation-sso-login-design.md` §10.
const SCHEMA_V52: &str = "\
-- The third protocol variant. OVERWRITE, not IF NOT EXISTS: the field already
-- exists and its ASSERT is what has to change.
DEFINE FIELD OVERWRITE protocol ON TABLE federation_config TYPE string \
    ASSERT $value IN ['OidcConnect', 'Saml', 'OAuth2'];
-- Which provider this is. option<string> rather than a DEFAULT, because the
-- honest reading of a pre-v52 row is derived from its protocol (see
-- ProviderKind::from_legacy_protocol) and a DEFAULT would have to pick one
-- kind for OIDC and SAML rows alike.
DEFINE FIELD IF NOT EXISTS provider_kind ON TABLE federation_config \
    TYPE option<string>;
DEFINE FIELD IF NOT EXISTS provider_slug ON TABLE federation_config \
    TYPE option<string>;
-- Default false: an existing config stays private to the tenant that owns it,
-- which is the only thing it has ever been. Inheritance is opted into.
DEFINE FIELD IF NOT EXISTS allow_tenant_inheritance ON TABLE federation_config \
    TYPE bool DEFAULT false;
-- Empty resolves to the per-kind default, which for OIDC is the
-- 'openid email profile' that used to be hard-coded in build_authorization_url.
DEFINE FIELD IF NOT EXISTS scopes ON TABLE federation_config \
    TYPE array<string> DEFAULT [];
DEFINE FIELD IF NOT EXISTS scopes.* ON TABLE federation_config TYPE string;
-- The OAuth2 variant has no discovery document to derive endpoints from.
DEFINE FIELD IF NOT EXISTS authorization_endpoint ON TABLE federation_config \
    TYPE option<string>;
DEFINE FIELD IF NOT EXISTS token_endpoint ON TABLE federation_config \
    TYPE option<string>;
DEFINE FIELD IF NOT EXISTS userinfo_endpoint ON TABLE federation_config \
    TYPE option<string>;
-- Only consulted when the discovered issuer is templated (Entra's {tenantid}).
DEFINE FIELD IF NOT EXISTS allowed_issuer_tenants ON TABLE federation_config \
    TYPE array<string> DEFAULT [];
DEFINE FIELD IF NOT EXISTS allowed_issuer_tenants.* ON TABLE federation_config \
    TYPE string;
-- Apple. Not secret: the .p8 private key lives in the existing encrypted
-- client_secret columns; these two are the identifiers that go in the minted
-- JWT's iss and kid.
DEFINE FIELD IF NOT EXISTS apple_team_id ON TABLE federation_config \
    TYPE option<string>;
DEFINE FIELD IF NOT EXISTS apple_key_id ON TABLE federation_config \
    TYPE option<string>;
DEFINE FIELD IF NOT EXISTS require_pkce ON TABLE federation_config \
    TYPE bool DEFAULT false;
-- A custom sign-in-button icon for a generic provider, as a bounded raster
-- data URL. Branded kinds ship their own mark and may not carry one.
DEFINE FIELD IF NOT EXISTS button_icon ON TABLE federation_config \
    TYPE option<string>;
-- Backs the providers endpoint, which runs unauthenticated on every login-page
-- render: 'this tenant's enabled configs' and 'this organization tenant's
-- inheritable ones' are both index lookups rather than table scans.
DEFINE INDEX IF NOT EXISTS idx_federation_config_tenant_enabled \
    ON TABLE federation_config COLUMNS tenant_id, enabled;

-- PKCE verifier and the IdP-side redirect_uri (form_post providers register an
-- AXIAM server endpoint, not the SPA route, and the token exchange must echo
-- that value).
DEFINE FIELD IF NOT EXISTS code_verifier ON TABLE federation_login_state \
    TYPE option<string>;
DEFINE FIELD IF NOT EXISTS idp_redirect_uri ON TABLE federation_login_state \
    TYPE option<string>;

-- =======================================================================
-- SSO handoff codes
-- =======================================================================
-- One-shot codes that turn a cross-site SSO return (SAML, Apple form_post)
-- into a same-site session issuance without weakening SameSite=Strict on the
-- session cookies. Only the SHA-256 hash is stored: a read of this table must
-- not yield a usable credential. No token material is here at all — the
-- session is minted at redemption from user_id/tenant_id.
DEFINE TABLE IF NOT EXISTS sso_handoff_code SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS code_hash ON TABLE sso_handoff_code TYPE string;
DEFINE FIELD IF NOT EXISTS tenant_id ON TABLE sso_handoff_code TYPE string;
DEFINE FIELD IF NOT EXISTS user_id ON TABLE sso_handoff_code TYPE string;
DEFINE FIELD IF NOT EXISTS redirect_uri ON TABLE sso_handoff_code TYPE string;
DEFINE FIELD IF NOT EXISTS expires_at ON TABLE sso_handoff_code TYPE datetime;
DEFINE FIELD IF NOT EXISTS created_at ON TABLE sso_handoff_code TYPE datetime \
    DEFAULT time::now();
DEFINE INDEX IF NOT EXISTS idx_sso_handoff_code_hash ON TABLE sso_handoff_code \
    COLUMNS code_hash UNIQUE;
DEFINE INDEX IF NOT EXISTS idx_sso_handoff_expires_at ON TABLE sso_handoff_code \
    COLUMNS expires_at;
";

// -----------------------------------------------------------------------
// Schema v53 — WebAuthn user verification is a policy, not a constant
// -----------------------------------------------------------------------
//
// `webauthn-rs` hard-codes `UserVerificationPolicy::Required` on the passkey
// ceremony, so AXIAM refused every authenticator that cannot set the UV bit —
// a YubiKey with no PIN configured, which can only ever prove *presence*. The
// registration failed at the finish step with "The user verified bit is not
// set, and required by policy", naming a policy no operator could see or
// change because there was none.
//
// The DEFAULT is `preferred`, not `required`, and this is the one migration
// here that does change existing behaviour: it accepts a PIN-less security key
// where the old build rejected it. Backfilling `required` instead would have
// preserved the bug rather than the intent — nobody chose that value, it was a
// library constant. Whether UV actually happened is recorded per credential, so
// a deployment that wants the strict posture sets `required` at the org and
// loses nothing it had.
//
// Usernameless sign-in does not read this column: it requires user
// verification unconditionally, because there the credential is the only
// factor. See `axiam_core::models::webauthn_policy::WebauthnUserVerification`.

const SCHEMA_V53: &str = "\
DEFINE FIELD IF NOT EXISTS webauthn_user_verification ON TABLE \
    security_settings TYPE string DEFAULT 'preferred' \
    ASSERT $value IN ['discouraged', 'preferred', 'required'];
-- DEFAULT only applies on write, so rows written before this migration need
-- the value put there explicitly.
UPDATE security_settings SET webauthn_user_verification = 'preferred' \
    WHERE webauthn_user_verification = NONE;
";

// -----------------------------------------------------------------------
// Schema v54 — OIDC authentication-request parameters and the login hop (X7.1)
// -----------------------------------------------------------------------
//
// Two additive client-registration columns, both defaulting to the behaviour a
// pre-v54 client already had. The same argument as v38: the posture is a
// per-client switch, and a deployment that never touches it cannot be changed
// by this migration.
//
// - `authn_request_params` defaults to `'ignore'`, which is what every AXIAM
//   client has always done — `prompt`, `max_age`, `acr_values`, `claims`,
//   `id_token_hint`, `login_hint`, `display`, `ui_locales` and
//   `claims_locales` are dropped by the query deserialiser and reach no
//   decision. A string rather than a bool for the reason `profile` is one: the
//   next policy (per-parameter, or a profile-specific bundle) should be a new
//   value here rather than a second flag that can contradict the first.
// - `browser_sso` defaults to `false`, so an unauthenticated authorization
//   request keeps getting today's 401 JSON body rather than a redirect.
//
// Deliberately **no `UPDATE`**. Unlike v53, whose ASSERT made an absent value
// illegal, both columns here are read through an `Option` in the row struct and
// decode to their default when absent (`decode_authn_request_params`,
// `#[surreal(default)]`), so a backfill would rewrite every operator row to say
// what the code already reads. The pre-migration decode path is the
// compatibility story, and it is asserted by
// `axiam_core::models::oauth2_client`'s own round-trip tests.
//
// No index: both fields are read on the authorization path, which already
// loads the whole row by `(tenant_id, client_id)` through
// `idx_oauth2_tenant_client_id`.
const SCHEMA_V54: &str = "\
DEFINE FIELD IF NOT EXISTS authn_request_params ON TABLE oauth2_client
    TYPE string DEFAULT 'ignore' ASSERT $value IN ['ignore', 'honour'];
DEFINE FIELD IF NOT EXISTS browser_sso ON TABLE oauth2_client TYPE bool DEFAULT false;
";

// -----------------------------------------------------------------------
// Schema v55 — session authentication evidence (X7.2, plan §4.3)
// -----------------------------------------------------------------------
//
// A session records when its *row* was written and nothing about the
// authentication behind it. Refresh rotation writes a new row on every
// refresh, so `created_at` resets several times an hour and cannot stand in
// for OpenID Connect's `auth_time` — an RP told "this login is one minute
// old" about a week-old session has been given a guarantee it did not get.
//
// Three columns close that, on two tables:
//
// - `session.authenticated_at` — when the end user authenticated. Written by
//   the login that created the session and **copied** by refresh rotation,
//   because a refresh is not an authentication event.
// - `session.amr` — the RFC 8176 methods that authentication verified.
//   Copied across rotation for the same reason.
// - `session.browser_token_hash` — the OP browser session (W3). Defined here
//   so that the login hop lands as one behaviour change rather than a
//   behaviour change plus a migration; nothing writes it yet.
// - `oauth2_auth_code.auth_time` / `.acr` / `.amr` — the same evidence,
//   snapshotted at code issuance. A snapshot rather than a join through
//   `session_id`, because the session a code was minted from may be gone
//   before the code is redeemed.
// - `sso_handoff_code.authenticated_at` — the upstream authentication instant,
//   carried across the 60-second handoff hop so that a federated login whose
//   session is issued on the *next* request is still dated by the identity
//   provider rather than by AXIAM's clock.
//
// Every column is `option<…>`, and deliberately there is **no `UPDATE`
// backfill** — the same argument as v54. The decode path is the compatibility
// story and it is specified rather than inferred: an absent `authenticated_at`
// reads as the row's `created_at` (the closest truthful answer, and never
// later than the real authentication, so it can only understate freshness),
// and an absent `amr` reads as the empty list (which satisfies no assurance
// level above the floor). Both are asserted by the repositories' own tests.
//
// No index: `authenticated_at` is read as part of a row already fetched by
// primary key or by an existing unique index, and is never itself a predicate.
// `browser_token_hash` will need one when W3 starts looking sessions up by it;
// defining it now would be an index on a column no query mentions.
const SCHEMA_V55: &str = "\
DEFINE FIELD IF NOT EXISTS authenticated_at ON TABLE session TYPE option<datetime>;
DEFINE FIELD IF NOT EXISTS amr ON TABLE session TYPE option<array<string>>;
DEFINE FIELD IF NOT EXISTS browser_token_hash ON TABLE session TYPE option<string>;
DEFINE FIELD IF NOT EXISTS auth_time ON TABLE oauth2_auth_code TYPE option<datetime>;
DEFINE FIELD IF NOT EXISTS acr ON TABLE oauth2_auth_code TYPE option<string>;
DEFINE FIELD IF NOT EXISTS amr ON TABLE oauth2_auth_code TYPE option<array<string>>;
DEFINE FIELD IF NOT EXISTS authenticated_at ON TABLE sso_handoff_code TYPE option<datetime>;
";

// -----------------------------------------------------------------------
// Schema v56 — the OP browser session becomes something we look sessions up by
// -----------------------------------------------------------------------
//
// v55 defined `session.browser_token_hash` and said, in as many words, that an
// index would arrive "when W3 starts looking sessions up by it". It does now:
// `/oauth2/authorize` resolves the `axiam_op_session` cookie to a session by
// digest, on the anonymous path of every request from a `browser_sso` client.
// Without an index that is a full table scan of the busiest table in the
// deployment, on an unauthenticated endpoint — which is a denial-of-service
// primitive, not merely a slow query.
//
// The columns are `(tenant_id, browser_token_hash)`, matching `idx_session_token`:
// every session read in this codebase is tenant-scoped, and the login hop is
// no exception — a browser holding a session in tenant A must not be able to
// authorize a client registered in tenant B.
//
// # Why it is not UNIQUE, unlike `idx_session_token`
//
// Because the column is `option<string>` and almost every row leaves it unset.
// A unique index treats the absent value as a value: the second session ever
// created by a path that is not a browser sign-in would collide with the
// first, and *logging in would start failing*. The uniqueness this index would
// have expressed is supplied instead by the value itself — 256 CSPRNG bits —
// and enforced where it can be enforced honestly, in
// `get_by_browser_token_hash`, which returns no principal at all rather than
// the first of two rows if a digest ever matches twice.
//
// Additive, no backfill, no column: a rolled-back binary reads a migrated
// database exactly as it read the unmigrated one.
const SCHEMA_V56: &str = "\
DEFINE INDEX IF NOT EXISTS idx_session_browser_token ON TABLE session
    COLUMNS tenant_id, browser_token_hash;
";

// -----------------------------------------------------------------------
// Schema v57 — the OIDC sensitive scopes and the tenant default locale (X7 G8)
// -----------------------------------------------------------------------
//
// Three columns on `user` and two on `security_settings`. All optional, all
// defaulting to the behaviour a pre-v57 row already had, no backfill: the
// pre-migration decode path is an `Option` in each row struct, so a rolled-back
// binary reads a migrated database exactly as it read the unmigrated one.
//
// # `user.phone_number` and `user.address` are personal data, and the shape
//   says so
//
// `address` is defined with **one sub-field per OIDC Core §5.1.1 member and no
// `FLEXIBLE`**, unlike `user.metadata`, which is `object FLEXIBLE` precisely so
// operators can put arbitrary things in it. That is the difference between a
// column whose contents nobody promised anything about and a column released to
// a relying party under a consent record: the closed shape is what makes "the
// `address` scope releases a postal address and nothing else" a property of the
// schema rather than of everybody's care. An integration that tries to park a
// tax number in `address.notes` is refused by the database.
//
// No index on either column. Neither is ever a lookup key — nothing in AXIAM
// authenticates against a telephone number, sends to it, or searches by it —
// and an index would be a second copy of personal data with its own erasure
// story. The columns are read exactly once, by `get_by_id` on the UserInfo
// path, which already loads the whole row.
//
// # `phone_number_verified_at` is a timestamp, not a bool
//
// The claim OIDC Core §5.1 defines is `phone_number_verified`, a boolean. It is
// stored as *when* rather than *whether* for the same reason `email_verified_at`
// is: a boolean records that somebody said yes and loses who and when, and a
// verification whose date cannot be produced is one an auditor has to take on
// trust. The claim is derived at release time.
//
// # `security_settings`
//
// `oidc_sensitive_scopes_enabled` defaults to `false` — X7 G8's invariant I3,
// in the database as well as in `system_defaults()`, so a row written by a
// pre-v57 binary and read by a post-v57 one releases nothing. The tenant half
// of both settings needs no column at all: tenant overrides live in the
// existing `overrides_json` blob.
//
// `oidc_default_locale` carries no `ASSERT` listing the shipped tags. The
// parser is `axiam_oauth2::locale::Locale::from_tag`, which is exact and
// answers `None` for anything this build does not ship; encoding the same list
// in the schema would mean a deployment could not roll back to a binary with a
// smaller list without a failed write, and would put the list in two places
// that can disagree. An unrecognised tag falls back to the deployment default,
// which is the pre-W5 behaviour and is not a failure.
const SCHEMA_V57: &str = "\
DEFINE FIELD IF NOT EXISTS phone_number ON TABLE user TYPE option<string>;
DEFINE FIELD IF NOT EXISTS phone_number_verified_at ON TABLE user TYPE option<datetime>;
DEFINE FIELD IF NOT EXISTS address ON TABLE user TYPE option<object>;
DEFINE FIELD IF NOT EXISTS address.formatted ON TABLE user TYPE option<string>;
DEFINE FIELD IF NOT EXISTS address.street_address ON TABLE user TYPE option<string>;
DEFINE FIELD IF NOT EXISTS address.locality ON TABLE user TYPE option<string>;
DEFINE FIELD IF NOT EXISTS address.region ON TABLE user TYPE option<string>;
DEFINE FIELD IF NOT EXISTS address.postal_code ON TABLE user TYPE option<string>;
DEFINE FIELD IF NOT EXISTS address.country ON TABLE user TYPE option<string>;
DEFINE FIELD IF NOT EXISTS oidc_sensitive_scopes_enabled ON TABLE security_settings
    TYPE option<bool> DEFAULT false;
DEFINE FIELD IF NOT EXISTS oidc_default_locale ON TABLE security_settings
    TYPE option<string>;
";

// -----------------------------------------------------------------------
// Schema v58 — RFC 9449 §10: the DPoP key an authorization code is bound to
// -----------------------------------------------------------------------
//
// One optional column, no backfill and no index.
//
// **Why `oauth2_auth_code` and not `pushed_auth_request`.** The pushed request
// carries the binding too, but its `params` column is `TYPE object FLEXIBLE`,
// so a new key inside it needs no migration at all. The authorization code is
// `SCHEMAFULL`, and this is the row the token endpoint reads at redemption —
// which is the only moment RFC 9449 §10.1 actually compares anything.
//
// **Why no backfill and why `option<string>`.** A code written before this
// migration was issued by a client that could not have pinned a key, so the
// honest value is absent, and absent is what makes the token endpoint skip
// the comparison. Writing a placeholder would instead bind every in-flight
// code to a key nobody holds, and every authorization mid-flight across the
// deploy would fail to redeem.
//
// **Why no index.** The column is never a search key. It is read from a row
// already located by `code_hash`, whose unique index does the work.
const SCHEMA_V58: &str = "\
DEFINE FIELD IF NOT EXISTS dpop_jkt ON TABLE oauth2_auth_code TYPE option<string>;
";

// -----------------------------------------------------------------------
// Schema v59 — OIDC Core §5.5: claims this authorization asked for by name
// -----------------------------------------------------------------------
//
// One optional array, no backfill, no index — v58's shape and v58's reasons.
//
// `option<array>` rather than `array DEFAULT []`: a code written before this
// migration asked for no claims by name, and absent says that exactly. A
// `DEFAULT []` would be the same statement in a form that requires every
// existing row to be rewritten to make it.
const SCHEMA_V59: &str = "\
DEFINE FIELD IF NOT EXISTS requested_userinfo_claims ON TABLE oauth2_auth_code \
    TYPE option<array>;
DEFINE FIELD IF NOT EXISTS requested_userinfo_claims.* ON TABLE oauth2_auth_code TYPE string;
";

// -----------------------------------------------------------------------
// Schema v60 — T-254: a refresh token that was rotated, and a session that
// saw one replayed
// -----------------------------------------------------------------------
//
// Four optional columns across two tables, no backfill, no index — v58's shape
// and v58's reasons.
//
// **`oauth2_refresh_token.rotated_at`.** The one bit that distinguishes a
// token which has a successor from one that was merely revoked. It is written
// by the two rotation paths (`supersede` on the FAPI grace lane,
// `revoke_rotated` everywhere else) and by nothing else, so a presentation of
// a row that carries it is a replay while a presentation of one that does not
// is an ordinary stale credential. Absent on every row written before this
// migration, which is the honest value: nothing recorded whether those tokens
// were rotated, so nothing may claim they were. A backfill would have to guess,
// and guessing "rotated" would file every stale token of the deploy window as
// a security event.
//
// **The three `session` columns.** `refresh_replay_at` plus one counter per
// outcome. Two counters rather than one plus a flag because the two events are
// read differently — an accepted FAPI grace retry is the mechanism working, a
// refusal is nothing a conformant client does — and a single total cannot be
// read back into them.
//
// `option<int>` rather than `int DEFAULT 0`: a session that predates this
// migration saw no replay, and absent says that exactly, where `DEFAULT 0`
// would be the same statement in a form that requires every existing session
// row to be rewritten to make it. The decode path substitutes zero, which is
// the same value and costs nothing.
//
// **No index.** Neither column is a search key: the refresh-token row is
// already located by `token_hash` and its unique index, and the session
// counters are read from rows fetched by id or by `user_id`. An operator
// hunting replays across a tenant reads the `oauth2.refresh_token_replayed`
// audit rows, which the audit log already indexes by action.
const SCHEMA_V60: &str = "\
DEFINE FIELD IF NOT EXISTS rotated_at ON TABLE oauth2_refresh_token TYPE option<datetime>;
DEFINE FIELD IF NOT EXISTS refresh_replay_at ON TABLE session TYPE option<datetime>;
DEFINE FIELD IF NOT EXISTS refresh_replay_grace_accepted ON TABLE session TYPE option<int>;
DEFINE FIELD IF NOT EXISTS refresh_replay_refused ON TABLE session TYPE option<int>;
";

// -----------------------------------------------------------------------
// Schema v61 — T-241: the OIDC Core §5.5 claims request survives a refresh
// -----------------------------------------------------------------------
//
// One optional array, no backfill, no index — v59's shape, on the other table,
// and for the same reason. v59 put the claims an authorization asked for by
// name on the authorization code; the refresh grant minted a token without
// them, so a refreshing client lost access to consented claims fifteen minutes
// after the consent was given and had to start a whole new authorization. The
// column carries the same list onto the refresh token, where rotation copies
// it forward exactly as it copies `session_id`.
//
// `option<array>` rather than `array DEFAULT []`: a refresh token issued
// before this migration named no claims, and absent says that exactly. The
// decode path substitutes the empty vector, which mints a token with no
// `axiam_requested_claims` — today's behaviour, unchanged, for every row that
// predates this.
//
// **This is not a release decision.** `claims_request::RELEASABLE` runs at the
// authorization endpoint and this column carries a list that has already been
// through it; the refresh path copies, it never widens. A hand-edited row
// naming a sensitive claim releases nothing, because UserInfo re-asks all four
// gates on every call — which is what `a_hand_built_refresh_row_cannot_name_a_
// sensitive_claim_into_release` asserts.
//
// **No index.** The column is never a search key: it is read from a row
// already located by `token_hash` and its unique index.
const SCHEMA_V61: &str = "\
DEFINE FIELD IF NOT EXISTS requested_userinfo_claims ON TABLE oauth2_refresh_token \
    TYPE option<array>;
DEFINE FIELD IF NOT EXISTS requested_userinfo_claims.* ON TABLE oauth2_refresh_token TYPE string;
";

// -----------------------------------------------------------------------
// Schema v62 — T-39 / T-143: the revocation feed's backing table
// -----------------------------------------------------------------------
//
// A new table rather than a column, and additive in the strongest sense: no
// existing table is touched, so an unmigrated reader is unaffected and a
// deployment that never enables the feed never writes a row.
//
// # Why a table at all
//
// A session is **deleted** on invalidation (`SessionRepository::invalidate`),
// so there is no row left to derive a feed from. Something has to remember
// that a session existed and stopped existing, for exactly as long as a token
// naming it could still verify.
//
// # Why the hash and nothing else
//
// `sid_hash` is the base64url-unpadded SHA-256 of the session id — the same
// encoding `cnf.x5t#S256` and `jkt` already use, so no SDK needs a new
// primitive. The row holds no user id, no tenant id, no subject: the feed is
// public and unauthenticated, and a reader who does not already hold the `sid`
// learns nothing from it. That is a property of what is stored, not of who is
// allowed to read, which is the only form of it worth relying on.
//
// # Why `expires_at`, and why it is short
//
// One access-token lifetime after the revocation. After that every token
// naming the session has expired on its own `exp` and the entry proves
// nothing, so keeping it would be pure disclosure with no benefit. It is what
// bounds the table by the *revocation rate over fifteen minutes* rather than
// by the deployment's history — which is what makes the feed small enough to
// serve to anyone and cacheable enough to poll.
//
// # The index
//
// Unique on `sid_hash`, because a session revoked twice (a logout racing a
// password reset) must not produce two entries — and because the feed is read
// by scanning live rows, an ordinary index on `expires_at` serves that scan.
const SCHEMA_V62: &str = "\
DEFINE TABLE IF NOT EXISTS revoked_session SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS sid_hash ON TABLE revoked_session TYPE string;
DEFINE FIELD IF NOT EXISTS expires_at ON TABLE revoked_session TYPE datetime;
DEFINE INDEX IF NOT EXISTS idx_revoked_session_hash ON TABLE revoked_session \
    FIELDS sid_hash UNIQUE;
DEFINE INDEX IF NOT EXISTS idx_revoked_session_expiry ON TABLE revoked_session \
    FIELDS expires_at;
";

// -----------------------------------------------------------------------
// Schema v63 — T21.3 / RFC 8707: the resource a grant was issued for
// -----------------------------------------------------------------------
//
// One allow-list on the client and one optional column on each of the three
// credentials a grant survives in. Additive, no backfill, no index — v58's
// shape, for v58's reasons, on four tables.
//
// **`oauth2_client.allowed_resources`.** The only source of truth for what a
// client may name in a `resource` parameter (D2). `array DEFAULT []` rather
// than `option<array>`, and this is the one place in this migration where the
// two differ in meaning rather than in cost: the column is an allow-list read
// on every request that carries the parameter, and a `NONE` an author must
// remember to coalesce is a `NONE` that eventually coalesces the wrong way.
// `[]` says "this client may name no resource", which is exactly what every
// client registered before this migration may do, and says it in the same
// shape whether the row predates the column or not. The write is one value per
// row rather than per grant, so the cost of the default is bounded by the
// number of clients a tenant has.
//
// **`oauth2_auth_code.resource`, `oauth2_refresh_token.resource`,
// `device_grant.resource`.** `option<string>`, because a code, a refresh token
// or a device grant written before this migration was issued by a client that
// could not have named a resource, and absent says that exactly — which is
// what makes the token endpoint mint `axiam:user` for it, unchanged (I2).
// Writing a placeholder would instead claim an audience nobody asked for.
//
// The refresh-token column is what stops a token being widened by refreshing
// it: the rotation copies it forward, and a refresh naming a different
// resource is `invalid_target`.
//
// **`pushed_auth_request` needs no column.** Its `params` field is
// `TYPE object FLEXIBLE`, so the pushed `resource` travels inside it with no
// DDL at all — the same way the nine OIDC authentication-request parameters
// did in v54.
//
// **No index anywhere.** None of these columns is a search key: the client row
// is located by `client_id`, the code by `code_hash`, the refresh token by
// `token_hash` and the device grant by `device_code_hash`, each by its own
// unique index.
const SCHEMA_V63: &str = "\
DEFINE FIELD IF NOT EXISTS allowed_resources ON TABLE oauth2_client TYPE array DEFAULT [];
DEFINE FIELD IF NOT EXISTS allowed_resources.* ON TABLE oauth2_client TYPE string;
DEFINE FIELD IF NOT EXISTS resource ON TABLE oauth2_auth_code TYPE option<string>;
DEFINE FIELD IF NOT EXISTS resource ON TABLE oauth2_refresh_token TYPE option<string>;
DEFINE FIELD IF NOT EXISTS resource ON TABLE device_grant TYPE option<string>;
";

// -----------------------------------------------------------------------
// Schema v64 — T21.4 / RFC 7591: where a client registration came from
// -----------------------------------------------------------------------
//
// Two columns on `oauth2_client` and one new table. Additive, no backfill, and
// the only index is the one the new table's lookup key needs.
//
// **`oauth2_client.managed_by`.** `string DEFAULT "admin"` rather than
// `option<string>`, and the default is the whole argument: every row written
// before this migration *was* created by an administrator through
// `POST /oauth2-clients`, so `admin` is not a placeholder, it is the fact.
// Three gates read this column — the FAPI refusal (I5), the forced consent hop
// (D4) and the sweeper — and each of them fails closed on an unparseable
// value, which is why the column is never `NONE`: a `NONE` an author must
// remember to coalesce is a `NONE` that eventually coalesces to `admin`, which
// is the permissive direction.
//
// There is deliberately **no `ASSERT`** on the value. `ManagedBy::from_wire`
// refuses anything it does not recognise and every reader fails closed on
// that, so a database-level assertion would buy a second refusal at the cost
// of making a future fourth provenance a schema migration rather than a code
// change. (Contrast v50's tenant `kind`, where the assertion encodes an
// invariant no code path re-derives.)
//
// **`oauth2_client.last_authorized_at`.** `option<datetime>`, because a client
// that has never been authorized has never been authorized — and writing
// `created_at` into it at migration time would tell the sweeper that every
// existing row was used the moment this migration ran. Absent is the honest
// value and the sweeper reads `created_at` when it finds one. Only
// non-`admin` rows are ever stamped; see `OAuth2Client::last_authorized_at`.
//
// **`oauth2_registration_token`.** The RFC 7591 §1.2 initial access token. Two
// indexes: the hash, unique, because it is the lookup key of an
// unauthenticated request and a duplicate would be two credentials with one
// name; and `expires_at`, because the sweeper reads a range of it. Nothing
// here holds a plaintext handle — `token_hash` is a SHA-256 — and nothing
// holds a scope or a resource: what a registration may ask for is the
// tenant's policy at the time it is spent, not what was true when the token
// was minted.
const SCHEMA_V64: &str = "\
DEFINE FIELD IF NOT EXISTS managed_by ON TABLE oauth2_client TYPE string DEFAULT 'admin';
DEFINE FIELD IF NOT EXISTS last_authorized_at ON TABLE oauth2_client TYPE option<datetime>;
DEFINE TABLE IF NOT EXISTS oauth2_registration_token SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS tenant_id ON TABLE oauth2_registration_token TYPE string;
DEFINE FIELD IF NOT EXISTS name ON TABLE oauth2_registration_token TYPE string;
DEFINE FIELD IF NOT EXISTS token_hash ON TABLE oauth2_registration_token TYPE string;
DEFINE FIELD IF NOT EXISTS created_by ON TABLE oauth2_registration_token TYPE string;
DEFINE FIELD IF NOT EXISTS expires_at ON TABLE oauth2_registration_token TYPE datetime;
DEFINE FIELD IF NOT EXISTS used_at ON TABLE oauth2_registration_token TYPE option<datetime>;
DEFINE FIELD IF NOT EXISTS used_by_client_id ON TABLE oauth2_registration_token TYPE option<string>;
DEFINE FIELD IF NOT EXISTS created_at ON TABLE oauth2_registration_token TYPE datetime;
DEFINE INDEX IF NOT EXISTS idx_oauth2_registration_token_hash ON TABLE \
    oauth2_registration_token FIELDS token_hash UNIQUE;
DEFINE INDEX IF NOT EXISTS idx_oauth2_registration_token_expiry ON TABLE \
    oauth2_registration_token FIELDS expires_at;
DEFINE FIELD IF NOT EXISTS oidc_dynamic_registration ON TABLE security_settings
    TYPE option<string> DEFAULT 'disabled';
DEFINE FIELD IF NOT EXISTS oidc_dcr_allowed_scopes ON TABLE security_settings
    TYPE option<array<string>>;
DEFINE FIELD IF NOT EXISTS oidc_dcr_allowed_redirect_hosts ON TABLE security_settings
    TYPE option<array<string>>;
DEFINE FIELD IF NOT EXISTS oidc_external_client_allowed_resources ON TABLE security_settings
    TYPE option<array<string>>;
DEFINE FIELD IF NOT EXISTS oidc_dcr_max_clients ON TABLE security_settings
    TYPE option<int>;
DEFINE FIELD IF NOT EXISTS oidc_dcr_unused_client_ttl_days ON TABLE security_settings
    TYPE option<int>;
";

// -----------------------------------------------------------------------
// Schema v65 — T21.5 / CIMD: the per-tenant client-metadata-document posture
// -----------------------------------------------------------------------
//
// **One column, on `security_settings`, and nothing anywhere else.**
//
// `oidc_cimd_json` carries a JSON-encoded `CimdPolicy`: nine fields that are
// terms of one decision — whether a `client_id` that is a URL is resolved by
// fetching the document it names, from which publishers, over which scheme,
// with which cache bounds and which size cap. They are written together, read
// together and inherited together, and a tenant states the whole posture or
// none of it, so nine columns would have been nine chances for a row to hold a
// combination no operator wrote. `overrides_json` on the same table is the
// established precedent for a structure stored as JSON where nothing queries
// its parts, and nothing queries these.
//
// `option<string>`, and absent reads as `CimdPolicy::default()`, whose
// `enabled` is `false` — so every row written before this migration says
// exactly what it meant: this tenant does not resolve client ID metadata
// documents (I1). An *unparseable* value reads the same way and is logged; see
// `decode_cimd`.
//
// **No column on `oauth2_client`.** A CIMD client is materialised into the
// ordinary client table as a `managed_by: cimd` row — v64's column, whose
// third value was defined there precisely so that this task would add no
// enum, no assertion and no migration to that table. What refreshes the row is
// the document, and what remembers the document is an in-process cache, not a
// column: a cached registration that outlived a restart would be a
// registration nobody here created and nobody here could see expire.
const SCHEMA_V65: &str = "\
DEFINE FIELD IF NOT EXISTS oidc_cimd_json ON TABLE security_settings
    TYPE option<string>;
";

// -----------------------------------------------------------------------
// Schema v66 — a role assignment can stop at its resource (T22.11, DF-021)
// -----------------------------------------------------------------------
//
// A resource-scoped assignment has always applied to its resource and every
// descendant of it. `inherit = false` makes it apply at its resource only —
// "here and no further" — for allows and denies alike. See
// `claude_dev/deny-override-design.md` §2.2 rows 9–11.
//
// `option<bool>` rather than `bool DEFAULT true`: NONE is read as `true` by the
// repository, so every `has_role` edge that already exists keeps the meaning it
// was written with and no row is rewritten — the same shape v51 used for
// `tenant_scope` on the same edge. No index: the field is read only as part of
// an assignment already being fetched by subject, never searched across.
const SCHEMA_V66: &str = "\
DEFINE FIELD IF NOT EXISTS inherit ON TABLE has_role TYPE option<bool>;
";

// -----------------------------------------------------------------------
// Schema v67 — Server certificates and the names they may carry (T22.14, DF-001)
// -----------------------------------------------------------------------
//
// Two changes, both needed before a `Server` certificate can exist at all.
//
// **`certificate.cert_type` admits `'Server'`.** The v1 assertion lists three
// values, and a row carrying a fourth is refused by the datastore — so without
// this the new type would fail at the insert, after the leaf was signed.
// `OVERWRITE` rather than `IF NOT EXISTS`, and the assertion restated in full,
// for the reason v46 gives for `key_custody`: SurrealDB replaces a field
// definition rather than merging it. Every existing row holds one of the three
// old values and still satisfies the wider assertion; nothing is rewritten.
//
// **`security_settings.cert_server_allowed_names`**, the organization baseline
// of the name fence. A column rather than a key in `overrides_json` because an
// organization row has no override mask; a tenant's override *does* live in
// `overrides_json`, which is flexible JSON and needs no DDL. `option<…>`, and
// absent reads as the empty list — which refuses every `Server` request (I1).
const SCHEMA_V67: &str = "\
DEFINE FIELD OVERWRITE cert_type ON TABLE certificate TYPE string \
    ASSERT $value IN ['User', 'Service', 'Device', 'Server'];
DEFINE FIELD IF NOT EXISTS cert_server_allowed_names ON TABLE security_settings \
    TYPE option<array<string>>;
";

// -----------------------------------------------------------------------
// Schema v68 — X7.2 / D-9: the authentication evidence survives an OAuth2
// refresh
// -----------------------------------------------------------------------
//
// Three optional columns on `oauth2_refresh_token`, no backfill, no index —
// v55's shape on the authorization code, and v61's reasons for putting a
// per-grant fact on the refresh token: rotation copies it forward verbatim.
//
// v55 snapshotted `auth_time`, `acr` and `amr` on the authorization code
// because the session behind a code may be gone before the code is redeemed.
// The refresh grant did not inherit the snapshot: it re-read the session the
// code was issued under, and `AuthService::refresh` *deletes* that row on
// every browser-session rotation (about every fifteen minutes for the admin
// SPA). After the first rotation a refreshed ID token on the honour lane
// carried no `auth_time` at all, where OIDC Core §12.2 wants the original.
// These columns carry the code's snapshot onto the refresh token instead —
// written at code exchange from the **code**, never from the live session, and
// copied verbatim at each OAuth2 rotation.
//
// `option<…>` throughout, and **no `UPDATE` backfill**: nothing recorded what
// a pre-v68 grant authenticated with, and inventing it would be a claim about
// an authentication nobody observed. An absent `auth_time` is how the refresh
// grant recognises such a row and falls back to the live-session lookup it
// used before, so a grant issued before the migration is no worse off.
//
// **No index.** None of the three is a search key: the row is located by
// `token_hash` and its unique index.
const SCHEMA_V68: &str = "\
DEFINE FIELD IF NOT EXISTS auth_time ON TABLE oauth2_refresh_token TYPE option<datetime>;
DEFINE FIELD IF NOT EXISTS acr ON TABLE oauth2_refresh_token TYPE option<string>;
DEFINE FIELD IF NOT EXISTS amr ON TABLE oauth2_refresh_token TYPE option<array<string>>;
";

// -----------------------------------------------------------------------
// Schema v69 — T23.4.1 / RFC 7592: the client configuration endpoint's
// management token
// -----------------------------------------------------------------------
//
// One optional column on `oauth2_client`, no backfill, no index.
//
// **`registration_access_token_hash`** is the SHA-256 (hex) of the RFC 7592
// registration access token `POST /oauth2/register` mints for a `dcr` client
// — the same digest `hash_refresh_token` computes for refresh tokens and for
// RFC 7591 initial access tokens. The plaintext is returned once, in the 201,
// and exists nowhere else.
//
// `option<string>`, and **absent is the answer for every row that exists
// today**: an administrator's client, a CIMD shadow row and a `dcr` client
// registered before this migration were never issued a management token, and
// inventing one at migration time would mint a credential nobody holds. Every
// RFC 7592 route answers such a row exactly as it answers an unknown
// `client_id` — `401 invalid_token` — so the absence is fail-closed rather
// than a gap.
//
// **No index.** The row is located by the `(tenant_id, client_id)` unique
// index v1 defines; the digest is then compared in the same `WHERE`, so the
// lookup can never be by hash alone and a token cannot name a row in another
// tenant or under another `client_id`.
const SCHEMA_V69: &str = "\
DEFINE FIELD IF NOT EXISTS registration_access_token_hash ON TABLE oauth2_client \
    TYPE option<string>;
";

// -----------------------------------------------------------------------
// Schema v70 — T23.3.1 / G-3: the directory (LDAP / Active Directory)
// configuration
// -----------------------------------------------------------------------
//
// One new table, `directory_config`, one row per tenant. Purely additive: no
// existing table is touched and nothing is backfilled, because no tenant has a
// directory until an administrator configures one.
//
// **One row per tenant is the datastore's rule, not the application's.**
// `idx_directory_config_tenant` is UNIQUE on `tenant_id`, which is what decides
// the race between two concurrent creates and what turns the second one into an
// `AlreadyExists` instead of two configurations the bind path would have to
// choose between.
//
// **The bind secret is encrypted at rest** (decision D-15), exactly as the
// per-tenant SMTP password in `email_config` is: `bind_secret_ciphertext` and
// `bind_secret_nonce` are the split base64 columns of AES-256-GCM with a fresh
// nonce per write, and `secret_key_version` is the column a future key rotation
// will key off (it is `1` today, as in `email_config`). The 256-bit key is held
// by the secret provider under `directory_encryption_key` and is never in the
// database. Both secret columns are required (not `option<string>`): a row
// without a secret is not a half-configured directory, it is a row the bind
// path could only fail on, so the datastore refuses to hold one.
//
// `kind` is asserted against the two spellings `DirectoryKind::as_str` writes.
// The attribute map is four flat `attr_*` columns rather than a nested object so
// that every column is a typed, `SCHEMAFULL` field. The URL, the filter template
// and the trust anchors are validated by `axiam-directory::config::validate`
// *before* they reach this table; the schema deliberately does not restate those
// rules, because two copies of "what is a plaintext URL" is how they drift.
//
// A tenant's row is removed with the tenant (`SurrealTenantRepository::delete`),
// so a deleted tenant leaves no ciphertext behind. It is not user data and is
// excluded from the GDPR user export.
const SCHEMA_V70: &str = "\
DEFINE TABLE IF NOT EXISTS directory_config SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS tenant_id ON TABLE directory_config TYPE string;
DEFINE FIELD IF NOT EXISTS enabled ON TABLE directory_config TYPE bool;
DEFINE FIELD IF NOT EXISTS kind ON TABLE directory_config TYPE string
    ASSERT $value IN ['open_ldap', 'active_directory'];
DEFINE FIELD IF NOT EXISTS url ON TABLE directory_config TYPE string;
DEFINE FIELD IF NOT EXISTS start_tls ON TABLE directory_config TYPE bool;
DEFINE FIELD IF NOT EXISTS bind_dn ON TABLE directory_config TYPE string;
DEFINE FIELD IF NOT EXISTS bind_secret_ciphertext ON TABLE directory_config TYPE string;
DEFINE FIELD IF NOT EXISTS bind_secret_nonce ON TABLE directory_config TYPE string;
DEFINE FIELD IF NOT EXISTS secret_key_version ON TABLE directory_config TYPE int;
DEFINE FIELD IF NOT EXISTS base_dn ON TABLE directory_config TYPE string;
DEFINE FIELD IF NOT EXISTS user_filter ON TABLE directory_config TYPE string;
DEFINE FIELD IF NOT EXISTS attr_username ON TABLE directory_config TYPE string;
DEFINE FIELD IF NOT EXISTS attr_email ON TABLE directory_config TYPE string;
DEFINE FIELD IF NOT EXISTS attr_display_name ON TABLE directory_config TYPE string;
DEFINE FIELD IF NOT EXISTS attr_external_id ON TABLE directory_config TYPE string;
DEFINE FIELD IF NOT EXISTS group_base_dn ON TABLE directory_config TYPE option<string>;
DEFINE FIELD IF NOT EXISTS group_filter ON TABLE directory_config TYPE option<string>;
DEFINE FIELD IF NOT EXISTS group_member_attribute ON TABLE directory_config TYPE string;
DEFINE FIELD IF NOT EXISTS group_nesting_depth ON TABLE directory_config TYPE int;
DEFINE FIELD IF NOT EXISTS sync_interval_secs ON TABLE directory_config TYPE int;
DEFINE FIELD IF NOT EXISTS jit_provisioning ON TABLE directory_config TYPE bool;
DEFINE FIELD IF NOT EXISTS trust_anchors_pem ON TABLE directory_config TYPE array<string>;
DEFINE FIELD IF NOT EXISTS created_at ON TABLE directory_config TYPE datetime;
DEFINE FIELD IF NOT EXISTS updated_at ON TABLE directory_config TYPE datetime;
DEFINE INDEX IF NOT EXISTS idx_directory_config_tenant ON TABLE directory_config \
    COLUMNS tenant_id UNIQUE;
";

// -----------------------------------------------------------------------
// Schema v71 — T23.3.2 / G-3: the directory marker on `user`
// -----------------------------------------------------------------------
//
// One optional column and one index on `user`, no backfill.
//
// **`directory_external_id`** is the immutable identifier of the LDAP / Active
// Directory entry an account belongs to (`entryUUID`, or `objectGUID` decoded
// to its canonical text). Present, the tenant's directory is the only
// authority for the account's password: sign-in binds to the directory and
// every local password path refuses the account. Absent — **the answer for
// every row that exists today** — the account is exactly what it was, which is
// why there is nothing to backfill: no account is a directory account until the
// directory path makes it one (`UserRepository::mark_directory_account`, the
// column's only writer, which also replaces the password hash with an unusable
// one and drops any OPAQUE record in the same transaction).
//
// **`idx_user_tenant_directory_external_id` is UNIQUE on `(tenant_id,
// directory_external_id)`**, so one directory entry can never back two
// accounts in a tenant — the datastore decides the race between two concurrent
// first sign-ins (T23.3.3), and the lookup by identifier that just-in-time
// provisioning needs is an index read. Rows without the column do not collide
// with each other: the index admits any number of absent values (pinned by
// `user_directory_marker_test.rs`).
const SCHEMA_V71: &str = "\
DEFINE FIELD IF NOT EXISTS directory_external_id ON TABLE user TYPE option<string>;
DEFINE INDEX IF NOT EXISTS idx_user_tenant_directory_external_id ON TABLE user \
    COLUMNS tenant_id, directory_external_id UNIQUE;
";

// -----------------------------------------------------------------------
// Schema v72 — T23.2.1 / G-2: the SAML 2.0 identity provider's storage
// -----------------------------------------------------------------------
//
// Additive DDL only. Nothing is backfilled: no tenant is a SAML identity
// provider until an organization turns the switch on and an administrator
// registers a service provider.
//
// **`security_settings.oidc_saml_idp_enabled`** (D-20) is the layered
// `saml_idp_enabled` switch, with the shape of `oidc_sensitive_scopes_enabled`
// (v57): `option<bool> DEFAULT false`, so a row written before this migration
// reads as *off* and there is no shape of stored data that turns the IdP on by
// accident.
//
// **`saml_service_provider`** is the tenant's registry of service providers an
// assertion may be issued to: one SCHEMAFULL row each, tenant-scoped, with
// `idx_saml_sp_tenant_entity` UNIQUE on `(tenant_id, entity_id)` so the
// datastore, not the application, decides the race between two concurrent
// registrations of the same entity id. The two structured lists — the ACS
// allow-list and the attribute mapping table — are JSON text columns
// (`acs_urls_json`, `attribute_mappings_json`, the pattern `oidc_cimd_json`
// set): they are written and replaced whole and never queried by member. There
// is no `sign_assertions` column: assertions are signed always, so the column
// could only ever be a switch for turning that off. `slo_binding` and
// `name_id_format` are asserted against the spellings the model writes. The
// certificate columns hold public PEM only; the validator refuses anything but
// one CERTIFICATE block. Rows are removed with their tenant
// (`SurrealTenantRepository::delete`).
//
// **`saml_idp_credential`** (D-21) is the tenant's SAML signing leaf and its
// sealed private key — deliberately **not** a `certificate` row, so no
// certificate list or get response can carry it. `encrypted_private_key` is
// AES-256-GCM ciphertext under `pki_encryption_key` (the CA custodian's database
// sealing); `key_custody` records which custodian sealed it, as
// `ca_certificate.key_custody` does, and is *not* enumerated in the DDL so a
// later custodian is a new value rather than a migration. The `slot` field is a
// `VALUE` expression the datastore evaluates on every write:
// `<tenant>:active` and `<tenant>:next` for the two live statuses and a
// per-row `<tenant>:retired:<id>` for a retired one, with a UNIQUE index on it.
// That is how "at most one active and one next per tenant" is a property of the
// database and not of the service: a second active credential is an index
// violation whichever caller wrote it, and retired rows are unbounded because
// each carries its own slot. Retiring a credential also clears
// `encrypted_private_key`.
const SCHEMA_V72: &str = "\
DEFINE FIELD IF NOT EXISTS oidc_saml_idp_enabled ON TABLE security_settings
    TYPE option<bool> DEFAULT false;
DEFINE TABLE IF NOT EXISTS saml_service_provider SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS tenant_id ON TABLE saml_service_provider TYPE string;
DEFINE FIELD IF NOT EXISTS enabled ON TABLE saml_service_provider TYPE bool;
DEFINE FIELD IF NOT EXISTS display_name ON TABLE saml_service_provider TYPE string;
DEFINE FIELD IF NOT EXISTS entity_id ON TABLE saml_service_provider TYPE string;
DEFINE FIELD IF NOT EXISTS acs_urls_json ON TABLE saml_service_provider TYPE string;
DEFINE FIELD IF NOT EXISTS slo_url ON TABLE saml_service_provider TYPE option<string>;
DEFINE FIELD IF NOT EXISTS slo_binding ON TABLE saml_service_provider TYPE option<string>
    ASSERT $value = NONE OR $value IN ['http_post', 'http_redirect'];
DEFINE FIELD IF NOT EXISTS name_id_format ON TABLE saml_service_provider TYPE string
    ASSERT $value IN ['persistent', 'email_address'];
DEFINE FIELD IF NOT EXISTS sign_responses ON TABLE saml_service_provider TYPE bool;
DEFINE FIELD IF NOT EXISTS encrypt_assertions ON TABLE saml_service_provider TYPE bool;
DEFINE FIELD IF NOT EXISTS sp_signing_cert_pem ON TABLE saml_service_provider
    TYPE option<string>;
DEFINE FIELD IF NOT EXISTS sp_encryption_cert_pem ON TABLE saml_service_provider
    TYPE option<string>;
DEFINE FIELD IF NOT EXISTS want_authn_requests_signed ON TABLE saml_service_provider
    TYPE bool;
DEFINE FIELD IF NOT EXISTS allow_idp_initiated ON TABLE saml_service_provider TYPE bool;
DEFINE FIELD IF NOT EXISTS attribute_mappings_json ON TABLE saml_service_provider
    TYPE string;
DEFINE FIELD IF NOT EXISTS allowed_groups ON TABLE saml_service_provider
    TYPE array<string> DEFAULT [];
DEFINE FIELD IF NOT EXISTS created_at ON TABLE saml_service_provider TYPE datetime;
DEFINE FIELD IF NOT EXISTS updated_at ON TABLE saml_service_provider TYPE datetime;
DEFINE INDEX IF NOT EXISTS idx_saml_sp_tenant_entity ON TABLE saml_service_provider
    COLUMNS tenant_id, entity_id UNIQUE;
DEFINE TABLE IF NOT EXISTS saml_idp_credential SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS tenant_id ON TABLE saml_idp_credential TYPE string;
DEFINE FIELD IF NOT EXISTS issuer_ca_id ON TABLE saml_idp_credential TYPE string;
DEFINE FIELD IF NOT EXISTS certificate_pem ON TABLE saml_idp_credential TYPE string;
DEFINE FIELD IF NOT EXISTS serial ON TABLE saml_idp_credential TYPE string;
DEFINE FIELD IF NOT EXISTS fingerprint ON TABLE saml_idp_credential TYPE string;
DEFINE FIELD IF NOT EXISTS not_before ON TABLE saml_idp_credential TYPE datetime;
DEFINE FIELD IF NOT EXISTS not_after ON TABLE saml_idp_credential TYPE datetime;
DEFINE FIELD IF NOT EXISTS status ON TABLE saml_idp_credential TYPE string
    ASSERT $value IN ['active', 'next', 'retired'];
DEFINE FIELD IF NOT EXISTS key_custody ON TABLE saml_idp_credential TYPE string
    ASSERT string::len($value) > 0;
DEFINE FIELD IF NOT EXISTS key_locator ON TABLE saml_idp_credential TYPE option<string>;
DEFINE FIELD IF NOT EXISTS encrypted_private_key ON TABLE saml_idp_credential
    TYPE option<bytes>;
DEFINE FIELD IF NOT EXISTS slot ON TABLE saml_idp_credential TYPE string
    VALUE IF $this.status IN ['active', 'next'] {
        string::concat($this.tenant_id, ':', $this.status)
    } ELSE {
        string::concat($this.tenant_id, ':retired:', meta::id($this.id))
    };
DEFINE FIELD IF NOT EXISTS created_at ON TABLE saml_idp_credential TYPE datetime;
DEFINE FIELD IF NOT EXISTS retired_at ON TABLE saml_idp_credential TYPE option<datetime>;
DEFINE FIELD IF NOT EXISTS updated_at ON TABLE saml_idp_credential TYPE datetime;
DEFINE INDEX IF NOT EXISTS idx_saml_idp_credential_slot ON TABLE saml_idp_credential
    COLUMNS slot UNIQUE;
DEFINE INDEX IF NOT EXISTS idx_saml_idp_credential_tenant ON TABLE saml_idp_credential
    COLUMNS tenant_id;
";

// -----------------------------------------------------------------------
// Schema v73 — T23.2.3 / G-2: SAML AuthnRequests held across the login hop
// -----------------------------------------------------------------------
//
// Additive DDL only: one new table, nothing backfilled (no request is pending
// before the SSO endpoint exists).
//
// **`saml_authn_request`** holds what the SAML SSO endpoint's first leg
// decided — the SP, the ACS URL already resolved against its registration,
// `RelayState`, `ForceAuthn` / `IsPassive` and the outbound instant — under the
// SHA-256 of an opaque handle, plus the SHA-256 of the browser-binding cookie.
// No raw handle or binding value is stored. `status` moves `pending` →
// `consumed` exactly once (the X6 two-layer arbiter, with `consumption_id` as
// the read-back nonce), and a consumed row is **kept** until `expires_at`:
//
// **`idx_saml_authn_request_replay` is UNIQUE on `(tenant_id, replay_key)`**,
// where `replay_key` is `{sp_id}:{request_id}` (or `idp:{row id}` for an
// IdP-initiated sign-on), so a replayed `AuthnRequest` is refused by the
// datastore for the row's whole ten-minute life — longer than the window an
// `IssueInstant` is accepted in, which is what bounds a replay from outside.
// `idx_saml_authn_request_handle` is UNIQUE on the handle digest. Rows go with
// their tenant (`SurrealTenantRepository::delete`) and are swept when expired.
const SCHEMA_V73: &str = "\
DEFINE TABLE IF NOT EXISTS saml_authn_request SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS tenant_id ON TABLE saml_authn_request TYPE string;
DEFINE FIELD IF NOT EXISTS sp_id ON TABLE saml_authn_request TYPE string;
DEFINE FIELD IF NOT EXISTS request_id ON TABLE saml_authn_request TYPE option<string>;
DEFINE FIELD IF NOT EXISTS replay_key ON TABLE saml_authn_request TYPE string
    ASSERT string::len($value) > 0;
DEFINE FIELD IF NOT EXISTS acs_url ON TABLE saml_authn_request TYPE string;
DEFINE FIELD IF NOT EXISTS relay_state ON TABLE saml_authn_request TYPE option<string>;
DEFINE FIELD IF NOT EXISTS force_authn ON TABLE saml_authn_request TYPE bool;
DEFINE FIELD IF NOT EXISTS is_passive ON TABLE saml_authn_request TYPE bool;
DEFINE FIELD IF NOT EXISTS handle_hash ON TABLE saml_authn_request TYPE string
    ASSERT string::len($value) = 64;
DEFINE FIELD IF NOT EXISTS binding_hash ON TABLE saml_authn_request TYPE string
    ASSERT string::len($value) = 64;
DEFINE FIELD IF NOT EXISTS status ON TABLE saml_authn_request TYPE string
    ASSERT $value IN ['pending', 'consumed'];
DEFINE FIELD IF NOT EXISTS consumption_id ON TABLE saml_authn_request TYPE option<string>;
DEFINE FIELD IF NOT EXISTS created_at ON TABLE saml_authn_request TYPE datetime;
DEFINE FIELD IF NOT EXISTS expires_at ON TABLE saml_authn_request TYPE datetime;
DEFINE INDEX IF NOT EXISTS idx_saml_authn_request_replay ON TABLE saml_authn_request
    COLUMNS tenant_id, replay_key UNIQUE;
DEFINE INDEX IF NOT EXISTS idx_saml_authn_request_handle ON TABLE saml_authn_request
    COLUMNS handle_hash UNIQUE;
DEFINE INDEX IF NOT EXISTS idx_saml_authn_request_expires ON TABLE saml_authn_request
    COLUMNS expires_at;
";

// -----------------------------------------------------------------------
// Schema v74 — T23.3.4 / G-3 / D-30: directory group mapping
// -----------------------------------------------------------------------
//
// Additive DDL only: two new columns, nothing backfilled.
//
// **`directory_config.group_mappings`** is the tenant's mapping table, a list
// of `{ directory_group_dn, group_id }` objects stored in the one row the
// tenant's directory already has (D-30). It is **optional with an empty
// default**, so a row written before this migration reads as *no mapping* and
// a sign-in then maps nothing: there is no shape of stored data that grants a
// membership by accident. At most 500 rows, a datastore rule restating the one
// `axiam-directory::config::validate` and the repository enforce. That every
// `group_id` is a group **of the same tenant** is not expressible here (it is
// a lookup in another table) and is checked by the repository's write path,
// before the row is touched.
//
// **`member_of.source`** marks who owns a membership edge. `'directory'` is
// written by the directory mapping and by nothing else; **an edge without the
// field reads as manual**, which is the answer for every edge that exists
// today and for every edge `GroupRepository::add_member` writes. The mapping
// removes only edges that say `'directory'`, so a membership an administrator
// made by hand can never be taken away by the directory. The assertion admits
// those two states and no third, so a typo cannot create an owner nobody
// handles.
const SCHEMA_V74: &str = "\
DEFINE FIELD IF NOT EXISTS group_mappings ON TABLE directory_config \
    TYPE option<array<object>> DEFAULT [] \
    ASSERT $value = NONE OR array::len($value) <= 500;
DEFINE FIELD IF NOT EXISTS group_mappings.* ON TABLE directory_config TYPE object;
DEFINE FIELD IF NOT EXISTS group_mappings.*.directory_group_dn ON TABLE directory_config \
    TYPE string ASSERT string::len($value) > 0;
DEFINE FIELD IF NOT EXISTS group_mappings.*.group_id ON TABLE directory_config \
    TYPE string ASSERT string::len($value) > 0;
DEFINE FIELD IF NOT EXISTS source ON TABLE member_of TYPE option<string> \
    ASSERT $value = NONE OR $value = 'directory';
";

// -----------------------------------------------------------------------
// Schema v75 — T23.3.5 / G-3 / D-31: the directory sync job's state
// -----------------------------------------------------------------------
//
// One new table, `directory_sync_state`, one row per tenant. Purely additive:
// nothing existing is touched and nothing is backfilled — a tenant with no row
// has simply never been synced, which the job reads as "run a full
// reconciliation first".
//
// **One row per tenant is the key's doing.** The repository writes the row
// under `type::record('directory_sync_state', <tenant id>)`, and the UNIQUE
// index on `tenant_id` restates it for anything that writes another way.
//
// The row holds what the next run needs and nothing that names a person: the
// `watermark` the incremental run resumes from (a generalized-time value or a
// decimal USN — an opaque string to the datastore), the `server_identity` the
// watermark belongs to (AD's `dsServiceName`; USNs are per domain controller,
// so a watermark is meaningless against another one), whether the next run
// must be a full one, when the last attempt and the last complete full run
// were, how the last attempt ended, and the bounded list of accounts already
// reported as `Inactive` while the directory shows them present and enabled
// (so the audit log says it once, not nightly). `last_result` is asserted
// against the four spellings `DirectorySyncResult::as_str` writes; the list is
// capped at 5 000, the same constant the repository trims to.
//
// The row is removed with its tenant, in the same transaction as the tenant
// (`SurrealTenantRepository::delete`).
const SCHEMA_V75: &str = "\
DEFINE TABLE IF NOT EXISTS directory_sync_state SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS tenant_id ON TABLE directory_sync_state TYPE string;
DEFINE FIELD IF NOT EXISTS watermark ON TABLE directory_sync_state TYPE option<string>;
DEFINE FIELD IF NOT EXISTS server_identity ON TABLE directory_sync_state TYPE option<string>;
DEFINE FIELD IF NOT EXISTS full_required ON TABLE directory_sync_state TYPE bool;
DEFINE FIELD IF NOT EXISTS last_attempt_at ON TABLE directory_sync_state TYPE option<datetime>;
DEFINE FIELD IF NOT EXISTS last_full_run_at ON TABLE directory_sync_state TYPE option<datetime>;
DEFINE FIELD IF NOT EXISTS last_result ON TABLE directory_sync_state TYPE option<string>
    ASSERT $value = NONE OR $value IN ['ok', 'partial', 'failed', 'safety_valve'];
DEFINE FIELD IF NOT EXISTS reported_user_ids ON TABLE directory_sync_state TYPE array<string>
    ASSERT array::len($value) <= 5000;
DEFINE FIELD IF NOT EXISTS reported_user_ids.* ON TABLE directory_sync_state TYPE string;
DEFINE FIELD IF NOT EXISTS updated_at ON TABLE directory_sync_state TYPE datetime;
DEFINE INDEX IF NOT EXISTS idx_directory_sync_state_tenant ON TABLE directory_sync_state \
    COLUMNS tenant_id UNIQUE;
";

// -----------------------------------------------------------------------
// Schema v76 — T23.2.4 / G-2 / D-37, D-39: SAML single logout
// -----------------------------------------------------------------------
//
// Additive DDL only: two new tables, nothing backfilled (no assertion was
// issued with a per-SP index before this migration, and no logout chain
// existed).
//
// **`saml_sp_session`** is the participant record (D-37): one row per (tenant,
// AXIAM session, service provider), written by the SSO endpoint's second leg
// before the assertion is signed. It holds the `NameID` and the `SessionIndex`
// the SP was given, so a logout can be mapped back (a pairwise `NameID` is an
// HMAC and cannot be reversed). `idx_saml_sp_session_participant` is UNIQUE on
// `(tenant_id, session_id, sp_id)` — a second sign-on to one SP in one session
// reuses the row — and `idx_saml_sp_session_index` is UNIQUE on
// `(tenant_id, sp_id, session_index)` — the key SLO resolves a request by, which
// no two rows of one SP can share. The index is 32 CSPRNG bytes, base64url
// without padding, written by the application; the datastore only refuses an
// empty one. `ended_at` is set when a logout revokes the session, so the
// sweeper leaves the row alone for one run lifetime while the chain still needs
// it. The row's `expires_at` is the session's, so it never outlives it.
//
// **`saml_logout_run`** is the replay guard of a `LogoutRequest` and the state of
// the front-channel chain (D-38, D-39). `idx_saml_logout_run_replay` is UNIQUE
// on `(tenant_id, replay_key)`, where `replay_key` is `{sp_id}:{request id}` (or
// `idp:{row id}` for an IdP-initiated run), so a replayed request is refused by
// the datastore for the row's whole ten-minute life — longer than the window an
// `IssueInstant` is accepted in. `current_request_hash` is the SHA-256 of the
// one outbound request `ID` the browser carries: **never the raw `ID`** (T-383).
// `queue` and `session_ids` hold record ids, never a `NameID`; `queue` is
// capped at 32, the same bound the application enforces.
const SCHEMA_V76: &str = "\
DEFINE TABLE IF NOT EXISTS saml_sp_session SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS tenant_id ON TABLE saml_sp_session TYPE string;
DEFINE FIELD IF NOT EXISTS session_id ON TABLE saml_sp_session TYPE string;
DEFINE FIELD IF NOT EXISTS user_id ON TABLE saml_sp_session TYPE string;
DEFINE FIELD IF NOT EXISTS sp_id ON TABLE saml_sp_session TYPE string;
DEFINE FIELD IF NOT EXISTS sp_entity_id ON TABLE saml_sp_session TYPE string;
DEFINE FIELD IF NOT EXISTS name_id ON TABLE saml_sp_session TYPE string
    ASSERT string::len($value) > 0;
DEFINE FIELD IF NOT EXISTS name_id_format ON TABLE saml_sp_session TYPE string
    ASSERT string::len($value) > 0;
DEFINE FIELD IF NOT EXISTS session_index ON TABLE saml_sp_session TYPE string
    ASSERT string::len($value) > 0;
DEFINE FIELD IF NOT EXISTS created_at ON TABLE saml_sp_session TYPE datetime;
DEFINE FIELD IF NOT EXISTS expires_at ON TABLE saml_sp_session TYPE datetime;
DEFINE FIELD IF NOT EXISTS ended_at ON TABLE saml_sp_session TYPE option<datetime>;
DEFINE INDEX IF NOT EXISTS idx_saml_sp_session_participant ON TABLE saml_sp_session
    COLUMNS tenant_id, session_id, sp_id UNIQUE;
DEFINE INDEX IF NOT EXISTS idx_saml_sp_session_index ON TABLE saml_sp_session
    COLUMNS tenant_id, sp_id, session_index UNIQUE;
DEFINE INDEX IF NOT EXISTS idx_saml_sp_session_user ON TABLE saml_sp_session
    COLUMNS tenant_id, user_id;
DEFINE INDEX IF NOT EXISTS idx_saml_sp_session_expires ON TABLE saml_sp_session
    COLUMNS expires_at;
DEFINE TABLE IF NOT EXISTS saml_logout_run SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS tenant_id ON TABLE saml_logout_run TYPE string;
DEFINE FIELD IF NOT EXISTS user_id ON TABLE saml_logout_run TYPE option<string>;
DEFINE FIELD IF NOT EXISTS initiator_sp_id ON TABLE saml_logout_run TYPE option<string>;
DEFINE FIELD IF NOT EXISTS initiator_request_id ON TABLE saml_logout_run TYPE option<string>;
DEFINE FIELD IF NOT EXISTS initiator_relay_state ON TABLE saml_logout_run TYPE option<string>;
DEFINE FIELD IF NOT EXISTS replay_key ON TABLE saml_logout_run TYPE string
    ASSERT string::len($value) > 0;
DEFINE FIELD IF NOT EXISTS queue ON TABLE saml_logout_run TYPE array<string>
    ASSERT array::len($value) <= 32;
DEFINE FIELD IF NOT EXISTS queue.* ON TABLE saml_logout_run TYPE string;
DEFINE FIELD IF NOT EXISTS session_ids ON TABLE saml_logout_run TYPE array<string>
    ASSERT array::len($value) <= 100;
DEFINE FIELD IF NOT EXISTS session_ids.* ON TABLE saml_logout_run TYPE string;
DEFINE FIELD IF NOT EXISTS current_sp_id ON TABLE saml_logout_run TYPE option<string>;
DEFINE FIELD IF NOT EXISTS current_request_hash ON TABLE saml_logout_run TYPE option<string>
    ASSERT $value = NONE OR string::len($value) = 64;
DEFINE FIELD IF NOT EXISTS consumption_id ON TABLE saml_logout_run TYPE option<string>;
DEFINE FIELD IF NOT EXISTS status ON TABLE saml_logout_run TYPE string
    ASSERT $value IN ['active', 'finished'];
DEFINE FIELD IF NOT EXISTS partial ON TABLE saml_logout_run TYPE bool;
DEFINE FIELD IF NOT EXISTS sessions_ended ON TABLE saml_logout_run TYPE int;
DEFINE FIELD IF NOT EXISTS sps_told ON TABLE saml_logout_run TYPE int;
DEFINE FIELD IF NOT EXISTS created_at ON TABLE saml_logout_run TYPE datetime;
DEFINE FIELD IF NOT EXISTS expires_at ON TABLE saml_logout_run TYPE datetime;
DEFINE INDEX IF NOT EXISTS idx_saml_logout_run_replay ON TABLE saml_logout_run
    COLUMNS tenant_id, replay_key UNIQUE;
DEFINE INDEX IF NOT EXISTS idx_saml_logout_run_request ON TABLE saml_logout_run
    COLUMNS tenant_id, current_request_hash;
DEFINE INDEX IF NOT EXISTS idx_saml_logout_run_user ON TABLE saml_logout_run
    COLUMNS tenant_id, user_id;
DEFINE INDEX IF NOT EXISTS idx_saml_logout_run_expires ON TABLE saml_logout_run
    COLUMNS expires_at;
";

// -----------------------------------------------------------------------
// Schema v77 — T23.5.2 / G-5 / D-45 … D-52: the SSF transmitter
// -----------------------------------------------------------------------
//
// Additive DDL only, nothing backfilled: no tenant transmits until an
// organization turns the switch on and an administrator registers a stream.
//
// **`security_settings.oidc_ssf_enabled`** (D-45) is the layered `ssf_enabled`
// switch, with the shape of `oidc_saml_idp_enabled` (v72): `option<bool>
// DEFAULT false`, so a row written before this migration reads as *off*.
//
// **`ssf_stream`** is the registry of SSF streams, one SCHEMAFULL row each,
// tenant-scoped — except for one index: `idx_ssf_stream_audience` is UNIQUE on
// `audience` **alone**, across every tenant (D-47). Without per-tenant issuer
// paths every tenant's SETs carry the deployment's `iss`, so the audience is
// what keeps one tenant's SETs from verifying at another tenant's receiver;
// the datastore, not the application, decides it. The push `Authorization`
// header is AES-256-GCM ciphertext under `pki_encryption_key` (the key webhook
// secrets use) with its nonce in its own column, and no read of the table
// projects either (the repository's `PUBLIC_COLUMNS`). The enumerations are
// asserted against the spellings the model writes; `events_allowed` and
// `events_requested` hold event-type URIs, at most the six AXIAM transmits.
//
// **`ssf_event_buffer`** is the per-stream bounded buffer (D-48): events held
// for a `paused` stream and events waiting to be polled by a `poll` stream,
// unsigned (`pending_json` is an `SsfPendingEvent`; the SET is signed when it
// is read). UNIQUE on `(tenant_id, stream_id, jti)`, so an event is buffered
// once and an acknowledgement names exactly one row; `jti` is 32 lower-case
// hex characters. The bound (1 000 per stream, oldest dropped) and the
// retention (`expires_at`, seven days) are the application's, written by
// T23.5.3. Rows go with their stream and with their tenant.
const SCHEMA_V77: &str = "\
DEFINE FIELD IF NOT EXISTS oidc_ssf_enabled ON TABLE security_settings
    TYPE option<bool> DEFAULT false;
DEFINE TABLE IF NOT EXISTS ssf_stream SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS tenant_id ON TABLE ssf_stream TYPE string;
DEFINE FIELD IF NOT EXISTS receiver_client_id ON TABLE ssf_stream TYPE string
    ASSERT string::len($value) > 0;
DEFINE FIELD IF NOT EXISTS audience ON TABLE ssf_stream TYPE string
    ASSERT string::len($value) > 0 AND string::len($value) <= 512;
DEFINE FIELD IF NOT EXISTS description ON TABLE ssf_stream TYPE option<string>;
DEFINE FIELD IF NOT EXISTS delivery_method ON TABLE ssf_stream TYPE string
    ASSERT $value IN ['push', 'poll'];
DEFINE FIELD IF NOT EXISTS endpoint_url ON TABLE ssf_stream TYPE option<string>;
DEFINE FIELD IF NOT EXISTS auth_header_ciphertext ON TABLE ssf_stream TYPE option<string>;
DEFINE FIELD IF NOT EXISTS auth_header_nonce ON TABLE ssf_stream TYPE option<string>;
DEFINE FIELD IF NOT EXISTS secret_key_version ON TABLE ssf_stream TYPE option<int>;
DEFINE FIELD IF NOT EXISTS events_allowed ON TABLE ssf_stream TYPE array<string>
    ASSERT array::len($value) <= 6;
DEFINE FIELD IF NOT EXISTS events_allowed.* ON TABLE ssf_stream TYPE string;
DEFINE FIELD IF NOT EXISTS events_requested ON TABLE ssf_stream TYPE array<string>
    ASSERT array::len($value) <= 6;
DEFINE FIELD IF NOT EXISTS events_requested.* ON TABLE ssf_stream TYPE string;
DEFINE FIELD IF NOT EXISTS subject_format ON TABLE ssf_stream TYPE string
    ASSERT $value IN ['iss_sub', 'email'];
DEFINE FIELD IF NOT EXISTS status ON TABLE ssf_stream TYPE string
    ASSERT $value IN ['enabled', 'paused', 'disabled'];
DEFINE FIELD IF NOT EXISTS status_reason ON TABLE ssf_stream TYPE option<string>;
DEFINE FIELD IF NOT EXISTS status_actor ON TABLE ssf_stream TYPE string
    ASSERT $value IN ['admin', 'receiver'];
DEFINE FIELD IF NOT EXISTS last_verification_at ON TABLE ssf_stream TYPE option<datetime>;
DEFINE FIELD IF NOT EXISTS created_at ON TABLE ssf_stream TYPE datetime;
DEFINE FIELD IF NOT EXISTS updated_at ON TABLE ssf_stream TYPE datetime;
DEFINE INDEX IF NOT EXISTS idx_ssf_stream_audience ON TABLE ssf_stream
    COLUMNS audience UNIQUE;
DEFINE INDEX IF NOT EXISTS idx_ssf_stream_tenant ON TABLE ssf_stream
    COLUMNS tenant_id;
DEFINE INDEX IF NOT EXISTS idx_ssf_stream_receiver ON TABLE ssf_stream
    COLUMNS tenant_id, receiver_client_id;
DEFINE TABLE IF NOT EXISTS ssf_event_buffer SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS tenant_id ON TABLE ssf_event_buffer TYPE string;
DEFINE FIELD IF NOT EXISTS stream_id ON TABLE ssf_event_buffer TYPE string;
DEFINE FIELD IF NOT EXISTS jti ON TABLE ssf_event_buffer TYPE string
    ASSERT string::len($value) = 32;
DEFINE FIELD IF NOT EXISTS event_uri ON TABLE ssf_event_buffer TYPE string;
DEFINE FIELD IF NOT EXISTS pending_json ON TABLE ssf_event_buffer TYPE string;
DEFINE FIELD IF NOT EXISTS created_at ON TABLE ssf_event_buffer TYPE datetime;
DEFINE FIELD IF NOT EXISTS expires_at ON TABLE ssf_event_buffer TYPE datetime;
DEFINE INDEX IF NOT EXISTS idx_ssf_event_buffer_jti ON TABLE ssf_event_buffer
    COLUMNS tenant_id, stream_id, jti UNIQUE;
DEFINE INDEX IF NOT EXISTS idx_ssf_event_buffer_stream ON TABLE ssf_event_buffer
    COLUMNS tenant_id, stream_id, created_at;
DEFINE INDEX IF NOT EXISTS idx_ssf_event_buffer_expires ON TABLE ssf_event_buffer
    COLUMNS expires_at;
";

// -----------------------------------------------------------------------
// Schema v78 — T23.5.3 / G-5 / D-53 (1): the step-up record
// -----------------------------------------------------------------------
//
// Additive DDL only. **`ssf_step_up`** is what the honour lane remembers about
// a step-up it sent a user to perform: the OP session the user held and the
// `acr` that session achieved, so the return leg that arrives with a new
// session of the same user can emit CAEP `assurance-level-change` with a true
// `previous_level` and consume the row (single use). UNIQUE on
// `(tenant_id, user_id)`: one row per user, the latest step-up replacing the
// earlier. Ten-minute `expires_at`, swept by the cleanup scheduler (job
// `ssf_step_up`, registered in `/health/jobs`); the row goes with its tenant
// (the tenant-delete transaction) and with its user (both erasure paths, by
// `user_id`). It holds no credential and no address.
const SCHEMA_V78: &str = "\
DEFINE TABLE IF NOT EXISTS ssf_step_up SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS tenant_id ON TABLE ssf_step_up TYPE string;
DEFINE FIELD IF NOT EXISTS user_id ON TABLE ssf_step_up TYPE string;
DEFINE FIELD IF NOT EXISTS previous_session_id ON TABLE ssf_step_up TYPE string;
DEFINE FIELD IF NOT EXISTS previous_acr ON TABLE ssf_step_up TYPE string
    ASSERT $value IN ['urn:axiam:acr:1fa', 'urn:axiam:acr:mfa'];
DEFINE FIELD IF NOT EXISTS created_at ON TABLE ssf_step_up TYPE datetime;
DEFINE FIELD IF NOT EXISTS expires_at ON TABLE ssf_step_up TYPE datetime;
DEFINE INDEX IF NOT EXISTS idx_ssf_step_up_user ON TABLE ssf_step_up
    COLUMNS tenant_id, user_id UNIQUE;
DEFINE INDEX IF NOT EXISTS idx_ssf_step_up_expires ON TABLE ssf_step_up
    COLUMNS expires_at;
";

// -----------------------------------------------------------------------
// Schema v79 — T23.6.1 / G-6 / D-57, D-58: outbound SCIM targets
// -----------------------------------------------------------------------
//
// Additive DDL only, nothing backfilled: no tenant pushes until an
// administrator registers a target.
//
// **`scim_target`** is the registry of downstream SCIM service providers, one
// SCHEMAFULL row each, tenant-scoped, written by administrators only (its
// update is conditional on `updated_at`). The bearer token or OAuth2 client
// secret is AES-256-GCM ciphertext under `pki_encryption_key` (the key webhook
// secrets and SSF push headers use) with its nonce in its own column and a key
// version; no read of the table projects either (the repository's
// `PUBLIC_COLUMNS`). `auth_kind` selects the credential's use: `bearer` (the
// credential goes to `base_url`) or `oauth2_client_credentials` (the client
// secret goes to `token_url`, with `client_id` and an optional scope).
// `scope_kind` is `all_users` or `groups`, the latter with `scope_group_ids`.
//
// **`scim_target_link`** maps an AXIAM user or group to the downstream
// resource, one row each: ids, the SHA-256 digest of the last representation
// sent and a state, never an attribute of a person. UNIQUE on
// `(target_id, resource_type, axiam_id)` and on
// `(target_id, resource_type, downstream_id)`, so a resource is linked once per
// target and a downstream id belongs to one resource. `erase_pending` marks an
// erasure `DELETE` reconciliation must retry.
//
// **`scim_target_state`** is the delivery state, one row per target, its record
// id the target id. It is written only with atomic increments and plain sets
// (D-57), by the deliverer and the reconciliation claim (D-58), never through
// the target row. The failure reason is a fixed-vocabulary string, at most 256
// characters.
//
// Rows go with their target (the repository's delete transaction) and with
// their tenant (the tenant-delete transaction).
const SCHEMA_V79: &str = "\
DEFINE TABLE IF NOT EXISTS scim_target SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS tenant_id ON TABLE scim_target TYPE string;
DEFINE FIELD IF NOT EXISTS name ON TABLE scim_target TYPE string
    ASSERT string::len($value) > 0 AND string::len($value) <= 256;
DEFINE FIELD IF NOT EXISTS base_url ON TABLE scim_target TYPE string
    ASSERT string::len($value) > 0 AND string::len($value) <= 2048;
DEFINE FIELD IF NOT EXISTS enabled ON TABLE scim_target TYPE bool DEFAULT true;
DEFINE FIELD IF NOT EXISTS auth_kind ON TABLE scim_target TYPE string
    ASSERT $value IN ['bearer', 'oauth2_client_credentials'];
DEFINE FIELD IF NOT EXISTS token_url ON TABLE scim_target TYPE option<string>
    ASSERT $value = NONE OR string::len($value) <= 2048;
DEFINE FIELD IF NOT EXISTS client_id ON TABLE scim_target TYPE option<string>;
DEFINE FIELD IF NOT EXISTS oauth_scope ON TABLE scim_target TYPE option<string>;
DEFINE FIELD IF NOT EXISTS cred_ciphertext ON TABLE scim_target TYPE option<string>;
DEFINE FIELD IF NOT EXISTS cred_nonce ON TABLE scim_target TYPE option<string>;
DEFINE FIELD IF NOT EXISTS secret_key_version ON TABLE scim_target TYPE option<int>;
DEFINE FIELD IF NOT EXISTS scope_kind ON TABLE scim_target TYPE string
    ASSERT $value IN ['all_users', 'groups'];
DEFINE FIELD IF NOT EXISTS scope_group_ids ON TABLE scim_target TYPE array<string>
    DEFAULT [];
DEFINE FIELD IF NOT EXISTS scope_group_ids.* ON TABLE scim_target TYPE string;
DEFINE FIELD IF NOT EXISTS push_groups ON TABLE scim_target TYPE bool DEFAULT false;
DEFINE FIELD IF NOT EXISTS user_name_from ON TABLE scim_target TYPE string
    ASSERT $value IN ['username', 'email'];
DEFINE FIELD IF NOT EXISTS deprovision ON TABLE scim_target TYPE string
    ASSERT $value IN ['deactivate', 'delete'];
DEFINE FIELD IF NOT EXISTS created_at ON TABLE scim_target TYPE datetime;
DEFINE FIELD IF NOT EXISTS updated_at ON TABLE scim_target TYPE datetime;
DEFINE INDEX IF NOT EXISTS idx_scim_target_tenant ON TABLE scim_target
    COLUMNS tenant_id;
DEFINE TABLE IF NOT EXISTS scim_target_link SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS tenant_id ON TABLE scim_target_link TYPE string;
DEFINE FIELD IF NOT EXISTS target_id ON TABLE scim_target_link TYPE string;
DEFINE FIELD IF NOT EXISTS resource_type ON TABLE scim_target_link TYPE string
    ASSERT $value IN ['user', 'group'];
DEFINE FIELD IF NOT EXISTS axiam_id ON TABLE scim_target_link TYPE string;
DEFINE FIELD IF NOT EXISTS downstream_id ON TABLE scim_target_link TYPE string
    ASSERT string::len($value) > 0 AND string::len($value) <= 512;
DEFINE FIELD IF NOT EXISTS synced_digest ON TABLE scim_target_link TYPE option<string>;
DEFINE FIELD IF NOT EXISTS state ON TABLE scim_target_link TYPE string
    ASSERT $value IN ['active', 'deprovisioned'];
DEFINE FIELD IF NOT EXISTS erase_pending ON TABLE scim_target_link TYPE bool DEFAULT false;
DEFINE FIELD IF NOT EXISTS created_at ON TABLE scim_target_link TYPE datetime;
DEFINE FIELD IF NOT EXISTS updated_at ON TABLE scim_target_link TYPE datetime;
DEFINE INDEX IF NOT EXISTS idx_scim_target_link_resource ON TABLE scim_target_link
    COLUMNS target_id, resource_type, axiam_id UNIQUE;
DEFINE INDEX IF NOT EXISTS idx_scim_target_link_downstream ON TABLE scim_target_link
    COLUMNS target_id, resource_type, downstream_id UNIQUE;
DEFINE INDEX IF NOT EXISTS idx_scim_target_link_tenant ON TABLE scim_target_link
    COLUMNS tenant_id, target_id;
DEFINE INDEX IF NOT EXISTS idx_scim_target_link_axiam ON TABLE scim_target_link
    COLUMNS tenant_id, resource_type, axiam_id;
DEFINE TABLE IF NOT EXISTS scim_target_state SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS tenant_id ON TABLE scim_target_state TYPE string;
DEFINE FIELD IF NOT EXISTS target_id ON TABLE scim_target_state TYPE string;
DEFINE FIELD IF NOT EXISTS last_success_at ON TABLE scim_target_state TYPE option<datetime>;
DEFINE FIELD IF NOT EXISTS last_failure_at ON TABLE scim_target_state TYPE option<datetime>;
DEFINE FIELD IF NOT EXISTS last_failure_reason ON TABLE scim_target_state TYPE option<string>
    ASSERT $value = NONE OR string::len($value) <= 256;
DEFINE FIELD IF NOT EXISTS consecutive_failures ON TABLE scim_target_state TYPE int DEFAULT 0;
DEFINE FIELD IF NOT EXISTS dead_lettered_total ON TABLE scim_target_state TYPE int DEFAULT 0;
DEFINE FIELD IF NOT EXISTS last_reconciled_at ON TABLE scim_target_state
    TYPE option<datetime>;
DEFINE FIELD IF NOT EXISTS reconcile_claimed_at ON TABLE scim_target_state
    TYPE option<datetime>;
DEFINE INDEX IF NOT EXISTS idx_scim_target_state_tenant ON TABLE scim_target_state
    COLUMNS tenant_id;
";

// -----------------------------------------------------------------------
// Schema v80 — T23.7.1 / G-7: CIBA backchannel authentication
// -----------------------------------------------------------------------
//
// Additive DDL only, nothing backfilled: no client holds the CIBA grant until
// an administrator (or an initial-access-token registration) gives it one.
//
// **`oauth2_client`** gains the two CIBA Core §4 members AXIAM stores:
// `backchannel_token_delivery_mode` (`poll` or `ping`; absent for a client
// without the grant) and `backchannel_client_notification_endpoint` (ping
// only). Both read back as absent on every older row, which is exactly what
// such a client registered.
//
// **`ciba_request`** is the pending-request store, one SCHEMAFULL row per
// `bc-authorize`. The `auth_req_id` is never stored, only its SHA-256 —
// UNIQUE, so a collision cannot make two requests answer one identifier. A
// ping-mode request also holds `ping_ciphertext`/`ping_nonce`: the
// `auth_req_id` and the client's `client_notification_token`, sealed with
// AES-256-GCM under `pki_encryption_key` (the key webhook secrets, SSF push
// headers and SCIM target credentials use) because the notification needs
// both in clear. `user_id` is absent for a request whose hint named nobody who
// may sign in (it can only expire); present, it is what erasure deletes by.
// `version` is bumped by every status transition and is what approval and
// denial are conditional on; `redemption_id` is the X6 arbiter's per-attempt
// nonce. `status` is one of five values. Rows are marked `expired` and then
// deleted by the cleanup scheduler (job `ciba_request`), and go with their
// tenant and their user.
const SCHEMA_V80: &str = "\
DEFINE FIELD IF NOT EXISTS backchannel_token_delivery_mode ON TABLE oauth2_client
    TYPE option<string> ASSERT $value = NONE OR $value IN ['poll', 'ping'];
DEFINE FIELD IF NOT EXISTS backchannel_client_notification_endpoint ON TABLE oauth2_client
    TYPE option<string> ASSERT $value = NONE OR string::len($value) <= 2048;
DEFINE TABLE IF NOT EXISTS ciba_request SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS tenant_id ON TABLE ciba_request TYPE string;
DEFINE FIELD IF NOT EXISTS client_id ON TABLE ciba_request TYPE string;
DEFINE FIELD IF NOT EXISTS auth_req_id_hash ON TABLE ciba_request TYPE string
    ASSERT string::len($value) = 64;
DEFINE FIELD IF NOT EXISTS user_id ON TABLE ciba_request TYPE option<string>;
DEFINE FIELD IF NOT EXISTS scopes ON TABLE ciba_request TYPE array<string> DEFAULT [];
DEFINE FIELD IF NOT EXISTS scopes.* ON TABLE ciba_request TYPE string;
DEFINE FIELD IF NOT EXISTS binding_message ON TABLE ciba_request TYPE option<string>
    ASSERT $value = NONE OR string::len($value) <= 256;
DEFINE FIELD IF NOT EXISTS acr_values ON TABLE ciba_request TYPE array<string> DEFAULT [];
DEFINE FIELD IF NOT EXISTS acr_values.* ON TABLE ciba_request TYPE string;
DEFINE FIELD IF NOT EXISTS resource ON TABLE ciba_request TYPE option<string>;
DEFINE FIELD IF NOT EXISTS delivery_mode ON TABLE ciba_request TYPE string
    ASSERT $value IN ['poll', 'ping'];
DEFINE FIELD IF NOT EXISTS ping_ciphertext ON TABLE ciba_request TYPE option<string>;
DEFINE FIELD IF NOT EXISTS ping_nonce ON TABLE ciba_request TYPE option<string>;
DEFINE FIELD IF NOT EXISTS status ON TABLE ciba_request TYPE string
    ASSERT $value IN ['pending', 'approved', 'denied', 'expired', 'redeemed'];
DEFINE FIELD IF NOT EXISTS version ON TABLE ciba_request TYPE int DEFAULT 0;
DEFINE FIELD IF NOT EXISTS interval_secs ON TABLE ciba_request TYPE int DEFAULT 5;
DEFINE FIELD IF NOT EXISTS last_polled_at ON TABLE ciba_request TYPE option<datetime>;
DEFINE FIELD IF NOT EXISTS expires_at ON TABLE ciba_request TYPE datetime;
DEFINE FIELD IF NOT EXISTS approval_session_id ON TABLE ciba_request TYPE option<string>;
DEFINE FIELD IF NOT EXISTS auth_time ON TABLE ciba_request TYPE option<datetime>;
DEFINE FIELD IF NOT EXISTS acr ON TABLE ciba_request TYPE option<string>;
DEFINE FIELD IF NOT EXISTS amr ON TABLE ciba_request TYPE array<string> DEFAULT [];
DEFINE FIELD IF NOT EXISTS amr.* ON TABLE ciba_request TYPE string;
DEFINE FIELD IF NOT EXISTS decided_at ON TABLE ciba_request TYPE option<datetime>;
DEFINE FIELD IF NOT EXISTS redemption_id ON TABLE ciba_request TYPE option<string>;
DEFINE FIELD IF NOT EXISTS created_at ON TABLE ciba_request TYPE datetime;
DEFINE INDEX IF NOT EXISTS idx_ciba_request_hash ON TABLE ciba_request
    COLUMNS auth_req_id_hash UNIQUE;
DEFINE INDEX IF NOT EXISTS idx_ciba_request_tenant_user ON TABLE ciba_request
    COLUMNS tenant_id, user_id;
DEFINE INDEX IF NOT EXISTS idx_ciba_request_expires ON TABLE ciba_request
    COLUMNS expires_at;
";

// -----------------------------------------------------------------------
// Schema v81 — T23.7.1 (continued) / G-7, D-61: signed CIBA authentication
// requests (CIBA Core §7.1.1, FAPI-CIBA)
// -----------------------------------------------------------------------
//
// **`oauth2_client`** gains the third CIBA Core §4 member AXIAM stores,
// `backchannel_authentication_request_signing_alg`: one of the three JWS
// algorithms AXIAM verifies on any client-signed JWT. Absent on every older
// row, which is what such a client registered — it sends plain requests.
//
// **`oauth2_proof_replay.kind`** is re-defined to admit
// `ciba_request_object`: a signed authentication request's `jti` is recorded
// in the same table, under the same UNIQUE `(tenant_id, kind, scope, jti)`
// index, as a client assertion's — first sighting by `CREATE`, replay by index
// violation, no read in the path. The re-definition only widens the ASSERT;
// every stored row satisfies the new one.
const SCHEMA_V81: &str = "\
DEFINE FIELD IF NOT EXISTS backchannel_authentication_request_signing_alg ON TABLE oauth2_client
    TYPE option<string> ASSERT $value = NONE OR $value IN ['PS256', 'ES256', 'EdDSA'];
DEFINE FIELD OVERWRITE kind ON TABLE oauth2_proof_replay TYPE string
    ASSERT $value IN ['client_assertion', 'dpop_proof', 'ciba_request_object'];
";

// -----------------------------------------------------------------------
// Schema v82 — T23.7.2 / G-7: the CIBA approval e-mail's template kind
// -----------------------------------------------------------------------
//
// `email_template.kind` is re-defined to admit `ciba_approval`, the built-in
// template of the mail that tells a user a CIBA request is waiting. The
// re-definition only widens the ASSERT (the v14 list plus one value): every
// stored row satisfies the new one, and a tenant or organization that stores a
// customised version of the mail can now do so.
const SCHEMA_V82: &str = "\
DEFINE FIELD OVERWRITE kind ON TABLE email_template TYPE string
    ASSERT $value IN ['activation', 'password_reset', 'mfa_setup_reminder',
                      'admin_notification', 'deletion_scheduled', 'export_ready',
                      'ciba_approval'];
";

// -----------------------------------------------------------------------
// Schema v83 — T23.8.1 / G-8, D-59: the minimal profile's singleton lease
// -----------------------------------------------------------------------
//
// With `AXIAM__AMQP__ENABLED=false` there is no broker to carry a cache
// invalidation to another replica, so the profile is single-instance by
// definition — and no configuration can *prove* it is (a replica count is the
// orchestrator's, not the process's). A lease can: one row, record id
// `minimal_profile_lease:instance`, claimed with a conditional write, renewed
// by its holder and taken over by a successor once it has expired.
//
// Deployment-wide, not tenant-scoped, like `rate_limit_bucket`: it names a
// running process, not data. `holder` is the per-process instance id. No
// authoritative data is kept here and none is read by any request.
const SCHEMA_V83: &str = "\
DEFINE TABLE IF NOT EXISTS minimal_profile_lease SCHEMAFULL TYPE NORMAL;
DEFINE FIELD IF NOT EXISTS holder ON TABLE minimal_profile_lease TYPE string;
DEFINE FIELD IF NOT EXISTS acquired_at ON TABLE minimal_profile_lease TYPE datetime;
DEFINE FIELD IF NOT EXISTS renewed_at ON TABLE minimal_profile_lease TYPE datetime;
DEFINE FIELD IF NOT EXISTS expires_at ON TABLE minimal_profile_lease TYPE datetime;
";

// -----------------------------------------------------------------------
// Schema v84 — W5 F4 review, T-418 (D-73): one SCIM failure mail per target
// per hour
// -----------------------------------------------------------------------
//
// Every dead-lettered outbound SCIM delivery writes its audit row, and a
// tenant's `scim_delivery_failed` rule mailed each recipient once per row — a
// downstream that is down, or that refuses AXIAM's credential, dead-letters
// every reference, so a whole tenant's worth of mail at the next
// reconciliation. The notification is now claimed per target with a
// conditional write on this column (`claim_failure_notification`, the
// `claim_reconciliation` pattern), so of one target's dead letters one per
// hour reaches the rules, on any replica. The audit row per dead letter and
// `dead_lettered_total` are unchanged. Additive: one optional column.
const SCHEMA_V84: &str = "\
DEFINE FIELD IF NOT EXISTS failure_notified_at ON TABLE scim_target_state
    TYPE option<datetime>;
";

// -----------------------------------------------------------------------
// Schema v85 — #551, T-117: one notification mail per rule, event and window
// -----------------------------------------------------------------------
//
// A rule mailed each recipient once per matching audit row, so an event an
// attacker can raise in volume (a failed sign-in, spread over addresses and
// accounts) mailed them once per attempt. Each rule now has a window
// (`notification_rule.window_minutes`, 1 … 1440, NONE read as 15), and
// `notification_window` holds one row per (tenant, rule, event): when the
// window opened, the claimant that opened it, the events counted since, and
// the count of the window before it, which the next mail reports. A window is
// opened with a conditional write on `opened_at` (the D-73 pattern), so
// replicas agree. Additive: one optional column and one table.
const SCHEMA_V85: &str = "\
DEFINE FIELD IF NOT EXISTS window_minutes ON TABLE notification_rule
    TYPE option<int>;
DEFINE TABLE IF NOT EXISTS notification_window SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS tenant_id ON TABLE notification_window TYPE string;
DEFINE FIELD IF NOT EXISTS rule_id ON TABLE notification_window TYPE string;
DEFINE FIELD IF NOT EXISTS event ON TABLE notification_window TYPE string;
DEFINE FIELD IF NOT EXISTS opened_at ON TABLE notification_window TYPE datetime;
DEFINE FIELD IF NOT EXISTS opened_by ON TABLE notification_window TYPE string;
DEFINE FIELD IF NOT EXISTS suppressed ON TABLE notification_window TYPE int;
DEFINE FIELD IF NOT EXISTS carried ON TABLE notification_window TYPE int;
DEFINE INDEX IF NOT EXISTS idx_notification_window_rule ON TABLE notification_window
    COLUMNS tenant_id, rule_id;
";

// -----------------------------------------------------------------------
// Schema v90 — #565 (T-102): a certificate revocation list per issuing CA
// -----------------------------------------------------------------------
//
// A CRL entry carries the date the CA processed the revocation (RFC 5280
// §5.1.2.6), and until this version a revocation recorded only the status. The
// date is set by the first revocation and kept by every later one. A row
// revoked before this version has none, and its list entry states the
// certificate's own `not_before` instead (`RevokedCertificate::revoked_at`).
// v90 rather than the next free number: the 1.0.0 release waves split the
// numbers, W2 taking 85 … 89 and W1 90 onwards, so the branches merge cleanly.
// The two indexes serve the list's two reads — a CA's revoked leaves and its
// revoked subordinate CAs — which the route runs per request. Additive: two
// optional columns and two indexes; no row is rewritten.
const SCHEMA_V90: &str = "\
DEFINE FIELD IF NOT EXISTS revoked_at ON TABLE certificate TYPE option<datetime>;
DEFINE FIELD IF NOT EXISTS revoked_at ON TABLE ca_certificate TYPE option<datetime>;
DEFINE INDEX IF NOT EXISTS idx_cert_issuer_status ON TABLE certificate FIELDS issuer_ca_id, status;
DEFINE INDEX IF NOT EXISTS idx_ca_cert_parent_status ON TABLE ca_certificate FIELDS parent_ca_id, status;
";

// -----------------------------------------------------------------------
// Schema v91 — tenant tombstone (#523, P23W2-04, D-4)
// -----------------------------------------------------------------------
//
// Deleting a tenant now stamps `deleted_at` instead of removing the row: the
// tenant leaves every read path at once (each `SurrealTenantRepository` read
// and the settings repository's tenant lookup filter on `deleted_at = NONE`),
// its sessions and refresh tokens are revoked in the same request, and the
// cleanup job's `tenant_purge` sweep then removes every tenant-scoped row in
// the order user erasure uses (`repository::tenant_purge`) and the tenant row
// last. The index serves that sweep's read of the tombstoned tenants. Additive:
// one optional column and one index; no row is rewritten, so every tenant that
// exists keeps `deleted_at = NONE` and stays live.
const SCHEMA_V91: &str = "\
DEFINE FIELD IF NOT EXISTS deleted_at ON TABLE tenant TYPE option<datetime>;
DEFINE INDEX IF NOT EXISTS idx_tenant_deleted_at ON TABLE tenant FIELDS deleted_at;
";

// -----------------------------------------------------------------------
// Schema v92 — SAML SHA-1 escape hatch (#531, P23W3-08, D-3)
// -----------------------------------------------------------------------
//
// Since 1.0.0 the SAML SP verifier accepts only SHA-2 signatures. A federation
// config whose IdP still signs with SHA-1 sets `allow_sha1_signatures` to keep
// signing in. Additive: one column, `false` by default, so every existing
// config takes the new rule; no row is rewritten.
const SCHEMA_V92: &str = "\
DEFINE FIELD IF NOT EXISTS allow_sha1_signatures ON TABLE federation_config TYPE bool DEFAULT false;
";

// -----------------------------------------------------------------------
// Schema v93 — SAML IdP metadata signing certificate (#530, P23W3-07)
// -----------------------------------------------------------------------
//
// The certificate a SAML federation's IdP metadata document must be signed
// with. Additive: one optional column, absent on every existing config, which
// keeps fetching its metadata unchecked as before; no row is rewritten.
const SCHEMA_V93: &str = "\
DEFINE FIELD IF NOT EXISTS idp_metadata_signing_cert_pem ON TABLE federation_config \
    TYPE option<string>;
";

// -----------------------------------------------------------------------
// Schema v94 — a `vault_pki` leaf's revocation forwarded to Vault (T-470)
// -----------------------------------------------------------------------
//
// A leaf of a CA whose key Vault's PKI engine holds is revoked in Vault as well
// as in AXIAM, because Vault — not AXIAM — signs that CA's revocation list.
// `vault_revoked_at` is set once Vault has accepted the revocation; a revoked
// row of such a CA without it is one the cleanup job's `vault_revocation` sweep
// still has to forward. Additive: one optional column, absent on every
// existing row — so a leaf revoked before this version is forwarded by the
// first sweep — and no row is rewritten.
const SCHEMA_V94: &str = "\
DEFINE FIELD IF NOT EXISTS vault_revoked_at ON TABLE certificate TYPE option<datetime>;
";

// -----------------------------------------------------------------------
// Schema v95 — the Vault revocation sweep's backoff (#603)
// -----------------------------------------------------------------------
//
// A revocation Vault refuses for good used to be retried at every tick, and a
// hundred of them kept every later one off Vault's list. The sweep now keeps,
// per pending row, how many times Vault refused it (`vault_forward_attempts`),
// the sanitised reason (`vault_forward_last_error`, never a token or a response
// body) and when it is next due (`vault_next_attempt_at`) — the date a replica
// claims a row by writing before it attempts it, so two replicas never attempt
// one row. The index serves the sweep's read: unforwarded rows by due date.
// Additive: three optional columns and an index, absent on every existing row,
// which therefore reads as "none attempted, due now"; no row is rewritten (D-6).
const SCHEMA_V95: &str = "\
DEFINE FIELD IF NOT EXISTS vault_forward_attempts ON TABLE certificate TYPE option<int>;
DEFINE FIELD IF NOT EXISTS vault_forward_last_error ON TABLE certificate TYPE option<string>;
DEFINE FIELD IF NOT EXISTS vault_next_attempt_at ON TABLE certificate TYPE option<datetime>;
DEFINE INDEX IF NOT EXISTS idx_certificate_vault_forward ON TABLE certificate \
    FIELDS vault_revoked_at, vault_next_attempt_at;
";

// -----------------------------------------------------------------------
// Schema v96 — a revoked subordinate CA forwarded to its parent's list in Vault (#612)
// -----------------------------------------------------------------------
//
// Revoking a tenant signing CA whose parent's key Vault's PKI engine holds
// deleted the CA's issuer from Vault but left its certificate off the list
// Vault signs for the parent; only AXIAM's own list (#565) named it. The CA's
// serial is now forwarded to the parent's signing mount, as a leaf's is to its
// issuer's (v94), and the row records when Vault accepted it
// (`vault_revoked_at`). A forward that did not complete is retried by the
// cleanup job's `vault_revocation` sweep with the leaves' backoff (v95): the
// same three columns and the same index, on this table.
// Additive: four optional columns and an index, absent on every existing row,
// which therefore reads as "not forwarded, none attempted, due now" — so a
// subordinate CA revoked before the upgrade is forwarded by the first sweep;
// no row is rewritten (D-6).
const SCHEMA_V96: &str = "\
DEFINE FIELD IF NOT EXISTS vault_revoked_at ON TABLE ca_certificate TYPE option<datetime>;
DEFINE FIELD IF NOT EXISTS vault_forward_attempts ON TABLE ca_certificate TYPE option<int>;
DEFINE FIELD IF NOT EXISTS vault_forward_last_error ON TABLE ca_certificate TYPE option<string>;
DEFINE FIELD IF NOT EXISTS vault_next_attempt_at ON TABLE ca_certificate TYPE option<datetime>;
DEFINE INDEX IF NOT EXISTS idx_ca_certificate_vault_forward ON TABLE ca_certificate \
    FIELDS vault_revoked_at, vault_next_attempt_at;
";

// -----------------------------------------------------------------------
// Schema v97 — one replica purges a tombstoned tenant (#610)
// -----------------------------------------------------------------------
//
// The cleanup job runs on every replica, and so did the `tenant_purge` sweep:
// two replicas purging one tenant wrote two `tenants.purged` records, or the
// second found the tenant row gone and marked the job failed. A replica now
// claims a tombstoned tenant before it purges it, by a conditional write of
// `purge_claimed_at` that matches only while the field is NONE or older than
// the claim's lease (`SurrealTenantRepository::claim_purge`); the other
// replicas skip the tenant. No index: the claim writes one record by id.
// Additive: one optional column, absent on every existing row, which therefore
// reads as "unclaimed" — so a tenant tombstoned before the upgrade is claimed
// and purged by the first sweep; no row is rewritten (D-6).
const SCHEMA_V97: &str = "\
DEFINE FIELD IF NOT EXISTS purge_claimed_at ON TABLE tenant TYPE option<datetime>;
";

// -----------------------------------------------------------------------
// Schema v98 — a `User` certificate names the account it was issued for (#533)
// -----------------------------------------------------------------------
//
// No certificate row recorded which user it belonged to, so directory linking
// (D-28) found a user's `User` certificates by convention — `metadata.user_id`,
// or a subject common name equal to the username or email, ignoring case —
// which can revoke another user's certificate whose CN happens to match.
// Issuance and CSR signing now store the account a `User` certificate is for
// (`user_id`, validated against the tenant's users), and revoking a user's
// certificates — linking, administrator deletion, Art. 17 erasure — matches on
// it; the convention is kept only for rows whose `user_id` is NONE. The index
// serves that revocation's `tenant_id, user_id` lookup.
// Additive: one optional column and an index, absent on every existing row,
// which therefore reads as "issued before the binding" and stays under the
// convention; no row is rewritten — in particular, `metadata.user_id` is not
// copied into the column (D-6).
const SCHEMA_V98: &str = "\
DEFINE FIELD IF NOT EXISTS user_id ON TABLE certificate TYPE option<string>;
DEFINE INDEX IF NOT EXISTS idx_certificate_tenant_user ON TABLE certificate \
    FIELDS tenant_id, user_id;
";

// -----------------------------------------------------------------------
// Schema v99 — a certificate's serial is stored, and unique under its issuer (#653)
// -----------------------------------------------------------------------
//
// No column held a serial: it lived only inside `public_cert_pem`, so nothing
// could refuse two certificates one CA issued under the same serial. Until
// #653 that was easy to cause — rcgen derived the serial from the public key,
// so a CSR signed twice produced two certificates with one serial (RFC 5280
// §4.1.2.2 forbids it, and a CRL entry revokes both). Issuance now draws 20
// CSPRNG octets, and the repositories record the serial of the certificate
// they are given (lower-case hex of its big-endian magnitude, the bytes a CRL
// entry carries) so this index refuses a repeat under one issuer.
//
// Additive: one optional column per table, and a UNIQUE index per table, no row
// rewritten and no backfill. Every row that exists reads `serial = NONE`, and
// SurrealDB does not index a row whose indexed field is NONE as a value that can
// collide, so rows written before the fix — including the pairs that already
// share a serial — cannot make the index fail to build, and the upgrade
// cannot be broken by them (`certificate_repository_test.rs` pins both facts).
// `ca_certificate` is keyed on `parent_ca_id`: a root CA has no parent in
// AXIAM, is self-signed or imported, and an imported root's serial is its
// foreign issuer's choice (many roots are serial 1), so a root's serial is
// left unrecorded and a root can never collide.
const SCHEMA_V99: &str = "\
DEFINE FIELD IF NOT EXISTS serial ON TABLE certificate TYPE option<string>;
DEFINE INDEX IF NOT EXISTS idx_certificate_issuer_serial ON TABLE certificate \
    FIELDS issuer_ca_id, serial UNIQUE;
DEFINE FIELD IF NOT EXISTS serial ON TABLE ca_certificate TYPE option<string>;
DEFINE INDEX IF NOT EXISTS idx_ca_certificate_parent_serial ON TABLE ca_certificate \
    FIELDS parent_ca_id, serial UNIQUE;
";

// -----------------------------------------------------------------------
// Schema v100 — network segments, reply profiles and the session cap (#563, the Live profile)
// -----------------------------------------------------------------------
//
// `claude_dev/radius-reply-profile-design.md` §3.5 and §4. Three new
// tenant-scoped tables and nothing else; no existing table is touched.
//
// **`network_segment`** is the sidecar of a `resource` row in the reserved
// `/network` subtree (§4.1). Its record id is the resource's id, repeated in
// the unique `resource_id`. It holds what the tree cannot: `kind`
// (`access` or `quarantine`), the `vlan_id` (1 to 4094) and the `filter_ids`
// envelope its profile chooses from (§3.2), the placement `rank`, `enabled`,
// the `version` every write is conditional on, and `profile_epoch`, a counter
// the profile writer bumps so that a concurrent segment write conflicts with it
// (the key two transactions must both write for the engine to see a race; its
// value is never read). `name` is the leaf of the path, kept here so the unique
// index can refuse two segments of one name under one branch of a site. Unique
// per `(tenant, site_key)`: the VLAN, and the rank (an access segment's; a
// quarantine segment has none); and per `(tenant, site_key, kind)`: the name.
//
// **`reply_profile`** is at most one per segment (record id = the segment's id,
// repeated in the unique `segment_id`): the typed fields of the
// `axiam-radius-reply/1` dictionary (§3.2), the dictionary version they were
// validated against, and a `version`. The floor of 300 seconds on
// `session_timeout_secs` is the dictionary's (RFC 3580 §3.17); the tenant's cap
// is applied at read.
//
// **`network_policy`** is one row per tenant that has set one: the cap on
// `Session-Timeout` (`network.session_timeout_max_secs`, §3.4, 300 to 86400).
// A tenant without a row has the default of 3600.
//
// Additive: new tables only, nothing backfilled.
const SCHEMA_V100: &str = "\
DEFINE TABLE IF NOT EXISTS network_segment SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS tenant_id ON TABLE network_segment TYPE string;
DEFINE FIELD IF NOT EXISTS resource_id ON TABLE network_segment TYPE string;
DEFINE FIELD IF NOT EXISTS name ON TABLE network_segment TYPE string
    ASSERT string::len($value) > 0 AND string::len($value) <= 63;
DEFINE FIELD IF NOT EXISTS site_key ON TABLE network_segment TYPE string
    ASSERT string::len($value) > 0 AND string::len($value) <= 63;
DEFINE FIELD IF NOT EXISTS kind ON TABLE network_segment TYPE string
    ASSERT $value IN ['access', 'quarantine'];
DEFINE FIELD IF NOT EXISTS vlan_id ON TABLE network_segment TYPE int
    ASSERT $value >= 1 AND $value <= 4094;
DEFINE FIELD IF NOT EXISTS filter_ids ON TABLE network_segment TYPE array<string>
    DEFAULT [] ASSERT array::len($value) <= 32;
DEFINE FIELD IF NOT EXISTS filter_ids.* ON TABLE network_segment TYPE string;
DEFINE FIELD IF NOT EXISTS rank ON TABLE network_segment TYPE option<int>;
DEFINE FIELD IF NOT EXISTS enabled ON TABLE network_segment TYPE bool DEFAULT true;
DEFINE FIELD IF NOT EXISTS version ON TABLE network_segment TYPE int;
DEFINE FIELD IF NOT EXISTS profile_epoch ON TABLE network_segment TYPE option<int>;
DEFINE FIELD IF NOT EXISTS created_by ON TABLE network_segment TYPE string;
DEFINE FIELD IF NOT EXISTS updated_by ON TABLE network_segment TYPE string;
DEFINE FIELD IF NOT EXISTS created_at ON TABLE network_segment TYPE datetime
    DEFAULT time::now();
DEFINE FIELD IF NOT EXISTS updated_at ON TABLE network_segment TYPE datetime
    DEFAULT time::now();
DEFINE INDEX IF NOT EXISTS idx_network_segment_resource ON TABLE network_segment
    COLUMNS resource_id UNIQUE;
DEFINE INDEX IF NOT EXISTS idx_network_segment_site_name ON TABLE network_segment
    COLUMNS tenant_id, site_key, kind, name UNIQUE;
DEFINE INDEX IF NOT EXISTS idx_network_segment_site_vlan ON TABLE network_segment
    COLUMNS tenant_id, site_key, vlan_id UNIQUE;
DEFINE INDEX IF NOT EXISTS idx_network_segment_site_rank ON TABLE network_segment
    COLUMNS tenant_id, site_key, rank UNIQUE;
DEFINE TABLE IF NOT EXISTS reply_profile SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS tenant_id ON TABLE reply_profile TYPE string;
DEFINE FIELD IF NOT EXISTS segment_id ON TABLE reply_profile TYPE string;
DEFINE FIELD IF NOT EXISTS dictionary ON TABLE reply_profile TYPE string
    ASSERT string::len($value) > 0 AND string::len($value) <= 64;
DEFINE FIELD IF NOT EXISTS session_timeout_secs ON TABLE reply_profile TYPE int
    ASSERT $value >= 300 AND $value <= 86400;
DEFINE FIELD IF NOT EXISTS termination_action ON TABLE reply_profile TYPE string
    ASSERT $value IN ['default', 'radius_request'];
DEFINE FIELD IF NOT EXISTS idle_timeout_secs ON TABLE reply_profile TYPE option<int>;
DEFINE FIELD IF NOT EXISTS filter_id ON TABLE reply_profile TYPE option<string>;
DEFINE FIELD IF NOT EXISTS service_type ON TABLE reply_profile TYPE option<string>
    ASSERT $value = NONE OR $value IN ['framed_user', 'administrative_user', 'nas_prompt_user'];
DEFINE FIELD IF NOT EXISTS version ON TABLE reply_profile TYPE int;
DEFINE FIELD IF NOT EXISTS created_by ON TABLE reply_profile TYPE string;
DEFINE FIELD IF NOT EXISTS updated_by ON TABLE reply_profile TYPE string;
DEFINE FIELD IF NOT EXISTS created_at ON TABLE reply_profile TYPE datetime
    DEFAULT time::now();
DEFINE FIELD IF NOT EXISTS updated_at ON TABLE reply_profile TYPE datetime
    DEFAULT time::now();
DEFINE INDEX IF NOT EXISTS idx_reply_profile_segment ON TABLE reply_profile
    COLUMNS segment_id UNIQUE;
DEFINE INDEX IF NOT EXISTS idx_reply_profile_tenant ON TABLE reply_profile
    COLUMNS tenant_id;
DEFINE TABLE IF NOT EXISTS network_policy SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS tenant_id ON TABLE network_policy TYPE string;
DEFINE FIELD IF NOT EXISTS session_timeout_max_secs ON TABLE network_policy TYPE int
    ASSERT $value >= 300 AND $value <= 86400;
DEFINE FIELD IF NOT EXISTS version ON TABLE network_policy TYPE int;
DEFINE FIELD IF NOT EXISTS updated_by ON TABLE network_policy TYPE string;
DEFINE FIELD IF NOT EXISTS updated_at ON TABLE network_policy TYPE datetime
    DEFAULT time::now();
DEFINE INDEX IF NOT EXISTS idx_network_policy_tenant ON TABLE network_policy
    COLUMNS tenant_id UNIQUE;
";

// -----------------------------------------------------------------------
// Schema v101 — the role row's two epochs (#701, R110W6-04)
// -----------------------------------------------------------------------
//
// The network gate decides a role write — a grant or revoke, an assignment or
// unassignment, an `is_global` update, a delete — on reads it makes before the
// write (`radius-reply-profile-design.md` §4.2, §5.3). Two writes to one role
// could each pass it on a state the other was about to change: the engine
// detects only two transactions writing one key, and those writes touched
// disjoint edges. Every such write now moves an epoch on the role row and
// compares, inside its own transaction, the epochs the gate read
// (`repository/role.rs`): `grant_epoch` moves with a `network:` grant or revoke
// and an `is_global` write, `holder_epoch` with every assignment and
// unassignment. Like `network_segment.profile_epoch` (v100) the values mean
// nothing beyond "changed".
//
// Additive: two optional fields, nothing backfilled (a role written before the
// upgrade reads NONE, which every read and move treats as 0).
const SCHEMA_V101: &str = "\
DEFINE FIELD IF NOT EXISTS grant_epoch ON TABLE role TYPE option<int>;
DEFINE FIELD IF NOT EXISTS holder_epoch ON TABLE role TYPE option<int>;
";

// -----------------------------------------------------------------------
// Schema v102 — single-use credentials bound to what they vouch for
// (the 1.1.0 atomicity audit, items A and B)
// -----------------------------------------------------------------------
//
// **`email_verification_token.email`** — the address the token was minted
// for and mailed to. Redeeming a token verifies the account only while the
// account's `email` is still that address and is unverified, in the same
// transaction that consumes the token (`repository/user.rs`,
// `redeem_email_verification`). Without it a token minted for one address
// verified whatever address the account had moved to since. Optional and not
// backfilled: a token minted before the upgrade carries none, and no longer
// verifies anything (the CHANGELOG's upgrade notes say so; tokens live 24 h).
//
// **`oauth2_proof_replay.kind`** is re-defined to admit `webauthn_assertion`:
// a WebAuthn authentication ceremony's state token is spent when an assertion
// against it verifies, by recording its `jti` in the same table and under the
// same UNIQUE `(tenant_id, kind, scope, jti)` index as a DPoP proof's — first
// sighting by `CREATE`, replay by index violation, no read in the path, swept
// by the same job. The re-definition only widens the ASSERT (v81's list plus
// one value); every stored row satisfies it.
//
// **`webauthn_credential.sign_count`** — the authenticator's signature counter
// as of the last accepted assertion (W3C WebAuthn §7.2 step 21). An assertion
// is accepted only if its counter is greater, or both are zero, compared
// inside the write that stores it (`repository/webauthn_credential.rs`,
// `advance_sign_count`). Optional and not backfilled: a credential stored
// before the upgrade reads as 0.
const SCHEMA_V102: &str = "\
DEFINE FIELD IF NOT EXISTS email ON TABLE email_verification_token TYPE option<string>;
DEFINE FIELD OVERWRITE kind ON TABLE oauth2_proof_replay TYPE string
    ASSERT $value IN ['client_assertion', 'dpop_proof', 'ciba_request_object',
                      'webauthn_assertion'];
DEFINE FIELD IF NOT EXISTS sign_count ON TABLE webauthn_credential TYPE option<int>;
";

// -----------------------------------------------------------------------
// Schema v103 — the externally registered client quota is one transaction
// (the 1.1.0 atomicity audit, item 6)
// -----------------------------------------------------------------------
//
// **`tenant.client_quota_epoch`** — moves with every create of a `dcr` or
// `cimd` client row. `dcr_max_clients` was checked by a count before the
// create, in a statement of its own, so N registrations sent together each
// counted `max - 1` and all created. The create now re-counts inside its own
// transaction, refuses at the ceiling, and writes this field on the tenant row
// (`repository/oauth2_client.rs`, `CLIENT_QUOTA_REACHED`): SurrealDB 3.3.4
// detects only write-write conflicts, so it is the shared write, not the
// count, that makes two overlapping creates conflict — the loser is retried on
// a fresh snapshot, where its count sees the winner's row. Like
// `role.grant_epoch` (v101) the value means nothing beyond "changed".
//
// Additive: one optional field, nothing backfilled (a tenant written before
// the upgrade reads NONE, which the move treats as 0).
const SCHEMA_V103: &str = "\
DEFINE FIELD IF NOT EXISTS client_quota_epoch ON TABLE tenant TYPE option<int>;
";

// -----------------------------------------------------------------------
// Schema v104 — a mail token's daily cap is one transaction
// (the 1.1.0 atomicity audit, item 7)
// -----------------------------------------------------------------------
//
// **`user.mail_epoch`** — moves with every capped mail-token mint: a password
// reset link and a resent verification link. The daily cap was a count made
// before the mint, in a statement of its own, so parallel requests each read
// a count under the cap and all minted — the cap was exceeded, and more than
// one reset link was live. The mint now re-counts inside its own transaction,
// refuses at the cap, and writes this field on the user row
// (`repository/mail_cap.rs`): the shared write is what makes two overlapping
// mints conflict, and the loser is retried on a fresh snapshot, where its
// count sees the winner's token. Like `tenant.client_quota_epoch` (v103) the
// value means nothing beyond "changed". Classified in
// `axiam_core::personal_data::USER_COLUMNS`.
//
// Additive: one optional field, nothing backfilled (a user written before the
// upgrade reads NONE, which the move treats as 0).
const SCHEMA_V104: &str = "\
DEFINE FIELD IF NOT EXISTS mail_epoch ON TABLE user TYPE option<int>;
";

// -----------------------------------------------------------------------
// Schema v105 — a re-parent's cycle check is one transaction
// (the 1.1.0 atomicity audit, item 8)
// -----------------------------------------------------------------------
//
// **`tenant.hierarchy_epoch`** — moves with every re-parent of a resource onto
// a new parent. The cycle check walked the new parent's ancestors before the
// write, in statements of its own, and the write claimed only the new parent,
// so two re-parents that each closed half of a loop (X→Y and Z→W, with Z above
// Y and X above W) both committed and made a cycle. The walk now runs inside
// the re-parent's transaction, which writes this field on the tenant row
// (`repository/resource.rs`, `claim_hierarchy`): the shared write is what makes
// two overlapping re-parents in one tenant conflict, and the loser is retried
// on a fresh snapshot, where its walk sees the winner's edge. Like
// `tenant.client_quota_epoch` (v103) the value means nothing beyond "changed".
//
// Additive: one optional field, nothing backfilled (a tenant written before
// the upgrade reads NONE, which the move treats as 0).
const SCHEMA_V105: &str = "\
DEFINE FIELD IF NOT EXISTS hierarchy_epoch ON TABLE tenant TYPE option<int>;
";

// -----------------------------------------------------------------------
// Schema v106 — an enabled directory and `opaque_mode = required` never
// coexist, under concurrency too (the 1.1.0 atomicity audit, item 10)
// -----------------------------------------------------------------------
//
// **`tenant.opaque_directory_epoch`** — compared and moved by a directory
// save whose result is enabled and by a settings write whose result is an
// effective `required` (for an organization baseline, on every tenant of the
// organization). Each side refused the other on a read made before its write,
// and the two writes touch different rows, so an enable and a `required` sent
// together both landed and locked every directory account out. The handler now
// reads this field before the read its rule decides on, and the write's own
// transaction compares and moves it (`repository/opaque_directory.rs`): a
// write whose epoch moved since its read is refused (`409`), and two
// overlapping ones conflict on the tenant row. Like `tenant.hierarchy_epoch`
// (v105) the value means nothing beyond "changed".
//
// Additive: one optional field, nothing backfilled (a tenant written before
// the upgrade reads NONE, which the claim treats as 0).
const SCHEMA_V106: &str = "\
DEFINE FIELD IF NOT EXISTS opaque_directory_epoch ON TABLE tenant TYPE option<int>;
";

// -----------------------------------------------------------------------
// Schema v107 — a deletion cancel and the purge sweep never both win
// (the 1.1.0 atomicity audit, item 11)
// -----------------------------------------------------------------------
//
// **`account_deletion.purge_claimed_at`** — when the purge sweep claimed the
// request, before the first destructive step of the erasure. A cancel and the
// sweep decided on reads made before their writes, and every write was
// unconditional, so a cancel just before the deadline could land after the
// sweep had selected the account: the caller was told "cancelled" while the
// account was erased (or stripped of its credentials, groups, roles and
// certificates). The sweep's claim re-checks that the account is still due and
// writes this field; a cancel is one transaction that refuses a claimed (or
// completed, or cancelled, or expired) request before it clears the account's
// pending flag (`repository/account_deletion.rs`). Both write the request row,
// so the engine serialises them. Operational state about the request, not
// about the person: it holds a time and nothing else.
//
// Additive: one optional field, nothing backfilled (a request written before
// the upgrade reads NONE — unclaimed).
const SCHEMA_V107: &str = "\
DEFINE FIELD IF NOT EXISTS purge_claimed_at ON TABLE account_deletion TYPE option<datetime>;
";

// -----------------------------------------------------------------------
// Schema v108 — a unit cut past its point of no return is recorded by the
// next start (#689, R110W4-03)
// -----------------------------------------------------------------------
//
// An erasure's point of no return is the anonymization, a tenant purge's the
// removal of its tenant row (or of an orphan's claim marker); after either, no
// sweep found the work again, so a unit cut there by the teardown's bound
// never wrote `gdpr.user_pseudonymized` or `tenants.purged`. Each now leaves a
// marker in the same transaction as that write, and the unit clears it with
// its record; the next sweep (any replica's) records what a marker still
// stands for, once.
//
// **`user.erasure_audit_pending`** — set by the anonymization to its own time,
// cleared by the erasure once its record is written (with the deletion
// request's completion, in one transaction). The value is the claim's stamp:
// the unit holds it, a sweep takes a marker over only when the stamp is older
// than the lease or released (the Unix epoch), and every write is conditional
// on the stamp read. A time and nothing else; erased with the row.
//
// **`tenant_purge_pending`**, keyed by the purged tenant's id (the record id,
// no `tenant_id` field) — written by the `DELETE` of the tenant row, in its
// transaction, with what `tenants.purged` says (`orphan`, the export time, the
// audit counts) and `claimed_at`, the unit's claim; deleted by the unit once
// it has recorded the purge. Not tenant-scoped on purpose, and so not in
// `TENANT_PURGE_ORDER`: it is written after its tenant's rows are gone and
// must outlive them until it is recorded, and a `tenant_id` field would make
// the orphan scan take the marker for an orphan of its own and purge it.
//
// Additive: one optional field and its index, one new table; nothing
// backfilled (a row written before the upgrade reads NONE — nothing owed).
const SCHEMA_V108: &str = "\
DEFINE FIELD IF NOT EXISTS erasure_audit_pending ON TABLE user TYPE option<datetime>;
DEFINE INDEX IF NOT EXISTS idx_user_erasure_audit_pending ON TABLE user FIELDS erasure_audit_pending;
DEFINE TABLE IF NOT EXISTS tenant_purge_pending SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS orphan ON TABLE tenant_purge_pending TYPE bool;
DEFINE FIELD IF NOT EXISTS audit_exported_through ON TABLE tenant_purge_pending TYPE option<datetime>;
DEFINE FIELD IF NOT EXISTS audit_rows_deleted ON TABLE tenant_purge_pending TYPE int;
DEFINE FIELD IF NOT EXISTS audit_rows_kept ON TABLE tenant_purge_pending TYPE int;
DEFINE FIELD IF NOT EXISTS purged_at ON TABLE tenant_purge_pending TYPE datetime;
DEFINE FIELD IF NOT EXISTS claimed_at ON TABLE tenant_purge_pending TYPE option<datetime>;
";

// -----------------------------------------------------------------------
// Schema v109 — the rate-limit sweep selects on `updated_at` (#676)
// -----------------------------------------------------------------------
//
// The `rate_limit_bucket` sweep (`axiam-server::cleanup`) selects and deletes
// rows by `updated_at < time::now() - retention`, a pass every tick; without an
// index each pass scanned the whole table, which gains a row per hint, per
// client address and per endpoint. Additive: one index, nothing backfilled
// (the engine builds it from the rows present). Version 108 is the 1.1.1
// W1 branch's pending-record markers (#689).
//
// **`oauth2_refresh_token.dpop_jkt` (#681, RFC 9449 §5).** The thumbprint of
// the DPoP key a public DPoP-bound client's refresh token is bound to; the
// refresh grant requires a proof by that key and copies it to the successor.
// Added to this unreleased migration rather than as a v110 (plan §10: one
// migration per wave). `option<string>`, no index (the row is found by
// `token_hash`), and **no backfill**: nothing recorded which key a pre-v109
// token was used with, and inventing one would bind it to whoever presents it
// next. Such a row reads `NONE`, which a public DPoP-bound client's refresh
// refuses and every other client's ignores.
const SCHEMA_V109: &str = "\
DEFINE INDEX IF NOT EXISTS rate_limit_bucket_updated_at ON TABLE rate_limit_bucket FIELDS updated_at;
DEFINE FIELD IF NOT EXISTS dpop_jkt ON TABLE oauth2_refresh_token TYPE option<string>;
";

// -----------------------------------------------------------------------
// Schema v110 — a refused refresh-token replay revokes its session (G-C, #818)
// -----------------------------------------------------------------------
//
// **`security_settings.oauth2_refresh_reuse_response`** is the layered
// `oauth2.refresh_reuse_response` setting: `revoke_session` (the default,
// D-N2) or `refuse` (the 1.1.x behaviour). `option<string>` with no `DEFAULT`
// and **no backfill**: a row written before this migration reads `NONE`, which
// the repository resolves to the default, so an upgraded deployment takes the
// new behaviour without a write — and an operator who wants the old one sets
// `refuse` explicitly. The `ASSERT` lists the two spellings the model writes.
//
// **`idx_refresh_token_session`** serves `revoke_all_for_session`, the
// statement a refused replay runs. Without it each replay would scan every
// refresh token of every tenant, at a rate chosen by whoever holds a rotated
// token. The engine builds it from the rows present.
const SCHEMA_V110: &str = "\
DEFINE FIELD IF NOT EXISTS oauth2_refresh_reuse_response ON TABLE security_settings
    TYPE option<string> ASSERT $value = NONE OR $value IN ['revoke_session', 'refuse'];
DEFINE INDEX IF NOT EXISTS idx_refresh_token_session ON TABLE oauth2_refresh_token
    COLUMNS tenant_id, session_id;
";

// -----------------------------------------------------------------------
// Schema v111 — native sign-in trust on federation providers (G-A, #816)
// -----------------------------------------------------------------------
//
// The `native_login` block (`NativeLoginTrust`): which app-issued ID tokens of
// an OIDC provider are accepted as a sign-in. Three columns on the existing
// `federation_config` table, every one `option<…>` with **no `DEFAULT` and no
// backfill**: a row written before this migration reads `NONE` in each, which
// the repository resolves to `NativeLoginTrust::default()` — `enabled: false`,
// no client IDs, a 300 s age bound. Turning native sign-in on is therefore an
// explicit act on each provider, never a consequence of upgrading.
//
// No index: the grant resolves its provider by id or slug within the tenant,
// both already indexed, and reads the block from that one row.
const SCHEMA_V111: &str = "\
DEFINE FIELD IF NOT EXISTS native_login_enabled ON TABLE federation_config
    TYPE option<bool>;
DEFINE FIELD IF NOT EXISTS native_login_client_ids ON TABLE federation_config
    TYPE option<array<string>>;
DEFINE FIELD IF NOT EXISTS native_login_max_token_age_secs ON TABLE federation_config
    TYPE option<int>;
";

// -----------------------------------------------------------------------
// Schema v112 — the native sign-in replay store (G-A, #816, D-N10)
// -----------------------------------------------------------------------
//
// `federation_id_token_replay`: every provider-issued ID token a native
// sign-in consumed, by the hex SHA-256 of the token's JWS signing input, the
// bytes before its second `.` (Google's ID tokens carry no `jti`; the
// signature is left out because an ECDSA one has two valid encodings,
// F4-W2-11). First sighting by `CREATE`, replay by violation of
// the UNIQUE `(issuer, token_hash)` index, no read in the path; a row lives
// until the token's `exp` plus twice the 60 s skew allowance and is then
// swept by the cleanup loop.
//
// **Deployment-wide** (D-N19, F4-W2-06): the key names no tenant and no
// provider configuration, so a token is spent once whichever tenant or
// configuration it is presented through. The table therefore has no
// `tenant_id`, is not tenant-scoped and is not in `TENANT_PURGE_ORDER`: a
// purged tenant's rows leave with the expiry sweep, because deleting one early
// could let the same token sign in through another configuration before it
// expires. A row holds the issuer and a hash, nothing about a user.
//
// v112 is unreleased (introduced and changed in the same wave), so its
// definition changed in place from the W2 key `(tenant_id, provider_id,
// token_hash)`; it is still additive.
//
// A table of its own rather than a fifth `oauth2_proof_replay.kind`: widening
// that field's ASSERT takes a `DEFINE FIELD OVERWRITE`, which is not additive
// (#729) — and a third overwrite of one field is the re-narrowing hazard the
// boot-time gap refusal exists for. Every statement here is
// `DEFINE … IF NOT EXISTS`.
const SCHEMA_V112: &str = "\
DEFINE TABLE IF NOT EXISTS federation_id_token_replay SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS issuer ON TABLE federation_id_token_replay TYPE string;
DEFINE FIELD IF NOT EXISTS token_hash ON TABLE federation_id_token_replay TYPE string;
DEFINE FIELD IF NOT EXISTS expires_at ON TABLE federation_id_token_replay TYPE datetime;
DEFINE FIELD IF NOT EXISTS created_at ON TABLE federation_id_token_replay TYPE datetime
    DEFAULT time::now();
DEFINE INDEX IF NOT EXISTS idx_federation_id_token_replay_uniq ON TABLE federation_id_token_replay
    COLUMNS issuer, token_hash UNIQUE;
DEFINE INDEX IF NOT EXISTS idx_federation_id_token_replay_expires_at
    ON TABLE federation_id_token_replay COLUMNS expires_at;
";

// -----------------------------------------------------------------------
// Schema v113 — a client's default sign-in provider (G-B, #817)
// -----------------------------------------------------------------------
//
// `oauth2_client.default_idp`: the federation provider (a `federation_config`
// id, stored as its UUID string like `tenant_id`) the sign-in page starts with
// when an authorization request carries no `axiam_idp_hint`. One optional
// column with **no `DEFAULT` and no backfill**: an older row reads `NONE`, a
// client with no default, which is what it already was. Validated by the
// administrator API when set; ignored at the authorization endpoint when it no
// longer names a provider the tenant offers.
//
// The pushed request's `axiam_idp_hint` needs no statement:
// `pushed_auth_request.params` is `TYPE object FLEXIBLE`.
//
// No index: the column is read from the client row the authorization endpoint
// already loads by `(tenant_id, client_id)`.
const SCHEMA_V113: &str = "\
DEFINE FIELD IF NOT EXISTS default_idp ON TABLE oauth2_client TYPE option<string>;
";

// -----------------------------------------------------------------------
// Schema v114 — federated sign-in bound to the browser that started it (#837),
// and re-authentication forwarded upstream (#838)
// -----------------------------------------------------------------------
//
// - `federation_login_state.browser_binding_hash` and
//   `sso_handoff_code.browser_binding_hash`: the SHA-256 of the
//   `__Host-axiam_fed_bind` cookie the start endpoint set on the browser that
//   began the sign-in, copied onto the handoff row when a cross-site return
//   mints one. The same-origin completions compare the cookie their request
//   carries with it (login CSRF, #837).
// - `federation_login_state.reauthenticate_after`: on a re-authentication hop,
//   the earliest upstream authentication instant the callback accepts (#838).
//
// Three optional columns, **no `DEFAULT` and no backfill**. Both tables hold
// rows for minutes (ten and one), so there is nothing worth migrating: a row
// written by the previous binary reads `NONE`, and the public completions
// refuse a row that names no browser — an in-flight sign-in at the moment of
// the upgrade is retried, which is the whole cost. No index: both columns are
// read from a row already fetched by its unique key.
const SCHEMA_V114: &str = "\
DEFINE FIELD IF NOT EXISTS browser_binding_hash ON TABLE federation_login_state TYPE option<string>;
DEFINE FIELD IF NOT EXISTS reauthenticate_after ON TABLE federation_login_state TYPE option<datetime>;
DEFINE FIELD IF NOT EXISTS browser_binding_hash ON TABLE sso_handoff_code TYPE option<string>;
";

// -----------------------------------------------------------------------
// Schema v115 — the session lineage key (#844, D-N43)
// -----------------------------------------------------------------------
//
// A console refresh replaces the `session` row, so the id an OAuth2 grant or a
// session participant recorded stops naming a live session fifteen minutes
// after the sign-in, and a logout of the current row no longer reached them.
// `lineage_id` is the key that survives the rotation: written on the session
// (and copied by rotation), on each refresh-token row and on each participant.
//
// Additive, and deliberately **no backfill** (the #729 rule: every migration
// since 1.1.0 is `DEFINE … IF NOT EXISTS` only). Absence has one meaning on
// every table and every reader applies it: a row without a lineage belongs to
// the lineage keyed by its own session — the session row's id, or a
// refresh-token / participant row's `session_id`. That is exactly the value a
// backfill would have written, since a new lineage is keyed by the id of the
// session that starts it, and it is also what a row written by an older binary
// during a rolling upgrade needs. The queries that end a lineage therefore
// match `lineage_id = $l` and, for those rows, `session_id = $l`.
//
// What no migration can recover: a session that rotated *before* the upgrade
// has already lost the id its older grants name. Those grants end as they did
// before — by expiry, or by a user-wide revocation.
const SCHEMA_V115: &str = "\
DEFINE FIELD IF NOT EXISTS lineage_id ON TABLE session TYPE option<string>;
DEFINE INDEX IF NOT EXISTS idx_session_lineage ON TABLE session FIELDS tenant_id, lineage_id;
DEFINE FIELD IF NOT EXISTS lineage_id ON TABLE oauth2_refresh_token TYPE option<string>;
DEFINE INDEX IF NOT EXISTS idx_refresh_token_lineage ON TABLE oauth2_refresh_token FIELDS tenant_id, lineage_id;
DEFINE FIELD IF NOT EXISTS lineage_id ON TABLE session_client TYPE option<string>;
DEFINE INDEX IF NOT EXISTS idx_session_client_lineage ON TABLE session_client FIELDS tenant_id, lineage_id;
";

// -----------------------------------------------------------------------
// Schema v116 — the organization of a system audit row (SA-02, N1)
// -----------------------------------------------------------------------
//
// `GET /api/v1/audit-logs/system` returned the whole nil-tenant partition —
// the unattributed request rows and deleted-tenant records of every
// organization — to any organization-level principal. `organization_id` is
// the organization a system row concerns, written on a new row only where the
// server resolved it with certainty; the endpoint returns a row only to that
// organization.
//
// One optional column and its index, **no `DEFAULT` and no backfill**: the
// audit log is append-only, so an existing row is never updated. A row
// written before this version reads `NONE`, which the endpoint returns to
// nobody (said so in `docs/admin/README.md`). The index serves that read:
// tenant (always nil there), organization, newest first.
const SCHEMA_V116: &str = "\
DEFINE FIELD IF NOT EXISTS organization_id ON TABLE audit_log TYPE option<string>;
DEFINE INDEX IF NOT EXISTS idx_audit_tenant_org_time ON TABLE audit_log FIELDS tenant_id, organization_id, timestamp;
";

// -----------------------------------------------------------------------
// Schema v117 — the credential epoch of a user (SA-06, N7; S-1, S-6)
// -----------------------------------------------------------------------
//
// `credential_changed_at` is when a credential that proves who is signing in
// last changed: the Argon2 hash or the OPAQUE record, written or deleted. It is
// written by the same transaction as the credential and is read to refuse the
// short-lived artefacts of the *previous* credential — an MFA challenge token,
// an MFA setup token, an in-flight OPAQUE login — that a reset or change did
// not otherwise reach.
//
// **Clock.** The epoch is stamped with the datastore's clock (`time::now()`
// inside the credential's own statement or transaction; QR17-4), the clock that
// stamps the `created_at` (`DEFAULT time::now()`) of sessions, refresh tokens,
// authorization codes, device grants and CIBA requests it is compared with, so
// those comparisons are independent of any application replica's skew. (An
// earlier revision bound the application replica's `Utc::now()`.) The
// artefacts that an application replica stamps itself — an MFA token's
// `iat`/`iat_ns`, an OPAQUE login's `issued_at`, a WebAuthn state token's
// `iat_ns` — are compared with it as the credential version's fallback only;
// that comparison now spans two clocks, as the version check (which compares
// none) is the primary one.
//
// One optional column, **no `DEFAULT` and no backfill**: a row that has not had
// a credential change since this version reads `NONE`, and a user with no
// epoch is refused nothing, exactly as before.
const SCHEMA_V117: &str = "\
DEFINE FIELD IF NOT EXISTS credential_changed_at ON TABLE user TYPE option<datetime>;
";

// -----------------------------------------------------------------------
// Schema v118 — the credential version of a user (SA-06, N7; review SR3-1)
// -----------------------------------------------------------------------
//
// `credential_version` is a counter bumped, in the same transaction, by every
// write that stamps `credential_changed_at` (v117). It is read in the same row
// as the Argon2 hash and embedded in the artefacts a login issues, which are
// refused when it no longer equals the user's value. The timestamp compares two
// application clocks and leaves a window of one datastore round trip; the
// counter compares no clock at all.
//
// One optional column, **no `DEFAULT` and no backfill**: a user whose
// credential has not changed since this version reads `NONE`, which the
// application treats as version 0.
const SCHEMA_V118: &str = "\
DEFINE FIELD IF NOT EXISTS credential_version ON TABLE user TYPE option<int>;
";

// -----------------------------------------------------------------------
// Schema v119 — the credential version a session was written under (SA-06,
// N7; review SR16-1)
// -----------------------------------------------------------------------
//
// One optional column, **no `DEFAULT` and no backfill**: a session written
// before this version reads `NONE`, and refresh rotation handles that as a
// legacy row (it compares the user's `credential_changed_at` with the row's
// `created_at` instead) so an upgrade logs nobody out.
const SCHEMA_V119: &str = "\
DEFINE FIELD IF NOT EXISTS credential_version ON TABLE session TYPE option<int>;
";

// -----------------------------------------------------------------------
// Schema v120 — the status an account had before an erasure request (SA-09,
// N11)
// -----------------------------------------------------------------------
//
// `account_deletion.prior_status`: the user's status when the request parked it
// as `Inactive`, written in the request's transaction and restored by a
// cancel, so cancelling no longer re-activates a suspended, locked or
// unverified account.
//
// One optional column, **no `DEFAULT` and no backfill**: a request written
// before this version reads `NONE`, and a cancel restores `Active` for it, as
// every cancel did before.
const SCHEMA_V120: &str = "\
DEFINE FIELD IF NOT EXISTS prior_status ON TABLE account_deletion TYPE option<string>;
";

// -----------------------------------------------------------------------
// Schema v121 — the pending TOTP secret of a user (SA-43, h08-authn-recovery)
// -----------------------------------------------------------------------
//
// `mfa_pending_secret` holds the encrypted secret a TOTP enrolment issued and
// the user has not confirmed yet. `confirm_mfa` moves it into `mfa_secret`, so
// starting an enrolment no longer replaces a confirmed authenticator, and no
// longer makes a live TOTP factor on an account whose `mfa_enabled` a passkey
// turned on.
//
// One optional column, **no `DEFAULT` and no backfill**: a row with no
// enrolment in progress reads `NONE`. An enrolment started before this version
// (a secret under `mfa_enabled = false`) is still confirmed from `mfa_secret`.
const SCHEMA_V121: &str = "\
DEFINE FIELD IF NOT EXISTS mfa_pending_secret ON TABLE user TYPE option<string>;
";

// -----------------------------------------------------------------------
// Schema v122 — ECDSA P-384 and P-521 keys (`KeyAlgorithm::EcdsaP384`,
// `EcdsaP521`)
// -----------------------------------------------------------------------
//
// The v1 assertions on `ca_certificate.key_algorithm` and
// `certificate.key_algorithm` list two values; a row carrying a third is
// refused by the datastore, after the key was generated and the certificate
// signed. Both are restated with all four, `OVERWRITE` for the reason v67
// gives: SurrealDB replaces a field definition rather than merging it. Every
// existing row holds `Rsa4096` or `Ed25519` and satisfies the wider assertion;
// nothing is rewritten.
//
// **The first migration since 1.1.0 that is not additive** (#729), and
// deliberately so: an assertion cannot be widened by `IF NOT EXISTS`. The gap
// refusal therefore applies to it, and that is the right answer: v122 run
// *late*, after a later version had redefined either field, would undo that
// definition. A datastore with v122 missing below a recorded version is
// resolved by hand, as docs/deployment/README.md describes.
const SCHEMA_V122: &str = "\
DEFINE FIELD OVERWRITE key_algorithm ON TABLE ca_certificate TYPE string \
    ASSERT $value IN ['Rsa4096', 'Ed25519', 'EcdsaP384', 'EcdsaP521'];
DEFINE FIELD OVERWRITE key_algorithm ON TABLE certificate TYPE string \
    ASSERT $value IN ['Rsa4096', 'Ed25519', 'EcdsaP384', 'EcdsaP521'];
";

// -----------------------------------------------------------------------
// Schema v123 — the provenance of a dynamic registration (SB-04, C6)
// -----------------------------------------------------------------------
//
// `oauth2_client.registered_with_initial_access_token`: whether the client was
// registered by presenting (and spending) an initial access token. D-62 admits
// the CIBA grant only on such a registration, and an RFC 7592 `PUT` has to know
// whether the row it replaces was one, because a tenant that tightened from
// `anonymous` to `initial_access_token` leaves earlier anonymous registrants
// holding a live management token.
//
// **Strictly additive.** One `DEFINE FIELD IF NOT EXISTS … DEFAULT false`, no
// backfill. Every existing row reads `false`, which is the safe answer: it is
// the claim "no initial access token is on record". A client registered
// through one before this version therefore cannot add CIBA by `PUT` either;
// an administrator can still give it the grant. Inventing `true` for a row
// whose registration cannot be reconstructed would be the over-grant this
// column exists to prevent.
const SCHEMA_V123: &str = "\
DEFINE FIELD IF NOT EXISTS registered_with_initial_access_token ON TABLE oauth2_client \
    TYPE bool DEFAULT false;
";

// -----------------------------------------------------------------------
// Schema v124 — O-7 (SB-08 review L2): email-change notices and the
// account-lock reports their link files
// -----------------------------------------------------------------------
//
// Two new tenant-scoped tables, additive DDL only (`DEFINE … IF NOT EXISTS`),
// nothing backfilled, no existing definition restated.
//
// **`email_change_notice`** — one row per change of an account's email
// address whose previous address was verified: the previous and new address,
// the SHA-256 hash of the "this wasn't me" link's secret (never the secret),
// its expiry (seven days) and `used_at`, set once by the redemption. The
// record id is the change id the link carries.
//
// **`account_lock_report`** — one row per redeemed link, written in the same
// transaction that spends it: the change, both addresses, when the change was
// made and reported, `status` (`open` until a reviewer holding
// `users:review_lock_reports` resolves it), the resolver and their note.
// `change_id` is UNIQUE, so one link files at most one report.
//
// Both name a person, so both leave with the account (the two erasure paths)
// and with the tenant (`TENANT_PURGE_ORDER`).
const SCHEMA_V124: &str = "\
DEFINE TABLE IF NOT EXISTS email_change_notice SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS tenant_id ON TABLE email_change_notice TYPE string;
DEFINE FIELD IF NOT EXISTS user_id ON TABLE email_change_notice TYPE string;
DEFINE FIELD IF NOT EXISTS old_email ON TABLE email_change_notice TYPE string;
DEFINE FIELD IF NOT EXISTS new_email ON TABLE email_change_notice TYPE string;
DEFINE FIELD IF NOT EXISTS token_hash ON TABLE email_change_notice TYPE string
    ASSERT string::len($value) = 64;
DEFINE FIELD IF NOT EXISTS created_at ON TABLE email_change_notice TYPE datetime;
DEFINE FIELD IF NOT EXISTS expires_at ON TABLE email_change_notice TYPE datetime;
DEFINE FIELD IF NOT EXISTS used_at ON TABLE email_change_notice TYPE option<datetime>;
DEFINE INDEX IF NOT EXISTS idx_email_change_notice_user ON TABLE email_change_notice
    COLUMNS tenant_id, user_id;
DEFINE INDEX IF NOT EXISTS idx_email_change_notice_expires ON TABLE email_change_notice
    COLUMNS expires_at;
DEFINE TABLE IF NOT EXISTS account_lock_report SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS tenant_id ON TABLE account_lock_report TYPE string;
DEFINE FIELD IF NOT EXISTS user_id ON TABLE account_lock_report TYPE string;
DEFINE FIELD IF NOT EXISTS change_id ON TABLE account_lock_report TYPE string;
DEFINE FIELD IF NOT EXISTS old_email ON TABLE account_lock_report TYPE string;
DEFINE FIELD IF NOT EXISTS new_email ON TABLE account_lock_report TYPE string;
DEFINE FIELD IF NOT EXISTS changed_at ON TABLE account_lock_report TYPE datetime;
DEFINE FIELD IF NOT EXISTS reported_at ON TABLE account_lock_report TYPE datetime;
DEFINE FIELD IF NOT EXISTS status ON TABLE account_lock_report TYPE string
    ASSERT $value IN ['open', 'resolved'];
DEFINE FIELD IF NOT EXISTS resolved_at ON TABLE account_lock_report TYPE option<datetime>;
DEFINE FIELD IF NOT EXISTS resolved_by ON TABLE account_lock_report TYPE option<string>;
DEFINE FIELD IF NOT EXISTS resolution_note ON TABLE account_lock_report TYPE option<string>
    ASSERT $value = NONE OR string::len($value) <= 2000;
DEFINE INDEX IF NOT EXISTS idx_account_lock_report_change ON TABLE account_lock_report
    COLUMNS change_id UNIQUE;
DEFINE INDEX IF NOT EXISTS idx_account_lock_report_tenant_status ON TABLE account_lock_report
    COLUMNS tenant_id, status;
";

// -----------------------------------------------------------------------
// Schema v125 — O-7b (review of O-7): what the lock did, and what the
// reviewer chose
// -----------------------------------------------------------------------
//
// Four new optional fields on `account_lock_report`, additive DDL only
// (`DEFINE FIELD … IF NOT EXISTS`), nothing backfilled, no existing
// definition restated:
//
// * `previous_address_restored` — whether the lock put the account back on
//   `old_email` (false when another account of the tenant held it);
// * `current_email` — the account's address once the lock was done;
// * `lock_incomplete` — set by the redemption, cleared once the credential
//   wipe and session revocation succeeded (fail closed);
// * `outcome` — the reviewer's choice at the unlock: `restore_previous` or
//   `reject_report`.
//
// All four are `option<…>`: a row filed before v125 has none of them, and the
// repository reads such a row conservatively (`lock_incomplete` true,
// `previous_address_restored` false).
const SCHEMA_V125: &str = "\
DEFINE FIELD IF NOT EXISTS previous_address_restored ON TABLE account_lock_report
    TYPE option<bool>;
DEFINE FIELD IF NOT EXISTS current_email ON TABLE account_lock_report TYPE option<string>;
DEFINE FIELD IF NOT EXISTS lock_incomplete ON TABLE account_lock_report TYPE option<bool>;
DEFINE FIELD IF NOT EXISTS outcome ON TABLE account_lock_report TYPE option<string>
    ASSERT $value = NONE OR $value IN ['restore_previous', 'reject_report'];
";

// -----------------------------------------------------------------------
// Schema v126 — wave-4 review of SB-13 (L1): the organization delete's mark
// -----------------------------------------------------------------------
//
// Two new optional fields on `organization`, additive DDL only (`DEFINE FIELD
// … IF NOT EXISTS`), nothing backfilled, no existing definition restated:
//
// * `deleting_at` — set by the organization delete, in a transaction that
//   re-checks that no tenant is live, before it revokes anything; cleared if
//   the delete fails. A tenant is not created while it is set.
// * `tenants_created` — bumped by every tenant creation in its own
//   transaction, so the creation and the delete's mark write the same row and
//   conflict instead of both committing.
//
// Both are `option<…>`: an organization written before v126 reads `NONE`,
// which is "not being deleted" and "no count yet".
const SCHEMA_V126: &str = "\
DEFINE FIELD IF NOT EXISTS deleting_at ON TABLE organization TYPE option<datetime>;
DEFINE FIELD IF NOT EXISTS tenants_created ON TABLE organization TYPE option<int>;
";

// -----------------------------------------------------------------------
// Schema v127 — U-2b: linking a federated identity to an existing account
// -----------------------------------------------------------------------
//
// Additive DDL only (`DEFINE … IF NOT EXISTS`), nothing backfilled, no
// existing definition restated:
//
// * `federation_login_state.link_user_id` (`option<string>`) — set by the
//   account-linking start to the signed-in user the provider identity is to
//   be linked to. A row with it set can be consumed only by the linking
//   completion, for that user; every sign-in completion refuses it. `NONE` on
//   every sign-in row and on every row written before v127.
// * `federation_link_invitation` — an administrator's invitation to a user to
//   link one provider: the user, the provider, the SHA-256 of the mailed
//   link's secret (never the secret), who sent it, its expiry (seven days)
//   and `used_at`, set once when the user starts the link flow with it.
//   Tenant-scoped; it names a person, so it leaves with the account (the two
//   erasure paths) and with the tenant (`TENANT_PURGE_ORDER`).
const SCHEMA_V127: &str = "\
DEFINE FIELD IF NOT EXISTS link_user_id ON TABLE federation_login_state TYPE option<string>;
DEFINE TABLE IF NOT EXISTS federation_link_invitation SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS tenant_id ON TABLE federation_link_invitation TYPE string;
DEFINE FIELD IF NOT EXISTS user_id ON TABLE federation_link_invitation TYPE string;
DEFINE FIELD IF NOT EXISTS federation_config_id ON TABLE federation_link_invitation TYPE string;
DEFINE FIELD IF NOT EXISTS token_hash ON TABLE federation_link_invitation TYPE string
    ASSERT string::len($value) = 64;
DEFINE FIELD IF NOT EXISTS invited_by ON TABLE federation_link_invitation TYPE string;
DEFINE FIELD IF NOT EXISTS created_at ON TABLE federation_link_invitation TYPE datetime;
DEFINE FIELD IF NOT EXISTS expires_at ON TABLE federation_link_invitation TYPE datetime;
DEFINE FIELD IF NOT EXISTS used_at ON TABLE federation_link_invitation TYPE option<datetime>;
DEFINE INDEX IF NOT EXISTS idx_fed_link_invitation_user ON TABLE federation_link_invitation
    COLUMNS tenant_id, user_id;
DEFINE INDEX IF NOT EXISTS idx_fed_link_invitation_hash ON TABLE federation_link_invitation
    COLUMNS token_hash UNIQUE;
";

// -----------------------------------------------------------------------
// Schema v128 — U-bundle review: a federation marker the owner cannot write,
// and revocable link invitations
// -----------------------------------------------------------------------
//
// Additive DDL only (`DEFINE FIELD IF NOT EXISTS`), nothing backfilled:
//
// * `user.federation_provisioned_at` (`option<datetime>`) — stamped by
//   just-in-time provisioning from a federated sign-in (OIDC, OAuth2, SAML)
//   and written by nothing else. "Federated-only" (no password of the
//   account's own) is this marker with `credential_changed_at` unset; it used
//   to be read from `metadata.provisioned_by`, which the owner can rewrite.
//   `NONE` on every account provisioned before v128, until v132 copies the
//   metadata marker of those a federation link corroborates.
// * `federation_link_invitation.revoked_at` (`option<datetime>`) — set on
//   every earlier unused invitation of the same user for the same provider
//   when a new one is sent, so only the newest mailed link works. `NONE` on
//   every row written before v128.
const SCHEMA_V128: &str = "\
DEFINE FIELD IF NOT EXISTS federation_provisioned_at ON TABLE user TYPE option<datetime>;
DEFINE FIELD IF NOT EXISTS revoked_at ON TABLE federation_link_invitation TYPE option<datetime>;
";

// -----------------------------------------------------------------------
// Schema v129 — who may exchange a provider's tokens, and how often (H-092)
// -----------------------------------------------------------------------
//
// Additive DDL only, nothing backfilled:
//
// * `federation_config.token_exchange_allowed_client_ids` and
//   `token_exchange_single_use`, both `option<…>` with no `DEFAULT`: a row
//   written before v129 reads `NONE`, which is "any client" and "not
//   single-use", what it already was.
// * `external_token_exchange_replay` — the subject tokens an exchange spent on
//   a single-use provider, by issuer and token key (a digest of the `jti`, or
//   of the token when it has none). Spent by `CREATE`, replay by violation of
//   the UNIQUE index, no read in the path. A row lives until the token's `exp`
//   plus twice the 60 s skew allowance and is then swept, or goes with its
//   tenant (`TENANT_PURGE_ORDER`).
const SCHEMA_V129: &str = "\
DEFINE FIELD IF NOT EXISTS token_exchange_allowed_client_ids ON TABLE federation_config
    TYPE option<array<string>>;
DEFINE FIELD IF NOT EXISTS token_exchange_single_use ON TABLE federation_config
    TYPE option<bool>;
DEFINE TABLE IF NOT EXISTS external_token_exchange_replay SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS tenant_id ON TABLE external_token_exchange_replay TYPE string;
DEFINE FIELD IF NOT EXISTS issuer ON TABLE external_token_exchange_replay TYPE string;
DEFINE FIELD IF NOT EXISTS token_key ON TABLE external_token_exchange_replay TYPE string;
DEFINE FIELD IF NOT EXISTS expires_at ON TABLE external_token_exchange_replay TYPE datetime;
DEFINE FIELD IF NOT EXISTS created_at ON TABLE external_token_exchange_replay TYPE datetime
    DEFAULT time::now();
DEFINE INDEX IF NOT EXISTS idx_external_token_exchange_replay_uniq
    ON TABLE external_token_exchange_replay COLUMNS tenant_id, issuer, token_key UNIQUE;
DEFINE INDEX IF NOT EXISTS idx_external_token_exchange_replay_expires_at
    ON TABLE external_token_exchange_replay COLUMNS expires_at;
";

// -----------------------------------------------------------------------
// Schema v130 and v131 — one role on several scopes (RS-1)
// -----------------------------------------------------------------------
//
// v19 keyed `has_role` on `(in, out)`, so a subject held a role at most once.
// The key is now (subject, role, resource): the same role on another resource
// is another assignment, the same role on the same resource is still refused,
// and so is a second tenant-wide one.
//
// **Why a derived column.** The obvious key, `(in, out, resource_id)`, does
// not hold: SurrealDB exempts a tuple with a `NONE` in it from uniqueness, so
// any number of tenant-wide assignments of one role would be accepted
// (`a_none_in_a_composite_unique_index_is_not_enforced`). `NULLS NOT DISTINCT`
// covers `NULL` only, SurrealDB 4.0.0 has no partial index, and a `COMPUTED`
// field cannot be indexed. `scope_key` is the resource id, or `''` for a
// tenant-wide assignment, and never `NONE`. It is a `VALUE` clause, so the
// datastore writes it whoever writes the edge: this release, a 1.7 replica
// still running, the bootstrap transaction.
//
// **Why two migrations.** SurrealDB builds an index outside the transaction
// that defines it, and refuses to combine the definition with a write of the
// table's rows in one transaction. The order is what keeps a rolling upgrade
// safe:
//
// * v130 defines the column **and** the new index. Existing edges have no key
//   yet and are exempt. The index is defined here for its side effect as well:
//   it makes an assignment in flight on an older replica, which read the table
//   without the column, fail its commit with a write conflict, and be retried
//   with it. Without that, an edge written during the backfill would keep no
//   key and stay outside the index.
// * v131 gives every existing edge its key and removes the old index, in one
//   transaction.
//
// Until v131 commits the old index is in force; from then on the new one is,
// over every edge. An interruption at any point leaves one of them enforcing,
// and the next start continues from the first version not recorded. No edge is
// removed, and nothing but `scope_key` is written.
//
// v131 is not additive (#729): it removes an index and writes rows. Applied
// late it would still be right, but the rule that refuses it is a whitelist and
// is not bent for one migration.
const SCHEMA_V130: &str = "\
DEFINE FIELD IF NOT EXISTS scope_key ON TABLE has_role TYPE option<string>
    VALUE (resource_id ?? '');
DEFINE INDEX IF NOT EXISTS idx_has_role_scope_unique ON TABLE has_role
    FIELDS in, out, scope_key UNIQUE;
";

const SCHEMA_V131: &str = "\
UPDATE has_role SET scope_key = (resource_id ?? '') WHERE scope_key = NONE RETURN NONE;
REMOVE INDEX IF EXISTS idx_has_role_unique ON TABLE has_role;
";

// -----------------------------------------------------------------------
// Schema v132 — the pre-v128 federation marker, copied once (H-137)
// -----------------------------------------------------------------------
//
// Accounts that a federated sign-in created before v128 say so only in
// `metadata.provisioned_by`, which their owner can write. This copies that
// marker into `user.federation_provisioned_at`, dated by the account's
// creation; from here on nothing reads the metadata.
//
// The marker alone is not believed: the row must also have a federation link
// written within a minute of the account, which just-in-time provisioning
// does and which an owner cannot write afterwards. A forged marker would gain its writer
// nothing (it only adds a refusal to link and unlink on their own account),
// but a protected field should not hold a value its owner chose. An account
// whose first link has since been removed is not marked and is then treated
// as one with a password, which the step-up asks for and nobody knows.
//
// Nor is an account marked that shows a password of its own (S2-R1): failed
// attempts are not counted for a marked one. `credential_changed_at` records a
// password set since v117; a password history or an OPAQUE record is what is
// left of one set before.
//
// Not additive (#729): an `UPDATE`. It writes one optional field where that is
// unset, so running it again changes nothing.
const SCHEMA_V132: &str = "\
UPDATE user SET federation_provisioned_at = created_at
    WHERE federation_provisioned_at = NONE
      AND metadata.provisioned_by IN ['oidc_federation', 'saml_federation']
      AND array::len((SELECT VALUE id FROM federation_link
          WHERE tenant_id = $parent.tenant_id
            AND user_id = meta::id($parent.id)
            AND created_at <= $parent.created_at + 1m
          LIMIT 1)) > 0
      AND array::len((SELECT VALUE id FROM password_history
          WHERE tenant_id = $parent.tenant_id
            AND user_id = meta::id($parent.id)
          LIMIT 1)) = 0
      AND array::len((SELECT VALUE id FROM opaque_credential
          WHERE tenant_id = $parent.tenant_id
            AND user_id = meta::id($parent.id)
          LIMIT 1)) = 0
    RETURN NONE;
";

// -----------------------------------------------------------------------
// Schema v133 — H-009: the login hop's first leg; the lease of a custody move
// -----------------------------------------------------------------------
//
// Additive DDL only: one new table and optional fields, nothing backfilled. A return leg that was
// under way when the server was upgraded has no row and is answered
// `login_required` once.
//
// **`oauth2_login_hop`** holds the first leg of an authorization request that
// demands an interaction, while the browser is on the sign-in page; see
// `axiam_core::models::login_hop`. Digests only. Rows go with their tenant
// (`SurrealTenantRepository::delete`) and are swept when expired.
//
// **`pushed_auth_request.browser_binding_hash`**: the one browser a request
// stored again for the way back from the sign-in or consent page may come from.
// Absent on a request as its client pushed it.
//
// **`ca_certificate.custody_lease_*`**: which migration is moving the CA's key
// to another custodian, and until when it may. Absent when none is.
const SCHEMA_V133: &str = "\
DEFINE TABLE IF NOT EXISTS oauth2_login_hop SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS tenant_id ON TABLE oauth2_login_hop TYPE string;
DEFINE FIELD IF NOT EXISTS client_id ON TABLE oauth2_login_hop TYPE string;
DEFINE FIELD IF NOT EXISTS request_digest ON TABLE oauth2_login_hop TYPE string
    ASSERT string::len($value) = 64;
DEFINE FIELD IF NOT EXISTS reauthenticate ON TABLE oauth2_login_hop TYPE bool;
DEFINE FIELD IF NOT EXISTS handle_hash ON TABLE oauth2_login_hop TYPE string
    ASSERT string::len($value) = 64;
DEFINE FIELD IF NOT EXISTS binding_hash ON TABLE oauth2_login_hop TYPE string
    ASSERT string::len($value) = 64;
DEFINE FIELD IF NOT EXISTS status ON TABLE oauth2_login_hop TYPE string
    ASSERT $value IN ['pending', 'consumed'];
DEFINE FIELD IF NOT EXISTS consumption_id ON TABLE oauth2_login_hop TYPE option<string>;
DEFINE FIELD IF NOT EXISTS created_at ON TABLE oauth2_login_hop TYPE datetime;
DEFINE FIELD IF NOT EXISTS expires_at ON TABLE oauth2_login_hop TYPE datetime;
DEFINE INDEX IF NOT EXISTS idx_oauth2_login_hop_handle ON TABLE oauth2_login_hop
    COLUMNS handle_hash UNIQUE;
DEFINE INDEX IF NOT EXISTS idx_oauth2_login_hop_expires ON TABLE oauth2_login_hop
    COLUMNS expires_at;
DEFINE FIELD IF NOT EXISTS browser_binding_hash ON TABLE pushed_auth_request
    TYPE option<string>;
DEFINE FIELD IF NOT EXISTS custody_lease_holder ON TABLE ca_certificate TYPE option<string>;
DEFINE FIELD IF NOT EXISTS custody_lease_expires_at ON TABLE ca_certificate
    TYPE option<datetime>;
";

// -----------------------------------------------------------------------
// Schema v134 — the directory has withdrawn a locked account (S2 review N4)
// -----------------------------------------------------------------------
//
// Additive DDL only: one optional field, nothing backfilled. The directory
// sync leaves an administrator's `Locked` as it is and records here that the
// directory disabled the account or no longer has it, so lifting the lock
// makes the account `Inactive` instead of usable. An account the sync made
// `Inactive` before this version has no value and needs none.
const SCHEMA_V134: &str = "\
DEFINE FIELD IF NOT EXISTS directory_withdrawn_at ON TABLE user TYPE option<datetime>;
";

// -----------------------------------------------------------------------
// Schema v135 — an index for the SCIM `externalId eq` filter (SCIM-SEARCH)
// -----------------------------------------------------------------------
//
// Additive DDL only: two indexes over a value both tables already hold. Not
// UNIQUE: nothing ever kept the value unique, so old data may hold it twice.
const SCHEMA_V135: &str = "\
DEFINE INDEX IF NOT EXISTS idx_user_tenant_scim_external_id ON TABLE user \
    FIELDS tenant_id, metadata.scim.externalId;
DEFINE INDEX IF NOT EXISTS idx_group_tenant_scim_external_id ON TABLE group \
    FIELDS tenant_id, metadata.scim.externalId;
";

// -----------------------------------------------------------------------
// Schema v136 — an index for the erasure record by account (H-073)
// -----------------------------------------------------------------------
//
// Additive DDL only: one index. The documented replay of the audit dead-letter
// file looks each line's people up by account alone, because a line can lie in
// another tenant than the account, and v15's index starts with the tenant.
const SCHEMA_V136: &str = "\
DEFINE INDEX IF NOT EXISTS idx_erasure_proof_user ON TABLE erasure_proof FIELDS user_id;
";

// -----------------------------------------------------------------------
// Schema v137 — the bootstrap remembers whom it created (H-105)
// -----------------------------------------------------------------------
//
// Additive DDL only: one optional field, written by the bootstrap transaction
// and by nothing else. No backfill: a deployment bootstrapped before this holds
// no record of which account that was, and guessing one would hand the
// deployment to it.
const SCHEMA_V137: &str = "\
DEFINE FIELD IF NOT EXISTS admin_user_id ON TABLE bootstrap_lock TYPE option<string> READONLY;
";

// -----------------------------------------------------------------------
// Schema v138 — confirming a change to the provider links at a linked provider
// (H-134)
// -----------------------------------------------------------------------
//
// Additive DDL only, nothing backfilled:
//
// * `federation_login_state.purpose`, `.step_up_link_id`, `.lineage_id` — a
//   state row that starts such a confirmation: what it is for, the link it is
//   proven with and the session that asked. `NONE` on every other row.
// * `federation_link_step_up` — a proven new sign-in, spent once by the change
//   it confirms: the account, the session's lineage, the link, and SHA-256
//   hashes only. A provider that returns by a cross-site form (SAML, Apple)
//   leaves the row with `return_code_hash`, `state_hash` and
//   `browser_binding_hash` first; the token follows when the browser that
//   started it comes back. It names a person, so it leaves with the account
//   (the two erasure paths) and with the tenant (`TENANT_PURGE_ORDER`); rows
//   past `expires_at` are swept.
const SCHEMA_V138: &str = "\
DEFINE FIELD IF NOT EXISTS purpose ON TABLE federation_login_state TYPE option<string>;
DEFINE FIELD IF NOT EXISTS step_up_link_id ON TABLE federation_login_state TYPE option<string>;
DEFINE FIELD IF NOT EXISTS lineage_id ON TABLE federation_login_state TYPE option<string>;
DEFINE TABLE IF NOT EXISTS federation_link_step_up SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS tenant_id ON TABLE federation_link_step_up TYPE string;
DEFINE FIELD IF NOT EXISTS user_id ON TABLE federation_link_step_up TYPE string;
DEFINE FIELD IF NOT EXISTS lineage_id ON TABLE federation_link_step_up TYPE string;
DEFINE FIELD IF NOT EXISTS federation_link_id ON TABLE federation_link_step_up TYPE string;
DEFINE FIELD IF NOT EXISTS token_hash ON TABLE federation_link_step_up TYPE option<string>;
DEFINE FIELD IF NOT EXISTS return_code_hash ON TABLE federation_link_step_up TYPE option<string>;
DEFINE FIELD IF NOT EXISTS state_hash ON TABLE federation_link_step_up TYPE option<string>;
DEFINE FIELD IF NOT EXISTS browser_binding_hash ON TABLE federation_link_step_up
    TYPE option<string>;
DEFINE FIELD IF NOT EXISTS return_code_expires_at ON TABLE federation_link_step_up
    TYPE option<datetime>;
DEFINE FIELD IF NOT EXISTS spent_at ON TABLE federation_link_step_up TYPE option<datetime>;
DEFINE FIELD IF NOT EXISTS expires_at ON TABLE federation_link_step_up TYPE datetime;
DEFINE FIELD IF NOT EXISTS created_at ON TABLE federation_link_step_up TYPE datetime
    DEFAULT time::now();
DEFINE INDEX IF NOT EXISTS idx_fed_link_step_up_token ON TABLE federation_link_step_up
    COLUMNS token_hash;
DEFINE INDEX IF NOT EXISTS idx_fed_link_step_up_state ON TABLE federation_link_step_up
    COLUMNS state_hash;
DEFINE INDEX IF NOT EXISTS idx_fed_link_step_up_expires ON TABLE federation_link_step_up
    COLUMNS expires_at;
";

// -----------------------------------------------------------------------
// Schema v139 — offers to link a provider during a sign-in (LINK-AT-SIGN-IN)
// -----------------------------------------------------------------------
//
// Additive DDL only, nothing backfilled. One row per provider sign-in that met
// an address which already has an account: the account, the verified identity,
// the browser, and the SHA-256 hash of the token that names the row. It holds a
// person's address and name, so it leaves with the account (the two erasure
// paths) and with the tenant (`TENANT_PURGE_ORDER`); rows past `expires_at` are
// swept, and an accepted or declined one is deleted at once.
const SCHEMA_V139: &str = "\
DEFINE TABLE IF NOT EXISTS federation_link_offer SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS token_hash ON TABLE federation_link_offer TYPE string;
DEFINE FIELD IF NOT EXISTS tenant_id ON TABLE federation_link_offer TYPE string;
DEFINE FIELD IF NOT EXISTS target_user_id ON TABLE federation_link_offer TYPE string;
DEFINE FIELD IF NOT EXISTS federation_config_id ON TABLE federation_link_offer TYPE string;
DEFINE FIELD IF NOT EXISTS external_subject ON TABLE federation_link_offer TYPE string;
DEFINE FIELD IF NOT EXISTS external_email ON TABLE federation_link_offer TYPE string;
DEFINE FIELD IF NOT EXISTS external_name ON TABLE federation_link_offer TYPE option<string>;
DEFINE FIELD IF NOT EXISTS browser_binding_hash ON TABLE federation_link_offer TYPE string;
DEFINE FIELD IF NOT EXISTS created_at ON TABLE federation_link_offer TYPE datetime;
DEFINE FIELD IF NOT EXISTS expires_at ON TABLE federation_link_offer TYPE datetime;
DEFINE INDEX IF NOT EXISTS idx_fed_link_offer_token ON TABLE federation_link_offer
    COLUMNS token_hash UNIQUE;
DEFINE INDEX IF NOT EXISTS idx_fed_link_offer_target ON TABLE federation_link_offer
    COLUMNS tenant_id, target_user_id;
DEFINE INDEX IF NOT EXISTS idx_fed_link_offer_expires ON TABLE federation_link_offer
    COLUMNS expires_at;
";

// -----------------------------------------------------------------------
// Schema v140 — the secret a webhook's current one replaced (CA-08)
// -----------------------------------------------------------------------
//
// Additive DDL only, nothing backfilled: a webhook that was never changed has
// no previous secret, and both fields stay `NONE`. The value is ciphertext, as
// `secret` is. An older replica in a rolling upgrade ignores both fields and
// signs with the current secret alone. The two are cleared once the window has
// ended (`clear_expired_previous_secrets`).
const SCHEMA_V140: &str = "\
DEFINE FIELD IF NOT EXISTS previous_secret ON TABLE webhook TYPE option<string>;
DEFINE FIELD IF NOT EXISTS previous_secret_expires_at ON TABLE webhook TYPE option<datetime>;
";

// -----------------------------------------------------------------------
// Schema v141 — ending an initial access token before its use (H-063)
// -----------------------------------------------------------------------
//
// Additive DDL only, nothing backfilled: no stored token has been revoked. A
// revocation also cuts `expires_at`, so an older replica in a rolling upgrade
// refuses the token without knowing either field.
const SCHEMA_V141: &str = "\
DEFINE FIELD IF NOT EXISTS revoked_at ON TABLE oauth2_registration_token TYPE option<datetime>;
DEFINE FIELD IF NOT EXISTS revoked_by ON TABLE oauth2_registration_token TYPE option<string>;
";

// -----------------------------------------------------------------------
// Schema v142 — LINK-MANAGED: a provider that manages its accounts
// -----------------------------------------------------------------------
//
// `manages_accounts` on `federation_config`. While an account is linked to a
// provider where it is `true`, the person changes none of the account's
// provider links. Optional: a row without it, and a row written by a release
// that does not know it, manages nothing.
const SCHEMA_V142: &str = "\
DEFINE FIELD IF NOT EXISTS manages_accounts ON TABLE federation_config TYPE option<bool>;
";

// -----------------------------------------------------------------------
// Schema v143 — S5 review F1: the account of a state row with a purpose
// -----------------------------------------------------------------------
//
// The account that started a step-up or a native link (`purpose`, v138). Such
// a row carries the nil UUID in `link_user_id`: 1.7.1, which knows no purpose,
// takes a row whose `link_user_id` is the caller for a browser link and one
// without a `link_user_id` for a sign-in, and so takes it for neither.
const SCHEMA_V143: &str = "\
DEFINE FIELD IF NOT EXISTS purpose_user_id ON TABLE federation_login_state TYPE option<string>;
";

// -----------------------------------------------------------------------
// Schema v144 — S5 review F2: the status before an account-lock report
// -----------------------------------------------------------------------
//
// The status an account had when a report locked it, so that the unlock returns
// to it and does not activate an account an administrator had deactivated.
// Optional: a report without it is resolved as before.
const SCHEMA_V144: &str = "\
DEFINE FIELD IF NOT EXISTS previous_status ON TABLE account_lock_report TYPE option<string>;
";

// -----------------------------------------------------------------------
// Schema v145 — S5g-M2: a random hash is no password of the account's own
// -----------------------------------------------------------------------
//
// The `credential_version` at which the lock or the unlock of an account-lock
// report wrote a random hash to an account that had no password of its own.
// While the two are equal the account still has none; every later credential
// write, of an earlier release too, moves the version. Optional, no backfill:
// what an earlier release locked cannot be told from an account that set a
// password.
const SCHEMA_V145: &str = "\
DEFINE FIELD IF NOT EXISTS no_password_version ON TABLE user TYPE option<int>;
";

// -----------------------------------------------------------------------
// Schema v146 — #1112: a secret rotation ends a service account's tokens
// -----------------------------------------------------------------------
//
// Set by a rotation: tokens issued until then are refused. Optional, no
// backfill: when an earlier release rotated a secret is not known, and its
// tokens expire within minutes.
const SCHEMA_V146: &str = "\
DEFINE FIELD IF NOT EXISTS tokens_valid_after ON TABLE service_account TYPE option<datetime>;
";

// -----------------------------------------------------------------------
// Schema v147 — #1105: required columns that old rows do not have
// -----------------------------------------------------------------------
//
// v23, v35, v36, v43, v44, v52 and v109 among others added these as required
// columns with a DEFAULT, which the engine applies to new rows only. A row from
// before is refused at its next UPDATE, whatever that changes, `axiam-server
// rekey` included. Each gets what its readers take for a missing one, which is
// the DEFAULT. One statement per table: every column of the row is checked.
const SCHEMA_V147: &str = "\
UPDATE user SET deletion_pending = false WHERE deletion_pending = NONE;
UPDATE webauthn_credential SET attested = false WHERE attested = NONE;
UPDATE email_config SET reply_to_overridden = false WHERE reply_to_overridden = NONE;
UPDATE ca_certificate SET mtls_trust_anchor = false WHERE mtls_trust_anchor = NONE;
UPDATE federation_config SET
    allow_sha1_signatures = allow_sha1_signatures ?? false,
    token_exchange_enabled = token_exchange_enabled ?? false,
    token_exchange_accepted_audiences = token_exchange_accepted_audiences ?? [],
    token_exchange_scope_map_json = token_exchange_scope_map_json ?? '{}',
    allow_tenant_inheritance = allow_tenant_inheritance ?? false,
    scopes = scopes ?? [],
    allowed_issuer_tenants = allowed_issuer_tenants ?? [],
    require_pkce = require_pkce ?? false
    WHERE allow_sha1_signatures = NONE OR token_exchange_enabled = NONE
        OR token_exchange_accepted_audiences = NONE OR token_exchange_scope_map_json = NONE
        OR allow_tenant_inheritance = NONE OR scopes = NONE
        OR allowed_issuer_tenants = NONE OR require_pkce = NONE;
";

// -----------------------------------------------------------------------
// Schema v148 — #1102: the address changes before an account-lock report
// -----------------------------------------------------------------------
//
// Copied from the account's `email_change_notice` rows when a report is filed,
// because those are swept while the report lasts. FLEXIBLE: the shape belongs
// to the domain model (`AddressChange`). Optional, no backfill: a report filed
// before has no history.
const SCHEMA_V148: &str = "\
DEFINE FIELD IF NOT EXISTS address_history ON TABLE account_lock_report \
    TYPE option<array<object>> FLEXIBLE;
";

// -----------------------------------------------------------------------
// Schema v149 — #1111: `account-enabled` for an account locked before a report
// -----------------------------------------------------------------------
//
// When the `account-enabled` that answers a report's `account-disabled` was
// taken, for an account that was `Locked` before the report. Optional, no
// backfill: such a report from an earlier release is still owed one.
const SCHEMA_V149: &str = "\
DEFINE FIELD IF NOT EXISTS enabled_signalled_at ON TABLE account_lock_report \
    TYPE option<datetime>;
";

// -----------------------------------------------------------------------
// Schema v150 — #1121: a grace period before a vanished entry's links go
// -----------------------------------------------------------------------
//
// The configured days, and when a full sync run first found the account's
// entry gone. Both optional, no backfill: a configuration without the value
// reads as the default, and an account deactivated by an earlier release gets
// its time from the first run of this one.
const SCHEMA_V150: &str = "\
DEFINE FIELD IF NOT EXISTS link_deletion_grace_days ON TABLE directory_config \
    TYPE option<int>;
DEFINE FIELD IF NOT EXISTS directory_missing_since ON TABLE user TYPE option<datetime>;
";

// -----------------------------------------------------------------------
// Schema v151 — #1106: the COSE algorithm of each passkey
// -----------------------------------------------------------------------
//
// The only copy was inside the encrypted passkey. Optional, so a replica of an
// earlier release keeps writing rows; the server fills the empty ones at start.
const SCHEMA_V151: &str = "\
DEFINE FIELD IF NOT EXISTS algorithm ON TABLE webauthn_credential TYPE option<string>;
";

// -----------------------------------------------------------------------
// Schema v152 — #1110: every template kind can be stored
// -----------------------------------------------------------------------
//
// v82's list held seven of the twelve `TemplateKind`s. `OVERWRITE` because an
// assertion cannot be widened by `IF NOT EXISTS`, so like v122 this is not
// additive and the gap refusal applies. Every stored row satisfies the wider
// list; nothing is rewritten.
const SCHEMA_V152: &str = "\
DEFINE FIELD OVERWRITE kind ON TABLE email_template TYPE string
    ASSERT $value IN ['activation', 'password_reset', 'mfa_setup_reminder',
                      'admin_notification', 'deletion_scheduled', 'export_ready',
                      'ciba_approval', 'email_change_notice', 'federation_linked',
                      'federation_link_invitation', 'federation_unlinked',
                      'password_changed'];
";

// -----------------------------------------------------------------------
// Schema v153 — TA-01: who an account's address comes from (M-1)
// -----------------------------------------------------------------------
//
// * `email_provenance` — the source, the time and the address it speaks for,
//   written in the statement that writes the address. `NONE`: nobody said.
// * `email_folded` — the address without surrounding whitespace and letter
//   case (`axiam_core::models::email_address::fold_email`), for the lookups.
// * `email_key` — the same value, for v154's unique index. `NONE` for an
//   account whose address another account already held at the upgrade, as long
//   as it keeps that address (`email_collision`: the backfill sets it, a
//   change of the address clears it).
//
// The last two are derived by the schema, so every writer fills them, a
// replica of an earlier release included. Rows from before are filled by
// `crate::email_backfill`, which runs before v154.
const SCHEMA_V153: &str = "\
DEFINE FIELD IF NOT EXISTS email_provenance ON TABLE user TYPE option<object>;
DEFINE FIELD IF NOT EXISTS email_provenance.source ON TABLE user TYPE option<string>
    ASSERT $value = NONE OR $value IN
        ['owner', 'verification', 'administrator', 'scim', 'directory', 'upgrade'];
DEFINE FIELD IF NOT EXISTS email_provenance.at ON TABLE user TYPE option<datetime>;
DEFINE FIELD IF NOT EXISTS email_provenance.address ON TABLE user TYPE option<string>;
DEFINE FIELD IF NOT EXISTS email_collision ON TABLE user TYPE option<string>;
DEFINE FIELD IF NOT EXISTS email_folded ON TABLE user TYPE option<string>
    VALUE string::lowercase(string::trim(email));
DEFINE FIELD IF NOT EXISTS email_key ON TABLE user TYPE option<string>
    VALUE IF email_collision = string::lowercase(string::trim(email)) THEN NONE
        ELSE string::lowercase(string::trim(email)) END;
DEFINE INDEX IF NOT EXISTS idx_user_tenant_email_folded ON TABLE user
    COLUMNS tenant_id, email_folded;
";

// -----------------------------------------------------------------------
// Schema v154 — TA-01: an address is taken in every letter case
// -----------------------------------------------------------------------
//
// Beside v1's index on the exact address. An account that collides today has no
// `email_key` (v153) and does not stop the index; it is reported instead.
const SCHEMA_V154: &str = "\
DEFINE INDEX IF NOT EXISTS idx_user_tenant_email_key ON TABLE user
    COLUMNS tenant_id, email_key UNIQUE;
";

// -----------------------------------------------------------------------
// Schema v155 — TA-07: a grant names the lineage of its session
// -----------------------------------------------------------------------
//
// Optional and not backfilled: a code or an approval without one is resolved
// through its session id when it is redeemed, and lives for minutes. The index
// is for the device grants that a revocation of a user deletes.
const SCHEMA_V155: &str = "\
DEFINE FIELD IF NOT EXISTS lineage_id ON TABLE oauth2_auth_code TYPE option<string>;
DEFINE FIELD IF NOT EXISTS approval_lineage_id ON TABLE ciba_request TYPE option<string>;
DEFINE INDEX IF NOT EXISTS idx_device_grant_user ON TABLE device_grant FIELDS tenant_id, user_id;
";

// -----------------------------------------------------------------------
// Schema v156 — F-09: which callback URL a provider returns to
// -----------------------------------------------------------------------
//
// `own`, `moved` or `shared`. Optional, no backfill: a provider without it was
// written before every provider had a callback URL of its own and keeps the
// shared one until its operator moves it.
const SCHEMA_V156: &str = "\
DEFINE FIELD IF NOT EXISTS callback_url_mode ON TABLE federation_config TYPE option<string>;
";

// -----------------------------------------------------------------------
// Schema v157 — TA-08: the family of a refresh token without a session
// -----------------------------------------------------------------------
//
// Optional and not backfilled: a row without one is read as its `user_id`, and
// so is a row that an earlier release writes during a rolling upgrade. The
// index is for the replay that revokes a family.
const SCHEMA_V157: &str = "\
DEFINE FIELD IF NOT EXISTS family_id ON TABLE oauth2_refresh_token TYPE option<string>;
DEFINE INDEX IF NOT EXISTS idx_refresh_token_family ON TABLE oauth2_refresh_token FIELDS tenant_id, family_id;
";

// -----------------------------------------------------------------------
// Schema v158 — TA-02: a user name is found in every letter case
// -----------------------------------------------------------------------
//
// SCIM's `userName` is case-insensitive (RFC 7643 §4.1.1). `username_folded`
// is derived by the schema, so every writer fills it; `USERNAME_FOLD_BACKFILL`
// fills it for the rows that are there, before the version is recorded. The
// index is not unique: accounts may already share a name but for case, and
// keep working. The provisioning writers refuse a taken name themselves.
const SCHEMA_V158: &str = "\
DEFINE FIELD IF NOT EXISTS username_folded ON TABLE user TYPE option<string>
    VALUE string::lowercase(string::trim(username));
DEFINE INDEX IF NOT EXISTS idx_user_tenant_username_folded ON TABLE user
    COLUMNS tenant_id, username_folded;
";

/// The rows from before v158: writing one fills its derived column.
const USERNAME_FOLD_BACKFILL: &str =
    "UPDATE user SET username_folded = NONE WHERE username_folded = NONE RETURN NONE";

/// The migration that needs the rows filled.
const USERNAME_FOLD_VERSION: u32 = 158;

// -----------------------------------------------------------------------
// Schema v159 — F-17: the audit log's rows about accounts erased earlier
// -----------------------------------------------------------------------
//
// The work is a data step (`repository::audit::clear_identifiers_of_erased`),
// run before this is recorded. The statement changes nothing: the table exists.
const SCHEMA_V159: &str = "\
DEFINE TABLE IF NOT EXISTS erasure_proof SCHEMAFULL;
";

// -----------------------------------------------------------------------
// Schema v160 — V-06 / V-05: the SAML IdP's entity ID and extra ACS URLs
// -----------------------------------------------------------------------
//
// Optional, no backfill: a provider without `enforce_idp_issuer` was written
// before 1.10.0, where a wrong issuer is only reported.
const SCHEMA_V160: &str = "\
DEFINE FIELD IF NOT EXISTS idp_entity_id ON TABLE federation_config TYPE option<string>;
DEFINE FIELD IF NOT EXISTS enforce_idp_issuer ON TABLE federation_config TYPE option<bool>;
DEFINE FIELD IF NOT EXISTS extra_acs_urls ON TABLE federation_config TYPE option<array<string>>;
";

// -----------------------------------------------------------------------
// Schema v161 — F-08: the issuer a relying party signed in under
// -----------------------------------------------------------------------
//
// Its logout token must name that issuer, and most of the doors that end a
// session are not on an issuer's path. Optional, no backfill: for an older
// record the tenant's issuer is used.
const SCHEMA_V161: &str = "\
DEFINE FIELD IF NOT EXISTS issuer ON TABLE session_client TYPE option<string>;
";

// -----------------------------------------------------------------------
// Schema v162 — TA-19: a grant without a consent record, and a user's tokens
// for one client
// -----------------------------------------------------------------------
//
// Optional and not backfilled; `RefreshToken::approved_singly` says how a row
// without it is read. The index is for the withdrawal of a consent.
const SCHEMA_V162: &str = "\
DEFINE FIELD IF NOT EXISTS approved_singly ON TABLE oauth2_refresh_token TYPE option<bool>;
DEFINE INDEX IF NOT EXISTS idx_refresh_token_user_client ON TABLE oauth2_refresh_token FIELDS tenant_id, user_id, client_id;
";

// -----------------------------------------------------------------------
// Schema v163 — #1109, N-038: ES384 per client
// -----------------------------------------------------------------------
//
// `id_token_signed_response_alg` is optional and not backfilled: a client
// without one gets what the deployment signs with. The list of algorithms for
// signed CIBA requests is stated again to add ES384; every stored row
// satisfies the wider one.
const SCHEMA_V163: &str = "\
DEFINE FIELD IF NOT EXISTS id_token_signed_response_alg ON TABLE oauth2_client
    TYPE option<string> ASSERT $value = NONE OR $value IN ['EdDSA', 'ES384'];
DEFINE FIELD OVERWRITE backchannel_authentication_request_signing_alg ON TABLE oauth2_client
    TYPE option<string> ASSERT $value = NONE OR $value IN ['PS256', 'ES256', 'EdDSA', 'ES384'];
";

// Schema v164 — TA-23 (#1166): the two settings switches take effect.
//
// Until now nothing read `email_verification_required` or
// `admin_notifications_enabled`: pending accounts were held to the grace period
// and rule mail was sent whatever they said. A stored `false` would, from this
// release, relax a sign-in rule or stop mail on upgrade, so every row is set to
// what the server has been doing. An administrator turns a switch off again.
const SCHEMA_V164: &str = "\
UPDATE security_settings SET email_verification_required = true, notif_admin_enabled = true;
";

// -----------------------------------------------------------------------
// Schema v165 — TA-61: a redeemed device code presented again
// -----------------------------------------------------------------------
//
// Set when the audit row of the repetition is claimed, so that a grant gets one
// row however often its device polls on. Optional, no backfill.
const SCHEMA_V165: &str = "\
DEFINE FIELD IF NOT EXISTS replay_recorded_at ON TABLE device_grant TYPE option<datetime>;
";

// -----------------------------------------------------------------------
// Schema v166 — TA-25, #1142: signed batches of the audit log
// -----------------------------------------------------------------------
//
// What `axiam_core::audit_evidence::AuditBatch` needs beyond the columns
// `audit_signature` has had since v3, where nothing wrote it. All optional: the
// table may hold rows made by hand. The signature is in `signature_armored`.
// Neither table takes an UPDATE, and a row goes only with the audit rows it
// covers (retention, tenant purge); see `repository::audit` on what enforces it.
const SCHEMA_V166: &str = "\
DEFINE FIELD IF NOT EXISTS chain ON TABLE audit_signature TYPE option<string>;
DEFINE FIELD IF NOT EXISTS organization_id ON TABLE audit_signature TYPE option<string>;
DEFINE FIELD IF NOT EXISTS sequence ON TABLE audit_signature TYPE option<int>;
DEFINE FIELD IF NOT EXISTS previous ON TABLE audit_signature TYPE option<string>;
DEFINE FIELD IF NOT EXISTS previous_signed_at ON TABLE audit_signature TYPE option<datetime>;
DEFINE FIELD IF NOT EXISTS scanned_through ON TABLE audit_signature TYPE option<datetime>;
DEFINE FIELD IF NOT EXISTS retained_from ON TABLE audit_signature TYPE option<datetime>;
DEFINE FIELD IF NOT EXISTS first_at ON TABLE audit_signature TYPE option<datetime>;
DEFINE FIELD IF NOT EXISTS last_at ON TABLE audit_signature TYPE option<datetime>;
DEFINE FIELD IF NOT EXISTS entry_times ON TABLE audit_signature TYPE option<array<datetime>>;
DEFINE FIELD IF NOT EXISTS entry_digests ON TABLE audit_signature TYPE option<array<string>>;
DEFINE INDEX IF NOT EXISTS idx_audit_sig_chain ON TABLE audit_signature FIELDS chain, sequence;
DEFINE INDEX IF NOT EXISTS idx_audit_sig_chain_time ON TABLE audit_signature FIELDS chain, last_at;
DEFINE INDEX IF NOT EXISTS idx_audit_sig_scanned ON TABLE audit_signature FIELDS scanned_through;
";

// -----------------------------------------------------------------------
// Schema v167 — TA-65: erased ids in the audit log's actions
// -----------------------------------------------------------------------
//
// A data step like v159 (`repository::audit::clear_action_ids_of_erased`), run
// before this is recorded. The statement changes nothing.
const SCHEMA_V167: &str = "\
DEFINE TABLE IF NOT EXISTS erasure_proof SCHEMAFULL;
";

// Schema v168 — TA-67: first-run settings rows follow the deployment.
//
// Bootstrap, and any first save of the settings form, stored the built-in
// lifetimes (900 s, 30 days, 300 s, 24 h) whatever the server was configured
// with, and nothing read them. Only here, once, are such organization rows
// marked; the server gives the marked ones its own values when it starts
// (`SurrealSettingsRepository::adopt_deployment_lifetimes`), which SQL cannot
// know. The numbers are those of the releases before, so they are literals.
//
// "Never changed since the first save": one upsert sets both timestamps from
// `time::now()`, and no migration or other writer moves `updated_at`. The two
// were equal on every row measured; 1 ms allows an engine that reads the clock
// twice, and is less than any second save takes.
const SCHEMA_V168: &str = "\
DEFINE FIELD IF NOT EXISTS adopt_deployment_lifetimes ON TABLE security_settings TYPE option<bool>;
UPDATE security_settings SET adopt_deployment_lifetimes = true \
    WHERE scope = 'org' AND updated_at - created_at < 1ms \
    AND token_access_lifetime = 900 AND token_refresh_lifetime = 2592000 \
    AND mfa_challenge_lifetime = 300 AND email_grace_period_hours = 24;
";

// -----------------------------------------------------------------------
// Schema v169 — TA-27 (H-062, N-109): what a single-use row was spent on
// -----------------------------------------------------------------------
//
// The per-attempt nonce of the redemption, as on the other single-use rows
// (`SCHEMA_V31`). Optional, no backfill: a token used before has `used_at`.
//
// `audited`: the nonce of an ingested audit event was written together with the
// event's row. A release before 1.10.0 leaves it unset, as does any other
// message's nonce.
const SCHEMA_V169: &str = "\
DEFINE FIELD IF NOT EXISTS redemption_id ON TABLE oauth2_registration_token TYPE option<string>;
DEFINE FIELD IF NOT EXISTS audited ON TABLE amqp_nonce_replay TYPE option<bool>;
";

// -----------------------------------------------------------------------
// Schema v170 — TA-30: the template kind of the factor-changed mail
// -----------------------------------------------------------------------
//
// v152's list and one kind more; `OVERWRITE` for v152's reason, so not
// additive either. Every stored row satisfies the wider list.
const SCHEMA_V170: &str = "\
DEFINE FIELD OVERWRITE kind ON TABLE email_template TYPE string
    ASSERT $value IN ['activation', 'password_reset', 'mfa_setup_reminder',
                      'admin_notification', 'deletion_scheduled', 'export_ready',
                      'ciba_approval', 'email_change_notice', 'federation_linked',
                      'federation_link_invitation', 'federation_unlinked',
                      'password_changed', 'sign_in_factor_changed'];
";

// -----------------------------------------------------------------------
// Schema v171 — TA-31: consecutive failed password attempts
// -----------------------------------------------------------------------
//
// Optional, no backfill: a row without it has had none counted.
const SCHEMA_V171: &str = "\
DEFINE FIELD IF NOT EXISTS password_failures ON TABLE user TYPE option<int>;
";

#[cfg(test)]
mod tests {
    use super::*;

    /// TA-65 — v167 is the record of a data step and applies late.
    #[test]
    fn v167_is_additive() {
        assert!(is_additive(SCHEMA_V167));
        assert_eq!(SCHEMA_V167.matches(';').count(), 1);
    }

    /// TA-25 — v166 adds optional fields and indexes only.
    #[test]
    fn v166_is_additive() {
        assert!(is_additive(SCHEMA_V166));
        assert_eq!(SCHEMA_V166.matches("TYPE option<").count(), 11);
        assert_eq!(SCHEMA_V166.matches(';').count(), 14);
    }

    /// TA-27 — v169 adds two optional fields.
    #[test]
    fn v169_is_additive() {
        assert!(is_additive(SCHEMA_V169));
        assert_eq!(SCHEMA_V169.matches(';').count(), 2);
    }

    /// #1109 — v163 admits exactly the algorithms the models know.
    #[test]
    fn v163_admits_the_algorithms_of_the_models() {
        use axiam_core::models::ciba::CibaRequestSigningAlg;
        use axiam_core::models::oauth2_client::TokenSigningAlg;
        let list = |names: Vec<&str>| format!("$value IN ['{}'];", names.join("', '"));
        let own = list(TokenSigningAlg::ALL.map(TokenSigningAlg::as_str).to_vec());
        let ciba = CibaRequestSigningAlg::ALL.map(CibaRequestSigningAlg::as_str);
        assert!(SCHEMA_V163.contains(&own));
        assert!(SCHEMA_V163.contains(&list(ciba.to_vec())));
        assert_eq!(SCHEMA_V163.matches(';').count(), 2);
    }

    /// TA-61 — v165 adds one optional field.
    #[test]
    fn v165_is_additive() {
        assert!(is_additive(SCHEMA_V165));
        assert_eq!(SCHEMA_V165.matches(';').count(), 1);
    }

    /// TA-19 — v162 adds one optional field and an index.
    #[test]
    fn v162_is_additive() {
        assert!(is_additive(SCHEMA_V162));
        assert_eq!(SCHEMA_V162.matches("TYPE option<bool>;").count(), 1);
        assert_eq!(SCHEMA_V162.matches(';').count(), 2);
    }

    /// TA-08 — v157 adds one optional field and an index.
    #[test]
    fn v157_is_additive() {
        assert!(is_additive(SCHEMA_V157));
        assert_eq!(SCHEMA_V157.matches("TYPE option<string>;").count(), 1);
        assert_eq!(SCHEMA_V157.matches(';').count(), 2);
    }

    /// TA-07 — v155 adds two optional fields and an index.
    #[test]
    fn v155_is_additive() {
        assert!(is_additive(SCHEMA_V155));
        assert_eq!(SCHEMA_V155.matches("TYPE option<string>;").count(), 2);
        assert_eq!(SCHEMA_V155.matches(';').count(), 3);
    }

    /// #1110, TA-30 — v170, like v152 before it, restates the template-kind
    /// assertion with every kind, and does nothing else.
    #[test]
    fn v170_admits_every_template_kind_and_does_nothing_else() {
        use axiam_core::models::email_template::TemplateKind;
        for kind in TemplateKind::ALL {
            assert!(SCHEMA_V170.contains(&format!("'{kind}'")), "{kind}");
        }
        assert_eq!(SCHEMA_V170.matches(';').count(), 1);
        assert!(SCHEMA_V170.starts_with("DEFINE FIELD OVERWRITE kind ON TABLE email_template "));
    }

    /// F-17 — v159 is the record of a data step; its statement changes nothing
    /// and applies late.
    #[test]
    fn v159_is_additive() {
        assert!(is_additive(SCHEMA_V159));
        assert_eq!(SCHEMA_V159.matches(';').count(), 1);
    }

    /// V-06 / V-05 — v160 adds three optional fields.
    #[test]
    fn v160_is_additive() {
        assert!(is_additive(SCHEMA_V160));
        assert_eq!(SCHEMA_V160.matches("TYPE option<").count(), 3);
        assert_eq!(SCHEMA_V160.matches(';').count(), 3);
    }

    /// F-09 — v156 adds one optional field.
    #[test]
    fn v156_is_additive() {
        assert!(is_additive(SCHEMA_V156));
        assert_eq!(
            SCHEMA_V156,
            "DEFINE FIELD IF NOT EXISTS callback_url_mode ON TABLE federation_config \
             TYPE option<string>;\n"
        );
    }

    /// F-08 — v161 adds one optional field.
    #[test]
    fn v161_is_additive() {
        assert!(is_additive(SCHEMA_V161));
        assert_eq!(SCHEMA_V161.matches(';').count(), 1);
        assert!(SCHEMA_V161.contains("ON TABLE session_client TYPE option<string>;"));
    }

    /// #1106 — v151 adds one optional field.
    #[test]
    fn v151_is_additive() {
        assert!(is_additive(SCHEMA_V151));
        assert_eq!(
            SCHEMA_V151,
            "DEFINE FIELD IF NOT EXISTS algorithm ON TABLE webauthn_credential \
             TYPE option<string>;\n"
        );
    }

    /// #1121 — v150 adds two optional fields.
    #[test]
    fn v150_is_additive() {
        assert!(is_additive(SCHEMA_V150));
        assert_eq!(SCHEMA_V150.matches("DEFINE FIELD IF NOT EXISTS").count(), 2);
        assert_eq!(SCHEMA_V150.matches("TYPE option<").count(), 2);
    }

    /// #1111 — v149 adds one optional field.
    #[test]
    fn v149_is_additive() {
        assert!(is_additive(SCHEMA_V149));
        assert_eq!(
            SCHEMA_V149,
            "DEFINE FIELD IF NOT EXISTS enabled_signalled_at ON TABLE account_lock_report \
             TYPE option<datetime>;\n"
        );
    }

    /// #1102 — v148 adds one optional field.
    #[test]
    fn v148_is_additive() {
        assert!(is_additive(SCHEMA_V148));
        assert_eq!(
            SCHEMA_V148,
            "DEFINE FIELD IF NOT EXISTS address_history ON TABLE account_lock_report \
             TYPE option<array<object>> FLEXIBLE;\n"
        );
    }

    /// #1112 — v146 adds one optional field.
    #[test]
    fn v146_is_additive() {
        assert!(is_additive(SCHEMA_V146));
        assert_eq!(
            SCHEMA_V146,
            "DEFINE FIELD IF NOT EXISTS tokens_valid_after ON TABLE service_account \
             TYPE option<datetime>;\n"
        );
    }

    /// S5g-M2 — v145 adds one optional field.
    #[test]
    fn v145_is_additive() {
        assert!(is_additive(SCHEMA_V145));
        assert_eq!(
            SCHEMA_V145,
            "DEFINE FIELD IF NOT EXISTS no_password_version ON TABLE user TYPE option<int>;\n"
        );
    }

    /// F2 — v144 adds one optional field.
    #[test]
    fn v144_is_additive() {
        assert!(is_additive(SCHEMA_V144));
        assert_eq!(
            SCHEMA_V144,
            "DEFINE FIELD IF NOT EXISTS previous_status ON TABLE account_lock_report \
             TYPE option<string>;\n"
        );
    }

    /// LINK-MANAGED, F1 — v142 and v143 add one optional field each.
    #[test]
    fn v142_and_v143_are_additive() {
        for (schema, statement) in [
            (
                SCHEMA_V142,
                "DEFINE FIELD IF NOT EXISTS manages_accounts ON TABLE federation_config \
                 TYPE option<bool>;\n",
            ),
            (
                SCHEMA_V143,
                "DEFINE FIELD IF NOT EXISTS purpose_user_id ON TABLE federation_login_state \
                 TYPE option<string>;\n",
            ),
        ] {
            assert!(is_additive(schema));
            assert_eq!(schema, statement);
        }
    }

    /// H-063 — v141 adds two optional fields and touches nothing else.
    #[test]
    fn v141_is_additive() {
        assert!(is_additive(SCHEMA_V141));
        for statement in SCHEMA_V141.split(';').filter(|s| !s.trim().is_empty()) {
            assert!(
                statement.contains("ON TABLE oauth2_registration_token TYPE option<"),
                "{statement}"
            );
        }
    }

    /// CA-08 — v140 adds two optional fields and touches nothing else.
    #[test]
    fn v140_is_additive() {
        assert!(is_additive(SCHEMA_V140));
        for statement in SCHEMA_V140.split(';').filter(|s| !s.trim().is_empty()) {
            assert!(
                statement.contains("ON TABLE webhook TYPE option<"),
                "{statement}"
            );
        }
    }

    /// LINK-AT-SIGN-IN — v139 adds one table and touches nothing else.
    #[test]
    fn v139_is_additive() {
        assert!(is_additive(SCHEMA_V139));
        for statement in SCHEMA_V139.split(';').filter(|s| !s.trim().is_empty()) {
            assert!(statement.contains("federation_link_offer"), "{statement}");
        }
    }

    /// H-134 — v138 adds a table and three optional fields and touches
    /// nothing else.
    #[test]
    fn v138_is_additive() {
        assert!(is_additive(SCHEMA_V138));
        assert!(!SCHEMA_V138.contains("UNIQUE"));
        for statement in SCHEMA_V138.split(';') {
            if statement.contains("ON TABLE federation_login_state") {
                assert!(statement.contains("option<string>"), "{statement}");
            }
        }
    }

    /// H-105 — v137 adds one optional field and touches nothing else.
    #[test]
    fn v137_is_additive() {
        assert!(is_additive(SCHEMA_V137));
        assert!(SCHEMA_V137.contains("option<string>"));
    }

    /// H-073 — v136 adds one index and touches nothing else.
    #[test]
    fn v136_is_additive() {
        assert!(is_additive(SCHEMA_V136));
        assert!(!SCHEMA_V136.contains("UNIQUE"));
    }

    /// SCIM-SEARCH — v135 adds two indexes, neither of them unique.
    #[test]
    fn v135_is_additive() {
        assert!(is_additive(SCHEMA_V135));
        assert!(!SCHEMA_V135.contains("UNIQUE"));
    }

    /// S2 review N4 — v134 adds one optional field and touches nothing else.
    #[test]
    fn v134_is_additive() {
        assert!(is_additive(SCHEMA_V134));
    }

    /// H-009 — v133 adds one table and optional fields, and touches nothing else.
    #[test]
    fn v133_is_additive() {
        assert!(is_additive(SCHEMA_V133));
    }

    /// RS-1 — v130 only adds; v131 writes the derived column and nothing else,
    /// removes no row, and drops the old index after the backfill.
    #[test]
    fn v130_is_additive_and_v131_only_backfills_the_key_and_drops_the_old_index() {
        assert!(is_additive(SCHEMA_V130));
        let statements = migration_statements(SCHEMA_V131).expect("readable");
        assert_eq!(
            statements,
            [
                "UPDATE has_role SET scope_key = (resource_id ?? '') \
                 WHERE scope_key = NONE RETURN NONE",
                "REMOVE INDEX IF EXISTS idx_has_role_unique ON TABLE has_role",
            ]
        );
        assert!(!is_additive(SCHEMA_V131));
    }

    /// H-092 — v129 adds two optional fields and one table, `IF NOT EXISTS`,
    /// and restates, rewrites or backfills nothing.
    #[test]
    fn v129_is_additive_and_backfills_nothing() {
        for statement in SCHEMA_V129.split(';').map(str::trim) {
            assert!(
                statement.is_empty() || statement.contains(" IF NOT EXISTS "),
                "{statement}"
            );
        }
        for forbidden in ["UPDATE", "REMOVE", "DELETE", "OVERWRITE"] {
            assert!(!SCHEMA_V129.contains(forbidden), "{forbidden}");
        }
        assert!(is_additive(SCHEMA_V129));
    }

    /// U-bundle review — v128 adds two optional fields, `IF NOT EXISTS`, and
    /// restates, rewrites or backfills nothing.
    #[test]
    fn v128_is_additive_and_only_adds_two_optional_fields() {
        let statements: Vec<&str> = SCHEMA_V128
            .split(';')
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        assert_eq!(
            statements,
            [
                "DEFINE FIELD IF NOT EXISTS federation_provisioned_at ON TABLE user \
                 TYPE option<datetime>",
                "DEFINE FIELD IF NOT EXISTS revoked_at ON TABLE federation_link_invitation \
                 TYPE option<datetime>",
            ]
        );
        for forbidden in ["UPDATE", "REMOVE", "DELETE", "OVERWRITE", "DEFAULT"] {
            assert!(!SCHEMA_V128.contains(forbidden), "{forbidden} in v128");
        }
        assert!(is_additive(SCHEMA_V128));
    }

    /// U-2b — v127 adds one optional field to `federation_login_state` and
    /// defines the new `federation_link_invitation` table, `IF NOT EXISTS`,
    /// and restates or rewrites nothing.
    #[test]
    fn v127_is_additive() {
        for statement in SCHEMA_V127
            .split(';')
            .map(str::trim)
            .filter(|l| !l.is_empty())
        {
            assert!(
                statement.starts_with("DEFINE FIELD IF NOT EXISTS")
                    || statement.starts_with("DEFINE TABLE IF NOT EXISTS")
                    || statement.starts_with("DEFINE INDEX IF NOT EXISTS"),
                "not additive: {statement}"
            );
            assert!(
                statement.contains("federation_link_invitation")
                    || statement.contains(
                        "link_user_id ON TABLE federation_login_state TYPE option<string>"
                    ),
                "touches another table or is not optional: {statement}"
            );
        }
        for forbidden in ["UPDATE", "REMOVE", "DELETE", "OVERWRITE", "DEFAULT"] {
            assert!(!SCHEMA_V127.contains(forbidden), "{forbidden} in v127");
        }
        assert!(is_additive(SCHEMA_V127));
    }

    /// Wave-4 review of SB-13 (L1) — v126 only adds two optional fields to
    /// `organization`, `IF NOT EXISTS`, and restates or rewrites nothing.
    #[test]
    fn v126_is_additive_and_only_adds_organization_fields() {
        for statement in SCHEMA_V126
            .split(';')
            .map(str::trim)
            .filter(|l| !l.is_empty())
        {
            assert!(
                statement.starts_with("DEFINE FIELD IF NOT EXISTS"),
                "not additive: {statement}"
            );
            assert!(
                statement.contains("ON TABLE organization TYPE option<"),
                "touches another table or is not optional: {statement}"
            );
        }
        for forbidden in [
            "UPDATE",
            "REMOVE",
            "DELETE",
            "OVERWRITE",
            "DEFINE TABLE",
            "DEFAULT",
        ] {
            assert!(!SCHEMA_V126.contains(forbidden), "{forbidden} in v126");
        }
        assert!(is_additive(SCHEMA_V126));
    }

    /// O-7b — v125 only adds optional fields to `account_lock_report`,
    /// `IF NOT EXISTS`, and restates or rewrites nothing.
    #[test]
    fn v125_is_additive_and_only_adds_report_fields() {
        for statement in SCHEMA_V125
            .split(';')
            .map(str::trim)
            .filter(|l| !l.is_empty())
        {
            assert!(
                statement.starts_with("DEFINE FIELD IF NOT EXISTS"),
                "not additive: {statement}"
            );
            assert!(
                statement.contains("ON TABLE account_lock_report"),
                "touches another table: {statement}"
            );
        }
        for forbidden in ["UPDATE", "REMOVE", "DELETE", "OVERWRITE", "DEFINE TABLE"] {
            assert!(!SCHEMA_V125.contains(forbidden), "{forbidden} in v125");
        }
    }

    /// O-7 — v124 only defines its two new tables, `IF NOT EXISTS`, and
    /// restates or rewrites nothing.
    #[test]
    fn v124_is_additive_and_defines_only_its_two_tables() {
        for statement in SCHEMA_V124
            .split(';')
            .map(str::trim)
            .filter(|l| !l.is_empty())
        {
            assert!(
                statement.starts_with("DEFINE TABLE IF NOT EXISTS")
                    || statement.starts_with("DEFINE FIELD IF NOT EXISTS")
                    || statement.starts_with("DEFINE INDEX IF NOT EXISTS"),
                "not additive: {statement}"
            );
            assert!(
                statement.contains("email_change_notice")
                    || statement.contains("account_lock_report"),
                "touches another table: {statement}"
            );
        }
        for forbidden in ["UPDATE", "REMOVE", "DELETE", "OVERWRITE"] {
            assert!(!SCHEMA_V124.contains(forbidden), "{forbidden} in v124");
        }
    }

    /// SB-04 (C6) — v123 is the one provenance column on `oauth2_client`,
    /// defaulting to `false`, additive, with no backfill.
    #[test]
    fn v123_adds_only_the_registration_provenance_column() {
        let statements: Vec<&str> = SCHEMA_V123
            .split(';')
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        assert_eq!(statements.len(), 1);
        assert!(statements[0].contains(
            "registered_with_initial_access_token ON TABLE oauth2_client \
    TYPE bool DEFAULT false"
        ));
        for forbidden in ["UPDATE", "REMOVE", "DELETE", "OVERWRITE", "INDEX"] {
            assert!(
                !SCHEMA_V123.contains(forbidden),
                "v123 must not contain {forbidden}: additive DDL, no backfill"
            );
        }
        assert!(is_additive(SCHEMA_V123));
    }

    /// v122 widens the two `key_algorithm` assertions to the four
    /// `KeyAlgorithm` values, still names the two every existing row carries,
    /// and is DDL only.
    #[test]
    fn v122_admits_ecdsa_key_algorithms_and_backfills_nothing() {
        use axiam_core::models::certificate::KeyAlgorithm;
        let listed = KeyAlgorithm::ALL
            .iter()
            .map(|k| format!("'{}'", k.as_str()))
            .collect::<Vec<_>>()
            .join(", ");
        for table in ["ca_certificate", "certificate"] {
            // `\` + newline in the literal swallows the newline and the
            // indentation, so the statement reads as one line.
            let statement = format!(
                "DEFINE FIELD OVERWRITE key_algorithm ON TABLE {table} TYPE string \
                 ASSERT $value IN [{listed}]"
            );
            assert!(
                SCHEMA_V122.contains(&statement),
                "v122 must restate {table}.key_algorithm with every KeyAlgorithm value"
            );
        }
        assert!(SCHEMA_V122.contains("'Rsa4096', 'Ed25519'"));
        for forbidden in ["UPDATE", "REMOVE", "DELETE", "DEFAULT"] {
            assert!(!SCHEMA_V122.contains(forbidden), "v122 is DDL only");
        }
        assert!(!is_additive(SCHEMA_V122), "an OVERWRITE is not additive");
    }

    /// SA-43 (h08-authn-recovery) — v121 is the one optional
    /// `mfa_pending_secret` column on `user`, additive, no `DEFAULT`, no
    /// backfill.
    #[test]
    fn v121_adds_only_the_optional_pending_mfa_secret_column() {
        let statements: Vec<&str> = SCHEMA_V121
            .split(';')
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        assert_eq!(
            statements,
            ["DEFINE FIELD IF NOT EXISTS mfa_pending_secret ON TABLE user TYPE option<string>"],
        );
        assert!(is_additive(SCHEMA_V121));
    }

    /// SA-09 (N11) — v120 is the one optional `prior_status` column on
    /// `account_deletion`, additive, no `DEFAULT`, no backfill.
    #[test]
    fn v120_adds_only_the_optional_prior_status_column() {
        let statements: Vec<&str> = SCHEMA_V120
            .split(';')
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        assert_eq!(
            statements,
            [
                "DEFINE FIELD IF NOT EXISTS prior_status ON TABLE account_deletion TYPE option<string>"
            ],
        );
        assert!(is_additive(SCHEMA_V120));
    }

    /// SA-06 (N7, SR16-1) — v119 is the one optional `credential_version`
    /// column on `session`, additive, no `DEFAULT`, no backfill.
    #[test]
    fn v119_adds_only_the_optional_session_credential_version_column() {
        let statements: Vec<&str> = SCHEMA_V119
            .split(';')
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        assert_eq!(
            statements,
            ["DEFINE FIELD IF NOT EXISTS credential_version ON TABLE session TYPE option<int>"],
        );
        assert!(is_additive(SCHEMA_V119));
    }

    /// SA-06 (N7, SR3-1) — v118 is the one optional `credential_version`
    /// column on `user`, additive, no `DEFAULT`, no backfill.
    #[test]
    fn v118_adds_only_the_optional_credential_version_column() {
        let statements: Vec<&str> = SCHEMA_V118
            .split(';')
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        assert_eq!(
            statements,
            ["DEFINE FIELD IF NOT EXISTS credential_version ON TABLE user TYPE option<int>"],
        );
        assert!(is_additive(SCHEMA_V118));
    }

    /// SA-06 (N7) — v117 is the one optional `credential_changed_at` column on
    /// `user`, and nothing else: no `DEFAULT`, no backfill, no index.
    #[test]
    fn v117_adds_only_the_optional_credential_epoch_column() {
        let statements: Vec<&str> = SCHEMA_V117
            .split(';')
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        assert_eq!(
            statements,
            [
                "DEFINE FIELD IF NOT EXISTS credential_changed_at ON TABLE user \
              TYPE option<datetime>"
            ],
        );
        for forbidden in [
            "UPDATE",
            "REMOVE",
            "DELETE",
            "OVERWRITE",
            "DEFAULT ",
            "INDEX",
        ] {
            assert!(
                !SCHEMA_V117.contains(forbidden),
                "v117 must not contain {forbidden}: it is additive DDL with no backfill"
            );
        }
        assert!(is_additive(SCHEMA_V117));
    }

    /// SA-02 (N1) — v116 is the one optional `organization_id` column on
    /// `audit_log` and its index, and nothing else: no `DEFAULT`, no backfill
    /// (the audit log is append-only).
    #[test]
    fn v116_adds_only_the_system_audit_organization_column_and_index() {
        let statements: Vec<&str> = SCHEMA_V116
            .split(';')
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        assert_eq!(
            statements,
            [
                "DEFINE FIELD IF NOT EXISTS organization_id ON TABLE audit_log \
                 TYPE option<string>",
                "DEFINE INDEX IF NOT EXISTS idx_audit_tenant_org_time ON TABLE audit_log \
                 FIELDS tenant_id, organization_id, timestamp",
            ],
        );
        for forbidden in ["UPDATE", "REMOVE", "DELETE", "OVERWRITE", "DEFAULT "] {
            assert!(
                !SCHEMA_V116.contains(forbidden),
                "v116 must not contain {forbidden}: it is additive DDL with no backfill"
            );
        }
        assert!(is_additive(SCHEMA_V116));
    }

    /// #837/#838 — v114 is three optional columns on the two short-lived
    /// federation tables, and nothing else: no `DEFAULT`, no backfill, no index.
    #[test]
    fn v114_adds_only_the_browser_binding_and_reauthentication_columns() {
        let statements: Vec<&str> = SCHEMA_V114
            .split(';')
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        assert_eq!(
            statements,
            [
                "DEFINE FIELD IF NOT EXISTS browser_binding_hash ON TABLE federation_login_state \
                 TYPE option<string>",
                "DEFINE FIELD IF NOT EXISTS reauthenticate_after ON TABLE federation_login_state \
                 TYPE option<datetime>",
                "DEFINE FIELD IF NOT EXISTS browser_binding_hash ON TABLE sso_handoff_code \
                 TYPE option<string>",
            ],
        );
        for forbidden in [
            "UPDATE",
            "REMOVE",
            "DELETE",
            "OVERWRITE",
            "DEFAULT ",
            "INDEX",
        ] {
            assert!(
                !SCHEMA_V114.contains(forbidden),
                "v114 must not contain {forbidden}: it is additive DDL with no backfill"
            );
        }
        assert!(is_additive(SCHEMA_V114));
    }

    /// #844 — v115 is the three optional `lineage_id` columns and their
    /// tenant-scoped indexes, and nothing else: no `DEFAULT`, no backfill.
    #[test]
    fn v115_adds_only_the_lineage_columns_and_indexes() {
        let statements: Vec<&str> = SCHEMA_V115
            .split(';')
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        assert_eq!(statements.len(), 6, "{statements:?}");
        for table in ["session", "oauth2_refresh_token", "session_client"] {
            assert!(
                SCHEMA_V115.contains(&format!(
                    "DEFINE FIELD IF NOT EXISTS lineage_id ON TABLE {table} TYPE option<string>"
                )),
                "{table} gains an optional lineage_id"
            );
            assert!(
                SCHEMA_V115.contains(&format!("ON TABLE {table} FIELDS tenant_id, lineage_id")),
                "{table} indexes it under the tenant"
            );
        }
        for forbidden in ["UPDATE", "REMOVE", "DELETE", "OVERWRITE", "DEFAULT "] {
            assert!(
                !SCHEMA_V115.contains(forbidden),
                "v115 must not contain {forbidden}: it is additive DDL with no backfill"
            );
        }
        assert!(is_additive(SCHEMA_V115));
    }

    /// G-B (#817) — v113 is the one optional `default_idp` column on
    /// `oauth2_client`, and nothing else: no `DEFAULT`, no backfill, no index.
    #[test]
    fn v113_adds_only_the_client_default_idp_column() {
        let statements: Vec<&str> = SCHEMA_V113
            .split(';')
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        assert_eq!(
            statements,
            ["DEFINE FIELD IF NOT EXISTS default_idp ON TABLE oauth2_client TYPE option<string>"],
            "v113 defines the default_idp column and nothing else"
        );
        for forbidden in [
            "UPDATE",
            "REMOVE",
            "DELETE",
            "OVERWRITE",
            "DEFAULT ",
            "INDEX",
        ] {
            assert!(
                !SCHEMA_V113.contains(forbidden),
                "v113 must not contain {forbidden}: it is additive DDL with no backfill"
            );
        }
        assert!(is_additive(SCHEMA_V113));
    }

    /// #551, T-117 — v85 is the rule's window column and the window table,
    /// and nothing else.
    #[test]
    fn v85_adds_only_the_notification_window() {
        for statement in SCHEMA_V85.lines().filter(|l| l.starts_with("DEFINE")) {
            assert!(
                statement.contains("IF NOT EXISTS"),
                "v85 statements must be idempotent definitions: {statement}"
            );
            assert!(
                statement.contains("notification_window")
                    || statement.contains("window_minutes ON TABLE notification_rule"),
                "v85 defined something outside its scope: {statement}"
            );
        }
        assert!(SCHEMA_V85.contains("TYPE option<int>"));
        for forbidden in ["UPDATE", "REMOVE", "DELETE", "OVERWRITE"] {
            assert!(
                !SCHEMA_V85.contains(forbidden),
                "v85 must not contain {forbidden}: it is additive DDL only"
            );
        }
    }

    /// T-470 — v94 adds the forwarded-to-Vault stamp and rewrites no row.
    #[test]
    fn v94_adds_only_the_vault_revocation_stamp() {
        let statements: Vec<&str> = SCHEMA_V94
            .lines()
            .filter(|l| l.starts_with("DEFINE"))
            .collect();
        assert_eq!(
            statements,
            [
                "DEFINE FIELD IF NOT EXISTS vault_revoked_at ON TABLE certificate \
                 TYPE option<datetime>;"
            ]
        );
        for forbidden in ["UPDATE", "REMOVE", "DELETE", "OVERWRITE", "DEFAULT"] {
            assert!(
                !SCHEMA_V94.contains(forbidden),
                "v94 must not contain {forbidden}: it is additive DDL only"
            );
        }
    }

    /// #603 — v95 adds the Vault forward backoff columns and the index that
    /// serves the sweep, and rewrites no row.
    #[test]
    fn v95_adds_only_the_vault_forward_backoff() {
        let statements: Vec<&str> = SCHEMA_V95
            .split(';')
            .map(str::trim)
            .filter(|l| l.starts_with("DEFINE"))
            .collect();
        assert_eq!(
            statements,
            [
                "DEFINE FIELD IF NOT EXISTS vault_forward_attempts ON TABLE certificate \
                 TYPE option<int>",
                "DEFINE FIELD IF NOT EXISTS vault_forward_last_error ON TABLE certificate \
                 TYPE option<string>",
                "DEFINE FIELD IF NOT EXISTS vault_next_attempt_at ON TABLE certificate \
                 TYPE option<datetime>",
                "DEFINE INDEX IF NOT EXISTS idx_certificate_vault_forward ON TABLE certificate \
                 FIELDS vault_revoked_at, vault_next_attempt_at",
            ]
        );
        for forbidden in ["UPDATE", "REMOVE", "DELETE", "OVERWRITE", "DEFAULT"] {
            assert!(
                !SCHEMA_V95.contains(forbidden),
                "v95 must not contain {forbidden}: it is additive DDL only"
            );
        }
    }

    /// #612 — v96 gives `ca_certificate` the leaf table's Vault forwarding
    /// columns and index (v94, v95), and rewrites no row.
    #[test]
    fn v96_adds_only_the_ca_vault_forward_columns() {
        let statements: Vec<&str> = SCHEMA_V96
            .split(';')
            .map(str::trim)
            .filter(|l| l.starts_with("DEFINE"))
            .collect();
        assert_eq!(
            statements,
            [
                "DEFINE FIELD IF NOT EXISTS vault_revoked_at ON TABLE ca_certificate \
                 TYPE option<datetime>",
                "DEFINE FIELD IF NOT EXISTS vault_forward_attempts ON TABLE ca_certificate \
                 TYPE option<int>",
                "DEFINE FIELD IF NOT EXISTS vault_forward_last_error ON TABLE ca_certificate \
                 TYPE option<string>",
                "DEFINE FIELD IF NOT EXISTS vault_next_attempt_at ON TABLE ca_certificate \
                 TYPE option<datetime>",
                "DEFINE INDEX IF NOT EXISTS idx_ca_certificate_vault_forward ON TABLE \
                 ca_certificate FIELDS vault_revoked_at, vault_next_attempt_at",
            ]
        );
        for forbidden in ["UPDATE", "REMOVE", "DELETE", "OVERWRITE", "DEFAULT"] {
            assert!(
                !SCHEMA_V96.contains(forbidden),
                "v96 must not contain {forbidden}: it is additive DDL only"
            );
        }
    }

    /// #610 — v97 gives `tenant` the purge claim's one column, and rewrites no
    /// row.
    #[test]
    fn v97_adds_only_the_tenant_purge_claim() {
        let statements: Vec<&str> = SCHEMA_V97
            .split(';')
            .map(str::trim)
            .filter(|l| l.starts_with("DEFINE"))
            .collect();
        assert_eq!(
            statements,
            ["DEFINE FIELD IF NOT EXISTS purge_claimed_at ON TABLE tenant TYPE option<datetime>"]
        );
        for forbidden in ["UPDATE", "REMOVE", "DELETE", "OVERWRITE", "DEFAULT"] {
            assert!(
                !SCHEMA_V97.contains(forbidden),
                "v97 must not contain {forbidden}: it is additive DDL only"
            );
        }
    }

    /// #533 — v98 gives `certificate` the user binding and its index, and
    /// rewrites no row (D-6: no backfill from `metadata.user_id`).
    #[test]
    fn v98_adds_only_the_certificate_user_binding() {
        let statements: Vec<&str> = SCHEMA_V98
            .split(';')
            .map(str::trim)
            .filter(|l| l.starts_with("DEFINE"))
            .collect();
        assert_eq!(
            statements,
            [
                "DEFINE FIELD IF NOT EXISTS user_id ON TABLE certificate TYPE option<string>",
                "DEFINE INDEX IF NOT EXISTS idx_certificate_tenant_user ON TABLE certificate \
                 FIELDS tenant_id, user_id",
            ]
        );
        for forbidden in ["UPDATE", "REMOVE", "DELETE", "OVERWRITE", "DEFAULT"] {
            assert!(
                !SCHEMA_V98.contains(forbidden),
                "v98 must not contain {forbidden}: it is additive DDL only"
            );
        }
    }

    /// #653 — v99 records each certificate's serial and makes it unique under
    /// its issuer, and rewrites no row (no backfill: pairs that already share a
    /// serial keep `serial = NONE` and cannot fail the index build).
    #[test]
    fn v99_adds_only_the_certificate_serial_and_its_unique_indexes() {
        let statements: Vec<&str> = SCHEMA_V99
            .split(';')
            .map(str::trim)
            .filter(|l| l.starts_with("DEFINE"))
            .collect();
        assert_eq!(
            statements,
            [
                "DEFINE FIELD IF NOT EXISTS serial ON TABLE certificate TYPE option<string>",
                "DEFINE INDEX IF NOT EXISTS idx_certificate_issuer_serial ON TABLE certificate \
                 FIELDS issuer_ca_id, serial UNIQUE",
                "DEFINE FIELD IF NOT EXISTS serial ON TABLE ca_certificate TYPE option<string>",
                "DEFINE INDEX IF NOT EXISTS idx_ca_certificate_parent_serial ON TABLE \
                 ca_certificate FIELDS parent_ca_id, serial UNIQUE",
            ]
        );
        for forbidden in ["UPDATE", "REMOVE", "DELETE", "OVERWRITE", "DEFAULT"] {
            assert!(
                !SCHEMA_V99.contains(forbidden),
                "v99 must not contain {forbidden}: it is additive DDL only"
            );
        }
    }

    /// #563 (the Live profile), W6.1 — v100 defines the three network tables, their fields
    /// and their indexes, every one idempotently, touches no existing table,
    /// and rewrites no row.
    #[test]
    fn v100_adds_only_the_network_tables() {
        let statements: Vec<&str> = SCHEMA_V100
            .split(';')
            .map(str::trim)
            .filter(|l| l.starts_with("DEFINE"))
            .collect();
        assert!(!statements.is_empty());
        for statement in &statements {
            assert!(
                statement.contains("IF NOT EXISTS"),
                "v100 statements must be idempotent definitions: {statement}"
            );
            assert!(
                statement.split_whitespace().any(|word| [
                    "network_segment",
                    "reply_profile",
                    "network_policy"
                ]
                .contains(&word)),
                "v100 defined something outside its three tables: {statement}"
            );
        }
        for table in ["network_segment", "reply_profile", "network_policy"] {
            assert!(
                SCHEMA_V100.contains(&format!("DEFINE TABLE IF NOT EXISTS {table} SCHEMAFULL")),
                "{table} must be a new SCHEMAFULL table"
            );
        }
        for forbidden in [
            "UPDATE",
            "REMOVE",
            "DELETE",
            "OVERWRITE",
            "CREATE",
            "INSERT",
        ] {
            assert!(
                !SCHEMA_V100.contains(forbidden),
                "v100 must not contain {forbidden}: it is additive DDL only"
            );
        }
    }

    /// The atomicity audit's single-use items — v102 binds an email
    /// verification token to its address, admits the WebAuthn assertion kind
    /// to the replay store (widening, never narrowing, v81's list), and stores
    /// a credential's signature counter; nothing else.
    #[test]
    fn v102_adds_only_the_single_use_bindings() {
        let statements: Vec<String> = SCHEMA_V102
            .split(';')
            .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
            .filter(|l| !l.is_empty())
            .collect();
        assert_eq!(
            statements,
            [
                "DEFINE FIELD IF NOT EXISTS email ON TABLE email_verification_token \
                 TYPE option<string>",
                "DEFINE FIELD OVERWRITE kind ON TABLE oauth2_proof_replay TYPE string \
                 ASSERT $value IN ['client_assertion', 'dpop_proof', 'ciba_request_object', \
                 'webauthn_assertion']",
                "DEFINE FIELD IF NOT EXISTS sign_count ON TABLE webauthn_credential \
                 TYPE option<int>",
            ],
            "v102 defines the bindings and nothing else"
        );
        // Every kind a row may carry, the new one included.
        for kind in [
            axiam_core::repository::ProofKind::ClientAssertion,
            axiam_core::repository::ProofKind::DpopProof,
            axiam_core::repository::ProofKind::CibaRequestObject,
            axiam_core::repository::ProofKind::WebauthnAssertion,
        ] {
            assert!(SCHEMA_V102.contains(&format!("'{}'", kind.as_str())));
        }
    }

    /// #689 — v108 is the two pending-record markers, each defined
    /// idempotently, and nothing else: no existing field redefined, no row
    /// rewritten, and the new table keyed by id with no `tenant_id` field (it
    /// must outlive its tenant's purge until it is recorded).
    #[test]
    fn v108_adds_only_the_pending_record_markers() {
        let statements: Vec<&str> = SCHEMA_V108
            .split(';')
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        assert_eq!(
            statements,
            [
                "DEFINE FIELD IF NOT EXISTS erasure_audit_pending ON TABLE user \
                 TYPE option<datetime>",
                "DEFINE INDEX IF NOT EXISTS idx_user_erasure_audit_pending ON TABLE user \
                 FIELDS erasure_audit_pending",
                "DEFINE TABLE IF NOT EXISTS tenant_purge_pending SCHEMAFULL",
                "DEFINE FIELD IF NOT EXISTS orphan ON TABLE tenant_purge_pending TYPE bool",
                "DEFINE FIELD IF NOT EXISTS audit_exported_through ON TABLE \
                 tenant_purge_pending TYPE option<datetime>",
                "DEFINE FIELD IF NOT EXISTS audit_rows_deleted ON TABLE tenant_purge_pending \
                 TYPE int",
                "DEFINE FIELD IF NOT EXISTS audit_rows_kept ON TABLE tenant_purge_pending \
                 TYPE int",
                "DEFINE FIELD IF NOT EXISTS purged_at ON TABLE tenant_purge_pending \
                 TYPE datetime",
                "DEFINE FIELD IF NOT EXISTS claimed_at ON TABLE tenant_purge_pending \
                 TYPE option<datetime>",
            ],
            "v108 defines the two markers and nothing else"
        );
        for forbidden in [
            "UPDATE",
            "REMOVE",
            "DELETE",
            "OVERWRITE",
            "DEFAULT",
            "tenant_id",
        ] {
            assert!(
                !SCHEMA_V108.contains(forbidden),
                "v108 must not contain {forbidden}"
            );
        }
    }

    fn v109_statements() -> Vec<&'static str> {
        SCHEMA_V109
            .split(';')
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect()
    }

    /// #676 — on `rate_limit_bucket`, v109 is the sweep's `updated_at` index,
    /// defined idempotently, and nothing else; and the whole migration is
    /// additive: no `UPDATE`, `REMOVE`, `DELETE`, `OVERWRITE` or backfill.
    #[test]
    fn v109_adds_only_the_sweep_index() {
        let on_buckets: Vec<&str> = v109_statements()
            .into_iter()
            .filter(|s| s.contains("rate_limit_bucket"))
            .collect();
        assert_eq!(
            on_buckets,
            ["DEFINE INDEX IF NOT EXISTS rate_limit_bucket_updated_at \
                 ON TABLE rate_limit_bucket FIELDS updated_at"],
            "v109 defines the index on the buckets and nothing else"
        );
        for forbidden in ["UPDATE", "REMOVE", "DELETE", "OVERWRITE"] {
            assert!(
                !SCHEMA_V109.contains(forbidden),
                "v109 must not contain {forbidden}: it is additive DDL only"
            );
        }
    }

    /// #681 — v109 also gives the refresh token its optional `dpop_jkt`,
    /// defined idempotently and backfilled by nothing, and those two
    /// statements are the whole migration.
    #[test]
    fn v109_adds_the_refresh_tokens_optional_dpop_jkt_and_nothing_else() {
        assert_eq!(
            v109_statements(),
            [
                "DEFINE INDEX IF NOT EXISTS rate_limit_bucket_updated_at \
                 ON TABLE rate_limit_bucket FIELDS updated_at",
                "DEFINE FIELD IF NOT EXISTS dpop_jkt ON TABLE oauth2_refresh_token \
                 TYPE option<string>",
            ],
            "v109 defines the index and the field and nothing else"
        );
    }

    /// G-C (#818) — v110 is the refresh-reuse setting's column, optional and
    /// asserted to the model's two spellings, and the per-session index the
    /// revocation selects on; nothing else, and nothing backfilled (an absent
    /// value reads as the default, `revoke_session`).
    /// G-A (#816) — v111 is the `native_login` block's three optional
    /// columns on `federation_config`, and nothing else: no index, no
    /// `DEFAULT`, nothing backfilled (an absent value reads as the disabled
    /// default).
    #[test]
    fn v111_adds_only_the_native_login_columns() {
        let statements: Vec<&str> = SCHEMA_V111
            .split(';')
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        assert_eq!(
            statements,
            [
                "DEFINE FIELD IF NOT EXISTS native_login_enabled ON TABLE federation_config\n    \
                 TYPE option<bool>",
                "DEFINE FIELD IF NOT EXISTS native_login_client_ids ON TABLE \
                 federation_config\n    TYPE option<array<string>>",
                "DEFINE FIELD IF NOT EXISTS native_login_max_token_age_secs ON TABLE \
                 federation_config\n    TYPE option<int>",
            ],
            "v111 defines the three native_login columns and nothing else"
        );
        for forbidden in [
            "UPDATE",
            "REMOVE",
            "DELETE",
            "OVERWRITE",
            "DEFAULT",
            "INDEX",
        ] {
            assert!(
                !SCHEMA_V111.contains(forbidden),
                "v111 must not contain {forbidden}: it is additive DDL with no backfill"
            );
        }
        assert!(is_additive(SCHEMA_V111));
    }

    /// G-A (#816, D-N10, D-N19) — v112 is the native sign-in replay table,
    /// its fields and its two indexes, and nothing else: every statement
    /// `DEFINE … IF NOT EXISTS` (#729), the uniqueness on exactly
    /// `(issuer, token_hash)` — deployment-wide, so no `tenant_id` field —
    /// no existing table touched.
    #[test]
    fn v112_adds_only_the_native_sign_in_replay_table() {
        let statements: Vec<String> = SCHEMA_V112
            .split(';')
            .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
            .filter(|l| !l.is_empty())
            .collect();
        assert_eq!(
            statements,
            [
                "DEFINE TABLE IF NOT EXISTS federation_id_token_replay SCHEMAFULL",
                "DEFINE FIELD IF NOT EXISTS issuer ON TABLE federation_id_token_replay \
                 TYPE string",
                "DEFINE FIELD IF NOT EXISTS token_hash ON TABLE federation_id_token_replay \
                 TYPE string",
                "DEFINE FIELD IF NOT EXISTS expires_at ON TABLE federation_id_token_replay \
                 TYPE datetime",
                "DEFINE FIELD IF NOT EXISTS created_at ON TABLE federation_id_token_replay \
                 TYPE datetime DEFAULT time::now()",
                "DEFINE INDEX IF NOT EXISTS idx_federation_id_token_replay_uniq ON TABLE \
                 federation_id_token_replay COLUMNS issuer, token_hash UNIQUE",
                "DEFINE INDEX IF NOT EXISTS idx_federation_id_token_replay_expires_at ON TABLE \
                 federation_id_token_replay COLUMNS expires_at",
            ],
            "v112 defines the replay table and nothing else"
        );
        for forbidden in [
            "UPDATE",
            "REMOVE",
            "DELETE",
            "OVERWRITE",
            "oauth2_proof_replay",
        ] {
            assert!(
                !SCHEMA_V112.contains(forbidden),
                "v112 must not contain {forbidden}: it adds one table and touches no other"
            );
        }
        assert!(is_additive(SCHEMA_V112));
    }

    #[test]
    fn v110_adds_only_the_refresh_reuse_setting_and_the_session_index() {
        let statements: Vec<&str> = SCHEMA_V110
            .split(';')
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        assert_eq!(
            statements,
            [
                "DEFINE FIELD IF NOT EXISTS oauth2_refresh_reuse_response ON TABLE \
                 security_settings\n    TYPE option<string> ASSERT $value = NONE OR $value IN \
                 ['revoke_session', 'refuse']",
                "DEFINE INDEX IF NOT EXISTS idx_refresh_token_session ON TABLE \
                 oauth2_refresh_token\n    COLUMNS tenant_id, session_id",
            ],
            "v110 defines the setting's column and the index and nothing else"
        );
        for forbidden in ["UPDATE", "REMOVE", "DELETE", "OVERWRITE", "DEFAULT"] {
            assert!(
                !SCHEMA_V110.contains(forbidden),
                "v110 must not contain {forbidden}: it is additive DDL with no backfill"
            );
        }
        assert!(is_additive(SCHEMA_V110));
    }

    /// Item 11 of the 1.1.0 atomicity audit — v107 is the deletion request's
    /// purge claim, an optional field defined idempotently, and nothing else.
    #[test]
    fn v107_adds_only_the_purge_claim() {
        let statements: Vec<&str> = SCHEMA_V107
            .split(';')
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        assert_eq!(
            statements,
            [
                "DEFINE FIELD IF NOT EXISTS purge_claimed_at ON TABLE account_deletion \
                 TYPE option<datetime>"
            ],
            "v107 defines the claim and nothing else"
        );
    }

    /// Item 10 of the 1.1.0 atomicity audit — v106 is the tenant row's
    /// opaque/directory epoch, an optional field defined idempotently, and
    /// nothing else.
    #[test]
    fn v106_adds_only_the_opaque_directory_epoch() {
        let statements: Vec<&str> = SCHEMA_V106
            .split(';')
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        assert_eq!(
            statements,
            ["DEFINE FIELD IF NOT EXISTS opaque_directory_epoch ON TABLE tenant TYPE option<int>"],
            "v106 defines the counter and nothing else"
        );
    }

    /// Item 8 of the 1.1.0 atomicity audit — v105 is the tenant row's
    /// hierarchy epoch, an optional field defined idempotently, and nothing
    /// else.
    #[test]
    fn v105_adds_only_the_hierarchy_epoch() {
        let statements: Vec<&str> = SCHEMA_V105
            .split(';')
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        assert_eq!(
            statements,
            ["DEFINE FIELD IF NOT EXISTS hierarchy_epoch ON TABLE tenant TYPE option<int>"],
            "v105 defines the counter and nothing else"
        );
    }

    /// Item 7 of the 1.1.0 atomicity audit — v104 is the user row's mail
    /// epoch, an optional field defined idempotently, and nothing else.
    #[test]
    fn v104_adds_only_the_mail_epoch() {
        let statements: Vec<&str> = SCHEMA_V104
            .split(';')
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        assert_eq!(
            statements,
            ["DEFINE FIELD IF NOT EXISTS mail_epoch ON TABLE user TYPE option<int>"],
            "v104 defines the counter and nothing else"
        );
    }

    /// Item 6 of the 1.1.0 atomicity audit — v103 is the tenant row's client
    /// quota epoch, an optional field defined idempotently, and nothing else.
    #[test]
    fn v103_adds_only_the_client_quota_epoch() {
        let statements: Vec<&str> = SCHEMA_V103
            .split(';')
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        assert_eq!(
            statements,
            ["DEFINE FIELD IF NOT EXISTS client_quota_epoch ON TABLE tenant TYPE option<int>"],
            "v103 defines the counter and nothing else"
        );
    }

    /// #701 (R110W6-04) — v101 is the role row's two epochs, optional fields
    /// defined idempotently, and nothing else.
    #[test]
    fn v101_adds_only_the_role_epochs() {
        let statements: Vec<&str> = SCHEMA_V101
            .split(';')
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        assert_eq!(
            statements,
            [
                "DEFINE FIELD IF NOT EXISTS grant_epoch ON TABLE role TYPE option<int>",
                "DEFINE FIELD IF NOT EXISTS holder_epoch ON TABLE role TYPE option<int>"
            ],
            "v101 defines the two counters and nothing else"
        );
    }

    /// The tables some migration gives `field`, minus the tables a migration
    /// removes again (`srp_credential`).
    fn tables_defining(field: &str) -> std::collections::BTreeSet<String> {
        let mut defined = std::collections::BTreeSet::new();
        let mut removed = std::collections::BTreeSet::new();
        for migration in MIGRATIONS {
            let words: Vec<&str> = migration.sql.split_whitespace().collect();
            for (i, pair) in words.windows(2).enumerate() {
                let rest = &words[i + 2..];
                let skip = |rest: &[&str]| {
                    rest.iter()
                        .position(|w| !matches!(*w, "IF" | "NOT" | "EXISTS" | "OVERWRITE"))
                        .unwrap_or(rest.len())
                };
                if pair == ["DEFINE", "FIELD"] {
                    let rest = &rest[skip(rest)..];
                    if rest.first() != Some(&field) || rest.get(1) != Some(&"ON") {
                        continue;
                    }
                    let rest = &rest[2..];
                    let rest = if rest.first() == Some(&"TABLE") {
                        &rest[1..]
                    } else {
                        rest
                    };
                    if let Some(table) = rest.first() {
                        defined.insert(table.trim_end_matches(';').to_string());
                    }
                } else if pair == ["REMOVE", "TABLE"] {
                    let rest = &rest[skip(rest)..];
                    if let Some(table) = rest.first() {
                        removed.insert(table.trim_end_matches(';').to_string());
                    }
                }
            }
        }
        defined.difference(&removed).cloned().collect()
    }

    /// #523 (D-4) — the schema-scan pin: every table with a `tenant_id` field,
    /// and every table keyed by `scope`/`scope_id`, is in the tenant purge,
    /// keyed the way its rows name their tenant; and the purge names no table
    /// the schema does not scope to a tenant. A tenant-scoped table added
    /// without a purge step fails here instead of outliving its tenant.
    #[test]
    fn every_tenant_scoped_table_is_purged() {
        use crate::repository::tenant_purge::{Retain, TENANT_PURGE_ORDER, TenantKey};

        // The two exemptions, and why. R1W1-01: a revoked certificate or
        // signing CA is the evidence its issuer's revocation list is read
        // from, across tenants, by issuer (T-102). Deleting it with its tenant
        // took it off the list and made it valid again outside AXIAM, so these
        // two tables keep revoked rows until `not_after` and lose everything
        // else. R1W1-04 (#602, D-5): the purge deletes only the audit rows the
        // export the deletion required holds; later ones, and the signatures
        // over them, stay for the audit retention sweep (T-119), which deletes
        // by age whatever tenant a row names. Any other table that keeps a row
        // would outlive its tenant.
        const KEEPS_REVOCATION_EVIDENCE: [&str; 2] = ["certificate", "ca_certificate"];

        let by_tenant = tables_defining("tenant_id");
        let by_scope = tables_defining("scope_id");
        assert!(by_tenant.contains("user") && by_tenant.contains("session"));
        assert!(by_scope.contains("email_config"));
        assert!(
            !by_tenant.contains("srp_credential"),
            "a removed table is not purged"
        );

        let mut seen = std::collections::BTreeSet::new();
        for step in TENANT_PURGE_ORDER {
            assert!(seen.insert(step.table), "{} is purged twice", step.table);
            let expected = if by_tenant.contains(step.table) {
                TenantKey::TenantId
            } else if by_scope.contains(step.table) {
                TenantKey::Scope
            } else {
                panic!(
                    "{} is purged but no migration scopes it to a tenant",
                    step.table
                );
            };
            assert_eq!(step.key, expected, "{} is keyed wrongly", step.table);
            let allowed = match step.retain {
                Retain::Nothing => {
                    !KEEPS_REVOCATION_EVIDENCE.contains(&step.table)
                        && !["audit_log", "audit_signature"].contains(&step.table)
                }
                Retain::RevokedUntilExpiry { .. } => {
                    KEEPS_REVOCATION_EVIDENCE.contains(&step.table)
                }
                Retain::AfterExport => step.table == "audit_log",
                Retain::CoveringKeptEntries => step.table == "audit_signature",
            };
            assert!(
                allowed,
                "{}: only the certificate tables (revocation evidence) and the audit \
                 tables (rows no export holds) may keep rows past the purge, and they must",
                step.table
            );
        }
        for table in by_tenant.iter().chain(by_scope.iter()) {
            assert!(
                seen.contains(table.as_str()),
                "{table} is tenant-scoped but not in TENANT_PURGE_ORDER: a deleted \
                 tenant's rows would survive the purge (#523)"
            );
        }
    }

    /// #530 (P23W3-07) — v93 adds the optional SAML metadata signing
    /// certificate and rewrites no row: every existing config keeps fetching
    /// unchecked metadata until an operator sets one.
    #[test]
    fn v93_adds_only_the_metadata_signing_certificate() {
        let statements: Vec<&str> = SCHEMA_V93
            .lines()
            .filter(|l| l.starts_with("DEFINE"))
            .collect();
        assert_eq!(
            statements,
            [
                "DEFINE FIELD IF NOT EXISTS idp_metadata_signing_cert_pem ON TABLE federation_config \
              TYPE option<string>;"
            ]
        );
        for forbidden in ["UPDATE", "REMOVE", "DELETE", "OVERWRITE", "DEFAULT"] {
            assert!(
                !SCHEMA_V93.contains(forbidden),
                "v93 must not contain {forbidden}: it is additive DDL only"
            );
        }
    }

    /// #531 (D-3) — v92 adds the SAML SHA-1 escape hatch, `false` by default,
    /// and rewrites no row: every existing config refuses SHA-1.
    #[test]
    fn v92_adds_only_the_sha1_escape_hatch() {
        let statements: Vec<&str> = SCHEMA_V92
            .lines()
            .filter(|l| l.starts_with("DEFINE"))
            .collect();
        assert_eq!(
            statements,
            [
                "DEFINE FIELD IF NOT EXISTS allow_sha1_signatures ON TABLE federation_config \
              TYPE bool DEFAULT false;"
            ]
        );
        for forbidden in ["UPDATE", "REMOVE", "DELETE", "OVERWRITE"] {
            assert!(
                !SCHEMA_V92.contains(forbidden),
                "v92 must not contain {forbidden}: it is additive DDL only"
            );
        }
    }

    /// #523 (D-4) — v91 adds the tenant tombstone column and its index, and
    /// rewrites no row: every existing tenant stays live.
    #[test]
    fn v91_adds_only_the_tenant_tombstone() {
        for statement in SCHEMA_V91.lines().filter(|l| l.starts_with("DEFINE")) {
            assert!(
                statement.contains("IF NOT EXISTS"),
                "v91 statements must be idempotent definitions: {statement}"
            );
            assert!(
                statement.contains("ON TABLE tenant ") && statement.contains("deleted_at"),
                "v91 defined something outside its scope: {statement}"
            );
        }
        assert!(SCHEMA_V91.contains("deleted_at ON TABLE tenant TYPE option<datetime>"));
        for forbidden in ["UPDATE", "REMOVE", "DELETE", "OVERWRITE"] {
            assert!(
                !SCHEMA_V91.contains(forbidden),
                "v91 must not contain {forbidden}: it is additive DDL only"
            );
        }
    }

    /// #565 (T-102) — v90 adds the revocation date to both certificate tables
    /// and the two indexes the revocation list reads, and rewrites no row.
    #[test]
    fn v90_adds_only_the_revocation_date_and_its_indexes() {
        for statement in SCHEMA_V90.lines().filter(|l| l.starts_with("DEFINE")) {
            assert!(
                statement.contains("IF NOT EXISTS"),
                "v90 statements must be idempotent definitions: {statement}"
            );
        }
        for table in ["certificate", "ca_certificate"] {
            assert!(SCHEMA_V90.contains(&format!(
                "revoked_at ON TABLE {table} TYPE option<datetime>"
            )));
        }
        for forbidden in ["UPDATE", "REMOVE", "DELETE", "OVERWRITE"] {
            assert!(
                !SCHEMA_V90.contains(forbidden),
                "v90 must not contain {forbidden}: it is additive DDL only"
            );
        }
    }

    /// W5 F4 review, T-418 — v84 is one optional column on the SCIM delivery
    /// state and nothing else.
    #[test]
    fn v84_adds_only_the_failure_notification_claim() {
        for statement in SCHEMA_V84.lines().filter(|l| l.starts_with("DEFINE")) {
            assert!(
                statement.contains("IF NOT EXISTS"),
                "v84 statements must be idempotent definitions: {statement}"
            );
            assert!(
                statement.contains("failure_notified_at"),
                "v84 defined something outside its scope: {statement}"
            );
        }
        assert!(SCHEMA_V84.contains("ON TABLE scim_target_state"));
        assert!(SCHEMA_V84.contains("TYPE option<datetime>"));
        for forbidden in ["UPDATE", "REMOVE", "DELETE", "OVERWRITE"] {
            assert!(
                !SCHEMA_V84.contains(forbidden),
                "v84 must not contain {forbidden}: it is additive DDL only"
            );
        }
    }

    /// T23.8.1 / G-8 — v83 is the additive lease table and nothing else.
    #[test]
    fn v83_defines_only_the_minimal_profile_lease() {
        for statement in SCHEMA_V83.lines().filter(|l| l.starts_with("DEFINE")) {
            assert!(
                statement.contains("IF NOT EXISTS"),
                "v83 statements must be idempotent definitions: {statement}"
            );
            assert!(
                statement.contains("minimal_profile_lease"),
                "v83 defined something outside its scope: {statement}"
            );
        }
        for forbidden in ["UPDATE", "REMOVE", "DELETE", "OVERWRITE"] {
            assert!(
                !SCHEMA_V83.contains(forbidden),
                "v83 must not contain {forbidden}: it is additive DDL only"
            );
        }
    }

    /// T23.7.2 / G-7 — v82 widens the template-kind ASSERT by exactly the CIBA
    /// approval mail, keeping every earlier kind.
    #[test]
    fn v82_admits_the_ciba_approval_template_kind_and_keeps_the_others() {
        for kind in [
            "activation",
            "password_reset",
            "mfa_setup_reminder",
            "admin_notification",
            "deletion_scheduled",
            "export_ready",
            "ciba_approval",
        ] {
            assert!(SCHEMA_V82.contains(&format!("'{kind}'")), "{kind}");
        }
        assert!(SCHEMA_V82.contains("DEFINE FIELD OVERWRITE kind ON TABLE email_template"));
    }

    /// T23.7.1 / G-7 — v80 adds the CIBA client metadata columns and the
    /// pending-request store additively, with the unique hash index, the
    /// erasure index and the expiry index the sweep reads, and stores no
    /// `auth_req_id` in clear.
    #[test]
    fn v80_defines_the_ciba_request_store_additively() {
        assert!(SCHEMA_V80.contains("DEFINE TABLE IF NOT EXISTS ciba_request SCHEMAFULL"));
        assert!(SCHEMA_V80.contains(
            "idx_ciba_request_hash ON TABLE ciba_request\n    COLUMNS auth_req_id_hash UNIQUE"
        ));
        assert!(SCHEMA_V80.contains(
            "idx_ciba_request_tenant_user ON TABLE ciba_request\n    COLUMNS tenant_id, user_id"
        ));
        assert!(
            SCHEMA_V80
                .contains("idx_ciba_request_expires ON TABLE ciba_request\n    COLUMNS expires_at")
        );
        assert!(
            SCHEMA_V80
                .contains("$value IN ['pending', 'approved', 'denied', 'expired', 'redeemed']")
        );
        assert!(SCHEMA_V80.contains("$value = NONE OR $value IN ['poll', 'ping']"));
        for forbidden in ["UPDATE", "REMOVE", "DELETE", "OVERWRITE", "CREATE"] {
            assert!(
                !SCHEMA_V80.contains(forbidden),
                "v80 must not contain {forbidden}: it is additive DDL only"
            );
        }
        for statement in SCHEMA_V80
            .split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            assert!(
                statement.starts_with("DEFINE TABLE IF NOT EXISTS")
                    || statement.starts_with("DEFINE FIELD IF NOT EXISTS")
                    || statement.starts_with("DEFINE INDEX IF NOT EXISTS"),
                "v80 statements must be idempotent definitions"
            );
            assert!(
                statement.contains("ciba_request") || statement.contains("backchannel_"),
                "v80 defined something outside its scope: {statement}"
            );
        }
        // The identifier is stored only as a digest.
        assert!(!SCHEMA_V80.contains("FIELD IF NOT EXISTS auth_req_id ON"));
        assert!(!SCHEMA_V80.contains("client_notification_token"));
    }

    /// v80 takes the next number and keeps v79 as it was.
    #[test]
    fn v80_follows_v79_in_the_registry() {
        let names: Vec<(u32, &str)> = MIGRATIONS
            .iter()
            .filter(|m| (79..=80).contains(&m.version))
            .map(|m| (m.version, m.name))
            .collect();
        assert_eq!(
            names,
            vec![(79, "scim_target"), (80, "ciba_backchannel_authentication")]
        );
    }

    /// T23.6.1 / D-57, D-58 — v79 adds the target registry, the link rows and
    /// the delivery state, additively, with the two unique indexes the link is
    /// defined by and a tenant index on each table.
    #[test]
    fn v79_defines_the_scim_target_tables_additively() {
        for table in ["scim_target", "scim_target_link", "scim_target_state"] {
            assert!(
                SCHEMA_V79.contains(&format!("DEFINE TABLE IF NOT EXISTS {table} SCHEMAFULL")),
                "{table}"
            );
            assert!(
                SCHEMA_V79.contains(&format!("idx_{table}_tenant ON TABLE {table}")),
                "{table} has a tenant index"
            );
        }
        // D-57: a resource is linked once per target, and a downstream id
        // belongs to one resource.
        assert!(SCHEMA_V79.contains(
            "idx_scim_target_link_resource ON TABLE scim_target_link\n    COLUMNS target_id, resource_type, axiam_id UNIQUE"
        ));
        assert!(SCHEMA_V79.contains(
            "idx_scim_target_link_downstream ON TABLE scim_target_link\n    COLUMNS target_id, resource_type, downstream_id UNIQUE"
        ));
        assert!(SCHEMA_V79.contains("$value IN ['bearer', 'oauth2_client_credentials']"));
        assert!(SCHEMA_V79.contains("$value IN ['all_users', 'groups']"));
        assert!(SCHEMA_V79.contains("$value IN ['username', 'email']"));
        assert!(SCHEMA_V79.contains("$value IN ['deactivate', 'delete']"));
        assert!(SCHEMA_V79.contains("$value IN ['user', 'group']"));
        assert!(SCHEMA_V79.contains("$value IN ['active', 'deprovisioned']"));
        for forbidden in ["UPDATE", "REMOVE", "DELETE", "OVERWRITE", "CREATE"] {
            assert!(
                !SCHEMA_V79.contains(forbidden),
                "v79 must not contain {forbidden}: it is additive DDL only"
            );
        }
        for statement in SCHEMA_V79
            .split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            assert!(
                statement.starts_with("DEFINE TABLE IF NOT EXISTS")
                    || statement.starts_with("DEFINE FIELD IF NOT EXISTS")
                    || statement.starts_with("DEFINE INDEX IF NOT EXISTS"),
                "v79 statements must be idempotent definitions"
            );
            assert!(
                statement.contains("scim_target"),
                "v79 defined something outside its tables: {statement}"
            );
        }
    }

    /// D-57: the credential is stored only as ciphertext and nonce; the link
    /// rows hold ids and a digest, no attribute of a person.
    #[test]
    fn v79_stores_the_credential_sealed_and_no_attribute_of_a_person() {
        assert!(SCHEMA_V79.contains("cred_ciphertext ON TABLE scim_target"));
        assert!(SCHEMA_V79.contains("cred_nonce ON TABLE scim_target"));
        for forbidden in [
            "password",
            "bearer_token",
            "client_secret",
            "display_name",
            "given_name",
            "family_name",
            "phone",
        ] {
            assert!(!SCHEMA_V79.contains(forbidden), "{forbidden}");
        }
    }

    /// v79 takes the next number and keeps v78 as it was.
    #[test]
    fn v79_follows_v78_in_the_registry() {
        let names: Vec<(u32, &str)> = MIGRATIONS
            .iter()
            .filter(|m| (78..=79).contains(&m.version))
            .map(|m| (m.version, m.name))
            .collect();
        assert_eq!(names, vec![(78, "ssf_step_up"), (79, "scim_target")]);
    }

    /// T23.5.3 / D-53 (1) — v78 adds the step-up record additively, one row per
    /// `(tenant, user)`, with the expiry index the sweep reads.
    #[test]
    fn v78_defines_the_step_up_record_additively() {
        assert!(SCHEMA_V78.contains("DEFINE TABLE IF NOT EXISTS ssf_step_up SCHEMAFULL"));
        assert!(SCHEMA_V78.contains(
            "idx_ssf_step_up_user ON TABLE ssf_step_up\n    COLUMNS tenant_id, user_id UNIQUE"
        ));
        assert!(
            SCHEMA_V78
                .contains("idx_ssf_step_up_expires ON TABLE ssf_step_up\n    COLUMNS expires_at")
        );
        assert!(SCHEMA_V78.contains("$value IN ['urn:axiam:acr:1fa', 'urn:axiam:acr:mfa']"));
        for forbidden in ["UPDATE", "REMOVE", "DELETE", "OVERWRITE", "CREATE"] {
            assert!(
                !SCHEMA_V78.contains(forbidden),
                "v78 must not contain {forbidden}: it is additive DDL only"
            );
        }
        for statement in SCHEMA_V78
            .split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            assert!(
                statement.starts_with("DEFINE TABLE IF NOT EXISTS")
                    || statement.starts_with("DEFINE FIELD IF NOT EXISTS")
                    || statement.starts_with("DEFINE INDEX IF NOT EXISTS"),
                "v78 statements must be idempotent definitions"
            );
            assert!(
                statement.contains("ssf_step_up"),
                "v78 defined something outside its table: {statement}"
            );
        }
        // No credential, no address.
        for forbidden in ["email", "token", "password", "secret"] {
            assert!(!SCHEMA_V78.contains(forbidden), "{forbidden}");
        }
    }

    /// v78 takes the next number and keeps v77 as it was.
    #[test]
    fn v78_follows_v77_in_the_registry() {
        let names: Vec<(u32, &str)> = MIGRATIONS
            .iter()
            .filter(|m| (77..=78).contains(&m.version))
            .map(|m| (m.version, m.name))
            .collect();
        assert_eq!(names, vec![(77, "ssf_transmitter"), (78, "ssf_step_up")]);
    }

    /// T23.5.2 / D-45, D-47, D-48 — v77 adds the stream registry, the event
    /// buffer and the settings switch, additively, with the deployment-wide
    /// audience index and the buffer's one-row-per-`jti` index.
    #[test]
    fn v77_defines_the_ssf_tables_and_the_switch_additively() {
        assert!(SCHEMA_V77.contains(
            "oidc_ssf_enabled ON TABLE security_settings\n    TYPE option<bool> DEFAULT false"
        ));
        for table in ["ssf_stream", "ssf_event_buffer"] {
            assert!(
                SCHEMA_V77.contains(&format!("DEFINE TABLE IF NOT EXISTS {table} SCHEMAFULL")),
                "{table}"
            );
        }
        // D-47: the audience is unique across tenants, not per tenant.
        assert!(
            SCHEMA_V77.contains(
                "idx_ssf_stream_audience ON TABLE ssf_stream\n    COLUMNS audience UNIQUE"
            )
        );
        // D-48: one row per (tenant, stream, jti).
        assert!(SCHEMA_V77.contains(
            "idx_ssf_event_buffer_jti ON TABLE ssf_event_buffer\n    COLUMNS tenant_id, stream_id, jti UNIQUE"
        ));
        assert!(SCHEMA_V77.contains("$value IN ['enabled', 'paused', 'disabled']"));
        assert!(SCHEMA_V77.contains("$value IN ['push', 'poll']"));
        assert!(SCHEMA_V77.contains("$value IN ['iss_sub', 'email']"));
        assert!(SCHEMA_V77.contains("$value IN ['admin', 'receiver']"));
        for forbidden in ["UPDATE", "REMOVE", "DELETE", "OVERWRITE", "CREATE"] {
            assert!(
                !SCHEMA_V77.contains(forbidden),
                "v77 must not contain {forbidden}: it is additive DDL only"
            );
        }
        for statement in SCHEMA_V77
            .split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            assert!(
                statement.starts_with("DEFINE TABLE IF NOT EXISTS")
                    || statement.starts_with("DEFINE FIELD IF NOT EXISTS")
                    || statement.starts_with("DEFINE INDEX IF NOT EXISTS"),
                "v77 statements must be idempotent definitions"
            );
            assert!(
                statement.contains("ssf_stream")
                    || statement.contains("ssf_event_buffer")
                    || statement.contains("oidc_ssf_enabled ON TABLE security_settings"),
                "v77 defined something outside its tables: {statement}"
            );
        }
    }

    /// T-391 — the push header is stored only as ciphertext and nonce; there is
    /// no plaintext column, and the buffer holds unsigned events, not SETs.
    #[test]
    fn v77_stores_the_push_header_sealed_and_no_signed_token() {
        assert!(SCHEMA_V77.contains("auth_header_ciphertext ON TABLE ssf_stream"));
        assert!(SCHEMA_V77.contains("auth_header_nonce ON TABLE ssf_stream"));
        for forbidden in [
            "authorization_header ON TABLE",
            "auth_header ON TABLE",
            "set_jws",
            "signed_set",
            "password",
        ] {
            assert!(!SCHEMA_V77.contains(forbidden), "{forbidden}");
        }
    }

    /// v77 takes the next number and keeps v76 as it was.
    #[test]
    fn v77_follows_v76_in_the_registry() {
        let names: Vec<(u32, &str)> = MIGRATIONS
            .iter()
            .filter(|m| (76..=77).contains(&m.version))
            .map(|m| (m.version, m.name))
            .collect();
        assert_eq!(
            names,
            vec![(76, "saml_single_logout"), (77, "ssf_transmitter")]
        );
    }

    /// T23.2.4 / D-37, D-39 — v76 adds the participant record and the logout run,
    /// additively, with the two unique indexes the participant record is defined
    /// by and the replay guard the run is.
    #[test]
    fn v76_defines_the_participant_record_and_the_logout_run_additively() {
        for table in ["saml_sp_session", "saml_logout_run"] {
            assert!(
                SCHEMA_V76.contains(&format!("DEFINE TABLE IF NOT EXISTS {table} SCHEMAFULL")),
                "{table}"
            );
        }
        // D-37: one row per (tenant, session, SP), and an index no two rows of one
        // SP share.
        assert!(SCHEMA_V76.contains(
            "idx_saml_sp_session_participant ON TABLE saml_sp_session
    COLUMNS tenant_id, session_id, sp_id UNIQUE"
        ));
        assert!(SCHEMA_V76.contains(
            "idx_saml_sp_session_index ON TABLE saml_sp_session
    COLUMNS tenant_id, sp_id, session_index UNIQUE"
        ));
        // D-38: the replay guard of a LogoutRequest ID, per tenant.
        assert!(SCHEMA_V76.contains(
            "idx_saml_logout_run_replay ON TABLE saml_logout_run
    COLUMNS tenant_id, replay_key UNIQUE"
        ));
        assert!(SCHEMA_V76.contains("array::len($value) <= 32"));
        assert!(SCHEMA_V76.contains("$value IN ['active', 'finished']"));
        for forbidden in ["UPDATE", "REMOVE", "DELETE", "OVERWRITE", "CREATE"] {
            assert!(
                !SCHEMA_V76.contains(forbidden),
                "v76 must not contain {forbidden}: it is additive DDL only"
            );
        }
        for statement in SCHEMA_V76
            .split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            assert!(
                statement.starts_with("DEFINE TABLE IF NOT EXISTS")
                    || statement.starts_with("DEFINE FIELD IF NOT EXISTS")
                    || statement.starts_with("DEFINE INDEX IF NOT EXISTS"),
                "v76 statements must be idempotent definitions"
            );
            assert!(
                statement.contains("saml_sp_session") || statement.contains("saml_logout_run"),
                "v76 defined something outside its two tables: {statement}"
            );
        }
    }

    /// T-383 — the run stores a digest of the outbound request `ID`, never the
    /// `ID`, and holds no `NameID`; the participant record holds no credential.
    #[test]
    fn v76_stores_digests_and_record_ids_only_where_it_must() {
        assert!(SCHEMA_V76.contains(
            "current_request_hash ON TABLE saml_logout_run TYPE option<string>
    ASSERT $value = NONE OR string::len($value) = 64"
        ));
        for forbidden in [
            "current_request_id",
            "outbound_id",
            "request_id ON TABLE saml_logout_run TYPE string",
        ] {
            assert!(!SCHEMA_V76.contains(forbidden), "{forbidden}");
        }
        let run_part = &SCHEMA_V76[SCHEMA_V76
            .find("DEFINE TABLE IF NOT EXISTS saml_logout_run")
            .unwrap()..];
        assert!(
            !run_part.contains("name_id"),
            "the run's queue is record ids: no NameID is copied into it"
        );
        for credential in ["password", "secret", "key_material", "private"] {
            assert!(
                !SCHEMA_V76.contains(credential),
                "v76 must hold no {credential}"
            );
        }
    }

    /// v76 takes the next number and keeps v75 as it was.
    #[test]
    fn v76_follows_v75_in_the_registry() {
        let names: Vec<(u32, &str)> = MIGRATIONS
            .iter()
            .filter(|m| (75..=76).contains(&m.version))
            .map(|m| (m.version, m.name))
            .collect();
        assert_eq!(
            names,
            vec![(75, "directory_sync_state"), (76, "saml_single_logout")]
        );
    }

    /// T23.3.5 / D-31 — v75 adds one table, additively, one row per tenant, with
    /// no personal data column and the last result held to the four spellings.
    #[test]
    fn v75_defines_the_directory_sync_state_table_additively() {
        assert!(SCHEMA_V75.contains("DEFINE TABLE IF NOT EXISTS directory_sync_state SCHEMAFULL"));
        assert!(SCHEMA_V75.contains(
            "idx_directory_sync_state_tenant ON TABLE directory_sync_state \
    COLUMNS tenant_id UNIQUE"
        ));
        assert!(
            SCHEMA_V75.contains("$value IN ['ok', 'partial', 'failed', 'safety_valve']"),
            "last_result must be held to DirectorySyncResult's spellings"
        );
        assert!(SCHEMA_V75.contains("array::len($value) <= 5000"));
        for forbidden in ["UPDATE", "REMOVE", "DELETE", "OVERWRITE", "CREATE"] {
            assert!(
                !SCHEMA_V75.contains(forbidden),
                "v75 must not contain {forbidden}: it is additive DDL only"
            );
        }
        // Nothing but the new table: every statement is about it.
        for statement in SCHEMA_V75
            .split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            assert!(
                statement.starts_with("DEFINE TABLE IF NOT EXISTS")
                    || statement.starts_with("DEFINE FIELD IF NOT EXISTS")
                    || statement.starts_with("DEFINE INDEX IF NOT EXISTS"),
                "v75 statements must be idempotent definitions"
            );
            assert!(
                statement.contains("directory_sync_state"),
                "v75 defined something outside its own table: {statement}"
            );
        }
        // No column that could hold a name, an address or a DN.
        for column in ["username", "email", "display", "dn "] {
            assert!(!SCHEMA_V75.contains(column), "v75 must hold no {column}");
        }
    }

    /// v75 takes the next number and keeps the three before it as they were.
    #[test]
    fn v75_follows_v74_in_the_registry() {
        let names: Vec<(u32, &str)> = MIGRATIONS
            .iter()
            .filter(|m| (74..=75).contains(&m.version))
            .map(|m| (m.version, m.name))
            .collect();
        assert_eq!(
            names,
            vec![
                (74, "directory_group_mapping"),
                (75, "directory_sync_state")
            ]
        );
    }

    /// T23.3.4 / D-30 — v74 adds the mapping table to the directory row and the
    /// owner marker to the membership edge, both optional so that every row and
    /// edge written before it reads as "no mapping" and "manual".
    #[test]
    fn v74_adds_the_mapping_table_and_the_membership_owner_additively() {
        // The table: optional, empty by default, capped at 500, typed members.
        assert!(SCHEMA_V74.contains(
            "group_mappings ON TABLE directory_config \
    TYPE option<array<object>> DEFAULT []"
        ));
        assert!(SCHEMA_V74.contains("array::len($value) <= 500"));
        assert!(
            SCHEMA_V74.contains("group_mappings.*.directory_group_dn ON TABLE directory_config")
        );
        assert!(SCHEMA_V74.contains("group_mappings.*.group_id ON TABLE directory_config"));
        // The owner marker: absent reads as manual, `directory` is the only
        // other state the datastore will hold.
        assert!(SCHEMA_V74.contains("source ON TABLE member_of TYPE option<string>"));
        assert!(SCHEMA_V74.contains("ASSERT $value = NONE OR $value = 'directory'"));
        // Nothing is backfilled and nothing older is redefined: a row written
        // before v74 must read exactly as it did.
        for forbidden in ["UPDATE", "REMOVE", "DELETE", "OVERWRITE", "CREATE"] {
            assert!(
                !SCHEMA_V74.contains(forbidden),
                "v74 must not contain {forbidden}: it is additive DDL only"
            );
        }
        for statement in SCHEMA_V74
            .split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            assert!(
                statement.starts_with("DEFINE FIELD IF NOT EXISTS"),
                "v74 statements must be idempotent field definitions"
            );
        }
    }

    /// D-30 — v74 touches only the two tables it is about, and v72 and v73 keep
    /// the numbers they were given: this wave's migrations are extended by
    /// nothing older.
    #[test]
    fn v74_touches_only_the_directory_row_and_the_membership_edge() {
        for statement in SCHEMA_V74
            .split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            assert!(
                statement.contains("ON TABLE directory_config")
                    || statement.contains("ON TABLE member_of"),
                "v74 defined something outside its two tables: {statement}"
            );
        }
        let names: Vec<(u32, &str)> = MIGRATIONS
            .iter()
            .filter(|m| (72..=75).contains(&m.version))
            .map(|m| (m.version, m.name))
            .collect();
        assert_eq!(
            names,
            vec![
                (72, "saml_identity_provider"),
                (73, "saml_pending_authn_request"),
                (74, "directory_group_mapping"),
                (75, "directory_sync_state"),
            ]
        );
    }

    /// T23.2.3 — v73 adds one table, additively, whose two unique indexes are
    /// the replay guard and the handle, and which stores digests only.
    #[test]
    fn v73_defines_the_pending_authn_request_table_additively() {
        assert!(SCHEMA_V73.contains("DEFINE TABLE IF NOT EXISTS saml_authn_request SCHEMAFULL"));
        assert!(SCHEMA_V73.contains(
            "idx_saml_authn_request_replay ON TABLE saml_authn_request
    COLUMNS tenant_id, replay_key UNIQUE"
        ));
        assert!(SCHEMA_V73.contains(
            "idx_saml_authn_request_handle ON TABLE saml_authn_request
    COLUMNS handle_hash UNIQUE"
        ));
        assert!(SCHEMA_V73.contains("ASSERT $value IN ['pending', 'consumed']"));
        // Digests only: no column could hold a raw handle or binding value.
        for forbidden in [
            "EXISTS handle ON",
            "EXISTS binding ON",
            "handle_value",
            "binding_value",
        ] {
            assert!(!SCHEMA_V73.contains(forbidden), "{forbidden}");
        }
        for forbidden in ["UPDATE", "REMOVE", "DELETE", "OVERWRITE"] {
            assert!(
                !SCHEMA_V73.contains(forbidden),
                "v73 must not contain {forbidden}: it is additive DDL only"
            );
        }
        for statement in SCHEMA_V73
            .split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            assert!(
                statement.starts_with("DEFINE") && statement.contains("IF NOT EXISTS"),
                "v73 statements must be idempotent DEFINEs"
            );
        }
    }

    /// T23.2.1 — the SP registry table has no `sign_assertions` column, asserts
    /// its enumerations, and is unique per tenant on the entity id.
    #[test]
    fn v72_defines_the_service_provider_registry() {
        assert!(SCHEMA_V72.contains("DEFINE TABLE IF NOT EXISTS saml_service_provider SCHEMAFULL"));
        assert!(SCHEMA_V72.contains(
            "idx_saml_sp_tenant_entity ON TABLE saml_service_provider
    COLUMNS tenant_id, entity_id UNIQUE"
        ));
        assert!(
            !SCHEMA_V72.contains("sign_assertions"),
            "assertions are signed always: there must be no column to turn that off"
        );
        for spelling in [
            "'http_post', 'http_redirect'",
            "'persistent', 'email_address'",
        ] {
            assert!(
                SCHEMA_V72.contains(spelling),
                "missing assertion {spelling}"
            );
        }
    }

    /// D-21 — v72 does **not** widen the `cert_type` assertion: the SAML signing
    /// leaf is not a `certificate` row, and the datastore keeps refusing it.
    #[test]
    fn v72_leaves_the_certificate_type_assertion_alone() {
        assert!(!SCHEMA_V72.contains("cert_type"));
        assert!(SCHEMA_V67.contains("['User', 'Service', 'Device', 'Server']"));
    }

    /// D-21 — the signing credential is its own table (not a `certificate`
    /// row), its key column is bytes and optional (retiring clears it), and
    /// the one-active/one-next rule is a unique index over a computed slot.
    #[test]
    fn v72_defines_the_idp_credential_with_a_database_enforced_slot() {
        assert!(SCHEMA_V72.contains("DEFINE TABLE IF NOT EXISTS saml_idp_credential SCHEMAFULL"));
        assert!(SCHEMA_V72.contains(
            "encrypted_private_key ON TABLE saml_idp_credential
    TYPE option<bytes>"
        ));
        assert!(SCHEMA_V72.contains(
            "idx_saml_idp_credential_slot ON TABLE saml_idp_credential
    COLUMNS slot UNIQUE"
        ));
        assert!(SCHEMA_V72.contains("ASSERT $value IN ['active', 'next', 'retired']"));
        // A later custodian must not need a migration: the custody column is
        // not an enumeration.
        let custody = SCHEMA_V72
            .split("key_custody ON TABLE saml_idp_credential")
            .nth(1)
            .and_then(|rest| rest.split(';').next())
            .expect("key_custody field");
        assert!(!custody.contains("IN ["), "custody must not be enumerated");
        // No plaintext-key column of any spelling.
        for forbidden in ["private_key_pem", "key_pem", "plaintext"] {
            assert!(
                !SCHEMA_V72.contains(forbidden),
                "no plaintext key column: {forbidden}"
            );
        }
    }

    /// T23.2.1 — v72 is additive DDL only and defaults the IdP switch to off.
    #[test]
    fn v72_is_additive_and_defaults_the_saml_idp_to_off() {
        assert!(SCHEMA_V72.contains(
            "oidc_saml_idp_enabled ON TABLE security_settings\n    TYPE option<bool> DEFAULT false"
        ));
        for forbidden in ["UPDATE", "REMOVE", "DELETE", "OVERWRITE"] {
            assert!(
                !SCHEMA_V72.contains(forbidden),
                "v72 must not contain {forbidden}: it is additive DDL only"
            );
        }
        for statement in SCHEMA_V72
            .split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            assert!(
                statement.starts_with("DEFINE") && statement.contains("IF NOT EXISTS"),
                "v72 statements must be idempotent DEFINEs"
            );
        }
    }

    /// T23.3.2 — v71 adds one optional column and one unique index to `user`
    /// and rewrites no row: an absent marker is how every existing account is
    /// recognised as a local one.
    #[test]
    fn v71_adds_the_directory_marker_additively() {
        assert!(SCHEMA_V71.contains("directory_external_id ON TABLE user TYPE option<string>"));
        assert!(SCHEMA_V71.contains(
            "idx_user_tenant_directory_external_id ON TABLE user \
    COLUMNS tenant_id, directory_external_id UNIQUE"
        ));
        for forbidden in ["UPDATE", "REMOVE", "DELETE", "OVERWRITE"] {
            assert!(
                !SCHEMA_V71.contains(forbidden),
                "v71 must not contain {forbidden}: it is additive DDL only"
            );
        }
        for statement in SCHEMA_V71
            .split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            assert!(
                statement.starts_with("DEFINE") && statement.contains("IF NOT EXISTS"),
                "v71 statements must be idempotent DEFINEs"
            );
        }
    }

    /// T23.3.1 — v70 adds one table and one unique index and touches nothing
    /// that exists: no tenant has a directory until an administrator makes one,
    /// so there is nothing to backfill, and the bind secret has no plaintext
    /// column at all.
    #[test]
    fn v70_adds_the_directory_config_table_additively() {
        assert!(SCHEMA_V70.contains("DEFINE TABLE IF NOT EXISTS directory_config SCHEMAFULL"));
        assert!(SCHEMA_V70.contains(
            "idx_directory_config_tenant ON TABLE directory_config \
    COLUMNS tenant_id UNIQUE"
        ));
        for column in ["bind_secret_ciphertext", "bind_secret_nonce"] {
            assert!(
                SCHEMA_V70.contains(&format!("{column} ON TABLE directory_config TYPE string")),
                "v70 must define {column} as a required string"
            );
        }
        assert!(
            !SCHEMA_V70.contains("bind_secret ON") && !SCHEMA_V70.contains("bind_password"),
            "v70 must not define a plaintext bind secret column"
        );
        for forbidden in ["UPDATE", "REMOVE", "DELETE", "OVERWRITE"] {
            assert!(
                !SCHEMA_V70.contains(forbidden),
                "v70 must not contain {forbidden}: it is additive DDL only"
            );
        }
        // Every statement is either the table, a field or the index, and every
        // one of them is `IF NOT EXISTS`, so the migration is re-runnable.
        for statement in SCHEMA_V70
            .split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            assert!(
                statement.starts_with("DEFINE") && statement.contains("IF NOT EXISTS"),
                "v70 statements must be idempotent DEFINEs"
            );
        }
    }

    /// T23.4.1 — v69 adds one optional column to `oauth2_client` and rewrites no
    /// row: an absent hash is how a client with no management token (admin,
    /// CIMD, pre-v69 DCR) is recognised, so a backfill would mint credentials
    /// nobody holds.
    #[test]
    fn v69_adds_the_registration_access_token_hash_and_backfills_nothing() {
        assert!(SCHEMA_V69.contains(
            "registration_access_token_hash ON TABLE oauth2_client \
    TYPE option<string>"
        ));
        assert_eq!(SCHEMA_V69.matches("DEFINE FIELD").count(), 1);
        for forbidden in ["UPDATE", "REMOVE", "DELETE", "DEFINE INDEX", "DEFAULT"] {
            assert!(
                !SCHEMA_V69.contains(forbidden),
                "v69 must not contain {forbidden}: it is additive, optional DDL only"
            );
        }
    }

    /// X7.2 / D-9 — v68 adds three optional columns to one table and rewrites
    /// no row: an absent `auth_time` is how a pre-v68 refresh token is
    /// recognised, so a backfill would destroy the signal.
    #[test]
    fn v68_adds_three_optional_columns_and_backfills_nothing() {
        for definition in [
            "auth_time ON TABLE oauth2_refresh_token TYPE option<datetime>",
            "acr ON TABLE oauth2_refresh_token TYPE option<string>",
            "amr ON TABLE oauth2_refresh_token TYPE option<array<string>>",
        ] {
            assert!(
                SCHEMA_V68.contains(definition),
                "v68 must define {definition}"
            );
        }
        assert_eq!(SCHEMA_V68.matches("DEFINE FIELD").count(), 3);
        for forbidden in ["UPDATE", "REMOVE", "DELETE", "DEFINE INDEX", "DEFAULT"] {
            assert!(
                !SCHEMA_V68.contains(forbidden),
                "v68 must not contain {forbidden}: it is additive, optional DDL only"
            );
        }
    }

    /// T22.14 — v67 widens one assertion and adds one optional column; it
    /// rewrites no row, and the widened assertion still names the three
    /// values every existing certificate carries.
    #[test]
    fn v67_admits_server_certificates_and_backfills_nothing() {
        assert!(
            SCHEMA_V67.contains("['User', 'Service', 'Device', 'Server']"),
            "v67 must restate the cert_type assertion with all four values"
        );
        assert!(SCHEMA_V67.contains(
            "cert_server_allowed_names ON TABLE security_settings TYPE option<array<string>>"
        ));
        for forbidden in ["UPDATE", "REMOVE", "DELETE", "DEFAULT"] {
            assert!(
                !SCHEMA_V67.contains(forbidden),
                "v67 must not contain {forbidden}: it is DDL only"
            );
        }
    }

    /// T22.11 — v66 adds one optional column to `has_role` and nothing else.
    /// Optional is the whole compatibility argument: an absent flag reads as
    /// `true`, so a backfill would be a rewrite of every assignment in every
    /// tenant to the value it already means.
    #[test]
    fn v66_adds_the_inherit_column_and_backfills_nothing() {
        assert!(
            SCHEMA_V66.contains("inherit ON TABLE has_role TYPE option<bool>"),
            "v66 must define the optional inherit column on has_role"
        );
        for forbidden in ["UPDATE", "REMOVE", "DELETE", "DEFAULT"] {
            assert!(
                !SCHEMA_V66.contains(forbidden),
                "v66 must not contain {forbidden}: it is additive DDL only"
            );
        }
    }

    /// T21.4 — v64 adds two columns to an existing table and one new table,
    /// and the things that would make it a behaviour change rather than an
    /// addition are asserted absent: an `UPDATE` (a backfill of
    /// `last_authorized_at` would tell the sweeper every existing client was
    /// used today) and a `REMOVE`.
    ///
    /// The `managed_by` default is asserted by value rather than merely
    /// present: `admin` is what makes every pre-T21.4 row keep its FAPI
    /// eligibility, its consent exemption and its immunity from the sweeper,
    /// and a default of anything else would quietly change all three.
    #[test]
    fn v64_defaults_every_existing_client_to_admin_and_backfills_nothing() {
        for definition in [
            "managed_by ON TABLE oauth2_client TYPE string DEFAULT 'admin'",
            "last_authorized_at ON TABLE oauth2_client TYPE option<datetime>",
            "DEFINE TABLE IF NOT EXISTS oauth2_registration_token SCHEMAFULL",
            "token_hash ON TABLE oauth2_registration_token TYPE string",
            "used_at ON TABLE oauth2_registration_token TYPE option<datetime>",
            // Reserved and never written in this build — see the model. The
            // column is defined so that RFC 7592 needs no migration, and
            // `option<string>` is what an always-absent value must be.
            "used_by_client_id ON TABLE oauth2_registration_token TYPE option<string>",
        ] {
            assert!(
                SCHEMA_V64.contains(definition),
                "v64 must define {definition}"
            );
        }
        for forbidden in ["UPDATE", "REMOVE", "DELETE"] {
            assert!(
                !SCHEMA_V64.contains(forbidden),
                "v64 must not contain {forbidden}: it is additive DDL only"
            );
        }
    }

    /// The registration token's handle is the lookup key of an
    /// **unauthenticated** request, so two rows sharing one would be two
    /// credentials with one name and the single-use CAS would spend whichever
    /// the datastore happened to return.
    #[test]
    fn v64_makes_the_registration_token_hash_unique() {
        assert!(
            SCHEMA_V64.contains("idx_oauth2_registration_token_hash")
                && SCHEMA_V64.contains("FIELDS token_hash UNIQUE"),
            "the initial access token's hash must be uniquely indexed"
        );
    }

    /// Nothing in the new table holds a secret or a policy. The handle is
    /// stored as a hash, and what a registration may ask for is read from the
    /// tenant's settings when the token is spent — never frozen into the token
    /// at minting time, which would let a policy tightened yesterday be
    /// bypassed by a token minted the day before.
    #[test]
    fn v64_stores_no_plaintext_handle_and_no_frozen_policy() {
        for forbidden in ["token_plaintext", "scopes", "allowed_resources", "secret"] {
            assert!(
                !SCHEMA_V64.contains(&format!("{forbidden} ON TABLE oauth2_registration_token")),
                "the initial access token must not carry {forbidden}"
            );
        }
    }

    /// T21.3 — v63 adds one allow-list and three optional columns, and the
    /// things that would make it a behaviour change rather than an addition
    /// are asserted absent: a non-optional column on a grant table (which
    /// would claim an audience for every in-flight code), an `UPDATE` (which
    /// would be a backfill inventing one), and an index (which none of these
    /// columns is a search key for).
    #[test]
    fn v63_is_additive_and_defaults_to_todays_behaviour() {
        for definition in [
            "allowed_resources ON TABLE oauth2_client TYPE array DEFAULT []",
            "allowed_resources.* ON TABLE oauth2_client TYPE string",
            "resource ON TABLE oauth2_auth_code TYPE option<string>",
            "resource ON TABLE oauth2_refresh_token TYPE option<string>",
            "resource ON TABLE device_grant TYPE option<string>",
        ] {
            assert!(
                SCHEMA_V63.contains(definition),
                "v63 must define {definition}"
            );
        }
        for forbidden in ["UPDATE", "REMOVE", "DEFINE INDEX", "DELETE"] {
            assert!(
                !SCHEMA_V63.contains(forbidden),
                "v63 must not contain {forbidden}: it is additive DDL only"
            );
        }
        assert_eq!(
            SCHEMA_V63.matches("DEFINE FIELD").count(),
            5,
            "v63 defines exactly the five fields above"
        );
        // The three grant columns are optional, so no row written before this
        // migration has to be rewritten to satisfy them (I1/I2).
        assert_eq!(
            SCHEMA_V63.matches("TYPE option<string>").count(),
            3,
            "each grant-table column must be optional"
        );
    }

    /// T-39/T-143 — v62 is one new table and nothing else. The things that
    /// would make it dangerous are asserted absent: any write to an existing
    /// table (a backfill would invent revocations), and any column beyond the
    /// two the feed needs — a user id or a tenant id here would turn a public,
    /// unauthenticated document into a disclosure.
    #[test]
    fn v62_adds_the_revocation_table_and_touches_nothing_else() {
        for definition in [
            "DEFINE TABLE IF NOT EXISTS revoked_session SCHEMAFULL",
            "sid_hash ON TABLE revoked_session TYPE string",
            "expires_at ON TABLE revoked_session TYPE datetime",
            "idx_revoked_session_hash ON TABLE revoked_session",
        ] {
            assert!(
                SCHEMA_V62.contains(definition),
                "v62 must define {definition}"
            );
        }
        for forbidden in ["UPDATE", "DELETE", "OVERWRITE", "REMOVE"] {
            assert!(
                !SCHEMA_V62.contains(forbidden),
                "v62 must touch no existing data; found {forbidden}"
            );
        }
        assert_eq!(
            SCHEMA_V62.matches("DEFINE FIELD").count(),
            2,
            "the feed stores a hash and an expiry. A third column is a \
             disclosure decision and must be argued, not added"
        );
        for never in ["user_id", "tenant_id", "subject", "sid ", "session_id"] {
            assert!(
                !SCHEMA_V62.contains(never),
                "{never} must not be stored: the feed is public and \
                 unauthenticated, and unlinkability is a property of what is \
                 stored rather than of who may read it"
            );
        }
    }

    /// T-241 — v61 is one additive, optional column and nothing else, on the
    /// table v59's column already lives on the other side of. The three things
    /// that would make it dangerous are the three asserted absent: a backfill
    /// (which would claim a claims request no existing grant made), a
    /// non-optional column (which would make every pre-v61 refresh token
    /// unreadable, locking out every live session) and an index (which a
    /// column read from a row already found by `token_hash` has no query for).
    #[test]
    fn v61_carries_the_claims_request_onto_the_refresh_token_additively() {
        assert!(
            SCHEMA_V61.contains(
                "requested_userinfo_claims ON TABLE oauth2_refresh_token \
                 TYPE option<array>"
            ),
            "v61 must define requested_userinfo_claims as an optional array"
        );
        assert!(
            SCHEMA_V61
                .contains("requested_userinfo_claims.* ON TABLE oauth2_refresh_token TYPE string"),
            "v61 must type the array members, as v59 does"
        );
        for forbidden in [
            "UPDATE",
            "DELETE",
            "DEFAULT",
            "OVERWRITE",
            "DEFINE INDEX",
            "REMOVE",
        ] {
            assert!(
                !SCHEMA_V61.contains(forbidden),
                "v61 must stay additive; found {forbidden}"
            );
        }
        assert_eq!(
            SCHEMA_V61.matches("DEFINE FIELD").count(),
            2,
            "v61 defines the column and its member type, and nothing else"
        );
    }

    /// T-254 — v60 is four additive, optional columns and nothing else. The
    /// three things that would make it dangerous are the three asserted
    /// absent: a backfill (which would claim rotations that were never
    /// recorded), a non-optional column (which would make an unmigrated row
    /// unreadable) and an index (which this needs none of).
    #[test]
    fn v60_marks_rotation_and_replay_additively_and_backfills_nothing() {
        for column in [
            "rotated_at ON TABLE oauth2_refresh_token TYPE option<datetime>",
            "refresh_replay_at ON TABLE session TYPE option<datetime>",
            "refresh_replay_grace_accepted ON TABLE session TYPE option<int>",
            "refresh_replay_refused ON TABLE session TYPE option<int>",
        ] {
            assert!(SCHEMA_V60.contains(column), "v60 must define {column}");
        }
        for forbidden in ["UPDATE", "DELETE", "DEFAULT", "OVERWRITE", "DEFINE INDEX"] {
            assert!(
                !SCHEMA_V60.contains(forbidden),
                "v60 must stay additive; found {forbidden}"
            );
        }
        assert_eq!(
            SCHEMA_V60.matches("DEFINE FIELD").count(),
            4,
            "v60 defines exactly four columns"
        );
        assert_eq!(
            SCHEMA_V60.matches("TYPE option<").count(),
            4,
            "every v60 column must be option<…> — a non-optional column would \
             make every pre-v60 row unreadable"
        );
    }

    /// v58 is one additive, optional column. The three things that would make
    /// it dangerous are the three things asserted absent: a backfill (which
    /// would bind live codes to a key nobody holds), a `NOT NULL`-shaped
    /// type (which would make every pre-migration code unreadable), and an
    /// index (which this column has no query to serve).
    #[test]
    fn v58_binds_the_authorization_code_to_a_dpop_key_additively() {
        assert!(
            SCHEMA_V58.contains("dpop_jkt ON TABLE oauth2_auth_code TYPE option<string>"),
            "v58 must define dpop_jkt as an optional column on oauth2_auth_code"
        );
        for forbidden in ["UPDATE", "DEFINE INDEX", "REMOVE", "ASSERT", "DEFAULT"] {
            assert!(
                !SCHEMA_V58.contains(forbidden),
                "v58 must stay additive; found {forbidden}"
            );
        }
        assert_eq!(
            SCHEMA_V58.matches("DEFINE FIELD").count(),
            1,
            "v58 defines exactly one column"
        );
    }

    /// W7 — v57's `user` columns are additive, optional, and carry no
    /// backfill. A migration that rewrote rows would be rewriting personal
    /// data it has nothing to write.
    #[test]
    fn v57_adds_optional_user_columns_and_backfills_nothing() {
        for column in [
            "phone_number ON TABLE user TYPE option<string>",
            "phone_number_verified_at ON TABLE user TYPE option<datetime>",
            "address ON TABLE user TYPE option<object>",
        ] {
            assert!(SCHEMA_V57.contains(column), "v57 must define {column}");
        }
        assert!(
            !SCHEMA_V57.contains("UPDATE"),
            "v57 must not rewrite any existing row"
        );
        assert!(
            !SCHEMA_V57.contains("DEFINE INDEX"),
            "neither new user column is a lookup key, and an index would be a \
             second copy of personal data with its own erasure story"
        );
    }

    /// The `address` column is closed: exactly the six OIDC Core §5.1.1
    /// members, and no `FLEXIBLE`. This is the data-minimisation argument as a
    /// schema property — see the migration's own docs.
    #[test]
    fn the_address_column_admits_exactly_the_oidc_members() {
        for member in [
            "formatted",
            "street_address",
            "locality",
            "region",
            "postal_code",
            "country",
        ] {
            assert!(
                SCHEMA_V57.contains(&format!(
                    "address.{member} ON TABLE user TYPE option<string>"
                )),
                "v57 must define address.{member}"
            );
        }
        assert_eq!(
            SCHEMA_V57.matches("address.").count(),
            6,
            "the address claim has six members and the column must have six sub-fields"
        );
        assert!(
            !SCHEMA_V57.contains("FLEXIBLE"),
            "a FLEXIBLE address would let an integration store personal data \
             nobody consented to release"
        );
    }

    /// I3 in the schema: the settings column defaults to the value that
    /// releases nothing, so a row written by a pre-v57 binary and read by a
    /// post-v57 one is off.
    #[test]
    fn v57_defaults_the_sensitive_scopes_switch_to_off() {
        assert!(SCHEMA_V57.contains(
            "oidc_sensitive_scopes_enabled ON TABLE security_settings\n    TYPE option<bool> DEFAULT false"
        ));
    }

    /// The locale column carries no `ASSERT`: the shipped-tag list lives in
    /// one place, `Locale::from_tag`, and a schema copy of it could disagree.
    #[test]
    fn the_tenant_locale_column_does_not_duplicate_the_shipped_locale_list() {
        assert!(SCHEMA_V57.contains("oidc_default_locale ON TABLE security_settings"));
        assert!(
            !SCHEMA_V57.contains("ASSERT"),
            "v57 must not encode a second copy of the shipped-locale list"
        );
    }

    /// W3 — v56 adds one index and nothing else. Not a column, not a value:
    /// the column it indexes was defined by v55 and is written for the first
    /// time by this wave's login path.
    #[test]
    fn schema_v56_adds_exactly_one_index_and_no_data() {
        assert!(
            SCHEMA_V56.contains("idx_session_browser_token ON TABLE session"),
            "v56 must define the OP browser-session index"
        );
        assert!(
            SCHEMA_V56.contains("COLUMNS tenant_id, browser_token_hash"),
            "the index must be tenant-scoped: a session in one tenant may not \
             authorize a client in another"
        );
        for forbidden in ["UPDATE", "DEFINE FIELD", "REMOVE", "DELETE"] {
            assert!(
                !SCHEMA_V56.contains(forbidden),
                "v56 must not {forbidden}: it is an index, not a data migration"
            );
        }
    }

    /// The index is deliberately **not** UNIQUE, and this pins the reason so a
    /// later tightening pass cannot "fix" it into an outage.
    ///
    /// `browser_token_hash` is `option<string>` and unset on almost every row.
    /// A unique index over it would treat the absent value as a value and make
    /// the second non-browser session ever created collide with the first —
    /// that is, it would break logging in. The uniqueness the index would have
    /// asserted comes from the 256 CSPRNG bits behind the digest, and the
    /// ambiguity it cannot assert is refused in `get_by_browser_token_hash`.
    #[test]
    fn schema_v56_index_is_not_unique_because_the_column_is_usually_absent() {
        assert!(
            !SCHEMA_V56.contains("UNIQUE"),
            "a UNIQUE index over a mostly-absent option<string> column would \
             make the second session with no OP token collide with the first"
        );
    }

    /// X7.2 — v55 is additive and un-backfilled, and every column it adds is
    /// optional so that a rolled-back binary reads a migrated database.
    ///
    /// The absence of `UPDATE` is the assertion that matters: a backfill would
    /// write a value the decode path already supplies (`created_at` for
    /// `authenticated_at`, `[]` for `amr`) and would do it to every session
    /// row in every deployment.
    #[test]
    fn schema_v55_adds_only_optional_columns_and_backfills_nothing() {
        for column in [
            "authenticated_at ON TABLE session",
            "amr ON TABLE session",
            "browser_token_hash ON TABLE session",
            "auth_time ON TABLE oauth2_auth_code",
            "acr ON TABLE oauth2_auth_code",
            "amr ON TABLE oauth2_auth_code",
            "authenticated_at ON TABLE sso_handoff_code",
        ] {
            assert!(SCHEMA_V55.contains(column), "v55 must define {column}");
        }
        assert_eq!(
            SCHEMA_V55.matches("TYPE option<").count(),
            7,
            "every v55 column must be option<…> — a non-optional column would \
             make a pre-migration row unreadable rather than merely undecorated"
        );
        assert!(
            !SCHEMA_V55.contains("UPDATE"),
            "v55 must not backfill: the decode path is the compatibility story"
        );
    }

    /// T21.5 — v65 adds one column to an existing table, and is held to the
    /// same standard v64 is: additive DDL and nothing else. `option<string>`
    /// is what an absent posture must be, so a tenant that has never
    /// configured client ID metadata documents reads as `None` and inherits
    /// the org baseline (I1), rather than being backfilled into a posture
    /// nobody chose.
    #[test]
    fn v65_adds_the_cimd_column_and_backfills_nothing() {
        assert!(
            SCHEMA_V65.contains("oidc_cimd_json ON TABLE security_settings"),
            "v65 must define the CIMD posture column"
        );
        assert!(
            SCHEMA_V65.contains("TYPE option<string>"),
            "v65's column must be optional: an unset posture is how a tenant inherits"
        );
        for forbidden in ["UPDATE", "REMOVE", "DELETE"] {
            assert!(
                !SCHEMA_V65.contains(forbidden),
                "v65 must not contain {forbidden}: it is additive DDL only"
            );
        }
    }

    /// A version number is claimed once. W1 took 54; taking it twice would
    /// mean one of the two migrations never runs on an existing deployment.
    #[test]
    fn every_migration_version_is_unique_and_ordered() {
        let versions: Vec<u32> = MIGRATIONS.iter().map(|m| m.version).collect();
        let mut sorted = versions.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(versions, sorted, "migrations must be unique and ascending");
        assert_eq!(
            versions.last(),
            Some(&171),
            "v171 is the newest migration (TA-31: the optional \
              `user.password_failures`, additive, no backfill); \
             v170 was (TA-30: the template kind \
              `sign_in_factor_changed`, an `OVERWRITE`, no row changes); \
             v169 was (TA-27: the optional \
              `oauth2_registration_token.redemption_id` and \
              `amqp_nonce_replay.audited`, additive, no backfill); \
             v168 was (TA-67: organization settings rows never changed \
             since their first save are marked to take the deployment's lifetimes, a data \
             step); \
             v167 was (TA-65: the data step that takes erased account ids \
             out of the audit log's actions; its statement is a no-op); \
             v166 was (TA-25: the optional fields of a signed batch in \
             `audit_signature`, additive, no backfill); \
             v165 was (TA-61: the optional \
              `device_grant.replay_recorded_at`, additive, no backfill); \
            v164 was (TA-23: the two settings switches are set to \
             what the server did, a data step); v163 was (#1109: the optional \
             `oauth2_client.id_token_signed_response_alg` and ES384 for signed CIBA \
             requests, no backfill); v162 was (TA-19: whether a refresh token's grant has a \
             consent record, and an index by user and client, additive, no backfill); \
             v161 was (F-08: the optional `session_client.issuer`, additive, no backfill); \
             v160 was (V-06 and V-05: the SAML IdP entity ID and extra ACS URLs on \
             `federation_config`, additive, no backfill); \
             v159 was (F-17: the data step that cleans the audit log up \
             after earlier erasures; its statement is a no-op); \
             v158 was (TA-02: the derived `user.username_folded` and \
             its index, filled for the rows that are there); \
             v157 was (TA-08: the family of a refresh token \
             without a session, additive, no backfill); \
             v156 was (F-09: the optional `federation_config.callback_url_mode`, additive, no backfill); \
             v155 was (TA-07: the lineage of a grant's \
             session, additive, no backfill); v154 was (TA-01: the unique index \
             on the address without letter case, additive, after the data step of \
             `email_backfill`); v153 was (TA-01: who an address comes from, \
             additive); v152 was (#1110: the `email_template.kind` \
             ASSERT admits every template kind); v151 was (#1106: the optional \
             `webauthn_credential.algorithm`, additive, filled by the server at start); \
             v150 was (#1121: the optional \
             `directory_config.link_deletion_grace_days` and `user.directory_missing_since`, \
             additive, no backfill); v149 was (#1111: the optional \
             `account_lock_report.enabled_signalled_at`, additive, no backfill); \
             v148 was (#1102: the optional \
             `account_lock_report.address_history`, additive, no backfill); \
             v147 was (#1105: fills required columns that \
             old rows do not have, an `UPDATE` per table); \
             v146 was (#1112: the optional \
             `service_account.tokens_valid_after`, additive, no backfill); \
             v145 was (S5g-M2: the optional \
             `user.no_password_version`, additive, no backfill); \
             v144 was (S5 review F2: the optional \
             `account_lock_report.previous_status`, additive, no backfill); \
             v143 was (S5 review F1: the optional \
             `federation_login_state.purpose_user_id`, additive, no backfill); \
             v142 was (LINK-MANAGED: the optional \
             `federation_config.manages_accounts`, additive, no backfill); \
             v141 was (H-063: two optional fields on \
             `oauth2_registration_token`, additive, no backfill); \
             v140 was (CA-08: two optional fields on `webhook`, \
             additive, no backfill); \
             v139 was (LINK-AT-SIGN-IN: the `federation_link_offer` table, \
             additive, no backfill); \
             v138 was (H-134: the `federation_link_step_up` table and three \
             optional fields on `federation_login_state`, additive, no backfill); \
             v137 was (H-105: the optional `bootstrap_lock.admin_user_id`, \
             additive, no backfill); \
             v136 was (H-073: one index on `erasure_proof`, additive); \
             v135 was (SCIM-SEARCH: two indexes, additive); \
             v134 was (S2 review N4: the optional \
             `user.directory_withdrawn_at`, additive); v133 was (H-009: the `oauth2_login_hop` table, additive); \
             v132 was (H-137: it writes `user.federation_provisioned_at` \
             on accounts older than v128, no other column); \
             v131 was (RS-1: it writes `has_role.scope_key` on the edges \
             older than v130 and removes `idx_has_role_unique`; no other column is touched); \
             v130 was (RS-1: the derived `has_role.scope_key` and the unique index on \
             (in, out, scope_key), additive); v129 was (H-092: two optional fields on `federation_config` and \
             the `external_token_exchange_replay` table, additive, no backfill); v128 was \
             (U-bundle review: \
             `user.federation_provisioned_at` and `federation_link_invitation.revoked_at`, \
             optional, additive, no backfill); v127 was (U-2b: `federation_login_state.link_user_id`, \
             optional, and the `federation_link_invitation` table, additive, no backfill); \
             v126 was (wave-4 review of SB-13: \
             `organization.deleting_at` and `organization.tenants_created`, optional, additive, \
             no backfill); v125 was (O-7b: four optional fields on \
             `account_lock_report`, additive, no backfill); v124 was (O-7: the \
             `email_change_notice` and \
             `account_lock_report` tables, additive, no backfill); v123 was \
             (`oauth2_client.registered_with_initial_access_token`, \
             `bool DEFAULT false`, the provenance of a dynamic registration, additive, no \
             backfill); v122 was (`ca_certificate.key_algorithm` and \
             `certificate.key_algorithm` admit `EcdsaP384` and `EcdsaP521`, an OVERWRITE that \
             rewrites no row); v121 was (SA-43, h08-authn-recovery — \
             `user.mfa_pending_secret`, the unconfirmed TOTP secret, optional, absent reading \
             as no enrolment in progress); v120 was (SA-09, N11 — `account_deletion.prior_status`, the \
             status an account had before an erasure request, optional, absent reading as \
             Active); v119 was (SA-06, N7, SR16-1 — `session.credential_version`, \
             the credential version a session was written under, optional, absent reading as a \
             legacy row); \
             v118 was SA-06, N7, SR3-1 — `user.credential_version`, the \
             credential counter, optional, absent reading as 0); \
             v117 was SA-06, N7 — `user.credential_changed_at`, the \
             credential epoch, optional, absent reading as no change on record); \
             v116 was SA-02, N1 — `audit_log.organization_id`, the \
             organization a system-partition row concerns, optional, absent reading as none); \
             v115 was #844, D-N43 — `lineage_id` on `session`, \
             `oauth2_refresh_token` and `session_client`, the session lineage key a logout \
             ends, optional, absent reading as the row's own session id; v114 is #837/#838; \
             v113 was G-B, #817 — `oauth2_client.default_idp`, a \
             client's default sign-in provider, optional, absent reading as none; v112 was \
             G-A, #816, D-N10 — the `federation_id_token_replay` \
             table, the native sign-in replay store, additive; v111 was G-A, #816 — \
             `federation_config.native_login_enabled`, \
             `native_login_client_ids` and `native_login_max_token_age_secs`, the native \
             sign-in trust block, absent reading as disabled; v110 was G-C, #818 — \
             `security_settings.oauth2_refresh_reuse_response` and the \
             `idx_refresh_token_session` index a refused replay's revocation selects on; v109 \
             was #676 — the `rate_limit_bucket.updated_at` index the \
             cleanup sweep selects on, and #681 — `oauth2_refresh_token.dpop_jkt`; v108 was \
             #689 — `user.erasure_audit_pending` and `tenant_purge_pending`, the markers an \
             erasure and a tenant purge leave at their point of no return and clear with their \
             record, so that a unit cut there is recorded by the next start; \
             v107 was the 1.1.0 atomicity audit's item 11 — \
             `account_deletion.purge_claimed_at`, which the purge sweep writes before the first \
             destructive step of an erasure and a cancel refuses, so that a cancel and the sweep \
             never both win; v106 was the 1.1.0 atomicity audit's item 10 — \
             `tenant.opaque_directory_epoch`, which a directory save that leaves the directory \
             enabled and a settings write that makes opaque_mode `required` both compare and \
             move, so that each side's refusal and the other's write act as one transaction); \
             v105 was the 1.1.0 atomicity audit's item 8 — \
             `tenant.hierarchy_epoch`, which every re-parent of a resource onto a new parent \
             writes so that the cycle check and the move act as one transaction); v104 was the \
             1.1.0 atomicity audit's item 7 — \
             `user.mail_epoch`, which every capped password-reset or verification mint writes \
             so that the daily cap and the mint act as one transaction); v103 was the 1.1.0 \
             atomicity audit's item 6 — `tenant.client_quota_epoch`, which every create of a \
             `dcr` or `cimd` client writes so that the quota count and the create act as one \
             transaction; v102 was \
             the 1.1.0 atomicity audit's single-use items — \
             `email_verification_token.email`, the address a verification token vouches for, \
             the `webauthn_assertion` replay kind and `webauthn_credential.sign_count`; \
             v101 was #701 (R110W6-04 — `role.grant_epoch` and \
             `role.holder_epoch`, which every role write the network gate decides moves and \
             compares, so the gate's reads and the write act as one transaction); v100 was #563 (the Live profile — `network_segment`, `reply_profile` and \
             `network_policy`, the reserved-subtree segments, their typed reply profiles and the \
             tenant's `Session-Timeout` cap); v99 was #653 — `certificate.serial` and \
             `ca_certificate.serial`, each with a UNIQUE index under the issuer, so a serial is \
             never issued twice by one CA; v98 was #533 — `certificate.user_id` and its index, the \
             account a `User` certificate was issued for, so revoking a user's certificates \
             matches the binding rather than a name; v97 was #610 — `tenant.purge_claimed_at`, \
             the claim one replica writes before it purges a tombstoned tenant, so two replicas \
             never purge one tenant twice; v96 was #612 — `ca_certificate.vault_revoked_at` and the \
             leaf table's three backoff columns and index, so a revoked subordinate CA is \
             forwarded to its parent's list in Vault and retried by the sweep; v95 was #603 — \
             the Vault revocation sweep's backoff \
             columns `certificate.vault_forward_attempts`, `vault_forward_last_error` and \
             `vault_next_attempt_at` and the index on `(vault_revoked_at, vault_next_attempt_at)`; \
             v94 was T-470 — `certificate.vault_revoked_at`, set once \
             Vault has accepted the revocation of a `vault_pki` CA's leaf; v93 was #530, \
             P23W3-07 — \
             `federation_config.idp_metadata_signing_cert_pem`, the certificate a SAML IdP's \
             metadata document must be signed with; v92 was #531, D-3 — \
             `federation_config.allow_sha1_signatures`, the SAML SP verifier's SHA-1 escape hatch; \
             v91 was #523, D-4 — `tenant.deleted_at`, \
             the tombstone a tenant deletion stamps before the cleanup job purges the tenant's \
             rows; v90 was \
             #565, T-102 — `revoked_at` on `certificate` and \
             `ca_certificate`, the date a certificate revocation list entry carries; v85 was \
             #551, T-117 — `notification_rule.window_minutes` \
             and the `notification_window` table, one notification mail per rule, event and \
             window; v89 … v86 are unclaimed (the 1.0.0 release waves split the numbers, \
             W2 taking 85 … 89 and W1 90 onwards); v84 was \
             the W5 F4 review, T-418 / D-73 — \
             `scim_target_state.failure_notified_at`, one SCIM failure mail per target per \
             hour; v83 was T23.8.1 / G-8 — the minimal profile's singleton \
             lease table `minimal_profile_lease`; v82 was T23.7.2 — the CIBA approval e-mail's template kind \
             `ciba_approval` in the `email_template.kind` ASSERT; v81 was T23.7.1 continued, \
             D-61 — signed CIBA authentication \
             requests: `oauth2_client.backchannel_authentication_request_signing_alg` and the \
             `ciba_request_object` replay kind; v80 was T23.7.1 — CIBA: the `ciba_request` store \
             and the two backchannel metadata columns on `oauth2_client`; v79 was T23.6.1 — outbound SCIM targets: `scim_target`, \
             `scim_target_link` and `scim_target_state`; v78 was T23.5.3 — the SSF step-up record `ssf_step_up`; \
             v77 was T23.5.2 — the SSF transmitter: `ssf_stream`, \
             `ssf_event_buffer` and `security_settings.oidc_ssf_enabled`; v76 was T23.2.4 — SAML \
             single logout: the participant record \
             `saml_sp_session` and the logout chain `saml_logout_run`; v75 was T23.3.5 — the \
             directory sync job's per-tenant state, \
             `directory_sync_state`; v74 was T23.3.4 — directory group mapping: \
             `directory_config.group_mappings` and `member_of.source`; v73 was T23.2.3's \
             pending SAML AuthnRequests, v72 was T23.2.1 — the SAML identity provider's storage; \
             v71 was T23.3.2's directory marker `user.directory_external_id`; v70 was T23.3.1's `directory_config` table for \
             the LDAP / Active Directory identity source, v69 was T23.4.1's RFC 7592 \
             registration access token hash on `oauth2_client`, and v68 was X7.2 / D-9's \
             authentication evidence on the OAuth2 refresh token). \
             This assertion is a \
             tripwire, not bookkeeping: bumping it is how a new migration is declared \
             deliberate rather than merged in by accident. It caught this phase doing \
             exactly what it is for: T21.4 (v64) and T21.5 (v65) were written on branches \
             neither of which could see the other, so the constant arrived stale on the \
             branch that merged them."
        );
    }

    /// The one destructive-looking statement in v52, and why it is not.
    ///
    /// SurrealDB replaces a field definition rather than merging it, so
    /// widening an ASSERT means restating every value it already admits.
    /// Dropping 'OidcConnect' or 'Saml' here would strand every federation
    /// config in every existing deployment.
    #[test]
    fn schema_v52_widens_the_protocol_assert_without_stranding_a_row() {
        assert!(SCHEMA_V52.contains("DEFINE FIELD OVERWRITE protocol ON TABLE federation_config"));
        for existing in ["'OidcConnect'", "'Saml'"] {
            assert!(
                SCHEMA_V52.contains(existing),
                "{existing} must survive the widened ASSERT"
            );
        }
        assert!(SCHEMA_V52.contains("'OAuth2'"));
    }

    /// The compatibility story in one test: every new federation_config column
    /// is additive, and none of them is backfilled.
    #[test]
    fn schema_v52_adds_only_columns_that_read_back_as_todays_behaviour() {
        // Optional, so a pre-v52 row's kind is *derived* from its protocol
        // rather than guessed by a DEFAULT that would have to be wrong for one
        // of OIDC and SAML.
        assert!(SCHEMA_V52.contains("provider_kind ON TABLE federation_config"));
        assert!(SCHEMA_V52.contains("TYPE option<string>"));
        // Inheritance is opted into; an existing config stays tenant-private.
        assert!(SCHEMA_V52.contains("allow_tenant_inheritance ON TABLE federation_config"));
        assert!(SCHEMA_V52.contains("TYPE bool DEFAULT false"));
        // Empty scopes resolve to the per-kind default in Rust, which for OIDC
        // is the previously hard-coded set.
        assert!(SCHEMA_V52.contains("scopes ON TABLE federation_config"));
        assert!(SCHEMA_V52.contains("TYPE array<string> DEFAULT []"));
        // No UPDATE anywhere: the migration must not rewrite an operator's rows.
        assert!(!SCHEMA_V52.contains("UPDATE"));
    }

    #[test]
    fn schema_v52_stores_only_a_hash_of_a_handoff_code() {
        assert!(SCHEMA_V52.contains("DEFINE TABLE IF NOT EXISTS sso_handoff_code"));
        assert!(SCHEMA_V52.contains("code_hash ON TABLE sso_handoff_code TYPE string"));
        // The table must not have a column that could hold the code itself, or
        // any token material — the session is minted at redemption.
        for forbidden in [
            "code ON TABLE sso_handoff_code",
            "access_token",
            "refresh_token",
        ] {
            assert!(
                !SCHEMA_V52.contains(forbidden),
                "sso_handoff_code must not carry `{forbidden}`"
            );
        }
        // Single use is enforced by the unique index plus the atomic consume;
        // the index is the half that survives a buggy caller.
        assert!(SCHEMA_V52.contains("idx_sso_handoff_code_hash"));
        assert!(SCHEMA_V52.contains("COLUMNS code_hash UNIQUE"));
    }

    #[test]
    fn schema_v51_leaves_every_existing_assignment_unrestricted() {
        // The compatibility story in one assertion pair: the field is optional
        // and nothing backfills it, so an assignment written before tenant
        // scope existed keeps reaching exactly what it reached.
        assert!(SCHEMA_V51.contains("tenant_scope ON TABLE has_role TYPE option<array<string>>"));
        assert!(!SCHEMA_V51.contains("UPDATE"));
        assert!(!SCHEMA_V51.contains("DEFAULT"));
    }

    #[test]
    fn schema_v50_defaults_existing_tenants_to_standard() {
        // The whole compatibility story: a tenant row written before
        // organization scope existed is an ordinary tenant, and reads back as
        // one without being rewritten.
        assert!(SCHEMA_V50.contains("kind ON TABLE tenant TYPE string"));
        assert!(SCHEMA_V50.contains("DEFAULT 'standard'"));
        // No UPDATE: the migration must not reclassify anyone's tenants.
        assert!(!SCHEMA_V50.contains("UPDATE"));
    }

    /// The statements SurrealDB actually parses — `--` comment lines removed.
    ///
    /// Asserting on the raw constant matches the prose explaining *why* a
    /// construct is absent, which is the opposite of what these tests mean.
    /// Both of the assertions below failed against their own comments first.
    fn v50_statements() -> String {
        SCHEMA_V50
            .lines()
            .filter(|l| !l.trim_start().starts_with("--"))
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn schema_v50_makes_one_organization_tenant_an_invariant() {
        // Two organization tenants would mean two answers to "where do
        // organization-level principals live", and the one that answered would
        // depend on row order. The marker table's record id is what forbids it.
        let sql = v50_statements();
        assert!(sql.contains("DEFINE TABLE IF NOT EXISTS organization_scope"));
        assert!(
            !sql.contains("UNIQUE"),
            "a plain UNIQUE on (organization_id, kind) would cap a deployment \
             at one standard tenant per organization, and SurrealDB has no \
             partial index to express the constraint that is actually wanted"
        );
    }

    #[test]
    fn schema_v50_uses_no_partial_index() {
        // `DEFINE INDEX ... WHERE ...` does not parse in SurrealDB 3.x; it
        // fails at migration time with `Unexpected token WHERE`, which means a
        // deployment that upgrades cannot start. This test exists because that
        // is exactly what the first version of this migration did.
        assert!(
            !v50_statements().contains("WHERE"),
            "SurrealDB rejects a WHERE clause on DEFINE INDEX"
        );
    }

    #[test]
    fn schema_v50_admits_exactly_the_two_kinds() {
        assert!(SCHEMA_V50.contains("ASSERT $value IN ['standard', 'organization']"));
    }

    #[test]
    fn schema_v49_defaults_the_anchor_flag_off_and_backfills_nothing() {
        // Default false is the whole compatibility story: every CA that exists
        // today is not an anchor, so the deployment's TLS posture is unchanged
        // until an operator flags one.
        assert!(SCHEMA_V49.contains("mtls_trust_anchor ON TABLE ca_certificate TYPE bool"));
        assert!(SCHEMA_V49.contains("DEFAULT false"));
        assert!(!SCHEMA_V49.contains("UPDATE"));
        // The startup read asks for every anchor across all organizations, so
        // without this index it scans every CA in the deployment.
        assert!(SCHEMA_V49.contains("idx_ca_cert_mtls_anchor"));
    }

    #[test]
    fn schema_v48_extends_the_status_assert_without_dropping_a_value() {
        // Extending an enum ASSERT means re-stating every value: an OVERWRITE
        // that listed only the new one would make every existing row invalid on
        // its next write.
        for status in [
            "Active",
            "Inactive",
            "Locked",
            "PendingVerification",
            "Anonymized",
            "Deleted",
        ] {
            assert!(
                SCHEMA_V48.contains(status),
                "the extended ASSERT must still admit `{status}`"
            );
        }
        // No UPDATE: no existing row can hold a value the previous ASSERT
        // rejected, so there is nothing to backfill.
        assert!(!SCHEMA_V48.contains("UPDATE"));
    }

    #[test]
    fn schema_v47_adds_tenant_scope_without_touching_existing_rows() {
        // Both columns are optional on purpose: every CA that already exists is
        // an organization CA, and a migration that demanded a tenant would have
        // to invent one.
        assert!(SCHEMA_V47.contains("tenant_id ON TABLE ca_certificate TYPE option<string>"));
        assert!(SCHEMA_V47.contains("parent_ca_id ON TABLE ca_certificate TYPE option<string>"));
        // No UPDATE: a backfill here would rewrite rows whose correct value is
        // exactly the NONE they already have.
        assert!(!SCHEMA_V47.contains("UPDATE"));
    }

    #[test]
    fn schema_v46_admits_the_custody_v45_would_have_rejected() {
        // The failure this prevents is a row the service happily builds and the
        // database refuses, at the end of a CA generation that already created
        // a root and an intermediate inside Vault.
        assert!(SCHEMA_V46.contains("vault_pki"));
        assert!(SCHEMA_V46.contains("OVERWRITE key_custody"));
        // Restated in full: SurrealDB replaces a field definition rather than
        // merging, so dropping any of the older values here would strand every
        // CA that already records one.
        for existing in ["database", "vault", "external"] {
            assert!(SCHEMA_V46.contains(existing), "{existing} must survive");
        }
    }

    #[test]
    fn schema_v1_is_nonempty() {
        assert!(!SCHEMA_V1.is_empty());
    }

    #[test]
    fn migrations_are_ordered() {
        for window in MIGRATIONS.windows(2) {
            assert!(
                window[0].version < window[1].version,
                "Migrations must be in ascending version order"
            );
        }
    }

    /// Versions that were never claimed and never will be: the 1.0.0 release
    /// waves split the numbers (W2 taking 85 … 89, W1 90 onwards) and W2 used
    /// only 85. Released datastores have recorded 90 and later, so the hole is
    /// permanent; it is named here so that it is the only one.
    const UNCLAIMED_VERSIONS: std::ops::RangeInclusive<u32> = 86..=89;

    /// #704 (R110W6-07) — the list is exactly versions 1 … N, in order, with no
    /// gap and no repeat, whatever N is, except the one historical hole
    /// [`UNCLAIMED_VERSIONS`]. The runner applies every listed version that is
    /// not recorded, so a version missing from the list would be a migration no
    /// datastore ever receives, and nothing else would notice.
    #[test]
    fn migrations_are_contiguous() {
        let versions: Vec<u32> = MIGRATIONS.iter().map(|m| m.version).collect();
        let newest = *versions.last().expect("at least one migration");
        let expected: Vec<u32> = (1..=newest)
            .filter(|v| !UNCLAIMED_VERSIONS.contains(v))
            .collect();
        assert_eq!(
            versions, expected,
            "migration versions must be exactly 1 … N in order (86 … 89 excepted)"
        );
    }

    /// The newest migration of the last release before 1.1.1: `v1.1.0` ends at
    /// v107 (`git show v1.1.0:crates/axiam-db/src/schema.rs`), `v1.1.1` at v109.
    const NEWEST_RELEASED_BEFORE_1_1_1: u32 = 107;

    /// #729 (R111W4-05) — every migration since 1.1.0 is additive, so a
    /// datastore that ran a branch build carrying one of them and not another
    /// can always take the missing one late. W1's and W3's per-migration
    /// checks of 1.1.1 (v108, v109), generalised to every later version: a
    /// migration that is not additive needs the gap refusal reconsidered
    /// before it merges.
    #[test]
    fn every_migration_since_1_1_0_is_additive() {
        // v122 is the reviewed exception: widening an assertion needs
        // `OVERWRITE`, and refusing it late is the right answer (see its
        // comment and `the_additive_rule_refuses_exactly_the_reviewed_migrations`).
        // v131 is the second (RS-1): it backfills the key of v130's index and
        // removes the index that one replaces.
        // v132 is the third (H-137): it backfills one optional field.
        // v147 is the fourth (#1105): it fills required columns where they are
        // missing.
        // v152 is the fifth (#1110): it widens an assertion, as v122 did.
        // v163 is the sixth (#1109): it widens one too.
        // v164 is the seventh (#1166): it sets the two settings switches to what
        // the server did, which a late run would undo for an administrator.
        // v168 is the eighth (TA-67): it marks the rows that exist at the
        // upgrade, and a late run would mark rows saved since.
        // v170 is the ninth (TA-30): it widens v152's assertion by one kind.
        let newer: Vec<&Migration> = MIGRATIONS
            .iter()
            .filter(|m| {
                m.version > NEWEST_RELEASED_BEFORE_1_1_1
                    && ![122, 131, 132, 147, 152, 163, 164, 168, 170].contains(&m.version)
            })
            .collect();
        assert!(
            newer.iter().any(|m| m.version == 109),
            "v108 and v109 are in scope"
        );
        for migration in newer {
            assert!(
                is_additive(migration.sql),
                "v{} '{}' is not additive: every statement must be DEFINE … IF NOT EXISTS",
                migration.version,
                migration.name
            );
        }
    }

    /// The rule read over the whole list gives the review's classes (#729):
    /// v1 … v14 plain `DEFINE`, the `UPDATE` backfills (24, 41 … 45, 53),
    /// v42's `REMOVE`, and every `OVERWRITE` (15, 16, 23, 46, 48, 52, 67, 81,
    /// 82, 102, 122) — the twice-overwritten fields among them — RS-1's v131,
    /// an `UPDATE` and a `REMOVE`, H-137's v132, an `UPDATE`, #1105's v147,
    /// `UPDATE`s, #1110's v152 and #1109's v163, an `OVERWRITE` each, #1166's v164, an `UPDATE`,
    /// TA-67's v168, an `UPDATE`, and TA-30's v170, an `OVERWRITE`.
    /// Old migrations do not change, so this set does not either.
    #[test]
    fn the_additive_rule_refuses_exactly_the_reviewed_migrations() {
        let refused: Vec<u32> = MIGRATIONS
            .iter()
            .filter(|m| !is_additive(m.sql))
            .map(|m| m.version)
            .collect();
        assert_eq!(
            refused,
            [
                1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 23, 24, 35, 41, 42, 43, 44,
                45, 46, 48, 52, 53, 67, 81, 82, 102, 122, 131, 132, 147, 152, 163, 164, 168, 170
            ]
        );
        // The #704 case stays applicable late.
        assert!(is_additive(SCHEMA_V99));
    }

    /// R112-06 (#799): a trailing comment holding an apostrophe, or a
    /// backslash-escaped quote, must not desynchronise the quote state and
    /// swallow a following non-additive statement.
    #[test]
    fn the_additive_rule_is_comment_and_escape_aware() {
        for sql in [
            "DEFINE FIELD IF NOT EXISTS a ON t TYPE string -- don't\n;UPDATE t SET a = 1; -- '",
            "DEFINE FIELD IF NOT EXISTS a ON t TYPE string // it's\n;REMOVE TABLE x; // '",
            "DEFINE FIELD IF NOT EXISTS a ON t TYPE string # isn't\n;DELETE t; # '",
            "DEFINE FIELD IF NOT EXISTS a ON t TYPE string DEFAULT 'it\\'s'; UPDATE t SET a = 1;",
            "DEFINE FIELD IF NOT EXISTS a ON t TYPE string /* it's */; UPDATE t SET a = 1;",
        ] {
            assert!(!is_additive(sql), "{sql:?} must not read as additive");
        }
        // Benign: trailing comments of every kind, an escaped quote and comment
        // markers inside literals are read as what they are.
        assert!(is_additive(
            "DEFINE FIELD IF NOT EXISTS a ON t TYPE string; -- it's fine\n\
             DEFINE FIELD IF NOT EXISTS b ON t TYPE string DEFAULT 'it\\'s -- // # /*'; // done\n\
             DEFINE INDEX IF NOT EXISTS i ON t COLUMNS a; /* it's */ # end"
        ));
        assert_eq!(
            migration_statements("A 'x\\';y' ; B -- c; d\n; C /* ; */ D").as_deref(),
            Some(&["A 'x\\';y'".to_owned(), "B".to_owned(), "C   D".to_owned()][..])
        );
        // R112-14 (#807): what the scanner does not read, it refuses. Each
        // string hides an UPDATE behind a `⟨…⟩` identifier, a `/…/` regex
        // literal or an unbalanced group; none may classify additive.
        for sql in [
            "DEFINE FIELD IF NOT EXISTS ⟨a'⟩ ON t TYPE string; UPDATE t SET a = 1; -- '",
            "DEFINE FIELD IF NOT EXISTS ⟨a#⟩ ON t TYPE string; UPDATE t SET a = 1;",
            "DEFINE FIELD IF NOT EXISTS ⟨a--⟩ ON t TYPE string; UPDATE t SET a = 1;",
            "DEFINE FIELD IF NOT EXISTS a ON t TYPE string ASSERT $value = /'/; UPDATE t SET a = 1; /'/",
            "DEFINE FIELD IF NOT EXISTS ⟨a{⟩ ON t TYPE string; UPDATE t SET a = 1;",
            // An unterminated quote, comment or group.
            "DEFINE FIELD IF NOT EXISTS a ON t TYPE string DEFAULT 'x;",
            "DEFINE FIELD IF NOT EXISTS a ON t TYPE string /* x;",
            "DEFINE FIELD IF NOT EXISTS a ON t TYPE string ASSERT (1;",
            "DEFINE FIELD IF NOT EXISTS a ON t TYPE string ASSERT 1);",
            "DEFINE FIELD IF NOT EXISTS a ON t TYPE string ASSERT $value <'x'>;",
        ] {
            assert!(!is_additive(sql), "{sql:?} must not read as additive");
        }
        // Type arguments and casts are not a regex or an identifier.
        assert!(is_additive(
            "DEFINE FIELD IF NOT EXISTS a ON t TYPE option<array<string>> DEFAULT <datetime> '2020-01-01T00:00:00Z';"
        ));
    }

    #[test]
    fn the_additive_rule_reads_statements_not_words() {
        // Additive: every statement a DEFINE … IF NOT EXISTS, in any case, with
        // comments and a `;` inside a literal or a block ignored.
        assert!(is_additive(
            "-- UPDATE nothing; this is a comment\n\
             DEFINE FIELD IF NOT EXISTS a ON TABLE t TYPE string ASSERT $value != ';';\n\
             define index if not exists i on table t columns a;\n\
             DEFINE EVENT IF NOT EXISTS e ON TABLE t THEN { UPDATE u SET x = 1; DELETE v; };"
        ));
        // Not additive: each of the forms #729 names, and a data statement.
        for sql in [
            "DEFINE FIELD IF NOT EXISTS a ON TABLE t TYPE string; UPDATE t SET a = 'x';",
            "DELETE t WHERE a = 'x';",
            "REMOVE TABLE t;",
            "DEFINE FIELD OVERWRITE a ON TABLE t TYPE string;",
            "DEFINE TABLE t SCHEMAFULL;",
            "CREATE t SET a = 'x';",
        ] {
            assert!(!is_additive(sql), "{sql:?} must not read as additive");
        }
        assert_eq!(
            migration_statements("A 'x;y'; B { c; d }; ; C").as_deref(),
            Some(
                &[
                    "A 'x;y'".to_owned(),
                    "B { c; d }".to_owned(),
                    "C".to_owned()
                ][..]
            )
        );
    }

    /// T23.7.1 (continued) / D-61 — v81 stores the signing algorithm, admits
    /// only the three AXIAM verifies, and widens the replay table's `kind` to
    /// the signed request without narrowing it for the two existing kinds.
    #[test]
    fn v81_admits_the_signing_alg_and_the_request_object_replay_kind() {
        assert!(SCHEMA_V81.contains(
            "backchannel_authentication_request_signing_alg ON TABLE oauth2_client\n    TYPE \
             option<string> ASSERT $value = NONE OR $value IN ['PS256', 'ES256', 'EdDSA']"
        ));
        assert!(SCHEMA_V81.contains(
            "ASSERT $value IN ['client_assertion', 'dpop_proof', 'ciba_request_object']"
        ));
        for kind in [
            axiam_core::repository::ProofKind::ClientAssertion,
            axiam_core::repository::ProofKind::DpopProof,
            axiam_core::repository::ProofKind::CibaRequestObject,
        ] {
            assert!(SCHEMA_V81.contains(&format!("'{}'", kind.as_str())));
        }
        for forbidden in ["UPDATE", "REMOVE", "DELETE", "CREATE"] {
            assert!(
                !SCHEMA_V81.contains(forbidden),
                "v81 must not contain {forbidden}"
            );
        }
    }
}
