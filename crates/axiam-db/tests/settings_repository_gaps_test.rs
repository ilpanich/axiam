//! Coverage for `SurrealSettingsRepository` branches not exercised by
//! `req14_settings_migration_test.rs` (which only covers baseline
//! propagation and idempotent migrations): the never-configured org
//! defaults branch, `get_tenant_override`'s "no row yet" branch,
//! `delete_tenant_override`, and `get_effective_settings` falling back to
//! the org baseline when no tenant row exists.

use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::settings::{SetOrgSettings, SetTenantOverride, system_defaults};
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::repository::{OrganizationRepository, SettingsRepository, TenantRepository};
use axiam_db::{SurrealOrganizationRepository, SurrealSettingsRepository, SurrealTenantRepository};
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;

async fn setup() -> (
    Surreal<surrealdb::engine::local::Db>,
    uuid::Uuid, // org_id
    uuid::Uuid, // tenant_id
) {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();

    let org = SurrealOrganizationRepository::new(db.clone())
        .create(CreateOrganization {
            name: "Org".into(),
            slug: "org".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let tenant = SurrealTenantRepository::new(db.clone())
        .create(CreateTenant {
            organization_id: org.id,
            kind: TenantKind::Standard,
            name: "Tenant".into(),
            slug: "tenant".into(),
            metadata: None,
        })
        .await
        .unwrap();
    (db, org.id, tenant.id)
}

/// `get_org_settings` for an org that never had settings persisted must
/// return system defaults with the sentinel epoch timestamps, not an error.
#[tokio::test]
async fn get_org_settings_returns_system_defaults_when_unset() {
    let (db, org_id, _tenant_id) = setup().await;
    let repo = SurrealSettingsRepository::new(db);

    let settings = repo.get_org_settings(org_id).await.unwrap();
    let defaults = system_defaults();

    assert_eq!(settings.password.min_length, defaults.min_length);
    assert_eq!(settings.mfa.mfa_enforced, defaults.mfa_enforced);
    assert_eq!(
        settings.created_at,
        chrono::DateTime::<chrono::Utc>::UNIX_EPOCH,
        "never-configured org settings use the epoch sentinel timestamp"
    );
}

/// `get_tenant_override` for a tenant with no stored override row returns
/// `Ok(None)` rather than an error.
#[tokio::test]
async fn get_tenant_override_none_when_unset() {
    let (db, _org_id, tenant_id) = setup().await;
    let repo = SurrealSettingsRepository::new(db);

    let result = repo.get_tenant_override(tenant_id).await.unwrap();
    assert!(result.is_none());
}

/// After `set_tenant_override`, `get_tenant_override` returns the stored
/// sparse mask (the V16+ overrides_json path).
#[tokio::test]
async fn get_tenant_override_returns_stored_sparse_mask() {
    let (db, org_id, tenant_id) = setup().await;
    let repo = SurrealSettingsRepository::new(db);

    repo.set_org_settings(org_id, system_defaults())
        .await
        .unwrap();

    repo.set_tenant_override(
        tenant_id,
        SetTenantOverride {
            mfa_enforced: Some(true),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    let overrides = repo
        .get_tenant_override(tenant_id)
        .await
        .unwrap()
        .expect("override row must exist after set_tenant_override");
    assert_eq!(overrides.mfa_enforced, Some(true));
}

/// `delete_tenant_override` removes the tenant row so subsequent reads fall
/// back to the org baseline (get_effective_settings' "no tenant row" arm).
#[tokio::test]
async fn delete_tenant_override_falls_back_to_org_baseline() {
    let (db, org_id, tenant_id) = setup().await;
    let repo = SurrealSettingsRepository::new(db);

    let d = system_defaults();
    repo.set_org_settings(
        org_id,
        SetOrgSettings {
            min_length: 16,
            ..d
        },
    )
    .await
    .unwrap();

    repo.set_tenant_override(
        tenant_id,
        SetTenantOverride {
            mfa_enforced: Some(true),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    // Tenant override exists and is reflected in effective settings.
    let before = repo
        .get_effective_settings(org_id, tenant_id)
        .await
        .unwrap();
    assert!(before.mfa.mfa_enforced);

    repo.delete_tenant_override(tenant_id).await.unwrap();

    // No override row anymore.
    assert!(repo.get_tenant_override(tenant_id).await.unwrap().is_none());

    // Effective settings now equal the org baseline exactly (fallback arm).
    let after = repo
        .get_effective_settings(org_id, tenant_id)
        .await
        .unwrap();
    assert_eq!(after.password.min_length, 16);
    assert!(
        !after.mfa.mfa_enforced,
        "override cleared — effective settings must revert to org baseline"
    );
    assert_eq!(
        after.created_at,
        chrono::DateTime::<chrono::Utc>::UNIX_EPOCH,
        "tenant re-scope after deletion uses the epoch sentinel"
    );
}

/// `get_effective_settings` for a tenant that never had an override row
/// (never called `set_tenant_override`/`store_effective_tenant_settings`)
/// returns the org baseline re-scoped as a tenant.
#[tokio::test]
async fn get_effective_settings_no_tenant_row_uses_org_baseline() {
    let (db, org_id, tenant_id) = setup().await;
    let repo = SurrealSettingsRepository::new(db);

    let d = system_defaults();
    repo.set_org_settings(
        org_id,
        SetOrgSettings {
            min_length: 20,
            ..d
        },
    )
    .await
    .unwrap();

    let effective = repo
        .get_effective_settings(org_id, tenant_id)
        .await
        .unwrap();
    assert_eq!(effective.password.min_length, 20);
    assert_eq!(effective.scope_id, tenant_id);
}

/// `set_org_settings` called twice for the same org UPSERTs the same
/// deterministic row rather than creating a duplicate.
#[tokio::test]
async fn set_org_settings_twice_upserts_same_row() {
    let (db, org_id, _tenant_id) = setup().await;
    let repo = SurrealSettingsRepository::new(db);

    let first = repo
        .set_org_settings(
            org_id,
            SetOrgSettings {
                min_length: 8,
                ..system_defaults()
            },
        )
        .await
        .unwrap();

    let second = repo
        .set_org_settings(
            org_id,
            SetOrgSettings {
                min_length: 9,
                ..system_defaults()
            },
        )
        .await
        .unwrap();

    assert_eq!(first.id, second.id, "same deterministic row must be reused");
    assert_eq!(second.password.min_length, 9);
}

/// `get_tenant_override` looks up the tenant's organization via
/// `lookup_org_id` before checking the override row — for a tenant_id that
/// doesn't exist in the `tenant` table at all, this must surface a clear
/// not-found error rather than panicking or silently defaulting.
#[tokio::test]
async fn get_tenant_override_for_unknown_tenant_id_is_not_found() {
    let (db, _org_id, _tenant_id) = setup().await;
    let repo = SurrealSettingsRepository::new(db);

    let result = repo.get_tenant_override(uuid::Uuid::new_v4()).await;
    assert!(
        result.is_err(),
        "a tenant_id with no tenant row must not resolve an org_id"
    );
}

/// G-2 / D-20 (schema v72): the layered `saml_idp_enabled` switch survives the
/// round trip through the `security_settings` column and the tenant's sparse
/// override, and a tenant can turn its organization's `true` off.
#[tokio::test]
async fn saml_idp_enabled_round_trips_and_is_overridable_downwards() {
    let (db, org_id, tenant_id) = setup().await;
    let repo = SurrealSettingsRepository::new(db);

    // Never configured: off.
    let unset = repo
        .get_effective_settings(org_id, tenant_id)
        .await
        .unwrap();
    assert!(!unset.oidc.saml_idp_enabled);

    repo.set_org_settings(
        org_id,
        SetOrgSettings {
            saml_idp_enabled: true,
            ..system_defaults()
        },
    )
    .await
    .unwrap();
    assert!(
        repo.get_org_settings(org_id)
            .await
            .unwrap()
            .oidc
            .saml_idp_enabled
    );
    // No tenant row: inherits the organization.
    assert!(
        repo.get_effective_settings(org_id, tenant_id)
            .await
            .unwrap()
            .oidc
            .saml_idp_enabled
    );

    repo.set_tenant_override(
        tenant_id,
        SetTenantOverride {
            saml_idp_enabled: Some(false),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        repo.get_tenant_override(tenant_id)
            .await
            .unwrap()
            .expect("override row")
            .saml_idp_enabled,
        Some(false)
    );
    assert!(
        !repo
            .get_effective_settings(org_id, tenant_id)
            .await
            .unwrap()
            .oidc
            .saml_idp_enabled
    );
}

/// G-C (#818, schema v110): `oauth2.refresh_reuse_response` defaults to
/// `revoke_session` when never configured and on a row written before the
/// column existed, survives the round trip through the column and the
/// tenant's sparse override, and a tenant may tighten `refuse` back to
/// `revoke_session`.
#[tokio::test]
async fn refresh_reuse_response_defaults_round_trips_and_tightens() {
    use axiam_core::models::settings::RefreshReuseResponse;

    let (db, org_id, tenant_id) = setup().await;
    let repo = SurrealSettingsRepository::new(db.clone());

    // Never configured: the default.
    assert_eq!(
        repo.get_effective_settings(org_id, tenant_id)
            .await
            .unwrap()
            .oauth2
            .refresh_reuse_response,
        RefreshReuseResponse::RevokeSession
    );

    repo.set_org_settings(org_id, system_defaults())
        .await
        .unwrap();
    // A row written before v110 has no such column: reads as the default.
    db.query("UPDATE security_settings UNSET oauth2_refresh_reuse_response")
        .await
        .unwrap()
        .check()
        .unwrap();
    assert_eq!(
        repo.get_org_settings(org_id)
            .await
            .unwrap()
            .oauth2
            .refresh_reuse_response,
        RefreshReuseResponse::RevokeSession,
        "absent must read as revoke_session"
    );

    repo.set_org_settings(
        org_id,
        SetOrgSettings {
            refresh_reuse_response: RefreshReuseResponse::Refuse,
            ..system_defaults()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        repo.get_effective_settings(org_id, tenant_id)
            .await
            .unwrap()
            .oauth2
            .refresh_reuse_response,
        RefreshReuseResponse::Refuse,
        "no tenant row: inherits the organization's refuse"
    );

    repo.set_tenant_override(
        tenant_id,
        SetTenantOverride {
            refresh_reuse_response: Some(RefreshReuseResponse::RevokeSession),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        repo.get_tenant_override(tenant_id)
            .await
            .unwrap()
            .expect("override row")
            .refresh_reuse_response,
        Some(RefreshReuseResponse::RevokeSession)
    );
    assert_eq!(
        repo.get_effective_settings(org_id, tenant_id)
            .await
            .unwrap()
            .oauth2
            .refresh_reuse_response,
        RefreshReuseResponse::RevokeSession
    );

    // The column refuses anything but the model's two spellings.
    assert!(
        db.query("UPDATE security_settings SET oauth2_refresh_reuse_response = 'revoke_family'")
            .await
            .unwrap()
            .check()
            .is_err()
    );
}

/// S1 gate 1: a stored lockout threshold of 0 (allowed before 0 was refused on
/// write) is enforced as 1 and is read as 1, so the settings read back can be
/// saved unchanged and a tenant may state the same 1.
#[tokio::test]
async fn a_stored_lockout_threshold_of_zero_reads_as_one() {
    let (db, org_id, tenant_id) = setup().await;
    let repo = SurrealSettingsRepository::new(db.clone());
    repo.set_org_settings(org_id, system_defaults())
        .await
        .unwrap();
    repo.set_tenant_override(
        tenant_id,
        SetTenantOverride {
            max_failed_login_attempts: Some(1),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    db.query("UPDATE security_settings SET lockout_max_attempts = 0")
        .await
        .unwrap()
        .check()
        .unwrap();
    db.query(
        "UPDATE security_settings SET overrides_json = \
         string::replace(overrides_json, '\"max_failed_login_attempts\":1', \
                         '\"max_failed_login_attempts\":0') \
         WHERE overrides_json != NONE",
    )
    .await
    .unwrap()
    .check()
    .unwrap();

    let org = repo.get_org_settings(org_id).await.unwrap();
    assert_eq!(org.lockout.max_failed_login_attempts, 1);
    let tenant = repo.get_tenant_override(tenant_id).await.unwrap().unwrap();
    assert_eq!(tenant.max_failed_login_attempts, Some(1));
    let effective = repo
        .get_effective_settings(org_id, tenant_id)
        .await
        .unwrap();
    assert_eq!(effective.lockout.max_failed_login_attempts, 1);
    repo.set_tenant_override(tenant_id, tenant)
        .await
        .expect("what was read can be saved back");
}
