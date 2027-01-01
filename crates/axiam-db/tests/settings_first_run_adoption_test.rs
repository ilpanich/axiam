//! TA-67: an organization row that was never changed since its first save and
//! holds exactly the built-in lifetimes takes the deployment's values, once, at
//! the upgrade.

use axiam_core::models::opaque::OpaqueMode;
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::settings::{
    SecuritySettings, SetOrgSettings, TenantSettingsOverride, system_defaults,
};
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::repository::{OrganizationRepository, SettingsRepository, TenantRepository};
use axiam_db::repository::{
    SurrealOrganizationRepository, SurrealSettingsRepository, SurrealTenantRepository,
};
use surrealdb::Surreal;
use surrealdb::engine::local::{Db, Mem};
use uuid::Uuid;

async fn database() -> Surreal<Db> {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    db
}

/// A deployment whose four values are all `factor` times the built-in ones.
fn deployment(factor: u64) -> SetOrgSettings {
    SetOrgSettings {
        access_token_lifetime_secs: 900 * factor,
        refresh_token_lifetime_secs: 2_592_000 * factor,
        mfa_challenge_lifetime_secs: 300 * factor,
        email_verification_grace_period_hours: 24 * factor as u32,
        ..system_defaults()
    }
}

/// The schema history as the old release left it: this step and every later one
/// are still to come.
async fn before_the_step(db: &Surreal<Db>) {
    db.query(
        "LET $step = (SELECT VALUE version FROM _migration \
             WHERE name = 'first_run_lifetimes_marked')[0]; \
         DELETE _migration WHERE version >= $step",
    )
    .await
    .unwrap()
    .check()
    .unwrap();
}

/// What the upgrade and the start after it do to the rows already there.
async fn upgrade(db: &Surreal<Db>, defaults: SetOrgSettings) {
    before_the_step(db).await;
    start(db, defaults).await;
}

async fn start(db: &Surreal<Db>, defaults: SetOrgSettings) {
    axiam_db::run_migrations(db).await.unwrap();
    SurrealSettingsRepository::new(db.clone())
        .with_deployment_defaults(defaults)
        .adopt_deployment_lifetimes()
        .await
        .unwrap();
}

async fn save(db: &Surreal<Db>, org: Uuid, edit: impl FnOnce(&mut SetOrgSettings)) {
    let mut input = system_defaults();
    edit(&mut input);
    SurrealSettingsRepository::new(db.clone())
        .set_org_settings(org, input)
        .await
        .unwrap();
}

async fn stored(db: &Surreal<Db>, org: Uuid) -> SecuritySettings {
    SurrealSettingsRepository::new(db.clone())
        .get_org_settings(org)
        .await
        .unwrap()
}

/// (access, refresh, MFA challenge, grace)
fn lifetimes(s: &SecuritySettings) -> (u64, u64, u64, u32) {
    (
        s.token.access_token_lifetime_secs,
        s.token.refresh_token_lifetime_secs,
        s.mfa.mfa_challenge_lifetime_secs,
        s.email.email_verification_grace_period_hours,
    )
}

const BUILT_IN: (u64, u64, u64, u32) = (900, 2_592_000, 300, 24);
const TWICE: (u64, u64, u64, u32) = (1800, 5_184_000, 600, 48);

#[tokio::test]
async fn a_first_run_row_takes_the_deployments_values_and_keeps_the_rest() {
    let db = database().await;
    let org = Uuid::new_v4();
    // As bootstrap writes it, with the OPAQUE choice and another value.
    save(&db, org, |s| {
        s.opaque_mode = OpaqueMode::Required;
        s.min_length = 20;
    })
    .await;
    // An earlier migration's `UPDATE` does not count as a change.
    db.query("UPDATE security_settings SET notif_admin_enabled = true")
        .await
        .unwrap()
        .check()
        .unwrap();

    upgrade(&db, deployment(2)).await;

    let row = stored(&db, org).await;
    assert_eq!(lifetimes(&row), TWICE);
    assert_eq!(row.opaque.opaque_mode, OpaqueMode::Required);
    assert_eq!(row.password.min_length, 20);
}

#[tokio::test]
async fn a_row_saved_again_or_with_another_lifetime_keeps_what_is_stored() {
    let db = database().await;
    let (twice, own) = (Uuid::new_v4(), Uuid::new_v4());
    save(&db, twice, |_| {}).await;
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    save(&db, twice, |_| {}).await;
    save(&db, own, |s| s.access_token_lifetime_secs = 600).await;

    upgrade(&db, deployment(2)).await;

    assert_eq!(lifetimes(&stored(&db, twice).await), BUILT_IN);
    assert_eq!(
        lifetimes(&stored(&db, own).await),
        (600, 2_592_000, 300, 24)
    );
}

#[tokio::test]
async fn the_step_runs_once() {
    let db = database().await;
    let (first_run, saved_meanwhile) = (Uuid::new_v4(), Uuid::new_v4());
    save(&db, first_run, |_| {}).await;
    upgrade(&db, deployment(2)).await;

    // A row first saved after the upgrade, and higher server values.
    let later = Uuid::new_v4();
    save(&db, later, |_| {}).await;
    start(&db, deployment(4)).await;

    assert_eq!(lifetimes(&stored(&db, first_run).await), TWICE);
    assert_eq!(lifetimes(&stored(&db, later).await), BUILT_IN);

    // Saved by a replica of the old release between the migration and the
    // step, as after a crash in between.
    save(&db, saved_meanwhile, |_| {}).await;
    before_the_step(&db).await;
    axiam_db::run_migrations(&db).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    save(&db, saved_meanwhile, |_| {}).await;
    start(&db, deployment(4)).await;
    assert_eq!(lifetimes(&stored(&db, saved_meanwhile).await), BUILT_IN);
}

#[tokio::test]
async fn a_lower_server_value_is_not_written_and_overrides_stay_tighter() {
    let db = database().await;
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
            name: "T".into(),
            slug: "t".into(),
            metadata: None,
        })
        .await
        .unwrap();
    save(&db, org.id, |_| {}).await;
    let repo = SurrealSettingsRepository::new(db.clone());
    repo.set_tenant_override(
        tenant.id,
        TenantSettingsOverride {
            access_token_lifetime_secs: Some(600),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    // Access below the built-in value, refresh above it.
    upgrade(
        &db,
        SetOrgSettings {
            access_token_lifetime_secs: 300,
            refresh_token_lifetime_secs: 5_184_000,
            ..system_defaults()
        },
    )
    .await;

    assert_eq!(
        lifetimes(&stored(&db, org.id).await),
        (900, 5_184_000, 300, 24)
    );
    let effective = repo
        .get_effective_settings(org.id, tenant.id)
        .await
        .unwrap();
    assert_eq!(effective.token.access_token_lifetime_secs, 600);
    assert_eq!(effective.token.refresh_token_lifetime_secs, 5_184_000);
}
