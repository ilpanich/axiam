//! One tick of the real [`CleanupTask`] over expired and stale rows (H-072,
//! CONSENT-IP): what it removes, and what it must leave.

use std::sync::Arc;
use std::time::Duration;

use axiam_api_rest::health::JobHealthReporter;
use axiam_auth::AuthService;
use axiam_auth::config::AuthConfig;
use axiam_core::models::email_verification::CreateEmailVerificationToken;
use axiam_core::models::gdpr::CreateExportJob;
use axiam_core::models::gdpr::{CreateConsent, CreateErasureProof};
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::password_reset::CreatePasswordResetToken;
use axiam_core::models::tenant::CreateTenant;
use axiam_core::repository::{
    ConsentRepository, EmailVerificationTokenRepository, ErasureProofRepository,
    ExportJobRepository, OrganizationRepository, PasswordResetTokenRepository, TenantRepository,
};
use axiam_db::run_migrations;
use axiam_server::cleanup::{CleanupTask, SweptClientGrants};
use axiam_server::job_health::JobHealth;
use axiam_server::messaging::MailTransportPublisher;
use chrono::Utc;
use surrealdb::Surreal;
use surrealdb::engine::local::{Db, Mem};
use tokio::sync::watch;
use uuid::Uuid;

fn task(db: &Surreal<Db>, health: JobHealth, stop: watch::Receiver<bool>) -> CleanupTask<Db> {
    let users = axiam_db::SurrealUserRepository::new(db.clone());
    let sessions = axiam_db::SurrealSessionRepository::new(db.clone());
    let auth = AuthService::new(
        users.clone(),
        sessions.clone(),
        axiam_db::SurrealFederationLinkRepository::new(db.clone()),
        axiam_db::SurrealRefreshTokenRepository::new(db.clone()),
        AuthConfig::default(),
        Arc::new(tokio::sync::Semaphore::new(1)),
    );
    CleanupTask::new(
        Arc::new(axiam_db::SurrealAssertionReplayRepository::new(db.clone())),
        Arc::new(axiam_db::SurrealFederationLoginStateRepository::new(
            db.clone(),
        )),
        Arc::new(axiam_db::SurrealSsoHandoffCodeRepository::new(db.clone())),
        Arc::new(axiam_db::SurrealPendingSamlRequestRepository::new(
            db.clone(),
        )),
        Arc::new(axiam_db::SurrealSamlSpSessionRepository::new(db.clone())),
        Arc::new(axiam_db::SurrealSamlLogoutRunRepository::new(db.clone())),
        Arc::new(axiam_db::SurrealAmqpNonceRepository::new(db.clone())),
        Arc::new(axiam_db::SurrealProviderIdTokenReplayRepository::new(
            db.clone(),
        )),
        Arc::new(axiam_db::SurrealExternalTokenReplayRepository::new(
            db.clone(),
        )),
        Arc::new(users),
        Arc::new(auth),
        Arc::new(axiam_db::SurrealAuditLogRepository::new(db.clone())),
        Arc::new(axiam_db::SurrealAccountDeletionRepository::new(db.clone())),
        Arc::new(axiam_db::SurrealErasureProofRepository::new(db.clone())),
        Arc::new(axiam_db::SurrealFederationLinkRepository::new(db.clone())),
        Arc::new(axiam_db::SurrealRoleRepository::new(db.clone())),
        Arc::new(axiam_db::SurrealPermissionRepository::new(db.clone())),
        Arc::new(axiam_db::SurrealGroupRepository::new(db.clone())),
        Arc::new(axiam_db::SurrealWebauthnCredentialRepository::new(
            db.clone(),
        )),
        Arc::new(axiam_db::SurrealPasswordHistoryRepository::new(db.clone())),
        Arc::new(axiam_db::SurrealCertificateRepository::new(db.clone())),
        Arc::new(axiam_db::SurrealOpaqueCredentialRepository::new(db.clone())),
        Arc::new(axiam_db::SurrealScimTokenRepository::new(db.clone())),
        Arc::new(axiam_db::SurrealExportJobRepository::new(db.clone())),
        Arc::new(axiam_db::SurrealConsentRepository::new(db.clone())),
        Arc::new(axiam_db::SurrealTenantRepository::new(db.clone())),
        Arc::new(sessions),
        Arc::new(MailTransportPublisher::InProcess(
            axiam_amqp::InProcessMailPublisher::disabled(),
        )),
        None,
        // No export key: queued jobs stay queued.
        None,
        Duration::from_secs(3600),
        None,
        None,
        Arc::new(axiam_db::SurrealOAuth2ClientRepository::new(db.clone())),
        Arc::new(axiam_db::SurrealOAuth2RegistrationTokenRepository::new(
            db.clone(),
        )),
        Arc::new(axiam_db::SurrealSettingsRepository::new(db.clone())),
        Arc::new(SweptClientGrants::new(
            axiam_db::SurrealRefreshTokenRepository::new(db.clone()),
            axiam_db::SurrealAuthorizationCodeRepository::new(db.clone()),
            axiam_db::SurrealPushedAuthRequestRepository::new(db.clone()),
            axiam_db::SurrealDeviceGrantRepository::new(db.clone()),
            axiam_db::SurrealCibaRequestRepository::new(db.clone(), None),
        )),
        Arc::new(axiam_db::SurrealRefreshTokenRepository::new(db.clone())),
        health,
        stop,
    )
    .with_mail_tokens(
        Arc::new(axiam_db::SurrealPasswordResetTokenRepository::new(
            db.clone(),
        )),
        Arc::new(axiam_db::SurrealEmailVerificationTokenRepository::new(
            db.clone(),
        )),
    )
    .with_organization_marks(Arc::new(axiam_db::SurrealOrganizationRepository::new(
        db.clone(),
    )))
}

/// Run the task's first tick to its end and stop it. The tick is over when its
/// last always-recorded sweep, `tenant_purge` onwards, has reported.
async fn one_tick(db: &Surreal<Db>) -> JobHealth {
    let health = JobHealth::new(Duration::from_secs(3600));
    let (stop, stopped) = watch::channel(false);
    let run = tokio::spawn(task(db, health.clone(), stopped).run());
    tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            if health
                .snapshot()
                .iter()
                .any(|job| job.name == "dcr_registration_tokens")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the tick did not finish");
    stop.send(true).unwrap();
    run.await.unwrap().unwrap();
    health
}

async fn values(db: &Surreal<Db>, query: &str) -> Vec<String> {
    let mut response = db.query(query).await.unwrap().check().unwrap();
    let mut rows: Vec<String> = response.take(0).unwrap();
    rows.sort();
    rows
}

async fn run(db: &Surreal<Db>, query: &str) {
    db.query(query).await.unwrap().check().unwrap();
}

/// A migrated datastore with one live tenant: the same tick purges the rows of
/// a tenant that does not exist.
async fn setup() -> (Surreal<Db>, Uuid) {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    run_migrations(&db).await.unwrap();
    let org = axiam_db::SurrealOrganizationRepository::new(db.clone())
        .create(CreateOrganization {
            name: "home".into(),
            slug: "home".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let tenant = axiam_db::SurrealTenantRepository::new(db.clone())
        .create(CreateTenant {
            organization_id: org.id,
            name: "tenant".into(),
            slug: "tenant".into(),
            metadata: None,
            kind: Default::default(),
        })
        .await
        .unwrap();
    (db, tenant.id)
}

#[tokio::test]
async fn a_tick_removes_finished_export_jobs_and_keeps_live_ones() {
    let (db, tenant_id) = setup().await;
    let in_an_hour = Utc::now() + chrono::Duration::hours(1);
    let an_hour_ago = Utc::now() - chrono::Duration::hours(1);

    // Export jobs, one per state, each named by its owner.
    let jobs = axiam_db::SurrealExportJobRepository::new(db.clone());
    for (state, expires_at) in [
        ("queued", None),
        ("ready", Some(in_an_hour)),
        ("ready-expired", Some(an_hour_ago)),
        ("failed", None),
        ("downloaded", Some(in_an_hour)),
    ] {
        let job = jobs
            .create(CreateExportJob {
                tenant_id,
                user_id: Uuid::new_v4(),
            })
            .await
            .unwrap();
        if let Some(expires_at) = expires_at {
            jobs.set_ready(
                job.id,
                state.into(),
                Some("blob".into()),
                None,
                Some("nonce".into()),
                expires_at,
            )
            .await
            .unwrap();
        }
        match state {
            "failed" => jobs.mark_failed(job.id).await.unwrap(),
            "downloaded" => jobs.mark_downloaded(job.id).await.unwrap(),
            _ => {}
        }
        run(
            &db,
            &format!(
                "UPDATE type::record('export_job', '{}') SET user_id = '{state}'",
                job.id
            ),
        )
        .await;
    }

    one_tick(&db).await;

    assert_eq!(
        values(&db, "SELECT VALUE user_id FROM export_job").await,
        ["queued", "ready"]
    );
}

#[tokio::test]
async fn a_tick_removes_expired_mail_tokens_and_keeps_live_ones() {
    let (db, tenant_id) = setup().await;
    let user_id = Uuid::new_v4();
    let reset = axiam_db::SurrealPasswordResetTokenRepository::new(db.clone());
    let verification = axiam_db::SurrealEmailVerificationTokenRepository::new(db.clone());
    for (hash, expires_at) in [
        ("dead", Utc::now() - chrono::Duration::hours(1)),
        ("live", Utc::now() + chrono::Duration::hours(1)),
    ] {
        reset
            .create(CreatePasswordResetToken {
                tenant_id,
                user_id,
                token_hash: hash.into(),
                expires_at,
            })
            .await
            .unwrap();
        verification
            .create(CreateEmailVerificationToken {
                tenant_id,
                user_id,
                token_hash: hash.into(),
                expires_at,
                email: "someone@example.com".into(),
            })
            .await
            .unwrap();
    }
    // Minted before today: today's tokens stay for the daily mail cap.
    for table in ["password_reset_token", "email_verification_token"] {
        run(
            &db,
            &format!("UPDATE {table} SET created_at = time::now() - 2d"),
        )
        .await;
    }

    one_tick(&db).await;

    for table in ["password_reset_token", "email_verification_token"] {
        assert_eq!(
            values(&db, &format!("SELECT VALUE token_hash FROM {table}")).await,
            ["live"],
            "{table}"
        );
    }
}

#[tokio::test]
async fn a_tick_clears_a_left_over_delete_mark_and_keeps_a_running_one() {
    let (db, _) = setup().await;
    let orgs = axiam_db::SurrealOrganizationRepository::new(db.clone());
    for (slug, age) in [("crashed", "2h"), ("running", "1m")] {
        let org = orgs
            .create(CreateOrganization {
                name: slug.into(),
                slug: slug.into(),
                metadata: None,
            })
            .await
            .unwrap();
        run(
            &db,
            &format!(
                "UPDATE type::record('organization', '{}') \
                 SET deleting_at = time::now() - {age}",
                org.id
            ),
        )
        .await;
    }

    one_tick(&db).await;

    assert_eq!(
        values(
            &db,
            "SELECT VALUE slug FROM organization WHERE deleting_at != NONE"
        )
        .await,
        ["running"]
    );
}

#[tokio::test]
async fn a_tick_clears_address_and_user_agent_from_consents_of_erased_accounts() {
    let (db, tenant_id) = setup().await;
    let consents = axiam_db::SurrealConsentRepository::new(db.clone());
    // Erased before the upgrade: a proof exists, the consent still has both.
    let erased = Uuid::new_v4();
    let living = Uuid::new_v4();
    let other_tenant = Uuid::new_v4();
    axiam_db::SurrealErasureProofRepository::new(db.clone())
        .create(CreateErasureProof {
            tenant_id,
            user_id: erased,
            pseudonym: "pseudonym".into(),
            erased_at: Utc::now(),
        })
        .await
        .unwrap();
    // The other tenant must exist, or the tick purges it.
    run(
        &db,
        &format!(
            "CREATE type::record('tenant', '{other_tenant}') SET name = 'o', slug = 'o', \
             organization_id = (SELECT VALUE organization_id FROM tenant)[0]"
        ),
    )
    .await;
    for (tenant, user_id) in [
        (tenant_id, erased),
        (tenant_id, living),
        (other_tenant, erased),
    ] {
        consents
            .create(CreateConsent {
                tenant_id: tenant,
                user_id,
                consent_type: "terms_of_service".into(),
                version: "v3".into(),
                ip_address: Some("192.0.2.7".into()),
                user_agent: Some("test-agent".into()),
            })
            .await
            .unwrap();
    }

    one_tick(&db).await;

    for (tenant, user_id, stays) in [
        (tenant_id, erased, false),
        (tenant_id, living, true),
        (other_tenant, erased, true),
    ] {
        let rows = consents.list_by_user(tenant, user_id).await.unwrap();
        assert_eq!(rows.len(), 1, "the consent itself is kept");
        assert_eq!(rows[0].version, "v3");
        assert_eq!(rows[0].ip_address.is_some(), stays, "{user_id} in {tenant}");
        assert_eq!(rows[0].user_agent.is_some(), stays);
    }
}
