//! One tick of the real [`CleanupTask`] over expired and stale rows (H-072,
//! CONSENT-IP, SESSION-SWEEP): what it removes, and what it must leave.

use std::sync::Arc;
use std::time::Duration;

use axiam_api_rest::health::JobHealthReporter;
use axiam_auth::AuthService;
use axiam_auth::config::AuthConfig;
use axiam_core::models::email_verification::CreateEmailVerificationToken;
use axiam_core::models::gdpr::CreateConsent;
use axiam_core::models::gdpr::CreateExportJob;
use axiam_core::models::oauth2_client::{CreateRefreshToken, CreateSessionClient};
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::password_reset::CreatePasswordResetToken;
use axiam_core::models::session::CreateSession;
use axiam_core::models::tenant::CreateTenant;
use axiam_core::repository::{
    ConsentRepository, EmailVerificationTokenRepository, ExportJobRepository,
    OrganizationRepository, PasswordResetTokenRepository, RefreshTokenRepository,
    SessionClientRepository, SessionRepository, TenantRepository,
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

/// CONSENT-IP: the rows of an account that is a tombstone or gone lose the two
/// values, whoever removed the account and whether or not a proof was written.
#[tokio::test]
async fn a_tick_clears_address_and_user_agent_from_consents_of_removed_accounts() {
    let (db, tenant_id) = setup().await;
    let consents = axiam_db::SurrealConsentRepository::new(db.clone());
    let other_tenant = Uuid::new_v4();
    // The other tenant must exist, or the tick purges it.
    run(
        &db,
        &format!(
            "CREATE type::record('tenant', '{other_tenant}') SET name = 'o', slug = 'o', \
             organization_id = (SELECT VALUE organization_id FROM tenant)[0]"
        ),
    )
    .await;
    let mut cases = Vec::new();
    for (status, stays) in [
        ("Active", true),
        ("Inactive", true),
        ("Locked", true),
        ("PendingVerification", true),
        ("Deleted", false),
        ("Anonymized", false),
    ] {
        let id = Uuid::new_v4();
        run(
            &db,
            &format!(
                "CREATE type::record('user', '{id}') SET tenant_id = '{tenant_id}', \
                 username = '{id}', email = '{id}', password_hash = 'x', status = '{status}'"
            ),
        )
        .await;
        cases.push((status, tenant_id, id, stays));
        if status == "Active" {
            // The same id elsewhere names nobody.
            cases.push(("of another tenant", other_tenant, id, false));
        }
    }
    cases.push(("gone", tenant_id, Uuid::new_v4(), false));
    for (_, tenant_id, user_id, _) in &cases {
        consents
            .create(CreateConsent {
                tenant_id: *tenant_id,
                user_id: *user_id,
                consent_type: "terms_of_service".into(),
                version: "v3".into(),
                ip_address: Some("192.0.2.7".into()),
                user_agent: Some("test-agent".into()),
            })
            .await
            .unwrap();
    }

    one_tick(&db).await;

    for (case, tenant_id, user_id, stays) in cases {
        let rows = consents.list_by_user(tenant_id, user_id).await.unwrap();
        assert_eq!(rows.len(), 1, "{case}: the consent itself is kept");
        assert_eq!(rows[0].version, "v3");
        assert_eq!(rows[0].ip_address.is_some(), stays, "{case}");
        assert_eq!(rows[0].user_agent.is_some(), stays, "{case}");
    }
}

/// CONSENT-IP: a pass goes over the whole table in pages, rows that stay do not
/// hold it up, and it then rests for a day.
#[tokio::test]
async fn a_consent_pass_reads_every_page_and_then_rests() {
    use axiam_server::cleanup::{
        ConsentSweepCursor, ERASED_CONSENT_BATCH, ERASED_CONSENT_PAUSE, clear_consent_client_data,
    };
    let (db, tenant_id) = setup().await;
    let consents = axiam_db::SurrealConsentRepository::new(db.clone());
    let empty = consents
        .clear_removed_accounts_client_data(Uuid::nil(), 1)
        .await
        .unwrap();
    assert_eq!((empty.cleared, empty.next), (0, None));
    let living = Uuid::new_v4();
    run(
        &db,
        &format!(
            "CREATE type::record('user', '{living}') SET tenant_id = '{tenant_id}', \
             username = 'l', email = 'l', password_hash = 'x', status = 'Active'"
        ),
    )
    .await;
    let consent = |user_id: Uuid, version: String| CreateConsent {
        tenant_id,
        user_id,
        consent_type: "terms_of_service".into(),
        version,
        ip_address: Some("192.0.2.7".into()),
        user_agent: None,
    };
    for n in 0..=ERASED_CONSENT_BATCH {
        consents
            .create(consent(living, format!("v{n}")))
            .await
            .unwrap();
    }
    consents
        .create(consent(Uuid::new_v4(), "v1".into()))
        .await
        .unwrap();

    let (_stop, stopped) = watch::channel(false);
    let mut cursor = ConsentSweepCursor::default();
    let now = Utc::now();
    let mut pass = async |at| {
        clear_consent_client_data(&consents, at, &mut cursor, &stopped)
            .await
            .unwrap()
    };
    assert_eq!(pass(now).await, 1);
    consents
        .create(consent(Uuid::new_v4(), "v1".into()))
        .await
        .unwrap();
    assert_eq!(pass(now).await, 0, "it rests");
    assert_eq!(pass(now + ERASED_CONSENT_PAUSE).await, 1);
    let left = values(
        &db,
        "SELECT VALUE user_id FROM consent WHERE ip_address != NONE",
    )
    .await;
    assert_eq!(left.len(), ERASED_CONSENT_BATCH as usize + 1);
    assert!(left.iter().all(|id| *id == living.to_string()));
}

struct Sessions {
    db: Surreal<Db>,
    tenant_id: Uuid,
}

impl Sessions {
    /// A session named `name` (its token hash) that expires `hours` from now.
    async fn session(&self, name: &str, hours: i64) -> Uuid {
        axiam_db::SurrealSessionRepository::new(self.db.clone())
            .create(CreateSession {
                tenant_id: self.tenant_id,
                user_id: Uuid::new_v4(),
                token_hash: name.into(),
                ip_address: Some("192.0.2.7".into()),
                user_agent: None,
                expires_at: Utc::now() + chrono::Duration::hours(hours),
                authenticated_at: Utc::now(),
                amr: Vec::new(),
                browser_token_hash: None,
                lineage_id: None,
            })
            .await
            .unwrap()
            .id
    }

    /// A refresh token named `name`, expiring `hours` from now.
    async fn refresh_token(&self, name: &str, session: Uuid, lineage: Uuid, hours: i64) {
        axiam_db::SurrealRefreshTokenRepository::new(self.db.clone())
            .create(CreateRefreshToken {
                tenant_id: self.tenant_id,
                token_hash: name.into(),
                client_id: "client".into(),
                user_id: Some(Uuid::new_v4()),
                scopes: Vec::new(),
                session_id: Some(session),
                requested_userinfo_claims: Vec::new(),
                resource: None,
                auth_time: None,
                acr: None,
                amr: Vec::new(),
                dpop_jkt: None,
                lineage_id: Some(lineage),
                family_id: None,
                approved_singly: false,
                expires_at: Utc::now() + chrono::Duration::hours(hours),
            })
            .await
            .unwrap();
    }

    /// A participant named `name` (its client id) of `session`, recorded
    /// `days` ago.
    async fn participant(&self, name: &str, session: Uuid, days: u32) {
        axiam_db::SurrealSessionClientRepository::new(self.db.clone())
            .record(CreateSessionClient {
                tenant_id: self.tenant_id,
                session_id: session,
                client_id: name.into(),
                user_id: Uuid::new_v4(),
                issuer: None,
            })
            .await
            .unwrap();
        run(
            &self.db,
            &format!(
                "UPDATE session_client SET created_at = time::now() - {days}d \
                 WHERE client_id = '{name}'"
            ),
        )
        .await;
    }
}

#[tokio::test]
async fn a_tick_removes_expired_sessions_and_keeps_usable_ones() {
    use axiam_server::cleanup::{PARTICIPANT_SETTLE, SessionSweepCursor, sweep_sessions};
    let (db, tenant_id) = setup().await;
    let s = Sessions {
        db: db.clone(),
        tenant_id,
    };
    let day = 24;

    let expired = s.session("expired", -2 * day).await;
    s.participant("of-expired", expired, 3).await;
    // Inside the grace period after expiry.
    s.session("just-expired", -1).await;
    let live = s.session("live", day).await;
    s.participant("of-live", live, 3).await;

    // Expired, but a refresh token of it can still be used.
    let offline = s.session("offline", -2 * day).await;
    s.refresh_token("offline", offline, offline, day).await;
    s.participant("of-offline", offline, 3).await;
    // The same, known only through the lineage.
    let lineage = s.session("lineage", -2 * day).await;
    s.refresh_token("lineage", Uuid::new_v4(), lineage, day)
        .await;
    // Its token was rotated a moment ago: the successor is being written.
    let rotating = s.session("rotating", -2 * day).await;
    s.refresh_token("rotating", rotating, rotating, day).await;
    // Revoked or expired tokens hold nothing.
    let revoked = s.session("revoked-token", -2 * day).await;
    s.refresh_token("revoked", revoked, revoked, day).await;
    let dead = s.session("dead-token", -2 * day).await;
    s.refresh_token("dead", dead, dead, -1).await;
    run(
        &db,
        "UPDATE oauth2_refresh_token SET revoked = true, rotated_at = time::now() \
         WHERE token_hash = 'rotating'; \
         UPDATE oauth2_refresh_token SET revoked = true WHERE token_hash = 'revoked'",
    )
    .await;

    // Participants whose session row is gone.
    let rotated_away = Uuid::new_v4();
    s.participant("rotated-away", rotated_away, 3).await;
    run(
        &db,
        &format!(
            "UPDATE session_client SET lineage_id = '{live}' WHERE client_id = 'rotated-away'"
        ),
    )
    .await;
    s.participant("orphan", Uuid::new_v4(), 3).await;
    s.participant("orphan-new", Uuid::new_v4(), 0).await;
    let gone = Uuid::new_v4();
    s.refresh_token("gone", gone, gone, day).await;
    s.participant("orphan-with-token", gone, 3).await;

    run(
        &db,
        "CREATE revoked_session SET sid_hash = 'kept', expires_at = time::now() + 1h",
    )
    .await;

    let now = Utc::now();
    let health = one_tick(&db).await;

    assert_eq!(
        values(&db, "SELECT VALUE token_hash FROM session").await,
        ["just-expired", "lineage", "live", "offline", "rotating"]
    );
    // The participations go by a later run than the one that finds them.
    let kept = [
        "of-live",
        "of-offline",
        "orphan-new",
        "orphan-with-token",
        "rotated-away",
    ];
    let participants = || values(&db, "SELECT VALUE client_id FROM session_client");
    assert_eq!(participants().await.len(), kept.len() + 2);
    let sessions = axiam_db::SurrealSessionRepository::new(db.clone());
    let (_stop, stopped) = watch::channel(false);
    let mut cursor = SessionSweepCursor::default();
    for (later, removed) in [
        (chrono::Duration::zero(), 0),
        (PARTICIPANT_SETTLE - chrono::Duration::seconds(1), 0),
        (PARTICIPANT_SETTLE, 2),
    ] {
        let run = sweep_sessions(&sessions, now + later, &mut cursor, &stopped).await;
        assert_eq!(run.unwrap(), removed, "{later}");
    }
    assert_eq!(participants().await, kept);
    assert_eq!(
        values(&db, "SELECT VALUE sid_hash FROM revoked_session").await,
        ["kept"]
    );
    assert!(
        health
            .snapshot()
            .iter()
            .any(|job| job.name == "session_sweep")
    );
}

/// A console refresh deletes the session row and writes its successor in two
/// steps. However slow the second one is, the lineage's participation is still
/// there for the logout that follows.
#[tokio::test]
async fn a_slow_refresh_keeps_the_participation() {
    use axiam_server::cleanup::{SessionSweepCursor, sweep_sessions};
    let (db, tenant_id) = setup().await;
    let s = Sessions {
        db: db.clone(),
        tenant_id,
    };
    let sessions = axiam_db::SurrealSessionRepository::new(db.clone());
    let refreshed = s.session("refreshed", 24).await;
    s.participant("of-refreshed", refreshed, 3).await;
    run(&db, "DELETE session").await;

    let (_stop, stopped) = watch::channel(false);
    let mut cursor = SessionSweepCursor::default();
    let now = Utc::now();
    for minutes in [0, 1, 4] {
        sweep_sessions(
            &sessions,
            now + chrono::Duration::minutes(minutes),
            &mut cursor,
            &stopped,
        )
        .await
        .unwrap();
        assert_eq!(
            values(&db, "SELECT VALUE client_id FROM session_client").await,
            ["of-refreshed"],
            "after {minutes} min"
        );
    }
    s.session("successor", 24).await;
    run(
        &db,
        &format!("UPDATE session SET lineage_id = '{refreshed}'"),
    )
    .await;
    sweep_sessions(
        &sessions,
        now + chrono::Duration::hours(1),
        &mut cursor,
        &stopped,
    )
    .await
    .unwrap();
    assert_eq!(
        values(&db, "SELECT VALUE client_id FROM session_client").await,
        ["of-refreshed"]
    );
}

/// Once a table has been read to its end it is left alone for a while, so live
/// rows are not read again at every tick; then the next pass begins.
#[tokio::test]
async fn a_session_pass_rests_after_the_whole_table() {
    use axiam_server::cleanup::{
        PARTICIPANT_SETTLE, SESSION_SWEEP_PAUSE, SessionSweepCursor, sweep_sessions,
    };
    let (db, tenant_id) = setup().await;
    let s = Sessions {
        db: db.clone(),
        tenant_id,
    };
    let sessions = axiam_db::SurrealSessionRepository::new(db.clone());
    let (_stop, stopped) = watch::channel(false);
    let mut cursor = SessionSweepCursor::default();
    let now = Utc::now();
    let mut sweep = async |at| {
        sweep_sessions(&sessions, at, &mut cursor, &stopped)
            .await
            .unwrap()
    };
    s.session("live", 24 * 30).await;
    s.session("first", -48).await;
    assert_eq!(sweep(now).await, 1);

    s.session("second", -48).await;
    s.participant("orphan", Uuid::new_v4(), 3).await;
    let almost = SESSION_SWEEP_PAUSE - chrono::Duration::seconds(1);
    assert_eq!(sweep(now + almost).await, 0, "it rests");
    assert_eq!(sweep(now + SESSION_SWEEP_PAUSE).await, 1);
    // What the pass found is deleted while the tables rest.
    let settled = now + SESSION_SWEEP_PAUSE + PARTICIPANT_SETTLE;
    assert_eq!(sweep(settled).await, 1);
    assert_eq!(
        values(&db, "SELECT VALUE token_hash FROM session").await,
        ["live"]
    );
}
