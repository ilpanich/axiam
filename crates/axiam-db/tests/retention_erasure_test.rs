//! Retention and erasure: what stops blocking a new export request (H-072) and
//! what an erasure takes with the account (H-072, H-074), and what a directory
//! deactivation takes (H-147), and when a delete mark is stale (H-139). Each deletion is also tested for what
//! it must leave alone, and the address and user agent of kept consent rows
//! (CONSENT-IP).

use axiam_core::models::gdpr::{CreateConsent, CreateExportJob};
use axiam_core::models::oauth2_client::CreateSessionClient;
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::password_reset::CreatePasswordResetToken;
use axiam_core::models::tenant::CreateTenant;
use axiam_core::models::user::{CreateUser, User};
use axiam_core::repository::{
    ConsentRepository, ExportJobRepository, OrganizationRepository, PasswordResetTokenRepository,
    SessionClientRepository, TenantRepository, UserRepository,
};
use axiam_db::repository::{
    SurrealConsentRepository, SurrealExportJobRepository, SurrealOrganizationRepository,
    SurrealPasswordResetTokenRepository, SurrealSessionClientRepository, SurrealTenantRepository,
    SurrealUserRepository,
};
use axiam_test_support::test_password;
use chrono::{Duration, Utc};
use surrealdb::Surreal;
use surrealdb::engine::local::{Db, Mem};
use uuid::Uuid;

async fn setup() -> (Surreal<Db>, Uuid) {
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
            name: "Tenant".into(),
            slug: "tenant".into(),
            metadata: None,
            kind: Default::default(),
        })
        .await
        .unwrap();
    (db, tenant.id)
}

async fn user(db: &Surreal<Db>, tenant_id: Uuid, name: &str) -> User {
    SurrealUserRepository::new(db.clone())
        .create(CreateUser {
            tenant_id,
            username: name.into(),
            email: format!("{name}@example.com"),
            password: test_password(),
            metadata: None,
        })
        .await
        .unwrap()
}

/// An export job in the named state; `expires_in` applies to a ready one.
async fn export_job(
    db: &Surreal<Db>,
    tenant_id: Uuid,
    user_id: Uuid,
    status: &str,
    expires_in: Duration,
) -> Uuid {
    let repo = SurrealExportJobRepository::new(db.clone());
    let job = repo
        .create(CreateExportJob { tenant_id, user_id })
        .await
        .unwrap();
    if status != "queued" {
        repo.set_ready(
            job.id,
            format!("hash-{}", job.id),
            Some("blob".into()),
            None,
            Some("nonce".into()),
            Utc::now() + expires_in,
        )
        .await
        .unwrap();
    }
    match status {
        "queued" | "ready" => {}
        "failed" => repo.mark_failed(job.id).await.unwrap(),
        "downloaded" => repo.mark_downloaded(job.id).await.unwrap(),
        other => {
            db.query("UPDATE type::record('export_job', $id) SET status = $status")
                .bind(("id", job.id.to_string()))
                .bind(("status", other.to_string()))
                .await
                .unwrap()
                .check()
                .unwrap();
        }
    }
    job.id
}

async fn count(db: &Surreal<Db>, table: &str, tenant_id: Uuid, user_id: Uuid) -> usize {
    let mut response = db
        .query(format!(
            "SELECT VALUE user_id FROM {table} \
             WHERE tenant_id = $tenant_id AND user_id = $user_id"
        ))
        .bind(("tenant_id", tenant_id.to_string()))
        .bind(("user_id", user_id.to_string()))
        .await
        .unwrap();
    let rows: Vec<String> = response.take(0).unwrap();
    rows.len()
}

#[tokio::test]
async fn only_a_live_export_job_blocks_a_new_request() {
    let (db, tenant_id) = setup().await;
    let repo = SurrealExportJobRepository::new(db.clone());
    let hour = Duration::hours(1);
    for (status, expires_in, blocks) in [
        ("queued", hour, true),
        ("ready", hour, true),
        ("ready", -hour, false),
        ("failed", hour, false),
        ("expired", hour, false),
        ("downloaded", hour, false),
    ] {
        let user_id = Uuid::new_v4();
        export_job(&db, tenant_id, user_id, status, expires_in).await;
        assert_eq!(
            repo.has_pending_for_user(tenant_id, user_id).await.unwrap(),
            blocks,
            "{status}, expires in {expires_in}"
        );
    }
}

#[tokio::test]
async fn an_erasure_takes_the_export_jobs_and_session_participations_and_no_one_elses() {
    let (db, tenant_id) = setup().await;
    let users = SurrealUserRepository::new(db.clone());
    let jobs = SurrealExportJobRepository::new(db.clone());
    let clients = SurrealSessionClientRepository::new(db.clone());
    let other_tenant = Uuid::new_v4();

    let erased = user(&db, tenant_id, "erased").await;
    let deleted = user(&db, tenant_id, "deleted").await;
    let kept = user(&db, tenant_id, "kept").await;
    let owners = [
        (tenant_id, erased.id),
        (tenant_id, deleted.id),
        (tenant_id, kept.id),
        // The same user id in another tenant is another person's rows.
        (other_tenant, erased.id),
    ];
    let mut queued = Vec::new();
    for (tenant, id) in owners {
        export_job(&db, tenant, id, "ready", Duration::hours(1)).await;
        queued.push(export_job(&db, tenant, id, "queued", Duration::hours(1)).await);
        clients
            .record(CreateSessionClient {
                tenant_id: tenant,
                session_id: Uuid::new_v4(),
                client_id: "client".into(),
                user_id: id,
            })
            .await
            .unwrap();
    }

    users
        .anonymize_user(tenant_id, erased.id, "hash", "pseudonym")
        .await
        .unwrap();
    users.delete(tenant_id, deleted.id).await.unwrap();

    for (tenant, id, left) in [
        (tenant_id, erased.id, false),
        (tenant_id, deleted.id, false),
        (tenant_id, kept.id, true),
        (other_tenant, erased.id, true),
    ] {
        assert_eq!(
            count(&db, "export_job", tenant, id).await,
            if left { 2 } else { 0 },
            "export jobs of {id} in {tenant}"
        );
        assert_eq!(
            count(&db, "session_client", tenant, id).await,
            usize::from(left),
            "session participations of {id} in {tenant}"
        );
    }

    // An export sweep that had already read the erased user's queued job
    // finishes it after the purge: nothing comes back.
    jobs.set_ready(
        queued[0],
        "late".into(),
        Some("blob".into()),
        None,
        Some("nonce".into()),
        Utc::now() + Duration::hours(1),
    )
    .await
    .unwrap();
    assert_eq!(count(&db, "export_job", tenant_id, erased.id).await, 0);
}

#[tokio::test]
async fn a_directory_deactivation_drops_the_reset_token() {
    let (db, tenant_id) = setup().await;
    let users = SurrealUserRepository::new(db.clone());
    let tokens = SurrealPasswordResetTokenRepository::new(db.clone());

    let gone = user(&db, tenant_id, "gone").await;
    let stays = user(&db, tenant_id, "stays").await;
    for (account, hash) in [(&gone, "gone"), (&stays, "stays")] {
        users
            .mark_directory_account(tenant_id, account.id, hash)
            .await
            .unwrap();
        tokens
            .create(CreatePasswordResetToken {
                tenant_id,
                user_id: account.id,
                token_hash: hash.into(),
                expires_at: Utc::now() + Duration::hours(1),
            })
            .await
            .unwrap();
    }

    users
        .deactivate_directory_account(tenant_id, gone.id)
        .await
        .unwrap()
        .expect("deactivated");

    assert!(tokens.consume(tenant_id, "gone").await.is_err());
    tokens.consume(tenant_id, "stays").await.unwrap();
}

async fn mark_age(db: &Surreal<Db>, org: Uuid, age: &str) {
    db.query(format!(
        "UPDATE type::record('organization', $id) SET deleting_at = time::now() - {age}"
    ))
    .bind(("id", org.to_string()))
    .await
    .unwrap()
    .check()
    .unwrap();
}

async fn marked(db: &Surreal<Db>, org: Uuid) -> bool {
    let mut response = db
        .query("SELECT VALUE deleting_at != NONE FROM type::record('organization', $id)")
        .bind(("id", org.to_string()))
        .await
        .unwrap();
    let rows: Vec<bool> = response.take(0).unwrap();
    rows[0]
}

#[tokio::test]
async fn a_delete_mark_is_cleared_only_when_no_delete_has_stamped_it_lately() {
    let (db, _) = setup().await;
    let orgs = SurrealOrganizationRepository::new(db.clone());
    let mut ids = Vec::new();
    for slug in ["stale", "fresh", "retried", "beating", "unmarked"] {
        let org = orgs
            .create(CreateOrganization {
                name: slug.into(),
                slug: slug.into(),
                metadata: None,
            })
            .await
            .unwrap();
        ids.push(org.id);
    }
    let [stale, fresh, retried, beating, unmarked] = ids[..] else {
        unreachable!()
    };
    for id in [stale, retried, beating] {
        mark_age(&db, id, "2h").await;
    }
    mark_age(&db, fresh, "1m").await;
    // A retried delete and a running one stamp the mark again.
    orgs.begin_delete(retried).await.unwrap();
    orgs.keep_delete_mark(beating).await.unwrap();
    orgs.keep_delete_mark(unmarked).await.unwrap();
    assert!(!marked(&db, unmarked).await, "keeping marks nothing");

    let cleared = orgs
        .clear_stale_delete_marks(std::time::Duration::from_secs(3600))
        .await
        .unwrap();

    assert_eq!(cleared, 1);
    assert!(!marked(&db, stale).await);
    for id in [fresh, retried, beating] {
        assert!(marked(&db, id).await, "{id}");
    }
}

#[tokio::test]
async fn erasure_and_admin_delete_keep_the_consent_and_drop_its_address_and_user_agent() {
    let (db, tenant_id) = setup().await;
    let users = SurrealUserRepository::new(db.clone());
    let consents = SurrealConsentRepository::new(db.clone());
    let other_tenant = Uuid::new_v4();

    let erased = user(&db, tenant_id, "erased").await;
    let deleted = user(&db, tenant_id, "deleted").await;
    let kept = user(&db, tenant_id, "kept").await;
    let owners = [
        (tenant_id, erased.id),
        (tenant_id, deleted.id),
        (tenant_id, kept.id),
        (other_tenant, erased.id),
    ];
    let mut given = Vec::new();
    for (tenant, id) in owners {
        given.push(
            consents
                .create(CreateConsent {
                    tenant_id: tenant,
                    user_id: id,
                    consent_type: "terms_of_service".into(),
                    version: "v3".into(),
                    ip_address: Some("192.0.2.7".into()),
                    user_agent: Some("test-agent".into()),
                })
                .await
                .unwrap(),
        );
    }

    users
        .anonymize_user(tenant_id, erased.id, "hash", "pseudonym")
        .await
        .unwrap();
    users.delete(tenant_id, deleted.id).await.unwrap();

    for (before, stays) in given.iter().zip([false, false, true, true]) {
        let rows = consents
            .list_by_user(before.tenant_id, before.user_id)
            .await
            .unwrap();
        assert_eq!(rows.len(), 1, "the proof of consent is kept");
        let after = &rows[0];
        assert_eq!(after.id, before.id);
        assert_eq!(after.consent_type, before.consent_type);
        assert_eq!(after.version, before.version);
        assert_eq!(after.accepted_at, before.accepted_at);
        assert_eq!(
            after.ip_address,
            stays.then(|| "192.0.2.7".into()),
            "{}",
            before.user_id
        );
        assert_eq!(after.user_agent, stays.then(|| "test-agent".into()));
    }
}
