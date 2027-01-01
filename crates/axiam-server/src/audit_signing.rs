//! The task that signs the audit log (TA-25, #1142): a pass every few minutes,
//! by one replica at a time. What is signed, and what that proves, is in
//! [`axiam_core::audit_evidence`]; how a pass finds its rows is in
//! [`SurrealAuditEvidenceRepository`].
//!
//! A pass that fails is logged and tried again. When none has succeeded for
//! [`LATE`], the tenants whose notification rules ask for it are told, once in
//! [`NOTIFY_EVERY`] whatever the number of replicas and restarts: the row that
//! tells them is looked for before it is written.

use std::time::Duration;

use axiam_audit::NotifyingAuditLog;
use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::models::audit::{ActorType, AuditOutcome, CreateAuditLogEntry};
use axiam_core::models::notification_rule::{AUDIT_SIGNING_FAILED_ACTION, NotificationEventType};
use axiam_core::repository::{AuditLogFilter, AuditLogRepository, Pagination};
use axiam_db::SurrealNotificationRuleRepository;
use axiam_db::repository::{SignOutcome, SurrealAuditEvidenceRepository};
use chrono::{DateTime, Utc};
use surrealdb::Connection;
use tokio::sync::watch;
use uuid::Uuid;

use crate::job_health::JobHealth;

/// The job's name in `GET /health/jobs`. Registered only where it runs.
pub const JOB: &str = "audit_signing";

/// The time between two passes, at most; a shorter cleanup interval, which
/// `/health/jobs` measures every job by, shortens it.
const EVERY: Duration = Duration::from_secs(300);
/// A pass is given up after this; what it wrote stays.
const PASS_TIMEOUT: Duration = Duration::from_secs(600);
/// How long signing may fail before somebody is told.
const LATE: chrono::Duration = chrono::Duration::minutes(30);
/// How often somebody is told of one failure.
const NOTIFY_EVERY: chrono::Duration = chrono::Duration::hours(24);

/// The job and what it needs.
pub struct AuditSigning<C: Connection, A, T> {
    evidence: SurrealAuditEvidenceRepository<C>,
    rules: SurrealNotificationRuleRepository<C>,
    audit: NotifyingAuditLog<A, T>,
    health: JobHealth,
    holder: String,
    /// When a pass last succeeded, here or, holding the lease, elsewhere.
    last_success: DateTime<Utc>,
}

impl<C, A, T> AuditSigning<C, A, T>
where
    C: Connection,
    A: AuditLogRepository,
    T: axiam_core::repository::TenantRepository,
{
    /// `holder` names this process in the lease.
    pub fn new(
        evidence: SurrealAuditEvidenceRepository<C>,
        rules: SurrealNotificationRuleRepository<C>,
        audit: NotifyingAuditLog<A, T>,
        health: JobHealth,
        holder: String,
    ) -> Self {
        Self {
            evidence,
            rules,
            audit,
            health,
            holder,
            last_success: Utc::now(),
        }
    }

    /// Sign until `shutdown` turns `true`.
    pub async fn run(mut self, mut shutdown: watch::Receiver<bool>, interval: Duration) {
        let mut tick = tokio::time::interval(interval.clamp(Duration::from_secs(1), EVERY));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                _ = shutdown.changed() => {}
            }
            if *shutdown.borrow() || shutdown.has_changed().is_err() {
                return;
            }
            // A pass the stop cuts off has written whole pages or nothing.
            tokio::select! {
                () = self.round(Utc::now()) => {}
                _ = shutdown.changed() => {}
            }
        }
    }

    /// Passes until nothing is left, and what follows from a failure.
    async fn round(&mut self, now: DateTime<Utc>) {
        let error = loop {
            let pass = self.evidence.sign_pending(&self.holder, now);
            match tokio::time::timeout(PASS_TIMEOUT, pass).await {
                Ok(Ok(SignOutcome::Done { more: true, .. })) => self.last_success = now,
                Ok(Ok(SignOutcome::Done { rows, .. })) => {
                    tracing::debug!(rows, "audit log signed");
                    break None;
                }
                // Its holder renews the lease with every page, so it is at work.
                Ok(Ok(SignOutcome::Held)) => break None,
                Ok(Err(error)) => break Some(error),
                Err(_) => {
                    break Some(AxiamError::ServiceUnavailable(
                        "the pass took too long".to_owned(),
                    ));
                }
            }
        };
        let Some(error) = error else {
            self.last_success = now;
            self.health.record(JOB, Ok(()));
            return;
        };
        tracing::error!(%error, last_success = %self.last_success, "signing the audit log failed");
        // `/health/jobs` is public: a category, never the text (SA-44).
        self.health
            .record(JOB, Err(crate::cleanup::error_category(&error).to_owned()));
        if now - self.last_success >= LATE
            && let Err(error) = self.notify(now).await
        {
            tracing::error!(%error, "nobody could be told that the audit log is not being signed");
        }
    }

    async fn notify(&self, now: DateTime<Utc>) -> AxiamResult<()> {
        let event = NotificationEventType::AuditSigningFailed;
        for tenant_id in self.rules.tenants_subscribed_to(event).await? {
            let told = AuditLogFilter {
                action: Some(AUDIT_SIGNING_FAILED_ACTION.to_owned()),
                from: Some(now - NOTIFY_EVERY),
                ..Default::default()
            };
            let page = Pagination {
                limit: 1,
                ..Default::default()
            };
            if self.audit.list(tenant_id, told, page).await?.total > 0 {
                continue;
            }
            // Not the error: it may name another tenant.
            self.audit
                .append(CreateAuditLogEntry {
                    tenant_id,
                    actor_id: Uuid::nil(),
                    actor_type: ActorType::System,
                    action: AUDIT_SIGNING_FAILED_ACTION.to_owned(),
                    resource_id: None,
                    outcome: AuditOutcome::Failure,
                    ip_address: None,
                    metadata: Some(serde_json::json!({
                        "last_success": self.last_success.to_rfc3339(),
                    })),
                    organization_id: None,
                })
                .await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};

    use axiam_api_rest::health::JobHealthReporter;
    use axiam_audit::{AuditEvent, AuditEventSink, NotifyEveryRow};
    use axiam_auth::audit_keys::AuditKeys;
    use axiam_core::models::notification_rule::CreateNotificationRule;
    use axiam_core::repository::NotificationRuleRepository;
    use axiam_db::{SurrealAuditLogRepository, SurrealTenantRepository};
    use surrealdb::Surreal;
    use surrealdb::engine::local::{Db, Mem};

    #[derive(Default)]
    struct Told(Mutex<Vec<Uuid>>);

    impl AuditEventSink for Told {
        fn on_event<'a>(
            &'a self,
            event: &'a AuditEvent,
        ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
            self.0.lock().unwrap().push(event.entry.tenant_id);
            Box::pin(std::future::ready(()))
        }
    }

    type Job = AuditSigning<Db, SurrealAuditLogRepository<Db>, SurrealTenantRepository<Db>>;

    fn job(db: &Surreal<Db>, keys: AuditKeys, told: &Arc<Told>) -> Job {
        let health = JobHealth::new(Duration::from_secs(60));
        health.register(JOB);
        AuditSigning::new(
            SurrealAuditEvidenceRepository::new(db.clone(), Arc::new(keys), None),
            SurrealNotificationRuleRepository::new(db.clone()),
            NotifyingAuditLog::new(
                SurrealAuditLogRepository::new(db.clone()),
                told.clone(),
                SurrealTenantRepository::new(db.clone()),
                Arc::new(NotifyEveryRow),
            ),
            health,
            "me".into(),
        )
    }

    fn keys() -> AuditKeys {
        let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        AuditKeys::from_pem(&pair.serialize_pem(), "").unwrap()
    }

    #[tokio::test]
    async fn a_lasting_failure_is_told_once_a_day_to_those_who_asked() {
        let db = Surreal::new::<Mem>(()).await.unwrap();
        db.use_ns("test").use_db("test").await.unwrap();
        axiam_db::run_migrations(&db).await.unwrap();
        let (asked, other) = (Uuid::new_v4(), Uuid::new_v4());
        let rules = SurrealNotificationRuleRepository::new(db.clone());
        for (tenant_id, event) in [
            (asked, NotificationEventType::AuditSigningFailed),
            (other, NotificationEventType::UserCreated),
        ] {
            rules
                .create(CreateNotificationRule {
                    tenant_id,
                    name: "r".into(),
                    description: String::new(),
                    events: vec![event],
                    recipient_emails: vec!["a@example.com".into()],
                    window_minutes: None,
                })
                .await
                .unwrap();
        }
        let audit = SurrealAuditLogRepository::new(db.clone());
        audit
            .append(CreateAuditLogEntry {
                tenant_id: asked,
                actor_id: Uuid::nil(),
                actor_type: ActorType::System,
                action: "x".into(),
                resource_id: None,
                outcome: AuditOutcome::Success,
                ip_address: None,
                metadata: None,
                organization_id: None,
            })
            .await
            .unwrap();

        let told = Arc::new(Told::default());
        let now = Utc::now() + chrono::Duration::minutes(10);
        let mut good = job(&db, keys(), &told);
        good.round(now).await;
        assert!(good.evidence.newest().await.unwrap().is_some());

        // Started without the key that signed: every pass fails.
        let mut bad = job(&db, AuditKeys::default(), &told);
        bad.last_success = now;
        let after = |minutes| now + chrono::Duration::minutes(minutes);
        bad.round(after(5)).await;
        assert!(told.0.lock().unwrap().is_empty(), "one failure is not told");
        for minutes in [31, 36, 120] {
            bad.round(after(minutes)).await;
        }
        // And by another replica, or after a restart.
        let mut second = job(&db, AuditKeys::default(), &told);
        second.last_success = now;
        second.round(after(125)).await;
        assert_eq!(*told.0.lock().unwrap(), [asked]);
        bad.round(after(26 * 60)).await;
        assert_eq!(*told.0.lock().unwrap(), [asked, asked], "a day later again");
    }

    #[tokio::test]
    async fn the_task_signs_and_stops() {
        let db = Surreal::new::<Mem>(()).await.unwrap();
        db.use_ns("test").use_db("test").await.unwrap();
        axiam_db::run_migrations(&db).await.unwrap();
        let job = job(&db, keys(), &Arc::default());
        let health = job.health.clone();
        let (stop, stopped) = watch::channel(false);
        let task = tokio::spawn(job.run(stopped, Duration::from_secs(3600)));
        tokio::time::timeout(Duration::from_secs(20), async {
            while health.snapshot()[0].last_success_at.is_none() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the first pass runs at once");
        stop.send_replace(true);
        tokio::time::timeout(Duration::from_secs(20), task)
            .await
            .expect("the task ends")
            .unwrap();
    }
}
