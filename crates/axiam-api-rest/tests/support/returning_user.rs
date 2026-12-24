//! A returning federated user whose account may be locked: linked before a
//! sign-in, and read back after it.
//!
//! Shared by the suites that drive the browser federation callbacks, so every
//! protocol is held to the same expectations.

use std::sync::Mutex;

use axiam_core::models::federation::CreateFederationLink;
use axiam_core::models::sign_in_refusal::AUDIT_LOGIN_REFUSED_ACCOUNT_STATUS;
use axiam_core::models::user::{CreateUser, UpdateUser, User, UserStatus};
use axiam_core::repository::{
    AuditLogFilter, AuditLogRepository, FederationLinkRepository, Pagination, UserRepository,
};
use axiam_db::repository::{
    SurrealAuditLogRepository, SurrealFederationLinkRepository, SurrealUserRepository,
};
use surrealdb::Surreal;
use surrealdb::engine::local::Db;
use uuid::Uuid;

/// Failed attempts on the account before the sign-in.
const FAILURES: u32 = 5;

/// The account to link before the sign-in, and what the sign-in left of it.
pub struct ReturningUser {
    status: UserStatus,
    lock_secs: i64,
    before: Mutex<Option<User>>,
    after: Mutex<Option<(User, Vec<serde_json::Value>)>>,
}

impl ReturningUser {
    /// An account pending verification, as every federated account is, whose
    /// lockout ends in `lock_secs` seconds (negative: already served).
    pub fn locked_for(lock_secs: i64) -> Self {
        Self::new(UserStatus::PendingVerification, lock_secs)
    }

    /// An account an administrator locked, with no lockout running: the
    /// refusal a locked-out one must be indistinguishable from.
    pub fn locked_by_an_administrator() -> Self {
        Self::new(UserStatus::Locked, -60)
    }

    fn new(status: UserStatus, lock_secs: i64) -> Self {
        Self {
            status,
            lock_secs,
            before: Mutex::default(),
            after: Mutex::default(),
        }
    }

    /// Create the account and link it to `subject` at `config_id`.
    pub async fn link(&self, db: &Surreal<Db>, tenant_id: Uuid, config_id: Uuid, subject: &str) {
        let users = SurrealUserRepository::new(db.clone());
        let user = users
            .create(CreateUser {
                tenant_id,
                username: "returning-user".into(),
                email: "returning-user@example.com".into(),
                password: Uuid::new_v4().to_string(),
                metadata: None,
            })
            .await
            .unwrap();
        users
            .update(
                tenant_id,
                user.id,
                UpdateUser {
                    status: Some(self.status.clone()),
                    failed_login_attempts: Some(FAILURES),
                    locked_until: Some(Some(
                        chrono::Utc::now() + chrono::Duration::seconds(self.lock_secs),
                    )),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        SurrealFederationLinkRepository::new(db.clone())
            .create(CreateFederationLink {
                tenant_id,
                user_id: user.id,
                federation_config_id: config_id,
                external_subject: subject.into(),
                external_email: None,
            })
            .await
            .unwrap();
        let user = users.get_by_id(tenant_id, user.id).await.unwrap();
        *self.before.lock().unwrap() = Some(user);
    }

    /// Read the account and the refused-sign-in audit rows after the sign-in.
    pub async fn observe(&self, db: &Surreal<Db>) {
        let before = self.before.lock().unwrap().clone().expect("linked first");
        let user = SurrealUserRepository::new(db.clone())
            .get_by_id(before.tenant_id, before.id)
            .await
            .unwrap();
        let rows = SurrealAuditLogRepository::new(db.clone())
            .list(
                before.tenant_id,
                AuditLogFilter {
                    action: Some(AUDIT_LOGIN_REFUSED_ACCOUNT_STATUS.into()),
                    ..Default::default()
                },
                Pagination::default(),
            )
            .await
            .unwrap()
            .items
            .into_iter()
            .map(|row| row.metadata)
            .collect();
        *self.after.lock().unwrap() = Some((user, rows));
    }

    /// The refusal wrote nothing to the account — not the lock, not the
    /// counter, not the profile — and was recorded once, as a locked account
    /// refused on the federation path.
    pub fn assert_refused_untouched(&self, what: &str) {
        let before = self.before.lock().unwrap().clone().expect("linked first");
        let (after, rows) = self.after.lock().unwrap().clone().expect("observed");
        assert_eq!(after.failed_login_attempts, FAILURES, "{what}: the counter");
        assert_eq!(after.locked_until, before.locked_until, "{what}: the lock");
        assert_eq!(after.updated_at, before.updated_at, "{what}: a write");
        assert_eq!(
            rows,
            [serde_json::json!({ "status": "locked", "path": "federation" })],
            "{what}: the audit row"
        );
    }
}
