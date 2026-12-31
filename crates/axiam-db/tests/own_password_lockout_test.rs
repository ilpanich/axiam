//! S2-R1 — a failed password attempt is not counted for an account that has no
//! password of its own: created by a provider (`federation_provisioned_at`) and
//! never given a password (`credential_changed_at` unset). Such an account's
//! hash is random, so counting only let a stranger lock its owner out. What the
//! row carried before the upgrade is disregarded, and every other account is
//! counted as before.

use axiam_core::models::user::{CreateUser, UpdateUser, User};
use axiam_core::repository::{Pagination, UserRepository};
use axiam_db::SurrealUserRepository;
use axiam_test_support::test_password;
use surrealdb::Surreal;
use surrealdb::engine::local::{Db, Mem};
use uuid::Uuid;

const THRESHOLD: u32 = 3;

struct World {
    db: Surreal<Db>,
    tenant_id: Uuid,
    users: SurrealUserRepository<Db>,
}

impl World {
    async fn new() -> Self {
        let db = Surreal::new::<Mem>(()).await.unwrap();
        db.use_ns("test").use_db("test").await.unwrap();
        axiam_db::run_migrations(&db).await.unwrap();
        Self {
            users: SurrealUserRepository::new(db.clone()),
            tenant_id: Uuid::new_v4(),
            db,
        }
    }

    async fn user(&self, name: &str) -> User {
        self.users
            .create(CreateUser {
                tenant_id: self.tenant_id,
                username: name.into(),
                email: format!("{name}@example.com"),
                password: test_password(),
                metadata: None,
            })
            .await
            .unwrap()
    }

    /// An account just-in-time provisioning created.
    async fn provisioned(&self, name: &str) -> User {
        let user = self.user(name).await;
        self.users
            .mark_federation_provisioned(self.tenant_id, user.id)
            .await
            .unwrap();
        user
    }

    async fn fail(&self, user: &User, times: u32) {
        for _ in 0..times {
            self.users
                .increment_failed_logins(self.tenant_id, user.id, THRESHOLD, 900, 2.0, 3600)
                .await
                .unwrap();
        }
    }

    async fn read(&self, user: &User) -> User {
        self.users.get_by_id(self.tenant_id, user.id).await.unwrap()
    }

    /// What a server from before the fix left on the row.
    async fn stale_lock(&self, user: &User) {
        self.db
            .query(
                "UPDATE type::record('user', $id) SET failed_login_attempts = 9, \
                 locked_until = time::now() + 1h",
            )
            .bind(("id", user.id.to_string()))
            .await
            .unwrap()
            .check()
            .unwrap();
    }

    /// The counter and the lock as the row stores them.
    async fn stored(&self, user: &User) -> (i64, bool) {
        let mut result = self
            .db
            .query(
                "SELECT VALUE failed_login_attempts FROM type::record('user', $id); \
                 SELECT VALUE locked_until != NONE FROM type::record('user', $id)",
            )
            .bind(("id", user.id.to_string()))
            .await
            .unwrap();
        let count: Vec<i64> = result.take(0).unwrap();
        let locked: Vec<bool> = result.take(1).unwrap();
        (count[0], locked[0])
    }
}

#[tokio::test]
async fn failures_are_not_counted_for_an_account_without_a_password_of_its_own() {
    let w = World::new().await;
    let federated = w.provisioned("federated").await;
    let local = w.user("local").await;
    for user in [&federated, &local] {
        w.fail(user, THRESHOLD + 2).await;
    }

    assert_eq!(w.stored(&federated).await, (0, false));
    let row = w.read(&federated).await;
    assert_eq!(row.failed_login_attempts, 0);
    assert!(row.locked_until.is_none());
    assert!(
        row.last_failed_login_at.is_some(),
        "the row is written all the same, so both accounts cost one committed write"
    );

    let row = w.read(&local).await;
    assert_eq!(row.failed_login_attempts, THRESHOLD + 2);
    assert!(row.locked_until.is_some(), "an own password is protected");
}

/// A directory account's password is its directory's and is guessed there: it
/// keeps being counted, even where a provider had created the account.
#[tokio::test]
async fn a_directory_account_is_counted_as_before() {
    let w = World::new().await;
    let user = w.provisioned("directory").await;
    w.users
        .mark_directory_account(w.tenant_id, user.id, "entry-1")
        .await
        .unwrap();
    w.fail(&user, THRESHOLD).await;
    assert!(w.read(&user).await.locked_until.is_some());
}

/// A lock and a counter from before the upgrade shut nobody out, whichever way
/// the row is read, and are gone once the account gets a password: from then on
/// it is counted, from zero.
#[tokio::test]
async fn what_the_row_carried_before_the_upgrade_is_disregarded() {
    let w = World::new().await;
    let user = w.provisioned("federated").await;
    w.stale_lock(&user).await;

    let listed = w
        .users
        .list(w.tenant_id, Pagination::default())
        .await
        .unwrap()
        .items
        .remove(0);
    let by_name = w
        .users
        .get_by_username(w.tenant_id, "federated")
        .await
        .unwrap();
    let by_email = w
        .users
        .get_by_email(w.tenant_id, "federated@example.com")
        .await
        .unwrap();
    for row in [w.read(&user).await, listed, by_name, by_email] {
        assert_eq!(row.failed_login_attempts, 0);
        assert!(row.locked_until.is_none());
    }
    for clear in [false, true] {
        w.stale_lock(&user).await;
        assert!(
            w.users
                .admit_unless_locked(w.tenant_id, user.id, clear)
                .await
                .unwrap(),
            "clear: {clear}"
        );
    }

    w.stale_lock(&user).await;
    w.users
        .update(
            w.tenant_id,
            user.id,
            UpdateUser {
                password_hash: Some("$argon2id$not-a-real-hash".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(w.stored(&user).await, (0, false));
    w.fail(&user, THRESHOLD).await;
    assert!(w.read(&user).await.locked_until.is_some());

    // A second password change is no way out of the lock.
    w.users
        .update(
            w.tenant_id,
            user.id,
            UpdateUser {
                password_hash: Some("$argon2id$not-a-real-hash-2".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(w.read(&user).await.locked_until.is_some());
}

/// The accounts a repository reports as locked.
#[derive(Default)]
struct Reported(std::sync::Mutex<Vec<(Uuid, bool)>>);

impl axiam_core::models::account_lockout::AccountLockoutSink for Reported {
    fn locked_out(&self, lockout: axiam_core::models::account_lockout::AccountLockout) {
        assert!(lockout.locked_until > chrono::Utc::now());
        self.0
            .lock()
            .unwrap()
            .push((lockout.user_id, lockout.charged_in_advance));
    }
}

/// A lockout is reported by the attempt that causes it and by no later one,
/// never for an account that cannot be locked, and with whether the attempt
/// was charged in advance.
#[tokio::test]
async fn a_lockout_is_reported_once_by_the_attempt_that_causes_it() {
    let mut f = World::new().await;
    let reported = std::sync::Arc::new(Reported::default());
    f.users = f.users.clone().with_lockout_sink(reported.clone());
    let owner = f.user("owner").await;
    let provisioned = f.provisioned("provisioned").await;

    f.fail(&owner, THRESHOLD - 1).await;
    f.fail(&provisioned, THRESHOLD + 2).await;
    assert!(reported.0.lock().unwrap().is_empty());
    f.fail(&owner, 3).await;
    assert_eq!(*reported.0.lock().unwrap(), [(owner.id, false)]);

    let second = f.user("second").await;
    f.fail(&second, THRESHOLD - 1).await;
    f.users
        .increment_failed_logins_in_advance(f.tenant_id, second.id, THRESHOLD, 900, 2.0, 3600)
        .await
        .unwrap();
    assert_eq!(
        *reported.0.lock().unwrap(),
        [(owner.id, false), (second.id, true)]
    );
}
