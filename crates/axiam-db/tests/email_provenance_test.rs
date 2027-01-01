//! TA-01 (F-01, M-1, M-2) — who an account's address comes from is written with
//! the address, an address is taken in every letter case, and the upgrade finds
//! both on accounts from before.

use axiam_core::error::AxiamError;
use axiam_core::models::audit::{ActorType, AuditOutcome, CreateAuditLogEntry};
use axiam_core::models::email_address::EmailSource;
use axiam_core::models::email_verification::CreateEmailVerificationToken;
use axiam_core::models::user::{CreateDirectoryAccount, CreateUser, UpdateUser, User, UserStatus};
use axiam_core::repository::{
    AuditLogRepository, EmailVerificationTokenRepository, UserRepository,
};
use axiam_db::email_backfill::SELF_CHANGE_ACTION;
use axiam_db::{
    SurrealAuditLogRepository, SurrealEmailVerificationTokenRepository, SurrealUserRepository,
};
use chrono::Utc;
use serde_json::json;
use surrealdb::Surreal;
use surrealdb::engine::local::{Db, Mem};
use uuid::Uuid;

struct World {
    db: Surreal<Db>,
    tenant_id: Uuid,
    users: SurrealUserRepository<Db>,
}

fn new_account(tenant_id: Uuid, name: &str, email: &str) -> CreateUser {
    CreateUser {
        tenant_id,
        username: name.into(),
        email: email.into(),
        password: axiam_test_support::test_password(),
        metadata: None,
    }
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

    /// An account as an administrator creates it.
    async fn account(&self, name: &str) -> User {
        self.users
            .create_with_consent(
                new_account(self.tenant_id, name, &format!("{name}@example.com")),
                EmailSource::Administrator,
                "terms_of_service",
                "1",
                None,
                None,
            )
            .await
            .unwrap()
    }

    /// A row an earlier release wrote, straight into the store.
    async fn legacy(&self, email: &str, status: &str, verified: bool) -> Uuid {
        let id = Uuid::now_v7();
        self.exec(&format!(
            "CREATE type::record('user', '{id}') SET tenant_id = '{}', username = '{id}', \
             email = '{email}', password_hash = 'x', status = '{status}', mfa_enabled = false, \
             failed_login_attempts = 0, metadata = {{}}, email_verified_at = {}",
            self.tenant_id,
            if verified { "time::now()" } else { "NONE" }
        ))
        .await;
        id
    }

    async fn exec(&self, sql: &str) {
        self.db.query(sql).await.unwrap().check().unwrap();
    }

    async fn update(&self, id: Uuid, input: UpdateUser) -> Result<User, AxiamError> {
        self.users.update(self.tenant_id, id, input).await
    }

    async fn get(&self, id: Uuid) -> User {
        self.users.get_by_id(self.tenant_id, id).await.unwrap()
    }

    async fn source(&self, id: Uuid) -> Option<EmailSource> {
        self.get(id).await.email_provenance.map(|p| p.source)
    }

    /// The store as the previous release left it.
    async fn downgrade(&self) {
        self.exec(
            "REMOVE INDEX IF EXISTS idx_user_tenant_email_key ON TABLE user; \
             REMOVE INDEX IF EXISTS idx_user_tenant_email_folded ON TABLE user; \
             REMOVE FIELD IF EXISTS email_key ON TABLE user; \
             REMOVE FIELD IF EXISTS email_folded ON TABLE user; \
             REMOVE FIELD IF EXISTS email_collision ON TABLE user; \
             REMOVE FIELD IF EXISTS email_provenance.address ON TABLE user; \
             REMOVE FIELD IF EXISTS email_provenance.at ON TABLE user; \
             REMOVE FIELD IF EXISTS email_provenance.source ON TABLE user; \
             REMOVE FIELD IF EXISTS email_provenance ON TABLE user; \
             UPDATE user UNSET email_key, email_folded, email_collision, email_provenance; \
             DELETE _migration WHERE version >= 153",
        )
        .await;
    }

    async fn migrate(&self) {
        axiam_db::run_migrations(&self.db).await.unwrap();
    }

    /// The audit row of the notice mailed to the previous address.
    async fn changed_by(&self, actor: Uuid, account: Uuid, metadata: serde_json::Value) {
        self.audit(SELF_CHANGE_ACTION, actor, Some(account), metadata)
            .await;
    }

    async fn audit(
        &self,
        action: &str,
        actor: Uuid,
        resource: Option<Uuid>,
        metadata: serde_json::Value,
    ) {
        SurrealAuditLogRepository::new(self.db.clone())
            .append(CreateAuditLogEntry {
                tenant_id: self.tenant_id,
                actor_id: actor,
                actor_type: ActorType::User,
                action: action.into(),
                resource_id: resource,
                outcome: AuditOutcome::Success,
                ip_address: None,
                metadata: Some(metadata),
                organization_id: None,
            })
            .await
            .unwrap();
    }
}

fn address(email: &str, by: Option<EmailSource>) -> UpdateUser {
    UpdateUser {
        email: Some(email.into()),
        unverify_changed_email: true,
        email_vouched_by: by,
        ..Default::default()
    }
}

fn status(status: UserStatus, by: Option<EmailSource>) -> UpdateUser {
    UpdateUser {
        status: Some(status),
        email_vouched_by: by,
        ..Default::default()
    }
}

// ---------------------------------------------------------------------------
// The record moves with the address
// ---------------------------------------------------------------------------

#[tokio::test]
async fn each_writer_leaves_its_name_with_the_address() {
    let w = World::new().await;
    let id = w.account("alice").await.id;
    assert_eq!(w.source(id).await, Some(EmailSource::Administrator));
    assert!(!w.get(id).await.email_is_vouched_for(), "still pending");
    w.update(id, status(UserStatus::Active, None))
        .await
        .unwrap();
    assert!(w.get(id).await.email_is_vouched_for());

    for by in [
        EmailSource::Administrator,
        EmailSource::Scim,
        EmailSource::Directory,
    ] {
        // The holder changes it: nobody vouches, and repeating it changes
        // nothing, whoever repeats it.
        let claim = format!("claimed-{}@example.com", by.as_str());
        w.update(id, address(&claim, None)).await.unwrap();
        let claimed = w.get(id).await;
        assert!(claimed.email_is_unproven_claim() && !claimed.email_is_vouched_for());
        for again in [None, Some(by)] {
            let update = UpdateUser {
                status: Some(UserStatus::Active),
                ..address(&claim, again)
            };
            w.update(id, update).await.unwrap();
            assert_eq!(w.source(id).await, Some(EmailSource::Owner));
        }
        // Another letter case is another address.
        w.update(id, address(&claim.to_uppercase(), Some(by)))
            .await
            .unwrap();
        let written = w.get(id).await;
        assert!(written.email_is_vouched_for());
        let record = written.email_provenance.unwrap();
        assert_eq!(record.source, by);
        assert_eq!(record.address, written.email);
        assert!((Utc::now() - record.at).num_seconds() < 60);
        // The holder repeats what the writer wrote: it stays vouched for.
        w.update(id, address(&written.email, None)).await.unwrap();
        assert_eq!(w.source(id).await, Some(by));
        w.update(id, address(&written.email.to_lowercase(), None))
            .await
            .unwrap();
        assert_eq!(w.source(id).await, Some(EmailSource::Owner));
    }

    // The mailed link.
    let current = w.get(id).await.email;
    SurrealEmailVerificationTokenRepository::new(w.db.clone())
        .create(CreateEmailVerificationToken {
            tenant_id: w.tenant_id,
            user_id: id,
            token_hash: "hash".into(),
            email: current.clone(),
            expires_at: Utc::now() + chrono::Duration::hours(1),
        })
        .await
        .unwrap();
    w.users
        .redeem_email_verification(w.tenant_id, "hash")
        .await
        .unwrap();
    assert_eq!(w.source(id).await, Some(EmailSource::Verification));

    // A reviewer's confirmation, with and without another address.
    for email in [None, Some("reviewed@example.com".to_owned())] {
        w.update(id, address("elsewhere@example.com", None))
            .await
            .unwrap();
        w.update(
            id,
            UpdateUser {
                email: email.clone(),
                email_verified_at: Some(Some(Utc::now())),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let user = w.get(id).await;
        assert!(user.email_is_vouched_for());
        let record = user.email_provenance.unwrap();
        assert_eq!(record.source, EmailSource::Verification);
        assert_eq!(record.address, user.email);
    }
}

/// D-25: the address a federated sign-in reported is nobody's word until an
/// administrator or SCIM activates the account; that does not turn a holder's
/// claim into one.
#[tokio::test]
async fn activating_an_account_vouches_only_for_an_address_nobody_spoke_for() {
    let w = World::new().await;
    let federated = |name: &'static str| {
        let input = new_account(w.tenant_id, name, &format!("{name}@example.com"));
        w.users.create(input)
    };
    let id = federated("fed").await.unwrap().id;
    assert_eq!(w.source(id).await, None);
    assert!(!w.get(id).await.email_is_unproven_claim());
    w.update(id, status(UserStatus::Active, None))
        .await
        .unwrap();
    assert!(!w.get(id).await.email_is_vouched_for(), "nobody said who");
    w.update(id, status(UserStatus::Active, Some(EmailSource::Scim)))
        .await
        .unwrap();
    assert!(w.get(id).await.email_is_vouched_for());

    let id = federated("claims").await.unwrap().id;
    w.update(id, address("victim@example.com", None))
        .await
        .unwrap();
    w.update(
        id,
        status(UserStatus::Active, Some(EmailSource::Administrator)),
    )
    .await
    .unwrap();
    assert!(!w.get(id).await.email_is_vouched_for());
}

#[tokio::test]
async fn a_directory_account_is_vouched_for_from_its_first_write() {
    let w = World::new().await;
    let created = w
        .users
        .create_directory_account(CreateDirectoryAccount {
            id: Uuid::new_v4(),
            tenant_id: w.tenant_id,
            username: "dir".into(),
            email: "dir@example.com".into(),
            external_id: "entry-1".into(),
            metadata: json!({}),
        })
        .await
        .unwrap();
    assert!(created.email_is_vouched_for());
    assert_eq!(w.source(created.id).await, Some(EmailSource::Directory));
}

/// A tombstone keeps neither the address nor who it came from.
#[tokio::test]
async fn erasure_clears_the_record() {
    let w = World::new().await;
    let deleted = w.account("gone").await.id;
    w.users.delete(w.tenant_id, deleted).await.unwrap();
    let anonymized = w.account("erased").await.id;
    w.users
        .anonymize_user(w.tenant_id, anonymized, "hash@erased.invalid", "erased-1")
        .await
        .unwrap();
    let mut rows =
        w.db.query("SELECT VALUE [email_provenance, email_folded, email_key] FROM user")
            .await
            .unwrap();
    let rows: Vec<serde_json::Value> = rows.take(0).unwrap();
    assert_eq!(rows.len(), 2);
    for row in rows {
        assert!(row[0].is_null(), "{row}");
        assert!(!row.to_string().contains("@example.com"), "{row}");
    }
}

// ---------------------------------------------------------------------------
// One address in every letter case
// ---------------------------------------------------------------------------

#[tokio::test]
async fn an_address_is_taken_and_found_in_every_letter_case() {
    let w = World::new().await;
    let id = w.account("Mixed").await.id;
    let other = w.account("other").await.id;

    let taken = |result: Result<User, AxiamError>| {
        assert!(matches!(result, Err(AxiamError::AlreadyExists { .. })));
    };
    for spelling in [
        "Mixed@example.com",
        "MIXED@EXAMPLE.COM",
        " mixed@example.com",
    ] {
        taken(w.update(other, address(spelling, None)).await);
        let input = || new_account(w.tenant_id, "third", spelling);
        taken(w.users.create(input()).await);
        taken(
            w.users
                .create_with_consent(
                    input(),
                    EmailSource::Scim,
                    "terms_of_service",
                    "1",
                    None,
                    None,
                )
                .await,
        );
        taken(
            w.users
                .create_directory_account(CreateDirectoryAccount {
                    id: Uuid::new_v4(),
                    tenant_id: w.tenant_id,
                    username: "third".into(),
                    email: spelling.into(),
                    external_id: "entry-2".into(),
                    metadata: json!({}),
                })
                .await,
        );
        // Sign-in, password reset and resend look an account up like this, and
        // use the address as it is stored.
        let found = w.users.get_by_email(w.tenant_id, spelling).await.unwrap();
        assert_eq!((found.id, found.email.as_str()), (id, "Mixed@example.com"));
    }
    // Its own spelling is the holder's to change.
    w.update(id, address("mixed@example.com", None))
        .await
        .unwrap();
    // Another tenant is another world.
    w.users
        .create(new_account(Uuid::new_v4(), "Mixed", "mixed@example.com"))
        .await
        .unwrap();
    // The index decides what no lookup saw, as for a replica of the previous
    // release.
    let raced =
        w.db.query(format!(
            "UPDATE type::record('user', '{other}') SET email = 'MIXED@example.com'"
        ))
        .await
        .unwrap()
        .check();
    assert!(raced.is_err());
}

// ---------------------------------------------------------------------------
// The upgrade (M-2)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn the_upgrade_asks_only_the_demonstrably_self_changed_to_verify_again() {
    let w = World::new().await;
    w.downgrade().await;
    let admin = w.legacy("admin@example.com", "Active", false).await;

    let self_changed = w.legacy("claimed@example.com", "Active", false).await;
    w.changed_by(self_changed, self_changed, json!({ "change_id": "1" }))
        .await;
    // Over SCIM with the own sign-in.
    let self_changed_scim = w.legacy("claimed2@example.com", "Active", false).await;
    w.changed_by(
        self_changed_scim,
        self_changed_scim,
        json!({ "source": "scim" }),
    )
    .await;

    // Verified since.
    let verified = w.legacy("verified@example.com", "Active", true).await;
    w.changed_by(verified, verified, json!({})).await;
    // Changed by somebody else, or by a provisioning token bound to it.
    let by_admin = w.legacy("assigned@example.com", "Active", false).await;
    w.changed_by(admin, by_admin, json!({})).await;
    let by_token = w.legacy("synced@example.com", "Active", false).await;
    w.changed_by(
        by_token,
        by_token,
        json!({ "source": "scim", "scim_token_id": "t" }),
    )
    .await;
    // Updated its own record: the row does not say what.
    let ambiguous = w.legacy("profile@example.com", "Active", false).await;
    w.audit(
        &format!("PUT /api/v1/users/{ambiguous}"),
        ambiguous,
        None,
        json!({}),
    )
    .await;
    // The log says nothing.
    let silent = w.legacy("silent@example.com", "Active", false).await;
    let pending = w
        .legacy("pending@example.com", "PendingVerification", false)
        .await;

    w.migrate().await;

    for id in [self_changed, self_changed_scim] {
        let user = w.get(id).await;
        assert!(!user.email_is_vouched_for() && user.email_is_unproven_claim());
    }
    assert_eq!(w.source(verified).await, Some(EmailSource::Verification));
    for id in [verified, by_admin, by_token, ambiguous, silent, admin] {
        assert!(w.get(id).await.email_is_vouched_for());
    }
    assert_eq!(w.source(pending).await, Some(EmailSource::Upgrade));
    assert!(!w.get(pending).await.email_is_vouched_for(), "as before");

    // Started again, and interrupted before it was recorded: what the accounts
    // did since stays.
    w.update(
        self_changed,
        address("fixed@example.com", Some(EmailSource::Administrator)),
    )
    .await
    .unwrap();
    w.update(silent, address("mine@example.com", None))
        .await
        .unwrap();
    w.migrate().await;
    w.exec("DELETE _migration WHERE version >= 153").await;
    w.migrate().await;
    assert!(w.get(self_changed).await.email_is_vouched_for());
    assert!(!w.get(silent).await.email_is_vouched_for());
    assert_eq!(w.source(by_admin).await, Some(EmailSource::Upgrade));
}

/// More accounts than a page, and two replicas that start together.
#[tokio::test]
async fn the_upgrade_covers_every_page_and_tolerates_a_second_starter() {
    let w = World::new().await;
    w.downgrade().await;
    w.exec(&format!(
        "FOR $i IN 0..450 {{ CREATE type::record('user', <string> rand::uuid::v7()) SET \
             tenant_id = '{}', username = 'u' + <string> $i, \
             email = 'U' + <string> $i + '@Example.com', password_hash = 'x', status = 'Active', \
             mfa_enabled = false, failed_login_attempts = 0, metadata = {{}} }}",
        w.tenant_id
    ))
    .await;
    let (one, two) = tokio::join!(
        axiam_db::run_migrations(&w.db),
        axiam_db::run_migrations(&w.db),
    );
    one.unwrap();
    two.unwrap();
    let mut left =
        w.db.query(
            "SELECT count() AS total FROM user WHERE email_provenance.source = 'upgrade' \
                 AND email_folded = string::lowercase(email) AND email_key = email_folded \
             GROUP ALL",
        )
        .await
        .unwrap();
    let total: Option<serde_json::Value> = left.take(0).unwrap();
    assert_eq!(total.unwrap()["total"], 450);
    let found = w.users.get_by_email(w.tenant_id, "u7@example.com").await;
    assert_eq!(found.unwrap().email, "U7@Example.com");
}

/// Two accounts that share an address but for its letter case do not stop the
/// upgrade. Neither loses it, each is found by its exact spelling, and nobody
/// else gets the address, not even after one of them leaves it.
#[tokio::test]
async fn a_collision_from_before_survives_the_upgrade_and_admits_no_third() {
    let w = World::new().await;
    w.downgrade().await;
    let first = w.legacy("Shared@example.com", "Active", true).await;
    let second = w.legacy("shared@example.com", "Active", true).await;
    let padded = w.legacy(" shared@example.com", "Active", false).await;
    let free = w.legacy("free@example.com", "Active", true).await;
    w.migrate().await;

    let find = |email: &'static str| w.users.get_by_email(w.tenant_id, email);
    assert_eq!(find("Shared@example.com").await.unwrap().id, first);
    assert_eq!(find("shared@example.com").await.unwrap().id, second);
    assert!(matches!(
        find("SHARED@example.com").await,
        Err(AxiamError::NotFound { .. })
    ));
    assert!(!w.get(padded).await.email_is_vouched_for());

    // Each keeps working, and a client that repeats the address is not refused.
    for (id, email) in [
        (first, "Shared@example.com"),
        (second, "shared@example.com"),
        (padded, " shared@example.com"),
    ] {
        w.update(id, address(email, Some(EmailSource::Scim)))
            .await
            .unwrap();
    }
    let refused = |result: Result<User, AxiamError>| {
        assert!(matches!(result, Err(AxiamError::AlreadyExists { .. })));
    };
    refused(w.update(free, address("SHARED@example.com", None)).await);
    // The account the index covers leaves; the other two still hold it.
    w.update(first, address("elsewhere@example.com", None))
        .await
        .unwrap();
    refused(w.update(free, address("SHARED@example.com", None)).await);
    refused(
        w.users
            .create(new_account(w.tenant_id, "third", "SHARED@example.com"))
            .await,
    );
    // The others leave too: the address is free, and unique again.
    w.update(second, address("second@example.com", None))
        .await
        .unwrap();
    w.update(padded, address("third@example.com", None))
        .await
        .unwrap();
    w.update(second, address("shared@example.com", None))
        .await
        .unwrap();
    refused(w.update(free, address("SHARED@example.com", None)).await);
}
