//! CA-02: the password pepper at the level of a sign-in — a rotation, the
//! upgrade of the stored hash, and the cost of an attempt.

use std::sync::Arc;

use axiam_auth::config::AuthConfig;
use axiam_auth::error::AuthError;
use axiam_auth::password::{self, Peppers};
use axiam_auth::password_reset::PasswordResetService;
use axiam_auth::service::{AuthService, LoginInput, LoginResult};
use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::password_history::CreatePasswordHistoryEntry;
use axiam_core::models::settings::PasswordPolicy;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::{CreateUser, UpdateUser, User, UserStatus};
use axiam_core::repository::{
    OrganizationRepository, PasswordHistoryRepository, TenantRepository, UserRepository,
};
use axiam_db::repository::{
    SurrealFederationLinkRepository, SurrealOrganizationRepository,
    SurrealPasswordHistoryRepository, SurrealPasswordResetTokenRepository,
    SurrealRefreshTokenRepository, SurrealSessionRepository, SurrealTenantRepository,
    SurrealUserRepository,
};
use chrono::Utc;
use surrealdb::Surreal;
use surrealdb::engine::local::{Db, Mem};
use tokio::sync::{Mutex, Semaphore};
use uuid::Uuid;

/// The peppers the hashes of the released versions below were made with:
/// known-answer values, so test data and not literals here (CodeQL).
fn pepper_vector(cell: &'static std::sync::OnceLock<String>, file: &str) -> &'static str {
    cell.get_or_init(|| {
        let path = format!("{}/testdata/{file}", env!("CARGO_MANIFEST_DIR"));
        std::fs::read_to_string(path).expect("a released-hash pepper")
    })
}

fn old_pepper() -> &'static str {
    static VALUE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    pepper_vector(&VALUE, "released-hash-pepper-old.txt")
}

fn new_pepper() -> &'static str {
    static VALUE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    pepper_vector(&VALUE, "released-hash-pepper-new.txt")
}

/// A pepper of no release: random per process.
fn other_pepper() -> &'static str {
    static VALUE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    VALUE.get_or_init(axiam_test_support::other_password)
}

/// The password the hashes of the released versions below were made from. A
/// known-answer value, so it is test data and not a literal here (CodeQL).
fn released_password() -> &'static str {
    static VALUE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    VALUE.get_or_init(|| {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/released-hash-password.txt"
        );
        std::fs::read_to_string(path).expect("the released-hash password")
    })
}

/// A password set later by the case `n`: random per process.
fn later_password(n: usize) -> &'static str {
    static VALUES: std::sync::OnceLock<[String; 4]> = std::sync::OnceLock::new();
    &VALUES.get_or_init(|| std::array::from_fn(|_| axiam_test_support::other_password()))[n]
}

/// Made by 1.7: OLD and NEW in front of the released password.
const LEGACY_OLD: &str = "$argon2id$v=19$m=19456,t=2,p=1$zLQBCY2KORE6Dx5IVi6bVg$1XPyLyxNsxjD/+f7grEGLI0VQSH2CYAnU6v/8guyJUo";
const LEGACY_NEW: &str = "$argon2id$v=19$m=19456,t=2,p=1$asAkqJXrD6kBwWL1bithBg$PyoBxVzipB8+PrTbR+zbBgdZdOYdpAf6xWb/aQOEYP0";

/// `argon2_runs` counts for the whole process: one test at a time.
static ONE_AT_A_TIME: Mutex<()> = Mutex::const_new(());

type Service = AuthService<
    SurrealUserRepository<Db>,
    SurrealSessionRepository<Db>,
    SurrealFederationLinkRepository<Db>,
    SurrealRefreshTokenRepository<Db>,
>;

struct World {
    db: Surreal<Db>,
    users: SurrealUserRepository<Db>,
    org: Uuid,
    tenant: Uuid,
    alice: Uuid,
}

impl World {
    async fn new() -> Self {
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
            .unwrap()
            .id;
        let tenant = SurrealTenantRepository::new(db.clone())
            .create(CreateTenant {
                organization_id: org,
                kind: TenantKind::Standard,
                name: "Tenant".into(),
                slug: "tenant".into(),
                metadata: None,
            })
            .await
            .unwrap()
            .id;
        let users = SurrealUserRepository::new(db.clone());
        let alice = users
            .create(CreateUser {
                tenant_id: tenant,
                username: "alice".into(),
                email: "alice@example.com".into(),
                password: released_password().into(),
                metadata: None,
            })
            .await
            .unwrap()
            .id;
        let world = Self {
            db,
            users,
            org,
            tenant,
            alice,
        };
        world
            .update(UpdateUser {
                status: Some(UserStatus::Active),
                email_verified_at: Some(Some(Utc::now())),
                ..Default::default()
            })
            .await;
        world
    }

    async fn update(&self, input: UpdateUser) {
        self.users
            .update(self.tenant, self.alice, input)
            .await
            .unwrap();
    }

    /// As an earlier version left it: no epoch, no version, nothing else.
    async fn store(&self, hash: &str) {
        self.db
            .query("UPDATE user SET password_hash = $hash")
            .bind(("hash", hash.to_owned()))
            .await
            .unwrap()
            .check()
            .unwrap();
    }

    async fn alice(&self) -> User {
        self.users.get_by_id(self.tenant, self.alice).await.unwrap()
    }

    fn service(&self, config: AuthConfig) -> Service {
        AuthService::new(
            self.users.clone(),
            SurrealSessionRepository::new(self.db.clone()),
            SurrealFederationLinkRepository::new(self.db.clone()),
            SurrealRefreshTokenRepository::new(self.db.clone()),
            config,
            Arc::new(Semaphore::new(1)),
        )
    }

    async fn login(&self, svc: &Service, name: &str, password: &str) -> AxiamResult<LoginResult> {
        svc.login(LoginInput {
            tenant_id: self.tenant,
            org_id: self.org,
            username_or_email: name.into(),
            password: password.into(),
            ip_address: None,
            user_agent: None,
            mfa_policy: None,
            lockout_policy: None,
        })
        .await
    }

    async fn count(&self, table: &str) -> usize {
        let rows: Vec<String> = self
            .db
            .query(format!("SELECT VALUE tenant_id FROM {table}"))
            .await
            .unwrap()
            .take(0)
            .unwrap();
        rows.len()
    }
}

/// A server whose pepper is `current`, with `previous` beside it. Its keys are
/// generated and its versions computed, so that only attempts are counted.
fn config(current: Option<&str>, previous: Option<&str>) -> AuthConfig {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let config = AuthConfig {
        jwt_private_key_pem: key.serialize_pem(),
        jwt_public_key_pem: key.public_key_pem(),
        jwt_issuer: "axiam-test".into(),
        pepper: current.map(Into::into),
        pepper_previous: previous.map(Into::into),
        max_failed_login_attempts: 1000,
        ..AuthConfig::default()
    };
    password::warm_up_equalisation(&config.peppers());
    config
}

fn assert_refused<T>(result: AxiamResult<T>, what: &str) {
    match result {
        Err(AxiamError::AuthenticationFailed { reason }) => {
            assert_eq!(reason, "invalid credentials", "{what}")
        }
        Err(other) => panic!("{what}: {other:?}"),
        Ok(_) => panic!("{what}: signed in"),
    }
}

/// The defect: `AXIAM__AUTH__PEPPER_PREVIOUS` did not reach passwords, so a
/// rotation locked everybody out.
#[tokio::test]
async fn a_sign_in_during_a_rotation_works_and_completes_it_for_the_account() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let w = World::new().await;
    for (n, stored) in [
        LEGACY_OLD.to_owned(),
        password::hash_password(released_password(), Some(old_pepper())).unwrap(),
    ]
    .into_iter()
    .enumerate()
    {
        w.store(&stored).await;
        let before = w.alice().await;
        let history = w.count("password_history").await;
        let sessions = w.count("session").await;

        let rotating = w.service(config(Some(new_pepper()), Some(old_pepper())));
        w.login(&rotating, "alice", released_password())
            .await
            .unwrap();

        let after = w.alice().await;
        assert!(after.password_hash.starts_with("v2."), "stored form #{n}");
        assert_ne!(after.password_hash, before.password_hash);
        assert_eq!(after.credential_changed_at, before.credential_changed_at);
        assert_eq!(after.credential_version, before.credential_version);
        assert_eq!(w.count("password_history").await, history);
        assert_eq!(w.count("session").await, sessions + 1);

        // Upgraded once, not at every sign-in.
        w.login(&rotating, "alice", released_password())
            .await
            .unwrap();
        assert_eq!(w.alice().await.password_hash, after.password_hash);

        // The rotation is over for this account.
        let done = w.service(config(Some(new_pepper()), None));
        w.login(&done, "alice", released_password()).await.unwrap();
        assert_refused(
            w.login(&done, "alice", &axiam_test_support::other_password())
                .await,
            "wrong password",
        );
    }
}

/// No rotation: the pepper moves from in front of the password into Argon2's
/// secret at the first sign-in after the upgrade from 1.7.
#[tokio::test]
async fn a_hash_of_1_7_is_upgraded_at_the_next_sign_in() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let w = World::new().await;
    w.store(LEGACY_NEW).await;
    let svc = w.service(config(Some(new_pepper()), None));
    w.login(&svc, "alice@example.com", released_password())
        .await
        .unwrap();
    assert!(w.alice().await.password_hash.starts_with("v2."));
}

/// Without a pepper nothing changes, the stored string included.
#[tokio::test]
async fn without_a_pepper_the_hash_stays_as_it_is() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let w = World::new().await;
    let before = w.alice().await.password_hash;
    assert!(before.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
    let svc = w.service(config(None, None));
    w.login(&svc, "alice", released_password()).await.unwrap();
    assert_eq!(w.alice().await.password_hash, before);
}

/// Every refusal costs one run for each configured pepper: whatever form and
/// pepper the account's hash has, whether the account exists, is locked, or
/// presents the right password to a sign-in that is refused for its status.
#[tokio::test]
async fn an_attempt_costs_the_same_for_every_account() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let w = World::new().await;
    let stored = [
        ("1.7, old pepper", LEGACY_OLD.to_owned()),
        ("1.7, new pepper", LEGACY_NEW.to_owned()),
        (
            "old pepper",
            password::hash_password(released_password(), Some(old_pepper())).unwrap(),
        ),
        (
            "new pepper",
            password::hash_password(released_password(), Some(new_pepper())).unwrap(),
        ),
        (
            "a pepper nobody has",
            password::hash_password(released_password(), Some(other_pepper())).unwrap(),
        ),
        (
            "no pepper",
            password::hash_password(released_password(), None).unwrap(),
        ),
        (
            "below the floor",
            LEGACY_NEW.replacen("$argon2id$", "$argon2i$", 1),
        ),
    ];
    for (previous, runs) in [(None, 1), (Some(old_pepper()), 2)] {
        let svc = w.service(config(Some(new_pepper()), previous));
        let mut costs = Vec::new();

        let start = password::argon2_runs();
        assert_refused(
            w.login(&svc, "nobody", released_password()).await,
            "unknown name",
        );
        costs.push(("unknown name", password::argon2_runs() - start));

        for (what, hash) in &stored {
            w.store(hash).await;
            let start = password::argon2_runs();
            assert_refused(
                w.login(&svc, "alice", &axiam_test_support::other_password())
                    .await,
                what,
            );
            costs.push((what, password::argon2_runs() - start));

            let start = password::argon2_runs();
            let wrong = axiam_test_support::other_password();
            let step_up = svc.verify_current_password(w.tenant, w.alice, &wrong, None);
            assert_refused(step_up.await, what);
            costs.push((what, password::argon2_runs() - start));
        }

        // The right password, due for an upgrade, on an account that may not
        // sign in: neither the cost nor the row says that it was right.
        w.store(LEGACY_NEW).await;
        w.update(UpdateUser {
            status: Some(UserStatus::Inactive),
            ..Default::default()
        })
        .await;
        let start = password::argon2_runs();
        assert_refused(
            w.login(&svc, "alice", released_password()).await,
            "inactive",
        );
        costs.push(("inactive", password::argon2_runs() - start));
        assert_eq!(w.alice().await.password_hash, LEGACY_NEW);

        w.update(UpdateUser {
            status: Some(UserStatus::Active),
            locked_until: Some(Some(Utc::now() + chrono::Duration::minutes(5))),
            ..Default::default()
        })
        .await;
        let start = password::argon2_runs();
        assert_refused(w.login(&svc, "alice", released_password()).await, "locked");
        costs.push(("locked", password::argon2_runs() - start));
        w.update(UpdateUser {
            locked_until: Some(None),
            ..Default::default()
        })
        .await;

        let unequal: Vec<_> = costs.iter().filter(|(_, n)| *n != runs).collect();
        assert!(unequal.is_empty(), "want {runs} for each: {unequal:?}");
    }
}

type Reset = PasswordResetService<
    SurrealUserRepository<Db>,
    SurrealPasswordResetTokenRepository<Db>,
    SurrealFederationLinkRepository<Db>,
    SurrealPasswordHistoryRepository<Db>,
    SurrealSessionRepository<Db>,
    SurrealRefreshTokenRepository<Db>,
>;

fn reset_service(w: &World) -> Reset {
    PasswordResetService::new(
        w.users.clone(),
        SurrealPasswordResetTokenRepository::new(w.db.clone()),
        SurrealFederationLinkRepository::new(w.db.clone()),
        SurrealPasswordHistoryRepository::new(w.db.clone()),
        SurrealSessionRepository::new(w.db.clone()),
        SurrealRefreshTokenRepository::new(w.db.clone()),
        Arc::new(Semaphore::new(1)),
        5,
    )
}

/// Asking for a reset link costs the same for a known and an unknown address,
/// and what an attempt to sign in costs.
#[tokio::test]
async fn a_reset_request_costs_the_same_for_every_address() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let w = World::new().await;
    let reset = reset_service(&w);
    for (previous, runs) in [(None, 1), (Some(old_pepper()), 2)] {
        let peppers = config(Some(new_pepper()), previous).peppers();
        for email in ["alice@example.com", "nobody@example.com"] {
            let start = password::argon2_runs();
            reset
                .initiate_reset(w.tenant, email, 1, &peppers)
                .await
                .unwrap();
            assert_eq!(password::argon2_runs() - start, runs, "{email}");
        }
    }
}

fn policy() -> PasswordPolicy {
    PasswordPolicy {
        min_length: 8,
        require_uppercase: false,
        require_lowercase: false,
        require_digits: false,
        require_symbols: false,
        password_history_count: 5,
        hibp_check_enabled: false,
    }
}

/// Password change and reset, each with its "same as now" and history checks,
/// recognise passwords stored under the previous pepper.
#[tokio::test]
async fn change_reset_and_history_know_the_previous_pepper() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let w = World::new().await;
    w.store(LEGACY_OLD).await;
    let history = SurrealPasswordHistoryRepository::new(w.db.clone());
    for (n, hash) in [
        password::hash_password(later_password(0), Some(old_pepper())).unwrap(),
        password::hash_password(later_password(1), Some(new_pepper())).unwrap(),
    ]
    .into_iter()
    .enumerate()
    {
        history
            .create(CreatePasswordHistoryEntry {
                tenant_id: w.tenant,
                user_id: w.alice,
                password_hash: hash,
            })
            .await
            .unwrap_or_else(|e| panic!("{n}: {e}"));
    }
    let config = config(Some(new_pepper()), Some(old_pepper()));
    let peppers = config.peppers();
    let svc = w.service(config);
    let change = |new: &'static str| {
        let (svc, history) = (&svc, &history);
        let (tenant, alice) = (w.tenant, w.alice);
        async move {
            svc.change_password(
                tenant,
                alice,
                Uuid::new_v4(),
                released_password(),
                new,
                &policy(),
                history,
                None,
            )
            .await
        }
    };
    let same = change(released_password()).await.unwrap_err().to_string();
    let reused: AxiamError = AuthError::PasswordReusedCurrent.into();
    assert_eq!(same, reused.to_string());
    for (n, earlier) in [later_password(0), later_password(1)]
        .into_iter()
        .enumerate()
    {
        assert!(
            matches!(
                change(earlier).await,
                Err(AxiamError::PasswordPolicy { .. })
            ),
            "earlier password #{n} is refused"
        );
    }

    let reset = reset_service(&w);
    for (n, (new, refused)) in [
        (released_password(), true),
        (later_password(0), true),
        (later_password(2), false),
    ]
    .into_iter()
    .enumerate()
    {
        let (token, ..) = reset
            .initiate_reset(w.tenant, "alice@example.com", 1, &peppers)
            .await
            .unwrap()
            .expect("a link");
        let answer = reset
            .confirm_reset(w.tenant, &token, new, &policy(), &peppers, None)
            .await;
        assert_eq!(answer.is_err(), refused, "reset case #{n}");
    }
    let stored = w.alice().await.password_hash;
    assert!(stored.starts_with("v2."));
    assert!(password::verify_password(later_password(2), &stored, Some(new_pepper())).unwrap());
}

/// An account that signs in some other way still has its hash brought over
/// when it proves its password for a step-up.
#[tokio::test]
async fn a_step_up_accepts_the_previous_pepper_and_upgrades() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let w = World::new().await;
    w.store(LEGACY_OLD).await;
    let svc = w.service(config(Some(new_pepper()), Some(old_pepper())));
    svc.verify_current_password(w.tenant, w.alice, released_password(), None)
        .await
        .unwrap();
    let stored = w.alice().await.password_hash;
    assert!(password::verify_password(released_password(), &stored, Some(new_pepper())).unwrap());
}

/// The upgrade is computed from a password that verified a moment ago. If the
/// account got another one meanwhile, that one stays.
#[tokio::test]
async fn an_upgrade_never_restores_a_password_that_was_replaced() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let w = World::new().await;
    let replacement = password::hash_password(later_password(2), Some(new_pepper())).unwrap();
    w.store(&replacement).await;
    password::upgrade_after_sign_in(
        &w.users,
        &Arc::new(Semaphore::new(1)),
        Peppers::new(Some(new_pepper().into()), Some(old_pepper().into())),
        w.tenant,
        w.alice,
        released_password().into(),
        LEGACY_OLD,
    )
    .await;
    assert_eq!(w.alice().await.password_hash, replacement);
}

/// With no hash permit free the sign-in does not wait for the upgrade: the hash
/// stays for the next one, and the log says so without naming the account.
#[tokio::test]
async fn an_upgrade_skipped_for_want_of_a_permit_is_logged() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let w = World::new().await;
    w.store(LEGACY_OLD).await;
    let log = Log::default();
    let watching = tracing::subscriber::set_default(log.clone());
    password::upgrade_after_sign_in(
        &w.users,
        &Arc::new(Semaphore::new(0)),
        Peppers::new(Some(new_pepper().into()), Some(old_pepper().into())),
        w.tenant,
        w.alice,
        released_password().into(),
        LEGACY_OLD,
    )
    .await;
    drop(watching);
    assert_eq!(w.alice().await.password_hash, LEGACY_OLD);
    let lines = log.0.lock().unwrap().clone();
    let skipped: Vec<_> = lines.iter().filter(|l| l.contains("skipped")).collect();
    assert_eq!(skipped.len(), 1, "{lines:?}");
    for named in [w.alice, w.tenant] {
        assert!(!skipped[0].contains(&named.to_string()), "{skipped:?}");
    }
}

/// A subscriber that keeps the fields of every event, as text.
#[derive(Clone, Default)]
struct Log(Arc<std::sync::Mutex<Vec<String>>>);

impl tracing::Subscriber for Log {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        struct Text(String);
        impl tracing::field::Visit for Text {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                self.0 += &format!("{field}={value:?} ");
            }
        }
        let mut text = Text(String::new());
        event.record(&mut text);
        self.0.lock().unwrap().push(text.0);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// While servers with both settings run together, each accepts what the other
/// wrote: the rolling rotation of the deployment guide.
#[tokio::test]
async fn servers_on_either_side_of_a_rolling_rotation_accept_each_other() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let w = World::new().await;
    w.store(LEGACY_OLD).await;
    let announced = w.service(config(Some(old_pepper()), Some(new_pepper())));
    let rotated = w.service(config(Some(new_pepper()), Some(old_pepper())));
    for svc in [&announced, &rotated, &announced, &rotated] {
        w.login(svc, "alice", released_password()).await.unwrap();
    }
}

/// The previous pepper removed too early, or never set: the answer of a wrong
/// password, and the row is untouched.
#[tokio::test]
async fn a_hash_of_a_pepper_that_is_gone_is_a_wrong_password() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let w = World::new().await;
    let svc = w.service(config(Some(new_pepper()), None));
    for (n, stored) in [
        LEGACY_OLD.to_owned(),
        password::hash_password(released_password(), Some(old_pepper())).unwrap(),
        password::hash_password(released_password(), None).unwrap(),
    ]
    .into_iter()
    .enumerate()
    {
        w.store(&stored).await;
        assert_refused(
            w.login(&svc, "alice", released_password()).await,
            &format!("stored form #{n}"),
        );
        assert_eq!(w.alice().await.password_hash, stored);
    }
}

/// The query with which the deployment guide counts what a rotation has left.
#[tokio::test]
async fn the_query_of_the_deployment_guide_counts_hashes_by_pepper_version() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let guide = include_str!("../../../docs/deployment/README.md");
    let start = guide
        .find("SELECT string::split(password_hash")
        .expect("the guide has the query");
    let query = &guide[start..start + guide[start..].find(';').unwrap()];

    let w = World::new().await;
    let count = || async {
        let rows: Vec<serde_json::Value> = w.db.query(query).await.unwrap().take(0).unwrap();
        rows
    };
    w.store(LEGACY_OLD).await;
    assert_eq!(
        count().await,
        [serde_json::json!({ "version": "", "accounts": 1 })]
    );
    let hash = password::hash_password(released_password(), Some(new_pepper())).unwrap();
    w.store(&hash).await;
    let version = hash.split('$').next().unwrap();
    assert_eq!(
        count().await,
        [serde_json::json!({ "version": version, "accounts": 1 })]
    );

    // An account without a password of its own is not counted: nothing ever
    // rewrites its hash. One that set a password later is.
    for (marks, counted) in [
        ("directory_external_id = 'entry-1'", false),
        (
            "directory_external_id = NONE, federation_provisioned_at = time::now(), \
             credential_changed_at = NONE",
            false,
        ),
        ("credential_changed_at = time::now()", true),
    ] {
        w.db.query(format!("UPDATE user SET {marks}"))
            .await
            .unwrap()
            .check()
            .unwrap();
        assert_eq!(count().await.len(), usize::from(counted), "{marks}");
    }
}

/// The check of 1.7, copied from its source: the pepper in front of the
/// password, and an error for what does not parse.
fn verify_as_1_7(password: &str, hash: &str, pepper: Option<&str>) -> Result<bool, String> {
    use argon2::PasswordVerifier;
    let input = match pepper {
        Some(p) => format!("{p}{password}"),
        None => password.to_owned(),
    };
    let parsed = argon2::PasswordHash::new(hash).map_err(|e| e.to_string())?;
    match argon2::Argon2::default().verify_password(input.as_bytes(), &parsed) {
        Ok(()) => Ok(true),
        Err(argon2::password_hash::Error::PasswordInvalid) => Ok(false),
        Err(e) => Err(e.to_string()),
    }
}

/// The server of [`config`], keeping the form of 1.7.
fn compat_config(pepper: Option<&str>) -> AuthConfig {
    AuthConfig {
        password_hash_1_7_compat: true,
        ..config(pepper, None)
    }
}

/// While the setting is on, 1.7 reads everything a sign-in, a password change
/// and a reset leave behind, and nothing is rewritten without need.
#[tokio::test]
async fn with_the_1_7_setting_every_stored_hash_is_one_1_7_reads() {
    let _turn = ONE_AT_A_TIME.lock().await;
    assert_eq!(
        verify_as_1_7(released_password(), LEGACY_NEW, Some(new_pepper())),
        Ok(true)
    );
    let v2 = password::hash_password(released_password(), Some(new_pepper())).unwrap();
    assert!(verify_as_1_7(released_password(), &v2, Some(new_pepper())).is_err());

    let w = World::new().await;
    let svc = w.service(compat_config(Some(new_pepper())));
    let peppers = compat_config(Some(new_pepper())).peppers();

    // Written by 1.7: a sign-in and a step-up leave it alone.
    w.store(LEGACY_NEW).await;
    w.login(&svc, "alice", released_password()).await.unwrap();
    svc.verify_current_password(w.tenant, w.alice, released_password(), None)
        .await
        .unwrap();
    assert_eq!(w.alice().await.password_hash, LEGACY_NEW);

    // Written by 1.8 before the setting was on: still verifies, and goes back.
    w.store(&v2).await;
    assert_refused(
        w.login(&svc, "alice", &axiam_test_support::other_password())
            .await,
        "wrong password",
    );
    assert_eq!(w.alice().await.password_hash, v2);
    let before = w.alice().await;
    w.login(&svc, "alice", released_password()).await.unwrap();
    let after = w.alice().await;
    assert_eq!(
        verify_as_1_7(
            released_password(),
            &after.password_hash,
            Some(new_pepper())
        ),
        Ok(true)
    );
    assert_eq!(after.credential_changed_at, before.credential_changed_at);
    assert_eq!(after.credential_version, before.credential_version);

    let changed = later_password(3);
    svc.change_password(
        w.tenant,
        w.alice,
        Uuid::new_v4(),
        released_password(),
        changed,
        &policy(),
        &SurrealPasswordHistoryRepository::new(w.db.clone()),
        None,
    )
    .await
    .unwrap();
    let stored = w.alice().await.password_hash;
    assert_eq!(
        verify_as_1_7(changed, &stored, Some(new_pepper())),
        Ok(true)
    );

    let reset = reset_service(&w);
    let (token, ..) = reset
        .initiate_reset(w.tenant, "alice@example.com", 1, &peppers)
        .await
        .unwrap()
        .expect("a link");
    let new = later_password(2);
    reset
        .confirm_reset(w.tenant, &token, new, &policy(), &peppers, None)
        .await
        .unwrap();
    let stored = w.alice().await.password_hash;
    assert_eq!(verify_as_1_7(new, &stored, Some(new_pepper())), Ok(true));

    // The setting removed: the next sign-in brings the hash up to date.
    let svc = w.service(config(Some(new_pepper()), None));
    w.login(&svc, "alice", new).await.unwrap();
    assert!(w.alice().await.password_hash.starts_with("v2."));
}

/// Without a pepper there is one form only, so the setting changes nothing.
#[tokio::test]
async fn the_1_7_setting_changes_nothing_without_a_pepper() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let w = World::new().await;
    let before = w.alice().await.password_hash;
    let svc = w.service(compat_config(None));
    w.login(&svc, "alice", released_password()).await.unwrap();
    assert_eq!(w.alice().await.password_hash, before);
    let written = compat_config(None)
        .peppers()
        .hash(released_password())
        .unwrap();
    assert_eq!(verify_as_1_7(released_password(), &written, None), Ok(true));
}

/// An attempt costs one run with the setting as without it, for every form a
/// hash may have.
#[tokio::test]
async fn the_1_7_setting_does_not_change_the_cost_of_an_attempt() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let w = World::new().await;
    let svc = w.service(compat_config(Some(new_pepper())));
    let v2 = password::hash_password(released_password(), Some(new_pepper())).unwrap();
    for stored in [LEGACY_NEW, v2.as_str()] {
        w.store(stored).await;
        for name in ["alice", "nobody"] {
            let before = password::argon2_runs();
            assert_refused(
                w.login(&svc, name, &axiam_test_support::other_password())
                    .await,
                name,
            );
            assert_eq!(password::argon2_runs() - before, 1, "{name}");
        }
    }
}

/// The setting and a rotation exclude each other, and an empty previous pepper
/// is none.
#[tokio::test]
async fn the_1_7_setting_is_refused_together_with_a_previous_pepper() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let both = |previous| AuthConfig {
        password_hash_1_7_compat: true,
        ..config(Some(new_pepper()), previous)
    };
    let refused = both(Some(old_pepper()))
        .check_password_hash_form()
        .unwrap_err();
    for named in [
        "AXIAM__AUTH__PASSWORD_HASH_1_7_COMPAT",
        "AXIAM__AUTH__PEPPER_PREVIOUS",
    ] {
        assert!(refused.contains(named), "{refused}");
    }
    assert!(!refused.contains(old_pepper()) && !refused.contains(new_pepper()));
    for fine in [
        both(None),
        both(Some("")),
        config(Some(new_pepper()), Some(old_pepper())),
    ] {
        assert_eq!(fine.check_password_hash_form(), Ok(()));
    }
}

/// A password is stored through `AuthConfig::peppers().hash()` and nothing
/// else. Code that calls the helper for tests, builds its own peppers or runs
/// Argon2 itself would ignore the configured form without any test above
/// noticing, so it is looked for in the source of every crate. So is a user
/// repository without the configured peppers, whose writes would hash with none.
#[test]
fn no_production_code_hashes_a_password_in_another_way() {
    fn sources(dir: &std::path::Path, found: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                sources(&path, found);
            } else if path.extension().is_some_and(|e| e == "rs") {
                found.push(path);
            }
        }
    }
    let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap();
    let mut files = Vec::new();
    for entry in std::fs::read_dir(crates).unwrap() {
        let src = entry.unwrap().path().join("src");
        if src.is_dir() {
            sources(&src, &mut files);
        }
    }

    let mut offenders = Vec::new();
    let mut readers = 0;
    for file in &files {
        if file.ends_with("tests.rs") {
            continue;
        }
        let name = file.strip_prefix(crates).unwrap().display().to_string();
        let text = std::fs::read_to_string(file).unwrap();
        // The unit tests of a file are at its end.
        let production = text
            .find("#[cfg(test)]\nmod ")
            .map_or(text.as_str(), |end| &text[..end]);
        readers += production.matches(".peppers()").count();
        for (n, line) in production.lines().enumerate() {
            if line.trim_start().starts_with("//") {
                continue;
            }
            for (what, home) in [
                ("hash_password(", &["axiam-auth/src/password.rs"][..]),
                (
                    "Peppers::new(",
                    &["axiam-auth/src/password.rs", "axiam-auth/src/config.rs"],
                ),
                // OPAQUE stretches the client's key with it; no stored hash.
                (
                    "argon2::",
                    &["axiam-auth/src/password.rs", "axiam-opaque/src/lib.rs"],
                ),
                (
                    "Peppers::default()",
                    &["axiam-db/src/repository/user.rs"], // `new`, looked for next.
                ),
                // `AppState::for_test`; the server fills the struct itself.
                (
                    "SurrealUserRepository::new(",
                    &["axiam-api-rest/src/state/mod.rs"],
                ),
            ] {
                if line.contains(what) && !home.contains(&name.as_str()) {
                    offenders.push(format!("{name}:{}: {}", n + 1, line.trim()));
                }
            }
        }
    }
    assert!(
        readers >= 10,
        "the search finds the real writers: {readers}"
    );
    assert!(offenders.is_empty(), "{offenders:#?}");
}
