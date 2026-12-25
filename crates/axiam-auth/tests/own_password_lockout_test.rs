//! S2-R1 — wrong guesses lock an account that has a password, and never one
//! that has none of its own (a provider created it, nobody set a password).
//! Neither the answer nor the work done tells a stranger which of the two an
//! account is. And, for a linked account that has both a password and a
//! provider, a provider sign-in clears the failures — never a running lockout.
//!
//! Also the last look at the account after a session is stored (S2 review A,
//! Q2): it sees a lockout that started during a provider sign-in.

use std::sync::Arc;

use axiam_auth::config::AuthConfig;
use axiam_auth::service::{AuthService, LoginInput};
use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::session::{Amr, AuthenticationEvidence};
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::{CreateUser, UpdateUser, User, UserStatus};
use axiam_core::repository::{OrganizationRepository, TenantRepository, UserRepository};
use axiam_db::repository::{
    SurrealFederationLinkRepository, SurrealOrganizationRepository, SurrealRefreshTokenRepository,
    SurrealSessionRepository, SurrealTenantRepository, SurrealUserRepository,
};
use axiam_test_support::{other_password, test_password};
use surrealdb::Surreal;
use surrealdb::engine::local::{Db, Mem};
use uuid::Uuid;

const TEST_PRIVATE_KEY: &str = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEINvQFIZqeI5OX7TDEFKcYhLxO5R75FOv/nC4+o+HHPfM\n-----END PRIVATE KEY-----"; // nosemgrep: generic.secrets.security.detected-private-key
const TEST_PUBLIC_KEY: &str = "\
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAcweT2rPwpUxadO56wIhW1XBoMF63aWOE2UMAVsRudhs=
-----END PUBLIC KEY-----";

type Svc = AuthService<
    SurrealUserRepository<Db>,
    SurrealSessionRepository<Db>,
    SurrealFederationLinkRepository<Db>,
    SurrealRefreshTokenRepository<Db>,
>;

struct Fx {
    svc: Svc,
    db: Surreal<Db>,
    users: SurrealUserRepository<Db>,
    org_id: Uuid,
    tenant_id: Uuid,
}

const THRESHOLD: u32 = 3;

impl Fx {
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
        let users = SurrealUserRepository::new(db.clone());
        let svc = AuthService::new(
            users.clone(),
            SurrealSessionRepository::new(db.clone()),
            SurrealFederationLinkRepository::new(db.clone()),
            SurrealRefreshTokenRepository::new(db.clone()),
            AuthConfig {
                jwt_private_key_pem: TEST_PRIVATE_KEY.into(),
                jwt_public_key_pem: TEST_PUBLIC_KEY.into(),
                jwt_issuer: "axiam-test".into(),
                max_failed_login_attempts: THRESHOLD,
                lockout_duration_secs: 900,
                ..AuthConfig::default()
            },
            Arc::new(tokio::sync::Semaphore::new(4)),
        );
        Self {
            svc,
            db,
            users,
            org_id: org.id,
            tenant_id: tenant.id,
        }
    }

    async fn user(&self, name: &str, provisioned: bool) -> User {
        let user = self
            .users
            .create(CreateUser {
                tenant_id: self.tenant_id,
                username: name.into(),
                email: format!("{name}@example.com"),
                password: test_password(),
                metadata: None,
            })
            .await
            .unwrap();
        if provisioned {
            self.users
                .mark_federation_provisioned(self.tenant_id, user.id)
                .await
                .unwrap();
        }
        self.set(
            &user,
            UpdateUser {
                status: Some(UserStatus::Active),
                ..Default::default()
            },
        )
        .await
    }

    async fn set(&self, user: &User, update: UpdateUser) -> User {
        self.users
            .update(self.tenant_id, user.id, update)
            .await
            .unwrap()
    }

    async fn read(&self, user: &User) -> User {
        self.users.get_by_id(self.tenant_id, user.id).await.unwrap()
    }

    async fn login(&self, name: &str, password: String) -> AxiamResult<()> {
        self.svc
            .login(LoginInput {
                tenant_id: self.tenant_id,
                org_id: self.org_id,
                username_or_email: name.into(),
                password,
                ip_address: None,
                user_agent: None,
                mfa_policy: None,
                lockout_policy: None,
            })
            .await
            .map(|_| ())
    }

    async fn guess(&self, name: &str) -> String {
        format!(
            "{:?}",
            self.login(name, other_password()).await.unwrap_err()
        )
    }

    /// The end of a browser sign-in through a provider: no AXIAM credential.
    async fn provider_session(&self, user: &User) -> Result<(), AxiamError> {
        self.svc
            .create_session_and_tokens(
                user.id,
                self.tenant_id,
                self.org_id,
                None,
                None,
                AuthenticationEvidence::now(vec![Amr::Fed]),
                None,
            )
            .await
            .map(|_| ())
    }

    async fn sessions(&self) -> usize {
        let mut result = self
            .db
            .query("SELECT VALUE meta::id(id) FROM session")
            .await
            .unwrap();
        result.take::<Vec<String>>(0).unwrap().len()
    }
}

#[tokio::test]
async fn strangers_lock_an_own_password_and_never_an_account_without_one() {
    let fx = Fx::new().await;
    let federated = fx.user("federated", true).await;
    let local = fx.user("local", false).await;

    for attempt in 0..THRESHOLD + 2 {
        let a = fx.guess("federated").await;
        let b = fx.guess("local").await;
        assert_eq!(a, b, "attempt {attempt}: the same answer");
    }

    let row = fx.read(&federated).await;
    assert!(row.locked_until.is_none(), "{row:?}");
    fx.svc
        .admit_federated_account(&row, "federation", None)
        .await
        .expect("its owner still signs in through the provider");
    fx.provider_session(&federated).await.unwrap();

    let row = fx.read(&local).await;
    assert!(row.locked_until.is_some(), "{row:?}");
}

/// A guess at a locked account costs the one write a guess at an unlocked one
/// costs. Without it, an account that never locks would be the one that stays
/// slow past the threshold. The write neither counts nor moves the lock.
#[tokio::test]
async fn a_guess_at_a_locked_account_writes_the_row_and_leaves_the_lock_alone() {
    let fx = Fx::new().await;
    let user = fx.user("local", false).await;
    for _ in 0..THRESHOLD {
        fx.guess("local").await;
    }
    let locked = fx.read(&user).await;
    assert!(locked.locked_until.is_some());

    fx.guess("local").await;
    let after = fx.read(&user).await;
    assert!(
        after.last_failed_login_at > locked.last_failed_login_at,
        "no write: {:?}",
        after.last_failed_login_at
    );
    assert_eq!(after.failed_login_attempts, locked.failed_login_attempts);
    assert_eq!(after.locked_until, locked.locked_until);
}

#[tokio::test]
async fn a_provider_sign_in_clears_the_failures_of_a_linked_account() {
    let fx = Fx::new().await;
    let user = fx.user("linked", false).await;
    for _ in 0..THRESHOLD - 1 {
        fx.guess("linked").await;
    }
    assert_eq!(fx.read(&user).await.failed_login_attempts, THRESHOLD - 1);

    fx.provider_session(&user).await.unwrap();
    let row = fx.read(&user).await;
    assert_eq!(row.failed_login_attempts, 0);
    assert!(row.last_failed_login_at.is_none());

    // A served lockout is cleared as well: the next one starts from the base.
    fx.set(
        &user,
        UpdateUser {
            failed_login_attempts: Some(THRESHOLD),
            locked_until: Some(Some(chrono::Utc::now() - chrono::Duration::minutes(1))),
            ..Default::default()
        },
    )
    .await;
    fx.provider_session(&user).await.unwrap();
    let row = fx.read(&user).await;
    assert_eq!(row.failed_login_attempts, 0);
    assert!(row.locked_until.is_none());
}

/// Q2: the account was admitted, then locked out before its session was
/// stored. The sign-in is refused, the session is gone and the lock stands.
#[tokio::test]
async fn a_lockout_that_starts_during_a_provider_sign_in_ends_it() {
    let fx = Fx::new().await;
    let user = fx.user("linked", false).await;
    let until = chrono::Utc::now() + chrono::Duration::hours(1);
    fx.set(
        &user,
        UpdateUser {
            failed_login_attempts: Some(THRESHOLD),
            locked_until: Some(Some(until)),
            ..Default::default()
        },
    )
    .await;

    let refused = fx.provider_session(&user).await;
    assert!(
        matches!(refused, Err(AxiamError::AuthenticationFailed { .. })),
        "{refused:?}"
    );
    assert_eq!(fx.sessions().await, 0, "no session is left");
    let row = fx.read(&user).await;
    assert_eq!(row.failed_login_attempts, THRESHOLD);
    assert_eq!(row.locked_until, Some(until));
}

/// S2 review N3: an account marked as having no password of its own can hold
/// one all the same (a password from before the credential epoch existed).
/// Once that password has signed in, or passed a step-up, wrong guesses count.
/// A provider sign-in proves no password and leaves the mark.
#[tokio::test]
async fn a_marked_account_whose_password_is_right_is_counted_from_then_on() {
    let fx = Fx::new().await;
    for path in ["login", "step_up"] {
        let user = fx.user(path, true).await;
        fx.provider_session(&user).await.unwrap();
        for _ in 0..THRESHOLD + 1 {
            fx.guess(path).await;
        }
        assert!(
            fx.read(&user).await.locked_until.is_none(),
            "{path}: marked"
        );

        if path == "login" {
            fx.login(path, test_password()).await.expect("signs in");
        } else {
            fx.svc
                .verify_current_password(fx.tenant_id, user.id, &test_password(), None)
                .await
                .expect("the password is right");
        }
        assert_eq!(fx.read(&user).await.failed_login_attempts, 0, "{path}");
        for _ in 0..THRESHOLD {
            fx.guess(path).await;
        }
        assert!(
            fx.read(&user).await.locked_until.is_some(),
            "{path}: an own password is protected"
        );
    }
}
