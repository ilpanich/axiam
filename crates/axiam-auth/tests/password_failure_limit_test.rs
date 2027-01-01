//! TA-31 (NIST SP 800-63B-4 §3.2.2) — 100 consecutive failed password attempts
//! disable the password until it is reset, across lockout windows and across a
//! restart, and only the password.

use std::sync::Arc;

use axiam_auth::config::AuthConfig;
use axiam_auth::service::{AuthService, LoginInput};
use axiam_core::error::AxiamResult;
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
    db: Surreal<Db>,
    users: SurrealUserRepository<Db>,
    org_id: Uuid,
    tenant_id: Uuid,
    user_id: Uuid,
}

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
        let user = users
            .create(CreateUser {
                tenant_id: tenant.id,
                username: "alice".into(),
                email: "alice@example.com".into(),
                password: test_password(),
                metadata: None,
            })
            .await
            .unwrap();
        users
            .update(
                tenant.id,
                user.id,
                UpdateUser {
                    status: Some(UserStatus::Active),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        Self {
            db,
            users,
            org_id: org.id,
            tenant_id: tenant.id,
            user_id: user.id,
        }
    }

    /// A new service over the same database: what a restart leaves. The
    /// temporary lockout is far above the limit, so that it never interferes.
    fn svc(&self) -> Svc {
        AuthService::new(
            SurrealUserRepository::new(self.db.clone()),
            SurrealSessionRepository::new(self.db.clone()),
            SurrealFederationLinkRepository::new(self.db.clone()),
            SurrealRefreshTokenRepository::new(self.db.clone()),
            AuthConfig {
                jwt_private_key_pem: TEST_PRIVATE_KEY.into(),
                jwt_public_key_pem: TEST_PUBLIC_KEY.into(),
                jwt_issuer: "axiam-test".into(),
                max_failed_login_attempts: 1000,
                hash_acquire_timeout_secs: 60,
                ..AuthConfig::default()
            },
            Arc::new(tokio::sync::Semaphore::new(4)),
        )
    }

    async fn login(&self, svc: &Svc, password: String) -> AxiamResult<()> {
        svc.login(LoginInput {
            tenant_id: self.tenant_id,
            org_id: self.org_id,
            username_or_email: "alice".into(),
            password,
            ip_address: None,
            user_agent: None,
            mfa_policy: None,
            lockout_policy: None,
        })
        .await
        .map(|_| ())
    }

    async fn guess(&self, svc: &Svc, times: u32) {
        for _ in 0..times {
            assert!(self.login(svc, other_password()).await.is_err());
        }
    }

    async fn read(&self) -> User {
        self.users
            .get_by_id(self.tenant_id, self.user_id)
            .await
            .unwrap()
    }
}

#[tokio::test]
async fn the_hundredth_failure_disables_the_password_until_it_is_replaced() {
    let fx = Fx::new().await;
    let svc = fx.svc();

    // 99 failures, a success, 99 failures, a success: the count restarts.
    fx.guess(&svc, 99).await;
    fx.login(&svc, test_password())
        .await
        .expect("99 is not 100");
    fx.guess(&svc, 99).await;
    fx.login(&svc, test_password())
        .await
        .expect("the count restarts");

    // 100 in a row, over a restart.
    fx.guess(&svc, 50).await;
    let restarted = fx.svc();
    fx.guess(&restarted, 50).await;
    let refused = fx.login(&restarted, test_password()).await;
    assert!(refused.is_err(), "the right password is refused after 100");
    assert_eq!(
        format!("{:?}", refused.unwrap_err()),
        format!(
            "{:?}",
            fx.login(&restarted, other_password()).await.unwrap_err()
        ),
        "the answer stays the generic one"
    );

    // No temporary lock came of the later guesses, so a passkey or a provider
    // sign-in is not held up.
    let user = fx.read().await;
    assert!(user.locked_until.is_none());
    restarted
        .create_session_and_tokens(
            fx.user_id,
            fx.tenant_id,
            fx.org_id,
            None,
            None,
            AuthenticationEvidence::now(vec![Amr::Fed]),
            None,
        )
        .await
        .expect("a provider sign-in keeps working");

    // A new password enables it again.
    let new_password = other_password();
    let hash = axiam_auth::password::hash_password(&new_password, None).unwrap();
    fx.users
        .update(
            fx.tenant_id,
            fx.user_id,
            UpdateUser {
                password_hash: Some(hash),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    fx.login(&restarted, new_password).await.expect("reset");
}
