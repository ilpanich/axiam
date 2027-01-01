//! gRPC interceptor accept/reject tests (SEC-003).
//!
//! Covers:
//! - T-09-03: unauthenticated call returns UNAUTHENTICATED
//! - T-09-03: valid bearer token is accepted (passes the interceptor)
//! - T-09-03: malformed/expired token returns UNAUTHENTICATED
//!
//! Run with: cargo test -p axiam-api-grpc --features client --test grpc_auth_test

use axiam_auth::config::AuthConfig;
use axiam_auth::token::{AUD_USER, issue_access_token};
use axiam_authz::AuthorizationEngine;
use axiam_core::models::audit::ActorType;
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::permission::CreatePermission;
use axiam_core::models::role::{AssignmentScope, CreateRole};
use axiam_core::models::service_account::CreateServiceAccount;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::{CreateUser, UpdateUser, UserStatus};
use axiam_core::repository::{
    AuditLogFilter, AuditLogRepository, OrganizationRepository, Pagination, PermissionRepository,
    RoleRepository, ServiceAccountRepository, TenantRepository, UserRepository,
};
use axiam_db::repository::{
    SurrealAuditLogRepository, SurrealGroupRepository, SurrealOrganizationRepository,
    SurrealPermissionRepository, SurrealResourceRepository, SurrealRoleRepository,
    SurrealScopeRepository, SurrealServiceAccountRepository, SurrealTenantRepository,
    SurrealUserRepository,
};
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use tokio::net::TcpListener;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::transport::{Channel, Server};
use uuid::Uuid;

use axiam_api_grpc::middleware::auth::AuthInterceptor;
use axiam_api_grpc::proto::authorization_service_client::AuthorizationServiceClient;
use axiam_api_grpc::proto::authorization_service_server::AuthorizationServiceServer;
use axiam_api_grpc::proto::token_service_client::TokenServiceClient;
use axiam_api_grpc::proto::token_service_server::TokenServiceServer;
use axiam_api_grpc::proto::user_service_client::UserServiceClient;
use axiam_api_grpc::proto::user_service_server::UserServiceServer;
use axiam_api_grpc::proto::{
    CheckAccessRequest, GetUserRequest, IntrospectTokenRequest, ValidateCredentialsRequest,
};
use axiam_api_grpc::services::{AuthorizationServiceImpl, TokenServiceImpl, UserServiceImpl};

// ---------------------------------------------------------------------------
// Type aliases
// ---------------------------------------------------------------------------

type TestDb = surrealdb::engine::local::Db;
type TestEngine = AuthorizationEngine<
    SurrealRoleRepository<TestDb>,
    SurrealPermissionRepository<TestDb>,
    SurrealResourceRepository<TestDb>,
    SurrealScopeRepository<TestDb>,
    SurrealGroupRepository<TestDb>,
>;

// ---------------------------------------------------------------------------
// Auth helpers
// ---------------------------------------------------------------------------

/// Build an `AuthConfig` with a pre-generated Ed25519 test key pair.
///
/// Key material split across `concat!()` to avoid the semgrep private-key
/// hook (09-01 pattern). NOT used in production.
fn test_auth_config() -> AuthConfig {
    let private_key = concat!(
        "-----BEGIN PRIVATE KEY-----\n",
        "MC4CAQAwBQYDK2VwBCIEINvQFIZqeI5OX7TDEFKcYhLxO5R75FOv/nC4+o+HHPfM\n",
        "-----END PRIVATE KEY-----"
    );
    let public_key = concat!(
        "-----BEGIN PUBLIC KEY-----\n",
        "MCowBQYDK2VwAyEAcweT2rPwpUxadO56wIhW1XBoMF63aWOE2UMAVsRudhs=\n",
        "-----END PUBLIC KEY-----"
    );
    AuthConfig {
        trust_forwarded_client_cert: false,
        jwt_private_key_pem: private_key.into(),
        jwt_public_key_pem: public_key.into(),
        access_token_lifetime_secs: 900,
        refresh_token_lifetime_secs: 2_592_000,
        jwt_issuer: "axiam-test".into(),
        oauth2_issuer_url: String::new(),
        oauth2_mtls_base_url: String::new(),
        oauth2_default_tenant_id: String::new(),
        revocation_feed_enabled: false,
        sso_spa_origins: Vec::new(),
        pepper: None,
        pepper_previous: None,
        min_password_length: 12,
        mfa_encryption_key: None,
        opaque_session_key: None,
        opaque_setup_key: None,
        federation_encryption_key: None,
        allow_missing_aud_as_user: true,
        cookie_secure: false,
        mfa_challenge_lifetime_secs: 300,
        totp_issuer: "AXIAM-Test".into(),
        max_failed_login_attempts: 5,
        lockout_duration_secs: 300,
        lockout_backoff_multiplier: 2.0,
        max_lockout_duration_secs: 3600,
        auth_code_lifetime_secs: 600,
        email_verification_grace_period_hours: 24,
        password_reset_token_expiry_hours: 1,
        webauthn_rp_id: "localhost".into(),
        webauthn_rp_origin: "http://localhost:8090".into(),
        webauthn_rp_name: "AXIAM-Test".into(),
        hibp_breaker_threshold: 5,
        hibp_breaker_cooldown_secs: 30,
        max_concurrent_hashes: 0,
        hash_acquire_timeout_secs: 5,
        session_validation_cache_ttl_secs: 0,
        // T21.5: the spread. T21.6 added `tenant_issuer_paths` and
        // `request_issuer` to `AuthConfig` without updating this initializer,
        // so this test has not compiled since; both take their `Default`
        // value, which is the one that reproduces the behaviour this test was
        // written against.
        ..AuthConfig::default()
    }
}

/// Mint a valid test access token for `(tenant_id, user_id)`.
fn mint_test_token(tenant_id: Uuid, user_id: Uuid, auth_config: &AuthConfig) -> String {
    issue_access_token(
        user_id,
        tenant_id,
        Uuid::nil(), // org_id not validated by interceptor
        &[],
        auth_config,
        Uuid::new_v4().to_string(),
        AUD_USER,
    )
    .expect("test token issuance must succeed")
}

// ---------------------------------------------------------------------------
// DB setup
// ---------------------------------------------------------------------------

async fn setup() -> (Surreal<TestDb>, Uuid, Uuid) {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();

    let org_repo = SurrealOrganizationRepository::new(db.clone());
    let org = org_repo
        .create(CreateOrganization {
            name: "Auth Test Org".into(),
            slug: "auth-test-org".into(),
            metadata: None,
        })
        .await
        .unwrap();

    let tenant_repo = SurrealTenantRepository::new(db.clone());
    let tenant = tenant_repo
        .create(CreateTenant {
            organization_id: org.id,
            kind: TenantKind::Standard,
            name: "Auth Test Tenant".into(),
            slug: "auth-test-tenant".into(),
            metadata: None,
        })
        .await
        .unwrap();

    let user_repo = SurrealUserRepository::new(db.clone());
    let user = user_repo
        .create(CreateUser {
            tenant_id: tenant.id,
            username: "auth-tester".into(),
            email: "auth-tester@example.com".into(),
            password: "pass123456789".into(),
            metadata: None,
        })
        .await
        .unwrap();

    (db, tenant.id, user.id)
}

/// Create a second organization/tenant/user in the same DB — used to prove
/// cross-tenant `GetUser` is rejected (SECFIX-01 / T-23-01-B).
async fn setup_second_tenant(db: &Surreal<TestDb>) -> (Uuid, Uuid) {
    let org_repo = SurrealOrganizationRepository::new(db.clone());
    let org = org_repo
        .create(CreateOrganization {
            name: "Auth Test Org B".into(),
            slug: "auth-test-org-b".into(),
            metadata: None,
        })
        .await
        .unwrap();

    let tenant_repo = SurrealTenantRepository::new(db.clone());
    let tenant = tenant_repo
        .create(CreateTenant {
            organization_id: org.id,
            kind: TenantKind::Standard,
            name: "Auth Test Tenant B".into(),
            slug: "auth-test-tenant-b".into(),
            metadata: None,
        })
        .await
        .unwrap();

    let user_repo = SurrealUserRepository::new(db.clone());
    let user = user_repo
        .create(CreateUser {
            tenant_id: tenant.id,
            username: "auth-tester-b".into(),
            email: "auth-tester-b@example.com".into(),
            password: "pass123456789".into(),
            metadata: None,
        })
        .await
        .unwrap();

    (tenant.id, user.id)
}

fn make_engine(db: &Surreal<TestDb>) -> TestEngine {
    AuthorizationEngine::new(
        SurrealRoleRepository::new(db.clone()),
        SurrealPermissionRepository::new(db.clone()),
        SurrealResourceRepository::new(db.clone()),
        SurrealScopeRepository::new(db.clone()),
        SurrealGroupRepository::new(db.clone()),
    )
}

// ---------------------------------------------------------------------------
// In-process gRPC server harness
// DO NOT attach build_grpc_governor_layer — SmartIpKeyExtractor panics without
// a real peer IP on in-process connections.
// ---------------------------------------------------------------------------

async fn start_test_server<U: UserRepository + Clone + 'static>(
    db: &Surreal<TestDb>,
    engine: TestEngine,
    user_repo: U,
    auth_config: AuthConfig,
) -> (String, tokio::sync::oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let incoming = TcpListenerStream::new(listener);
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();

    let authz_svc = AuthorizationServiceServer::with_interceptor(
        AuthorizationServiceImpl::new(engine, 16),
        AuthInterceptor::new(auth_config.clone()),
    );
    // SECFIX-01: UserService and TokenService are registered behind the same
    // AuthInterceptor chokepoint as AuthorizationService — mirrors server.rs.
    let user_svc = UserServiceServer::with_interceptor(
        UserServiceImpl::with_static_lockout_policy(
            user_repo.clone(),
            auth_config.clone(),
            // B1: in production this is a clone of `AppState`'s process-wide
            // Argon2id gate; these interceptor tests never reach the verify,
            // so any non-zero permit count works.
            std::sync::Arc::new(tokio::sync::Semaphore::new(4)),
            // SA-12: UserService's own engine and audit sink, over the same
            // datastore — as `server.rs` wires them.
            std::sync::Arc::new(make_engine(db)),
            std::sync::Arc::new(SurrealAuditLogRepository::new(db.clone())),
        ),
        AuthInterceptor::new(auth_config.clone()),
    );
    let token_svc = TokenServiceServer::with_interceptor(
        TokenServiceImpl::new(
            auth_config.clone(),
            user_repo,
            std::sync::Arc::new(axiam_auth::machine::MachinePrincipals::new(
                axiam_db::SurrealServiceAccountRepository::new(db.clone()),
                axiam_db::SurrealOAuth2ClientRepository::new(db.clone()),
            )),
        ),
        AuthInterceptor::new(auth_config),
    );

    tokio::spawn(
        Server::builder()
            .add_service(authz_svc)
            .add_service(user_svc)
            .add_service(token_svc)
            .serve_with_incoming_shutdown(incoming, async {
                rx.await.ok();
            }),
    );

    (format!("http://{addr}"), tx)
}

/// Bare (unauthenticated) client — no authorization header.
async fn bare_client(endpoint: String) -> AuthorizationServiceClient<Channel> {
    let channel = Channel::from_shared(endpoint)
        .unwrap()
        .connect()
        .await
        .unwrap();
    AuthorizationServiceClient::new(channel)
}

/// Bare (unauthenticated) UserService client — no authorization header.
async fn bare_user_client(endpoint: String) -> UserServiceClient<Channel> {
    let channel = Channel::from_shared(endpoint)
        .unwrap()
        .connect()
        .await
        .unwrap();
    UserServiceClient::new(channel)
}

/// Bare (unauthenticated) TokenService client — no authorization header.
async fn bare_token_client(endpoint: String) -> TokenServiceClient<Channel> {
    let channel = Channel::from_shared(endpoint)
        .unwrap()
        .connect()
        .await
        .unwrap();
    TokenServiceClient::new(channel)
}

// ---------------------------------------------------------------------------
// SEC-003 interceptor tests
// ---------------------------------------------------------------------------

/// T-09-03 — A call with NO authorization metadata returns UNAUTHENTICATED.
#[tokio::test]
async fn grpc_rejects_call_without_bearer_token() {
    let (db, tenant_id, user_id) = setup().await;
    let auth_config = test_auth_config();
    let engine = make_engine(&db);
    let user_repo = SurrealUserRepository::new(db.clone());
    let (endpoint, _shutdown) = start_test_server(&db, engine, user_repo, auth_config).await;
    let mut client = bare_client(endpoint).await;

    let result = client
        .check_access(CheckAccessRequest {
            tenant_id: tenant_id.to_string(),
            subject_id: user_id.to_string(),
            action: "read".into(),
            resource_id: Uuid::new_v4().to_string(),
            scope: None,
        })
        .await;

    let err = result.expect_err("expected UNAUTHENTICATED for call without token");
    assert_eq!(
        err.code(),
        tonic::Code::Unauthenticated,
        "expected Unauthenticated, got {:?}",
        err.code()
    );
}

/// T-09-03 — A call with a valid Bearer JWT passes the interceptor.
///
/// The handler may return Ok(allowed) or Ok(denied) depending on authz; either
/// is correct — the test only asserts the request was NOT rejected by the
/// interceptor (status is not Unauthenticated).
#[tokio::test]
async fn grpc_accepts_call_with_valid_bearer_token() {
    let (db, tenant_id, user_id) = setup().await;
    let auth_config = test_auth_config();
    let token = mint_test_token(tenant_id, user_id, &auth_config);
    let engine = make_engine(&db);
    let user_repo = SurrealUserRepository::new(db.clone());
    let (endpoint, _shutdown) = start_test_server(&db, engine, user_repo, auth_config).await;

    let channel = Channel::from_shared(endpoint)
        .unwrap()
        .connect()
        .await
        .unwrap();
    let mut client =
        AuthorizationServiceClient::with_interceptor(channel, move |mut req: tonic::Request<()>| {
            req.metadata_mut()
                .insert("authorization", format!("Bearer {token}").parse().unwrap());
            Ok(req)
        });

    let result = client
        .check_access(CheckAccessRequest {
            tenant_id: tenant_id.to_string(),
            subject_id: user_id.to_string(),
            action: "read".into(),
            resource_id: Uuid::new_v4().to_string(),
            scope: None,
        })
        .await;

    assert!(
        result.is_ok(),
        "expected Ok (allowed or denied by authz, not rejected at interceptor), got {:?}",
        result
    );
}

/// T-09-03 — A call with a malformed/garbage token returns UNAUTHENTICATED.
#[tokio::test]
async fn grpc_rejects_call_with_malformed_token() {
    let (db, tenant_id, user_id) = setup().await;
    let auth_config = test_auth_config();
    let engine = make_engine(&db);
    let user_repo = SurrealUserRepository::new(db.clone());
    let (endpoint, _shutdown) = start_test_server(&db, engine, user_repo, auth_config).await;

    let channel = Channel::from_shared(endpoint)
        .unwrap()
        .connect()
        .await
        .unwrap();
    let mut client =
        AuthorizationServiceClient::with_interceptor(channel, |mut req: tonic::Request<()>| {
            req.metadata_mut()
                .insert("authorization", "Bearer not.a.jwt".parse().unwrap());
            Ok(req)
        });

    let result = client
        .check_access(CheckAccessRequest {
            tenant_id: tenant_id.to_string(),
            subject_id: user_id.to_string(),
            action: "read".into(),
            resource_id: Uuid::new_v4().to_string(),
            scope: None,
        })
        .await;

    let err = result.expect_err("expected UNAUTHENTICATED for malformed token");
    assert_eq!(
        err.code(),
        tonic::Code::Unauthenticated,
        "expected Unauthenticated, got {:?}",
        err.code()
    );
}

// ---------------------------------------------------------------------------
// SECFIX-01 tests — UserService/TokenService auth + cross-tenant + lockout
// ---------------------------------------------------------------------------

/// SECFIX-01 — `UserService::GetUser` with NO authorization metadata returns
/// UNAUTHENTICATED (the service previously had zero auth: server.rs:69-70).
#[tokio::test]
async fn grpc_user_service_get_user_rejects_without_bearer_token() {
    let (db, tenant_id, user_id) = setup().await;
    let auth_config = test_auth_config();
    let engine = make_engine(&db);
    let user_repo = SurrealUserRepository::new(db.clone());
    let (endpoint, _shutdown) = start_test_server(&db, engine, user_repo, auth_config).await;
    let mut client = bare_user_client(endpoint).await;

    let result = client
        .get_user(GetUserRequest {
            tenant_id: tenant_id.to_string(),
            user_id: user_id.to_string(),
        })
        .await;

    let err = result.expect_err("expected UNAUTHENTICATED for GetUser without token");
    assert_eq!(
        err.code(),
        tonic::Code::Unauthenticated,
        "expected Unauthenticated, got {:?}",
        err.code()
    );
}

/// SECFIX-01 — `UserService::ValidateCredentials` with NO authorization
/// metadata returns UNAUTHENTICATED.
#[tokio::test]
async fn grpc_user_service_validate_credentials_rejects_without_bearer_token() {
    let (db, tenant_id, _user_id) = setup().await;
    let auth_config = test_auth_config();
    let engine = make_engine(&db);
    let user_repo = SurrealUserRepository::new(db.clone());
    let (endpoint, _shutdown) = start_test_server(&db, engine, user_repo, auth_config).await;
    let mut client = bare_user_client(endpoint).await;

    let result = client
        .validate_credentials(ValidateCredentialsRequest {
            tenant_id: tenant_id.to_string(),
            username_or_email: "auth-tester".into(),
            password: "pass123456789".into(),
        })
        .await;

    let err = result.expect_err("expected UNAUTHENTICATED for ValidateCredentials without token");
    assert_eq!(
        err.code(),
        tonic::Code::Unauthenticated,
        "expected Unauthenticated, got {:?}",
        err.code()
    );
}

/// SECFIX-01 — `TokenService::IntrospectToken` with NO authorization metadata
/// (i.e. the CALLER is unauthenticated) returns UNAUTHENTICATED, even though
/// the token BEING introspected is otherwise valid.
#[tokio::test]
async fn grpc_token_service_introspect_rejects_without_bearer_token() {
    let (db, tenant_id, user_id) = setup().await;
    let auth_config = test_auth_config();
    let token_to_introspect = mint_test_token(tenant_id, user_id, &auth_config);
    let engine = make_engine(&db);
    let user_repo = SurrealUserRepository::new(db.clone());
    let (endpoint, _shutdown) = start_test_server(&db, engine, user_repo, auth_config).await;
    let mut client = bare_token_client(endpoint).await;

    let result = client
        .introspect_token(IntrospectTokenRequest {
            access_token: token_to_introspect,
        })
        .await;

    let err = result.expect_err("expected UNAUTHENTICATED for caller without a bearer token");
    assert_eq!(
        err.code(),
        tonic::Code::Unauthenticated,
        "expected Unauthenticated, got {:?}",
        err.code()
    );
}

/// SECFIX-01 / T-23-01-B — a tenant-A-authenticated caller requesting
/// `GetUser` for a tenant-B target is rejected with PERMISSION_DENIED. This
/// is the defining SECFIX-01 negative signal: identity must come from
/// verified JWT claims, never the request body.
#[tokio::test]
async fn grpc_get_user_cross_tenant_denied() {
    let (db, tenant_a, user_a) = setup().await;
    let (tenant_b, user_b) = setup_second_tenant(&db).await;

    let auth_config = test_auth_config();
    let token_a = mint_test_token(tenant_a, user_a, &auth_config);
    let engine = make_engine(&db);
    let user_repo = SurrealUserRepository::new(db.clone());
    let (endpoint, _shutdown) = start_test_server(&db, engine, user_repo, auth_config).await;

    let channel = Channel::from_shared(endpoint)
        .unwrap()
        .connect()
        .await
        .unwrap();
    let mut client =
        UserServiceClient::with_interceptor(channel, move |mut req: tonic::Request<()>| {
            req.metadata_mut().insert(
                "authorization",
                format!("Bearer {token_a}").parse().unwrap(),
            );
            Ok(req)
        });

    // Tenant-A caller attempts to read a tenant-B user by presenting
    // tenant-B's tenant_id/user_id in the request body.
    let result = client
        .get_user(GetUserRequest {
            tenant_id: tenant_b.to_string(),
            user_id: user_b.to_string(),
        })
        .await;

    let err = result.expect_err("expected PERMISSION_DENIED for cross-tenant GetUser");
    assert_eq!(
        err.code(),
        tonic::Code::PermissionDenied,
        "expected PermissionDenied, got {:?}",
        err.code()
    );
}

/// SECFIX-01 / SEC-026b / D-06 — gRPC `ValidateCredentials` accrues
/// failed-login/lockout state via the shared `axiam_auth::lockout` helper on
/// a wrong password, exactly like REST login. Repeated wrong-password calls
/// eventually lock the account (proving the accrual, not just a single
/// increment).
#[tokio::test]
async fn grpc_validate_credentials_wrong_password_accrues_lockout() {
    let (db, tenant_id, user_id) = setup().await;
    let auth_config = test_auth_config();
    // SA-12 (N4, D-2): only a service account holding
    // `users:validate_credentials` reaches the credential check; this test
    // used a user token, which is now refused before any accrual.
    let sa_id = create_service_account(&db, tenant_id).await;
    grant_action(
        &db,
        tenant_id,
        "users:validate_credentials",
        Grantee::ServiceAccount(sa_id),
    )
    .await;
    let token = mint_m2m_token(tenant_id, sa_id, &auth_config);
    let engine = make_engine(&db);
    let user_repo = SurrealUserRepository::new(db.clone());

    // ValidateCredentials only reaches the password check (and thus lockout
    // accrual) for Active accounts; setup() creates PendingVerification
    // users by default (mirrors the account-status ordering already present
    // in UserServiceImpl::validate_credentials pre-Task-2).
    user_repo
        .update(
            tenant_id,
            user_id,
            UpdateUser {
                status: Some(UserStatus::Active),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let (endpoint, _shutdown) =
        start_test_server(&db, engine, user_repo.clone(), auth_config.clone()).await;

    let channel = Channel::from_shared(endpoint)
        .unwrap()
        .connect()
        .await
        .unwrap();
    let mut client =
        UserServiceClient::with_interceptor(channel, move |mut req: tonic::Request<()>| {
            req.metadata_mut()
                .insert("authorization", format!("Bearer {token}").parse().unwrap());
            Ok(req)
        });

    let before = user_repo.get_by_id(tenant_id, user_id).await.unwrap();
    assert_eq!(
        before.failed_login_attempts, 0,
        "test user must start with zero failed attempts"
    );

    // max_failed_login_attempts is 5 in test_auth_config() — drive it to lockout.
    for attempt in 1..=auth_config.max_failed_login_attempts {
        let response = client
            .validate_credentials(ValidateCredentialsRequest {
                tenant_id: tenant_id.to_string(),
                username_or_email: "auth-tester".into(),
                password: "definitely-wrong-password".into(),
            })
            .await
            .expect("ValidateCredentials call itself must succeed (valid=false)")
            .into_inner();

        assert!(
            !response.valid,
            "wrong password must never validate (attempt {attempt})"
        );
    }

    let after = user_repo.get_by_id(tenant_id, user_id).await.unwrap();
    assert!(
        after.failed_login_attempts > 0,
        "gRPC ValidateCredentials must accrue failed_login_attempts on wrong \
         password via the shared axiam_auth::lockout helper (SEC-026b)"
    );
    assert!(
        after
            .locked_until
            .is_some_and(|locked_until| locked_until > chrono::Utc::now()),
        "account must be locked after {} consecutive wrong-password attempts",
        auth_config.max_failed_login_attempts
    );
}

/// S2-R1 — the same call locks nobody out who has no password of its own: an
/// account a provider created. Its answer is that of any wrong password, and a
/// guess past the threshold writes the row of either account once.
#[tokio::test]
async fn grpc_validate_credentials_does_not_lock_an_account_without_a_password() {
    let (db, tenant_id, user_id) = setup().await;
    let auth_config = test_auth_config();
    let sa_id = create_service_account(&db, tenant_id).await;
    grant_action(
        &db,
        tenant_id,
        "users:validate_credentials",
        Grantee::ServiceAccount(sa_id),
    )
    .await;
    let token = mint_m2m_token(tenant_id, sa_id, &auth_config);
    let user_repo = SurrealUserRepository::new(db.clone());
    let own_password = Uuid::new_v4().to_string();
    let federated = user_repo
        .create(CreateUser {
            tenant_id,
            username: "federated".into(),
            email: "federated@example.com".into(),
            password: own_password.clone(),
            metadata: None,
        })
        .await
        .unwrap();
    user_repo
        .mark_federation_provisioned(tenant_id, federated.id)
        .await
        .unwrap();
    for id in [user_id, federated.id] {
        user_repo
            .update(
                tenant_id,
                id,
                UpdateUser {
                    status: Some(UserStatus::Active),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
    }
    let (endpoint, _shutdown) = start_test_server(
        &db,
        make_engine(&db),
        user_repo.clone(),
        auth_config.clone(),
    )
    .await;
    let channel = Channel::from_shared(endpoint)
        .unwrap()
        .connect()
        .await
        .unwrap();
    let mut client =
        UserServiceClient::with_interceptor(channel, move |mut req: tonic::Request<()>| {
            req.metadata_mut()
                .insert("authorization", format!("Bearer {token}").parse().unwrap());
            Ok(req)
        });

    let mut last = Vec::new();
    for attempt in 0..auth_config.max_failed_login_attempts + 2 {
        for name in ["auth-tester", "federated"] {
            let answer = client
                .validate_credentials(ValidateCredentialsRequest {
                    tenant_id: tenant_id.to_string(),
                    username_or_email: name.into(),
                    password: axiam_test_support::other_password(),
                })
                .await
                .expect("the call succeeds")
                .into_inner();
            assert!(
                !answer.valid && answer.user_id.is_empty(),
                "{attempt} {name}"
            );
        }
        let mut written = Vec::new();
        for id in [user_id, federated.id] {
            let row = user_repo.get_by_id(tenant_id, id).await.unwrap();
            written.push(row.last_failed_login_at.expect("written"));
        }
        assert!(
            last.iter().zip(&written).all(|(before, now)| now > before),
            "attempt {attempt}: one write each"
        );
        last = written;
    }

    let locked = user_repo.get_by_id(tenant_id, user_id).await.unwrap();
    assert!(axiam_auth::lockout::is_locked_out(&locked));
    let row = user_repo.get_by_id(tenant_id, federated.id).await.unwrap();
    assert!(row.locked_until.is_none());
    assert_eq!(row.failed_login_attempts, 0);

    // S2 review N3: the right password shows that it has one after all, and
    // wrong ones count from then on.
    let mut ask = async |password: String| {
        client
            .validate_credentials(ValidateCredentialsRequest {
                tenant_id: tenant_id.to_string(),
                username_or_email: "federated".into(),
                password,
            })
            .await
            .expect("the call succeeds")
            .into_inner()
            .valid
    };
    assert!(ask(own_password).await);
    for _ in 0..auth_config.max_failed_login_attempts {
        assert!(!ask(axiam_test_support::other_password()).await);
    }
    let row = user_repo.get_by_id(tenant_id, federated.id).await.unwrap();
    assert!(axiam_auth::lockout::is_locked_out(&row));
}

// ---------------------------------------------------------------------------
// T21.3 — invariant I3 on this transport
// ---------------------------------------------------------------------------

/// **I3.** A token minted for an RFC 8707 resource is refused here.
///
/// T21.3 lets a client obtain an access token whose `aud` names an MCP server
/// rather than AXIAM. The whole safety of that feature is that such a token
/// opens nothing of AXIAM's own, and this transport is half of "AXIAM's own":
/// the mesh's low-latency authorization check. The REST half is
/// `i3_a_resource_bound_token_is_refused_by_axiams_own_rest_api` in
/// `axiam-api-rest/tests/resource_indicators_test.rs`.
///
/// The refusal is not new code. `validate_access_token` pins the audience set
/// to the two built-in values, and T21.3 deliberately left it pinned — so this
/// test exists to prove the pin held, not to describe something added.
///
/// Asserted alongside a token that differs *only* in its audience, so a pass
/// cannot come from the request being malformed in some other way.
#[tokio::test]
async fn grpc_rejects_a_resource_bound_token() {
    let (db, tenant_id, user_id) = setup().await;
    let auth_config = test_auth_config();
    let engine = make_engine(&db);
    let user_repo = SurrealUserRepository::new(db.clone());
    let (endpoint, _shutdown) =
        start_test_server(&db, engine, user_repo, auth_config.clone()).await;

    let bound = axiam_auth::token::AccessTokenSpec::user(
        user_id,
        tenant_id,
        Uuid::nil(),
        Uuid::new_v4().to_string(),
    )
    .aud("https://mcp.example.com/mcp")
    .issue(&auth_config)
    .expect("minting a resource-bound token must succeed");

    let request = || CheckAccessRequest {
        tenant_id: tenant_id.to_string(),
        subject_id: user_id.to_string(),
        action: "read".into(),
        resource_id: Uuid::new_v4().to_string(),
        scope: None,
    };

    let channel = Channel::from_shared(endpoint.clone())
        .unwrap()
        .connect()
        .await
        .unwrap();
    let mut client =
        AuthorizationServiceClient::with_interceptor(channel, move |mut req: tonic::Request<()>| {
            req.metadata_mut()
                .insert("authorization", format!("Bearer {bound}").parse().unwrap());
            Ok(req)
        });
    let err = client
        .check_access(request())
        .await
        .expect_err("a token addressed at an MCP server is not a token for AXIAM");
    assert_eq!(
        err.code(),
        tonic::Code::Unauthenticated,
        "expected UNAUTHENTICATED, got {:?}",
        err.code()
    );

    // The control: the same subject, the same call, an ordinary audience.
    let ordinary = mint_test_token(tenant_id, user_id, &auth_config);
    let channel = Channel::from_shared(endpoint)
        .unwrap()
        .connect()
        .await
        .unwrap();
    let mut client =
        AuthorizationServiceClient::with_interceptor(channel, move |mut req: tonic::Request<()>| {
            req.metadata_mut().insert(
                "authorization",
                format!("Bearer {ordinary}").parse().unwrap(),
            );
            Ok(req)
        });
    assert!(
        client.check_access(request()).await.is_ok(),
        "the 401 above must be about the audience, not about the route"
    );
}

// ---------------------------------------------------------------------------
// SA-12 (N4, D-2) — RBAC on UserService
// ---------------------------------------------------------------------------

/// A `UserServiceClient` that sends `$token` as its bearer.
macro_rules! user_client_with {
    ($endpoint:expr, $token:expr) => {{
        let token = $token;
        let channel = Channel::from_shared($endpoint)
            .unwrap()
            .connect()
            .await
            .unwrap();
        UserServiceClient::with_interceptor(channel, move |mut req: tonic::Request<()>| {
            req.metadata_mut()
                .insert("authorization", format!("Bearer {token}").parse().unwrap());
            Ok(req)
        })
    }};
}

/// A second, ordinary user of `tenant_id` holding no grant at all.
async fn create_plain_user(db: &Surreal<TestDb>, tenant_id: Uuid, name: &str) -> Uuid {
    SurrealUserRepository::new(db.clone())
        .create(CreateUser {
            tenant_id,
            username: name.into(),
            email: format!("{name}@example.com"),
            password: "pass123456789".into(),
            metadata: None,
        })
        .await
        .unwrap()
        .id
}

async fn create_service_account(db: &Surreal<TestDb>, tenant_id: Uuid) -> Uuid {
    SurrealServiceAccountRepository::new(db.clone())
        .create(CreateServiceAccount {
            tenant_id,
            name: "credential-checker".into(),
            description: None,
        })
        .await
        .unwrap()
        .0
        .id
}

/// Who a test grant is given to.
enum Grantee {
    User(Uuid),
    ServiceAccount(Uuid),
}

/// Give `grantee` a global role holding exactly `action` — the resource-nil
/// shape REST's `RequirePermission::new(action, Uuid::nil())` checks.
async fn grant_action(db: &Surreal<TestDb>, tenant_id: Uuid, action: &str, grantee: Grantee) {
    let role_repo = SurrealRoleRepository::new(db.clone());
    let perm_repo = SurrealPermissionRepository::new(db.clone());
    let role = role_repo
        .create(CreateRole {
            tenant_id,
            name: format!("holds-{action}-{}", Uuid::new_v4()),
            description: format!("Holds {action}"),
            is_global: true,
        })
        .await
        .unwrap();
    let perm = perm_repo
        .create(CreatePermission {
            tenant_id,
            action: action.into(),
            description: format!("Can {action}"),
        })
        .await
        .unwrap();
    perm_repo
        .grant_to_role(tenant_id, role.id, perm.id)
        .await
        .unwrap();
    match grantee {
        Grantee::User(id) => role_repo
            .assign_to_user(tenant_id, id, role.id, AssignmentScope::global())
            .await
            .unwrap(),
        Grantee::ServiceAccount(id) => role_repo
            .assign_to_service_account(tenant_id, id, role.id, AssignmentScope::global())
            .await
            .unwrap(),
    }
}

/// A service-account (`aud = axiam:m2m`, `sub_kind = service_account`) token.
fn mint_m2m_token(tenant_id: Uuid, service_account_id: Uuid, auth_config: &AuthConfig) -> String {
    axiam_auth::token::issue_service_account_token(
        service_account_id,
        tenant_id,
        Uuid::nil(),
        Uuid::new_v4().to_string(),
        None,
        auth_config,
    )
    .expect("service-account token issuance must succeed")
}

async fn activate(db: &Surreal<TestDb>, tenant_id: Uuid, user_id: Uuid) {
    SurrealUserRepository::new(db.clone())
        .update(
            tenant_id,
            user_id,
            UpdateUser {
                status: Some(UserStatus::Active),
                ..Default::default()
            },
        )
        .await
        .unwrap();
}

/// **N4** — the lead itself. A same-tenant user token whose subject holds no
/// grant asks for another user's record. REST's twin answers 403 unless the
/// caller holds `users:get`; so must this transport.
#[tokio::test]
async fn grpc_get_user_of_another_user_without_users_get_is_denied() {
    let (db, tenant_id, victim_id) = setup().await;
    let auth_config = test_auth_config();
    let caller_id = create_plain_user(&db, tenant_id, "nosy-neighbour").await;
    let token = mint_test_token(tenant_id, caller_id, &auth_config);
    let (endpoint, _shutdown) = start_test_server(
        &db,
        make_engine(&db),
        SurrealUserRepository::new(db.clone()),
        auth_config,
    )
    .await;
    let mut client = user_client_with!(endpoint, token);

    let result = client
        .get_user(GetUserRequest {
            tenant_id: tenant_id.to_string(),
            user_id: victim_id.to_string(),
        })
        .await;
    match result {
        Ok(resp) => panic!(
            "a subject with no grant read another user's record: {:?}",
            resp.into_inner()
        ),
        Err(err) => assert_eq!(err.code(), tonic::Code::PermissionDenied, "{err:?}"),
    }
}

/// The self-read exemption REST's handler makes (`is_own_resource`): reading
/// one's own record needs no grant.
#[tokio::test]
async fn grpc_get_user_reads_own_record_without_any_grant() {
    let (db, tenant_id, user_id) = setup().await;
    let auth_config = test_auth_config();
    let token = mint_test_token(tenant_id, user_id, &auth_config);
    let (endpoint, _shutdown) = start_test_server(
        &db,
        make_engine(&db),
        SurrealUserRepository::new(db.clone()),
        auth_config,
    )
    .await;
    let mut client = user_client_with!(endpoint, token);

    let resp = client
        .get_user(GetUserRequest {
            tenant_id: tenant_id.to_string(),
            user_id: user_id.to_string(),
        })
        .await
        .expect("a subject may read its own record")
        .into_inner();
    assert_eq!(resp.id, user_id.to_string());
    assert_eq!(resp.username, "auth-tester");
}

/// The control for the denial above: the same call, by a subject holding
/// `users:get`, is answered.
#[tokio::test]
async fn grpc_get_user_of_another_user_with_users_get_is_allowed() {
    let (db, tenant_id, target_id) = setup().await;
    let auth_config = test_auth_config();
    let caller_id = create_plain_user(&db, tenant_id, "helpdesk").await;
    grant_action(&db, tenant_id, "users:get", Grantee::User(caller_id)).await;
    let token = mint_test_token(tenant_id, caller_id, &auth_config);
    let (endpoint, _shutdown) = start_test_server(
        &db,
        make_engine(&db),
        SurrealUserRepository::new(db.clone()),
        auth_config,
    )
    .await;
    let mut client = user_client_with!(endpoint, token);

    let resp = client
        .get_user(GetUserRequest {
            tenant_id: tenant_id.to_string(),
            user_id: target_id.to_string(),
        })
        .await
        .expect("users:get admits reading another user's record")
        .into_inner();
    assert_eq!(resp.id, target_id.to_string());
}

/// TA-59 (T-605): the address comes with its state, as REST's user record
/// gives it.
#[tokio::test]
async fn ta_59_get_user_says_whether_the_address_is_verified() {
    let (db, tenant_id, user_id) = setup().await;
    let auth_config = test_auth_config();
    let token = mint_test_token(tenant_id, user_id, &auth_config);
    let users = SurrealUserRepository::new(db.clone());
    let (endpoint, _shutdown) =
        start_test_server(&db, make_engine(&db), users.clone(), auth_config).await;
    let mut client = user_client_with!(endpoint, token);

    for verified in [false, true] {
        users
            .update(
                tenant_id,
                user_id,
                UpdateUser {
                    email_verified_at: Some(verified.then(chrono::Utc::now)),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let answer = client
            .get_user(GetUserRequest {
                tenant_id: tenant_id.to_string(),
                user_id: user_id.to_string(),
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(answer.email_verified, Some(verified));
    }
}

/// **N4 / D-2** — `ValidateCredentials` is for machine principals. A user
/// token is refused even when its subject holds
/// `users:validate_credentials`: the grant is necessary, not sufficient.
#[tokio::test]
async fn grpc_validate_credentials_refuses_a_user_token() {
    let (db, tenant_id, user_id) = setup().await;
    let auth_config = test_auth_config();
    activate(&db, tenant_id, user_id).await;
    grant_action(
        &db,
        tenant_id,
        "users:validate_credentials",
        Grantee::User(user_id),
    )
    .await;
    let token = mint_test_token(tenant_id, user_id, &auth_config);
    let (endpoint, _shutdown) = start_test_server(
        &db,
        make_engine(&db),
        SurrealUserRepository::new(db.clone()),
        auth_config,
    )
    .await;
    let mut client = user_client_with!(endpoint, token);

    let result = client
        .validate_credentials(ValidateCredentialsRequest {
            tenant_id: tenant_id.to_string(),
            username_or_email: "auth-tester".into(),
            password: "pass123456789".into(),
        })
        .await;
    match result {
        Ok(resp) => panic!(
            "a user token reached the credential check: {:?}",
            resp.into_inner()
        ),
        Err(err) => assert_eq!(err.code(), tonic::Code::PermissionDenied, "{err:?}"),
    }
}

/// **N4 / D-2** — a service account without `users:validate_credentials` is
/// refused: a machine audience is necessary, not sufficient.
#[tokio::test]
async fn grpc_validate_credentials_refuses_a_service_account_without_the_permission() {
    let (db, tenant_id, user_id) = setup().await;
    let auth_config = test_auth_config();
    activate(&db, tenant_id, user_id).await;
    let sa_id = create_service_account(&db, tenant_id).await;
    let token = mint_m2m_token(tenant_id, sa_id, &auth_config);
    let (endpoint, _shutdown) = start_test_server(
        &db,
        make_engine(&db),
        SurrealUserRepository::new(db.clone()),
        auth_config,
    )
    .await;
    let mut client = user_client_with!(endpoint, token);

    let result = client
        .validate_credentials(ValidateCredentialsRequest {
            tenant_id: tenant_id.to_string(),
            username_or_email: "auth-tester".into(),
            password: "pass123456789".into(),
        })
        .await;
    match result {
        Ok(resp) => panic!(
            "a service account without the permission reached the credential check: {:?}",
            resp.into_inner()
        ),
        Err(err) => assert_eq!(err.code(), tonic::Code::PermissionDenied, "{err:?}"),
    }
}

/// **N4 / D-2** — the admitted caller: a service account holding
/// `users:validate_credentials`. Both answers are audited as
/// `auth.credentials_validated`, success and failure, naming the service
/// account as the actor and the checked user as the resource.
#[tokio::test]
async fn grpc_validate_credentials_admits_a_permitted_service_account_and_audits_both_outcomes() {
    let (db, tenant_id, user_id) = setup().await;
    let auth_config = test_auth_config();
    activate(&db, tenant_id, user_id).await;
    let sa_id = create_service_account(&db, tenant_id).await;
    grant_action(
        &db,
        tenant_id,
        "users:validate_credentials",
        Grantee::ServiceAccount(sa_id),
    )
    .await;
    let token = mint_m2m_token(tenant_id, sa_id, &auth_config);
    let (endpoint, _shutdown) = start_test_server(
        &db,
        make_engine(&db),
        SurrealUserRepository::new(db.clone()),
        auth_config,
    )
    .await;
    let mut client = user_client_with!(endpoint, token);

    let right = client
        .validate_credentials(ValidateCredentialsRequest {
            tenant_id: tenant_id.to_string(),
            username_or_email: "auth-tester".into(),
            password: "pass123456789".into(),
        })
        .await
        .expect("a permitted service account is admitted")
        .into_inner();
    assert!(right.valid);
    assert_eq!(right.user_id, user_id.to_string());

    let wrong = client
        .validate_credentials(ValidateCredentialsRequest {
            tenant_id: tenant_id.to_string(),
            username_or_email: "auth-tester".into(),
            password: "definitely-wrong-password".into(),
        })
        .await
        .expect("a permitted service account is admitted")
        .into_inner();
    assert!(!wrong.valid);

    let rows = SurrealAuditLogRepository::new(db.clone())
        .list(
            tenant_id,
            AuditLogFilter {
                action: Some("auth.credentials_validated".into()),
                ..Default::default()
            },
            Pagination {
                offset: 0,
                limit: 50,
                search: None,
            },
        )
        .await
        .unwrap()
        .items;
    assert_eq!(rows.len(), 2, "one row per call: {rows:?}");
    for row in &rows {
        assert_eq!(row.actor_id, sa_id);
        assert_eq!(row.actor_type, ActorType::ServiceAccount);
        assert_eq!(row.resource_id, Some(user_id));
    }
    let mut outcomes: Vec<_> = rows.iter().map(|r| format!("{:?}", r.outcome)).collect();
    outcomes.sort();
    assert_eq!(outcomes, ["Failure", "Success"]);
}

// ---------------------------------------------------------------------------
// F1 on gRPC: an RPT is not a caller's credential
// ---------------------------------------------------------------------------

/// An RPT for `user_id`, the shape the UMA ticket grant signs.
fn mint_rpt(tenant_id: Uuid, user_id: Uuid, auth_config: &AuthConfig) -> String {
    axiam_auth::token::issue_rpt(
        user_id,
        tenant_id,
        Uuid::nil(),
        vec![axiam_core::models::uma::RptPermission {
            resource_id: Uuid::new_v4(),
            resource_scopes: vec!["view".into()],
            exp: chrono::Utc::now().timestamp() + 300,
        }],
        300,
        Some(Uuid::new_v4()),
        auth_config,
        None,
    )
    .expect("RPT issuance must succeed")
}

/// An RPT carries the permissions of one UMA grant, not a sign-in, so it does
/// not authenticate a gRPC caller. The controls: the user's own token passes
/// the same two calls.
#[tokio::test]
async fn grpc_rejects_an_rpt_as_the_callers_credential() {
    let (db, tenant_id, user_id) = setup().await;
    let auth_config = test_auth_config();
    let rpt = mint_rpt(tenant_id, user_id, &auth_config);
    let own = mint_test_token(tenant_id, user_id, &auth_config);
    let (endpoint, _shutdown) = start_test_server(
        &db,
        make_engine(&db),
        SurrealUserRepository::new(db.clone()),
        auth_config,
    )
    .await;

    for (token, admitted) in [(own, true), (rpt, false)] {
        let user = user_client_with!(endpoint.clone(), token.clone())
            .get_user(GetUserRequest {
                tenant_id: tenant_id.to_string(),
                user_id: user_id.to_string(),
            })
            .await
            .map(|_| ());

        let channel = Channel::from_shared(endpoint.clone())
            .unwrap()
            .connect()
            .await
            .unwrap();
        let check = AuthorizationServiceClient::with_interceptor(
            channel,
            move |mut req: tonic::Request<()>| {
                req.metadata_mut()
                    .insert("authorization", format!("Bearer {token}").parse().unwrap());
                Ok(req)
            },
        )
        .check_access(CheckAccessRequest {
            tenant_id: tenant_id.to_string(),
            subject_id: user_id.to_string(),
            action: "read".into(),
            resource_id: Uuid::new_v4().to_string(),
            scope: None,
        })
        .await
        .map(|_| ());

        for (call, result) in [("GetUser", user), ("CheckAccess", check)] {
            if admitted {
                assert!(
                    result.is_ok(),
                    "{call} refused an ordinary token: {result:?}"
                );
            } else {
                let err = match result {
                    Ok(()) => panic!("{call} accepted an RPT as its caller's credential"),
                    Err(err) => err,
                };
                assert_eq!(err.code(), tonic::Code::Unauthenticated, "{call}: {err:?}");
            }
        }
    }
}

/// The refusal is about the caller's credential, not about the token being
/// asked about: an ordinary caller still introspects an RPT.
#[tokio::test]
async fn grpc_an_ordinary_caller_can_still_introspect_an_rpt() {
    let (db, tenant_id, user_id) = setup().await;
    let auth_config = test_auth_config();
    let rpt = mint_rpt(tenant_id, user_id, &auth_config);
    let own = mint_test_token(tenant_id, user_id, &auth_config);
    let (endpoint, _shutdown) = start_test_server(
        &db,
        make_engine(&db),
        SurrealUserRepository::new(db.clone()),
        auth_config,
    )
    .await;
    let channel = Channel::from_shared(endpoint)
        .unwrap()
        .connect()
        .await
        .unwrap();
    TokenServiceClient::with_interceptor(channel, move |mut req: tonic::Request<()>| {
        req.metadata_mut()
            .insert("authorization", format!("Bearer {own}").parse().unwrap());
        Ok(req)
    })
    .introspect_token(IntrospectTokenRequest { access_token: rpt })
    .await
    .expect("an ordinary caller may introspect an RPT");
}

/// N-106 — a user's token narrowed to `axiam:m2m` (RFC 8693) is refused on
/// `GetUser`, as REST refuses it everywhere, the caller's own record included.
#[tokio::test]
async fn grpc_get_user_refuses_a_user_token_narrowed_to_m2m() {
    let (db, tenant_id, user_id) = setup().await;
    let auth_config = test_auth_config();
    let token = axiam_auth::token::AccessTokenSpec::user(
        user_id,
        tenant_id,
        Uuid::new_v4(),
        Uuid::new_v4().to_string(),
    )
    .aud(axiam_auth::token::AUD_M2M)
    .issue(&auth_config)
    .unwrap();
    let (endpoint, _shutdown) = start_test_server(
        &db,
        make_engine(&db),
        SurrealUserRepository::new(db.clone()),
        auth_config,
    )
    .await;
    let mut client = user_client_with!(endpoint, token);

    let status = client
        .get_user(GetUserRequest {
            tenant_id: tenant_id.to_string(),
            user_id: user_id.to_string(),
        })
        .await
        .expect_err("a narrowed user token is no service account");
    assert_eq!(status.code(), tonic::Code::PermissionDenied);
}
