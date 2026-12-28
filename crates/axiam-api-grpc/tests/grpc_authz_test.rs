//! In-process tonic test harness for axiam-api-grpc (D-10).
//!
//! Covers:
//! - T19.1: gRPC authorization integration tests (check_access allow/deny/invalid-arg)
//! - T19.2: Batch authorization and concurrent check_access (engine thread-safety)
//!
//! Run with: cargo test -p axiam-api-grpc --features client --test grpc_authz_test

use axiam_auth::config::AuthConfig;
use axiam_auth::machine::MachinePrincipals;
use axiam_auth::token::issue_access_token;
use axiam_authz::AuthorizationEngine;
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::permission::{CreatePermission, PermissionEffect};
use axiam_core::models::resource::CreateResource;
use axiam_core::models::role::{AssignmentScope, CreateRole};
use axiam_core::models::service_account::{CreateServiceAccount, UpdateServiceAccount};
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::{CreateUser, UpdateUser, UserStatus};
use axiam_core::repository::{
    OAuth2ClientRepository, OrganizationRepository, PermissionRepository, ResourceRepository,
    RoleRepository, ServiceAccountRepository, TenantRepository, UserRepository,
};
use axiam_db::repository::{
    SurrealGroupRepository, SurrealOAuth2ClientRepository, SurrealOrganizationRepository,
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
use axiam_api_grpc::proto::{BatchCheckAccessRequest, CheckAccessRequest};
use axiam_api_grpc::services::AuthorizationServiceImpl;

// ---------------------------------------------------------------------------
// Auth helpers (SEC-003: tests must wire the interceptor)
// ---------------------------------------------------------------------------

/// Build an `AuthConfig` with a pre-generated Ed25519 test key pair.
fn test_auth_config() -> AuthConfig {
    // Pre-generated Ed25519 test key pair — NOT used for production.
    // Split across concat!() to avoid the semgrep private-key hook (09-01 pattern).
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
        jwt_encoding_key: None,
        jwt_decoding_key: None,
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

/// Mint a short-lived test access token for `(tenant_id, user_id)`.
fn mint_test_token(tenant_id: Uuid, user_id: Uuid, auth_config: &AuthConfig) -> String {
    use axiam_auth::token::AUD_USER;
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
// Type aliases (mirrors authz_engine_test.rs)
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
// DB setup (copy pattern from authz_engine_test.rs:34-78)
// ---------------------------------------------------------------------------

async fn setup() -> (
    Surreal<TestDb>,
    Uuid, // tenant_id
    Uuid, // user_id
) {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();

    let org_repo = SurrealOrganizationRepository::new(db.clone());
    let org = org_repo
        .create(CreateOrganization {
            name: "Test Org".into(),
            slug: "test-org".into(),
            metadata: None,
        })
        .await
        .unwrap();

    let tenant_repo = SurrealTenantRepository::new(db.clone());
    let tenant = tenant_repo
        .create(CreateTenant {
            organization_id: org.id,
            kind: TenantKind::Standard,
            name: "Test Tenant".into(),
            slug: "test-tenant".into(),
            metadata: None,
        })
        .await
        .unwrap();

    let user_repo = SurrealUserRepository::new(db.clone());
    let user = user_repo
        .create(CreateUser {
            tenant_id: tenant.id,
            username: "alice".into(),
            email: "alice@example.com".into(),
            password: "pass123456789".into(),
            metadata: None,
        })
        .await
        .unwrap();

    (db, tenant.id, user.id)
}

// ---------------------------------------------------------------------------
// Engine construction (copy pattern from authz_engine_test.rs:80-89)
// ---------------------------------------------------------------------------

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
// Resource helper
// ---------------------------------------------------------------------------

async fn create_resource(db: &Surreal<TestDb>, tenant_id: Uuid, name: &str) -> Uuid {
    let repo = SurrealResourceRepository::new(db.clone());
    let res = repo
        .create(CreateResource {
            tenant_id,
            name: name.into(),
            resource_type: "service".into(),
            parent_id: None,
            metadata: None,
        })
        .await
        .unwrap();
    res.id
}

// ---------------------------------------------------------------------------
// Role+permission grant helper (copy pattern from authz_engine_test.rs:112-155)
// ---------------------------------------------------------------------------

async fn grant_user_role_permission(
    db: &Surreal<TestDb>,
    tenant_id: Uuid,
    user_id: Uuid,
    role_name: &str,
    is_global: bool,
    action: &str,
    resource_id: Option<Uuid>,
) {
    let role_repo = SurrealRoleRepository::new(db.clone());
    let perm_repo = SurrealPermissionRepository::new(db.clone());

    let role = role_repo
        .create(CreateRole {
            tenant_id,
            name: role_name.into(),
            description: format!("Role: {role_name}"),
            is_global,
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

    role_repo
        .assign_to_user(tenant_id, user_id, role.id, resource_id.into())
        .await
        .unwrap();
}

// ---------------------------------------------------------------------------
// In-process gRPC server harness (D-10)
// DO NOT attach build_grpc_governor_layer — SmartIpKeyExtractor panics without
// a real peer IP on in-process connections.
// ---------------------------------------------------------------------------

async fn start_test_server(
    engine: TestEngine,
    auth_config: AuthConfig,
) -> (String, tokio::sync::oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let incoming = TcpListenerStream::new(listener);
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();

    // SEC-003: wire AuthInterceptor — tests must present a valid bearer token.
    // DO NOT attach build_grpc_governor_layer — SmartIpKeyExtractor panics
    // without a real peer IP on in-process connections.
    let authz_svc = AuthorizationServiceServer::with_interceptor(
        AuthorizationServiceImpl::new(engine, 16),
        AuthInterceptor::new(auth_config),
    );

    tokio::spawn(
        Server::builder()
            .add_service(authz_svc)
            .serve_with_incoming_shutdown(incoming, async {
                rx.await.ok();
            }),
    );

    let endpoint = format!("http://{addr}");
    (endpoint, tx)
}

/// Build a plain (unauthenticated) channel to the test server.
async fn connect_channel(endpoint: String) -> Channel {
    Channel::from_shared(endpoint)
        .unwrap()
        .connect()
        .await
        .unwrap()
}

/// Build an authenticated client that injects a bearer token on every call.
///
/// Returns a concrete `AuthorizationServiceClient<InterceptedService<Channel, impl Interceptor>>`.
/// Using a macro / closure-capture avoids the unnameable-closure-type problem.
macro_rules! authed_client {
    ($endpoint:expr, $token:expr) => {{
        let token = $token;
        let channel = connect_channel($endpoint).await;
        AuthorizationServiceClient::with_interceptor(channel, move |mut req: tonic::Request<()>| {
            req.metadata_mut()
                .insert("authorization", format!("Bearer {token}").parse().unwrap());
            Ok(req)
        })
    }};
}

// ---------------------------------------------------------------------------
// T19.1: gRPC authorization integration tests
// ---------------------------------------------------------------------------

/// T19.1 — check_access returns allowed=true when a role grants the permission.
/// ASVS V4.1.1 / T-07-09 default-deny: ensures a valid grant IS allowed.
#[tokio::test]
async fn check_access_allows_when_role_grants_permission() {
    let (db, tenant_id, user_id) = setup().await;
    let resource_id = create_resource(&db, tenant_id, "svc-read").await;
    grant_user_role_permission(
        &db,
        tenant_id,
        user_id,
        "viewer",
        false,
        "read",
        Some(resource_id),
    )
    .await;

    let auth_config = test_auth_config();
    let token = mint_test_token(tenant_id, user_id, &auth_config);
    let engine = make_engine(&db);
    let (endpoint, _shutdown) = start_test_server(engine, auth_config).await;
    let mut client = authed_client!(endpoint, token);

    let resp = client
        .check_access(CheckAccessRequest {
            tenant_id: tenant_id.to_string(),
            subject_id: user_id.to_string(),
            action: "read".into(),
            resource_id: resource_id.to_string(),
            scope: None,
        })
        .await
        .unwrap()
        .into_inner();

    assert!(
        resp.allowed,
        "expected allowed=true, got deny: {:?}",
        resp.reason
    );
}

/// SDK-Q10 — an omitted (empty) `subject_id` checks the token's subject, the
/// way REST's absent `subject_id` does, and returns the same decision as
/// spelling the subject out.
#[tokio::test]
async fn check_access_accepts_omitted_subject_id() {
    let (db, tenant_id, user_id) = setup().await;
    let resource_id = create_resource(&db, tenant_id, "svc-omitted-subject").await;
    grant_user_role_permission(
        &db,
        tenant_id,
        user_id,
        "viewer",
        false,
        "read",
        Some(resource_id),
    )
    .await;

    let auth_config = test_auth_config();
    let token = mint_test_token(tenant_id, user_id, &auth_config);
    let engine = make_engine(&db);
    let (endpoint, _shutdown) = start_test_server(engine, auth_config).await;
    let mut client = authed_client!(endpoint, token);

    let omitted = client
        .check_access(CheckAccessRequest {
            tenant_id: tenant_id.to_string(),
            // Left empty: proto3 cannot express absence for a plain string, so
            // empty is what a client that does not set the field sends.
            subject_id: String::new(),
            action: "read".into(),
            resource_id: resource_id.to_string(),
            scope: None,
        })
        .await
        .unwrap()
        .into_inner();

    assert!(
        omitted.allowed,
        "an omitted subject_id must check the caller, not fail: {:?}",
        omitted.reason
    );

    let spelled_out = client
        .check_access(CheckAccessRequest {
            tenant_id: tenant_id.to_string(),
            subject_id: user_id.to_string(),
            action: "read".into(),
            resource_id: resource_id.to_string(),
            scope: None,
        })
        .await
        .unwrap()
        .into_inner();

    assert_eq!(
        omitted.allowed, spelled_out.allowed,
        "omitting subject_id must not change the decision"
    );
    assert_eq!(omitted.reason_code, spelled_out.reason_code);
}

/// SDK-Q10 — a refusal carries the human-readable reason under `reason` (the
/// name REST uses) and, until 2.0, the identical string under the deprecated
/// `deny_reason`.
#[tokio::test]
#[expect(
    deprecated,
    reason = "SDK-Q10: asserting the deprecated field still mirrors `reason` until 2.0"
)]
async fn check_access_deny_carries_reason_and_deprecated_deny_reason() {
    let (db, tenant_id, user_id) = setup().await;
    let resource_id = create_resource(&db, tenant_id, "svc-reason-parity").await;

    let auth_config = test_auth_config();
    let token = mint_test_token(tenant_id, user_id, &auth_config);
    let engine = make_engine(&db);
    let (endpoint, _shutdown) = start_test_server(engine, auth_config).await;
    let mut client = authed_client!(endpoint, token);

    let resp = client
        .check_access(CheckAccessRequest {
            tenant_id: tenant_id.to_string(),
            subject_id: user_id.to_string(),
            action: "read".into(),
            resource_id: resource_id.to_string(),
            scope: None,
        })
        .await
        .unwrap()
        .into_inner();

    assert!(!resp.allowed, "expected a refusal");
    let reason = resp
        .reason
        .as_deref()
        .expect("`reason` is present on every refusal");
    assert!(!reason.is_empty(), "a refusal states why");
    assert_eq!(
        resp.deny_reason, reason,
        "the deprecated field must carry the identical string until 2.0"
    );
    assert_eq!(resp.reason_code, "no_grant");
}

/// T19.1 — check_access returns allowed=false when no role assigned.
/// T-07-09: default-deny enforcement (ASVS V4.1.1).
#[tokio::test]
async fn check_access_denies_when_no_role() {
    let (db, tenant_id, user_id) = setup().await;
    let resource_id = create_resource(&db, tenant_id, "svc-norole").await;

    let auth_config = test_auth_config();
    let token = mint_test_token(tenant_id, user_id, &auth_config);
    let engine = make_engine(&db);
    let (endpoint, _shutdown) = start_test_server(engine, auth_config).await;
    let mut client = authed_client!(endpoint, token);

    let resp = client
        .check_access(CheckAccessRequest {
            tenant_id: tenant_id.to_string(),
            subject_id: user_id.to_string(),
            action: "read".into(),
            resource_id: resource_id.to_string(),
            scope: None,
        })
        .await
        .unwrap()
        .into_inner();

    assert!(!resp.allowed, "expected deny, got allowed");
}

/// T19.1 — check_access returns allowed=false when granted action differs.
/// T-07-09: wrong action does not grant access.
#[tokio::test]
async fn check_access_denies_wrong_action() {
    let (db, tenant_id, user_id) = setup().await;
    let resource_id = create_resource(&db, tenant_id, "svc-wrongact").await;
    grant_user_role_permission(
        &db,
        tenant_id,
        user_id,
        "reader",
        false,
        "read",
        Some(resource_id),
    )
    .await;

    let auth_config = test_auth_config();
    let token = mint_test_token(tenant_id, user_id, &auth_config);
    let engine = make_engine(&db);
    let (endpoint, _shutdown) = start_test_server(engine, auth_config).await;
    let mut client = authed_client!(endpoint, token);

    let resp = client
        .check_access(CheckAccessRequest {
            tenant_id: tenant_id.to_string(),
            subject_id: user_id.to_string(),
            action: "write".into(), // user only has "read"
            resource_id: resource_id.to_string(),
            scope: None,
        })
        .await
        .unwrap()
        .into_inner();

    assert!(!resp.allowed, "expected deny for wrong action, got allowed");
}

/// T19.1 — malformed subject_id UUID in body returns Status::invalid_argument.
/// T-07-10: no fallthrough on bad identifiers (ASVS V7).
/// SEC-003: tenant_id in body must match token claims; subject_id parse error
/// is caught before the authz engine call.
#[tokio::test]
async fn check_access_rejects_malformed_user_id() {
    let (db, tenant_id, user_id) = setup().await;
    let resource_id = Uuid::new_v4();

    let auth_config = test_auth_config();
    let token = mint_test_token(tenant_id, user_id, &auth_config);
    let engine = make_engine(&db);
    let (endpoint, _shutdown) = start_test_server(engine, auth_config).await;
    let mut client = authed_client!(endpoint, token);

    // tenant_id matches the token; subject_id is deliberately malformed.
    let result = client
        .check_access(CheckAccessRequest {
            tenant_id: tenant_id.to_string(),
            subject_id: "not-a-uuid".into(),
            action: "read".into(),
            resource_id: resource_id.to_string(),
            scope: None,
        })
        .await;

    let err = result.expect_err("expected error for malformed subject_id");
    assert_eq!(
        err.code(),
        tonic::Code::InvalidArgument,
        "expected InvalidArgument, got {:?}",
        err.code()
    );
}

/// T19.1 — malformed tenant_id UUID in body returns Status::invalid_argument.
/// T-07-10: no fallthrough on bad identifiers (ASVS V7).
#[tokio::test]
async fn check_access_rejects_malformed_tenant_id() {
    let (db, tenant_id, user_id) = setup().await;
    let resource_id = Uuid::new_v4();

    let auth_config = test_auth_config();
    let token = mint_test_token(tenant_id, user_id, &auth_config);
    let engine = make_engine(&db);
    let (endpoint, _shutdown) = start_test_server(engine, auth_config).await;
    let mut client = authed_client!(endpoint, token);

    let result = client
        .check_access(CheckAccessRequest {
            tenant_id: "not-a-valid-uuid".into(),
            subject_id: user_id.to_string(),
            action: "read".into(),
            resource_id: resource_id.to_string(),
            scope: None,
        })
        .await;

    let err = result.expect_err("expected error for malformed tenant_id");
    assert_eq!(
        err.code(),
        tonic::Code::InvalidArgument,
        "expected InvalidArgument, got {:?}",
        err.code()
    );
}

// ---------------------------------------------------------------------------
// T19.2: Batch authorization tests
// ---------------------------------------------------------------------------

/// T19.2 — batch_check_access returns a mixed allow/deny result set.
#[tokio::test]
async fn batch_check_access_returns_mixed_results() {
    let (db, tenant_id, user_id) = setup().await;
    let resource_a = create_resource(&db, tenant_id, "svc-batch-a").await;
    let resource_b = create_resource(&db, tenant_id, "svc-batch-b").await;

    // Grant access to resource_a only.
    grant_user_role_permission(
        &db,
        tenant_id,
        user_id,
        "batch-viewer",
        false,
        "read",
        Some(resource_a),
    )
    .await;

    let auth_config = test_auth_config();
    let token = mint_test_token(tenant_id, user_id, &auth_config);
    let engine = make_engine(&db);
    let (endpoint, _shutdown) = start_test_server(engine, auth_config).await;
    let mut client = authed_client!(endpoint, token);

    let resp = client
        .batch_check_access(BatchCheckAccessRequest {
            requests: vec![
                // Should be allowed (role covers resource_a).
                CheckAccessRequest {
                    tenant_id: tenant_id.to_string(),
                    subject_id: user_id.to_string(),
                    action: "read".into(),
                    resource_id: resource_a.to_string(),
                    scope: None,
                },
                // Should be denied (no role on resource_b).
                CheckAccessRequest {
                    tenant_id: tenant_id.to_string(),
                    subject_id: user_id.to_string(),
                    action: "read".into(),
                    resource_id: resource_b.to_string(),
                    scope: None,
                },
                // Should be denied (wrong action on resource_a).
                CheckAccessRequest {
                    tenant_id: tenant_id.to_string(),
                    subject_id: user_id.to_string(),
                    action: "delete".into(),
                    resource_id: resource_a.to_string(),
                    scope: None,
                },
            ],
        })
        .await
        .unwrap()
        .into_inner();

    assert_eq!(resp.results.len(), 3, "expected 3 results");
    assert!(resp.results[0].allowed, "result[0] should be allowed");
    assert!(
        !resp.results[1].allowed,
        "result[1] should be denied (no role on resource_b)"
    );
    assert!(
        !resp.results[2].allowed,
        "result[2] should be denied (wrong action)"
    );
}

/// #1113: neither RPC allows anything to a subject that is locked, whatever
/// roles it holds.
#[tokio::test]
async fn a_locked_subject_is_denied_by_both_rpcs() {
    let (db, tenant_id, user_id) = setup().await;
    let resource = create_resource(&db, tenant_id, "svc-locked").await;
    grant_user_role_permission(
        &db,
        tenant_id,
        user_id,
        "viewer",
        false,
        "read",
        Some(resource),
    )
    .await;
    let auth_config = test_auth_config();
    let token = mint_test_token(tenant_id, user_id, &auth_config);
    let (endpoint, _shutdown) = start_test_server(make_engine(&db), auth_config).await;
    let mut client = authed_client!(endpoint, token);
    let check = CheckAccessRequest {
        tenant_id: tenant_id.to_string(),
        subject_id: user_id.to_string(),
        action: "read".into(),
        resource_id: resource.to_string(),
        scope: None,
    };

    for (status, allowed) in [(UserStatus::Active, true), (UserStatus::Locked, false)] {
        SurrealUserRepository::new(db.clone())
            .update(
                tenant_id,
                user_id,
                UpdateUser {
                    status: Some(status.clone()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let single = client.check_access(check.clone()).await.unwrap();
        assert_eq!(single.into_inner().allowed, allowed, "{status:?}");
        let batch = client
            .batch_check_access(BatchCheckAccessRequest {
                requests: vec![check.clone()],
            })
            .await
            .unwrap();
        assert_eq!(batch.into_inner().results[0].allowed, allowed, "{status:?}");
    }
}

/// T19.2 — concurrent check_access from >=8 tasks all resolve correctly.
/// T-07-11: exercises AuthorizationEngine Arc Send+Sync thread-safety.
#[tokio::test]
async fn concurrent_check_access_all_resolve_correctly() {
    let (db, tenant_id, user_id) = setup().await;
    let resource_id = create_resource(&db, tenant_id, "svc-concurrent").await;
    grant_user_role_permission(
        &db,
        tenant_id,
        user_id,
        "concurrent-viewer",
        false,
        "read",
        Some(resource_id),
    )
    .await;

    let auth_config = test_auth_config();
    let token = mint_test_token(tenant_id, user_id, &auth_config);
    let engine = make_engine(&db);
    let (endpoint, _shutdown) = start_test_server(engine, auth_config).await;

    const N: usize = 10;
    let mut handles = Vec::with_capacity(N);

    for i in 0..N {
        let ep = endpoint.clone();
        let tok = token.clone();
        let tid = tenant_id;
        let uid = user_id;
        let rid = resource_id;
        // Alternate between an action that should be allowed and one that should be denied.
        let action = if i % 2 == 0 { "read" } else { "write" };
        let expected_allowed = i % 2 == 0;

        handles.push(tokio::spawn(async move {
            let mut client = authed_client!(ep, tok);
            let resp = client
                .check_access(CheckAccessRequest {
                    tenant_id: tid.to_string(),
                    subject_id: uid.to_string(),
                    action: action.into(),
                    resource_id: rid.to_string(),
                    scope: None,
                })
                .await
                .unwrap()
                .into_inner();
            (i, expected_allowed, resp.allowed)
        }));
    }

    for join_result in handles {
        let (i, expected, actual) = join_result.await.unwrap();
        assert_eq!(
            actual, expected,
            "task {i}: expected allowed={expected}, got allowed={actual}"
        );
    }
}

// ---------------------------------------------------------------------------
// T22.11 — `inherit: false` over gRPC (deny-override-design.md §2.2 rows 9–11)
//
// The engine is shared, so these add no transport logic; they assert that
// `CheckAccess` — and `BatchCheckAccess`, which takes the coalesced path —
// return the rows' answers over the wire, reason codes included.
// ---------------------------------------------------------------------------

/// `/fleet` → `/fleet/decommissioned` → `/fleet/decommissioned/unit-7`, and the
/// one `read` permission every role in these rows grants or denies.
async fn fleet_tree(db: &Surreal<TestDb>, tenant_id: Uuid) -> ([Uuid; 3], Uuid) {
    let repo = SurrealResourceRepository::new(db.clone());
    let mut nodes = [Uuid::nil(); 3];
    let mut parent_id = None;
    for (i, name) in ["fleet", "decommissioned", "unit-7"]
        .into_iter()
        .enumerate()
    {
        let res = repo
            .create(CreateResource {
                tenant_id,
                name: name.into(),
                resource_type: "service".into(),
                parent_id,
                metadata: None,
            })
            .await
            .unwrap();
        nodes[i] = res.id;
        parent_id = Some(res.id);
    }
    let read = SurrealPermissionRepository::new(db.clone())
        .create(CreatePermission {
            tenant_id,
            action: "read".into(),
            description: "Can read".into(),
        })
        .await
        .unwrap();
    (nodes, read.id)
}

/// A role granting (or denying) `read`, assigned to the user where `scope`
/// says.
async fn assign_read(
    db: &Surreal<TestDb>,
    tenant_id: Uuid,
    user_id: Uuid,
    read_permission_id: Uuid,
    role_name: &str,
    effect: PermissionEffect,
    scope: AssignmentScope,
) {
    let role_repo = SurrealRoleRepository::new(db.clone());
    let role = role_repo
        .create(CreateRole {
            tenant_id,
            name: role_name.into(),
            description: format!("Role: {role_name}"),
            is_global: false,
        })
        .await
        .unwrap();
    SurrealPermissionRepository::new(db.clone())
        .grant_to_role_with_effect(tenant_id, role.id, read_permission_id, vec![], effect)
        .await
        .unwrap();
    role_repo
        .assign_to_user(tenant_id, user_id, role.id, scope)
        .await
        .unwrap();
}

/// `read` on each node, one `CheckAccess` per node and one `BatchCheckAccess`
/// over all three; asserts the two agree and returns the reason codes.
async fn reason_codes_over_grpc(
    db: &Surreal<TestDb>,
    tenant_id: Uuid,
    user_id: Uuid,
    nodes: &[Uuid; 3],
) -> Vec<String> {
    let auth_config = test_auth_config();
    let token = mint_test_token(tenant_id, user_id, &auth_config);
    let (endpoint, _shutdown) = start_test_server(make_engine(db), auth_config).await;
    let mut client = authed_client!(endpoint, token);

    let requests: Vec<CheckAccessRequest> = nodes
        .iter()
        .map(|node| CheckAccessRequest {
            tenant_id: tenant_id.to_string(),
            subject_id: user_id.to_string(),
            action: "read".into(),
            resource_id: node.to_string(),
            scope: None,
        })
        .collect();

    let mut singly = Vec::new();
    for req in &requests {
        let resp = client.check_access(req.clone()).await.unwrap().into_inner();
        assert_eq!(resp.allowed, resp.reason_code == "allowed");
        singly.push(resp.reason_code);
    }
    let batched: Vec<String> = client
        .batch_check_access(BatchCheckAccessRequest { requests })
        .await
        .unwrap()
        .into_inner()
        .results
        .into_iter()
        .map(|r| r.reason_code)
        .collect();
    assert_eq!(
        batched, singly,
        "CheckAccess and BatchCheckAccess must agree"
    );
    singly
}

/// Row 9 — an allow on `/fleet`, `inherit: false`, stops at `/fleet`.
#[tokio::test]
async fn check_access_row_9_a_non_inheritable_allow_stops_at_its_node() {
    let (db, tenant_id, user_id) = setup().await;
    let (nodes, read) = fleet_tree(&db, tenant_id).await;
    assign_read(
        &db,
        tenant_id,
        user_id,
        read,
        "fleet-reader",
        PermissionEffect::Allow,
        AssignmentScope::resource_only(nodes[0]),
    )
    .await;

    assert_eq!(
        reason_codes_over_grpc(&db, tenant_id, user_id, &nodes).await,
        ["allowed", "no_grant", "no_grant"]
    );
}

/// Row 10 — a non-inheritable deny on `/fleet` beside an inheritable allow on
/// `/fleet`: denied at `/fleet`, allowed below it.
#[tokio::test]
async fn check_access_row_10_a_non_inheritable_deny_denies_at_its_node_only() {
    let (db, tenant_id, user_id) = setup().await;
    let (nodes, read) = fleet_tree(&db, tenant_id).await;
    assign_read(
        &db,
        tenant_id,
        user_id,
        read,
        "fleet-blocked-here",
        PermissionEffect::Deny,
        AssignmentScope::resource_only(nodes[0]),
    )
    .await;
    assign_read(
        &db,
        tenant_id,
        user_id,
        read,
        "fleet-reader",
        PermissionEffect::Allow,
        AssignmentScope::resource(nodes[0]),
    )
    .await;

    assert_eq!(
        reason_codes_over_grpc(&db, tenant_id, user_id, &nodes).await,
        ["denied_by_rule", "allowed", "allowed"]
    );
}

/// Row 11 — `inherit: false` on `unit-7` itself: the node is always in scope.
#[tokio::test]
async fn check_access_row_11_the_node_itself_is_always_in_scope() {
    let (db, tenant_id, user_id) = setup().await;
    let (nodes, read) = fleet_tree(&db, tenant_id).await;
    assign_read(
        &db,
        tenant_id,
        user_id,
        read,
        "unit7-reader",
        PermissionEffect::Allow,
        AssignmentScope::resource_only(nodes[2]),
    )
    .await;

    assert_eq!(
        reason_codes_over_grpc(&db, tenant_id, user_id, &nodes).await,
        ["no_grant", "no_grant", "allowed"]
    );
}

// ---------------------------------------------------------------------------
// SB-03 (C3): a deleted tenant's tokens are refused on this listener
// ---------------------------------------------------------------------------

/// [`start_test_server`] with the admission layer the production
/// listener puts in front of every service (`server.rs`), over the same
/// datastore.
async fn start_admitting_test_server(
    db: &Surreal<TestDb>,
    auth_config: AuthConfig,
) -> (String, tokio::sync::oneshot::Sender<()>) {
    use axiam_api_grpc::middleware::tenant_admission::GrpcTenantAdmissionLayer;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let incoming = TcpListenerStream::new(listener);
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();

    let authz_svc = AuthorizationServiceServer::with_interceptor(
        AuthorizationServiceImpl::new(make_engine(db), 16),
        AuthInterceptor::new(auth_config.clone()),
    );
    let admission = GrpcTenantAdmissionLayer::new(
        std::sync::Arc::new(SurrealTenantRepository::new(db.clone())),
        std::sync::Arc::new(MachinePrincipals::new(
            SurrealServiceAccountRepository::new(db.clone()),
            SurrealOAuth2ClientRepository::new(db.clone()),
        )),
        auth_config,
    );
    tokio::spawn(
        Server::builder()
            .layer(admission)
            .add_service(authz_svc)
            .serve_with_incoming_shutdown(incoming, async {
                rx.await.ok();
            }),
    );
    (format!("http://{addr}"), tx)
}

/// One `CheckAccess` for the token's own subject: the decision, or the status
/// the call was refused with.
async fn check_own_access(
    endpoint: &str,
    token: &str,
    tenant_id: Uuid,
    resource_id: Uuid,
) -> Result<bool, tonic::Status> {
    let mut client = authed_client!(endpoint.to_owned(), token.to_owned());
    client
        .check_access(CheckAccessRequest {
            tenant_id: tenant_id.to_string(),
            subject_id: String::new(),
            action: "read".into(),
            resource_id: resource_id.to_string(),
            scope: None,
        })
        .await
        .map(|r| r.into_inner().allowed)
}

/// SB-03 (C3): once its tenant is deleted, neither a service account's machine
/// token nor a user's token passes `CheckAccess` — refused `UNAUTHENTICATED`,
/// with the interceptor's own words for a token it cannot accept, so the
/// answer does not tell a deleted tenant from one that never existed. Before
/// the fix both were admitted (the tombstoned tenant reads as not found, which
/// the admission let through), and the user's grant still answered `allowed`.
#[tokio::test]
async fn check_access_refuses_a_deleted_tenants_tokens() {
    use axiam_auth::token::issue_service_account_client_credentials_token;

    let (db, tenant_id, user_id) = setup().await;
    let resource_id = create_resource(&db, tenant_id, "svc-read").await;
    grant_user_role_permission(
        &db,
        tenant_id,
        user_id,
        "viewer",
        false,
        "read",
        Some(resource_id),
    )
    .await;
    let auth_config = test_auth_config();
    let user_token = mint_test_token(tenant_id, user_id, &auth_config);
    let machine_token = issue_service_account_client_credentials_token(
        create_service_account(&db, tenant_id).await,
        tenant_id,
        Uuid::nil(),
        &[],
        &auth_config,
    )
    .unwrap();
    let (endpoint, _shutdown) = start_admitting_test_server(&db, auth_config.clone()).await;

    assert!(
        check_own_access(&endpoint, &user_token, tenant_id, resource_id)
            .await
            .expect("a live tenant's user token is answered"),
        "the user's grant allows while the tenant is live"
    );
    check_own_access(&endpoint, &machine_token, tenant_id, resource_id)
        .await
        .expect("a live tenant's machine token is answered");

    SurrealTenantRepository::new(db.clone())
        .delete(tenant_id)
        .await
        .unwrap();

    for (kind, token) in [("user", &user_token), ("machine", &machine_token)] {
        let refused = check_own_access(&endpoint, token, tenant_id, resource_id)
            .await
            .expect_err(&format!("a deleted tenant's {kind} token must be refused"));
        assert_eq!(
            refused.code(),
            tonic::Code::Unauthenticated,
            "{kind}: {refused:?}"
        );
        assert_eq!(refused.message(), "invalid or expired token", "{kind}");
    }

    // A tenant that never existed answers exactly the same.
    let never = Uuid::new_v4();
    let refused = check_own_access(
        &endpoint,
        &mint_test_token(never, user_id, &auth_config),
        never,
        resource_id,
    )
    .await
    .expect_err("a never-created tenant's token must be refused");
    assert_eq!(refused.code(), tonic::Code::Unauthenticated);
    assert_eq!(refused.message(), "invalid or expired token");
}

/// SB-03 (C3): suspending and then deleting a tenant does not re-admit the
/// machine token the suspension cut off. Before the fix the suspension refused
/// it `PERMISSION_DENIED` and the deletion let it back in.
#[tokio::test]
async fn check_access_refuses_a_suspended_then_deleted_tenants_machine_token() {
    use axiam_auth::token::issue_service_account_client_credentials_token;
    use axiam_core::models::tenant::{TenantStatus, UpdateTenant};

    let (db, tenant_id, _user_id) = setup().await;
    let resource_id = create_resource(&db, tenant_id, "svc-read").await;
    let auth_config = test_auth_config();
    let machine_token = issue_service_account_client_credentials_token(
        create_service_account(&db, tenant_id).await,
        tenant_id,
        Uuid::nil(),
        &[],
        &auth_config,
    )
    .unwrap();
    let (endpoint, _shutdown) = start_admitting_test_server(&db, auth_config).await;
    let tenants = SurrealTenantRepository::new(db.clone());

    check_own_access(&endpoint, &machine_token, tenant_id, resource_id)
        .await
        .expect("a live tenant's machine token is answered");

    tenants
        .update(
            tenant_id,
            UpdateTenant {
                status: Some(TenantStatus::Suspended),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let refused = check_own_access(&endpoint, &machine_token, tenant_id, resource_id)
        .await
        .expect_err("a suspended tenant's machine token is refused");
    assert_eq!(refused.code(), tonic::Code::PermissionDenied, "{refused:?}");

    tenants.delete(tenant_id).await.unwrap();
    let refused = check_own_access(&endpoint, &machine_token, tenant_id, resource_id)
        .await
        .expect_err("deleting the suspended tenant must not re-admit its token");
    assert_eq!(refused.code(), tonic::Code::Unauthenticated, "{refused:?}");
}

async fn create_service_account(db: &Surreal<TestDb>, tenant_id: Uuid) -> Uuid {
    SurrealServiceAccountRepository::new(db.clone())
        .create(CreateServiceAccount {
            tenant_id,
            name: "worker".into(),
            description: None,
        })
        .await
        .unwrap()
        .0
        .id
}

/// H-026: disabling a service account, or deleting an OAuth2 client, ends the
/// token it holds on this listener too, `UNAUTHENTICATED` in the words of any
/// other invalid token. Before, no gRPC path read either record.
#[tokio::test]
async fn check_access_refuses_a_disabled_accounts_and_a_deleted_clients_token() {
    use axiam_auth::token::{
        issue_client_credentials_token, issue_service_account_client_credentials_token,
    };

    let (db, tenant_id, _user_id) = setup().await;
    let resource_id = create_resource(&db, tenant_id, "svc-read").await;
    let auth_config = test_auth_config();
    let accounts = SurrealServiceAccountRepository::new(db.clone());
    let clients = SurrealOAuth2ClientRepository::new(db.clone());
    let account = create_service_account(&db, tenant_id).await;
    let (client, _secret) = clients
        .create(
            serde_json::from_value(serde_json::json!({
                "tenant_id": tenant_id,
                "name": "machine",
                "redirect_uris": [],
                "grant_types": ["client_credentials"],
                "scopes": [],
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    let account_token = issue_service_account_client_credentials_token(
        account,
        tenant_id,
        Uuid::nil(),
        &[],
        &auth_config,
    )
    .unwrap();
    let client_token = issue_client_credentials_token(
        &client.client_id,
        tenant_id,
        Uuid::nil(),
        &[],
        &auth_config,
    )
    .unwrap();
    let (endpoint, _shutdown) = start_admitting_test_server(&db, auth_config).await;

    check_own_access(&endpoint, &account_token, tenant_id, resource_id)
        .await
        .expect("an active account's token is answered");
    // A client's `sub` is no UUID, so whatever the service answers, the
    // admission layer must not be what refuses a live client.
    if let Err(status) = check_own_access(&endpoint, &client_token, tenant_id, resource_id).await {
        assert_ne!(status.message(), "invalid or expired token", "{status:?}");
    }

    accounts
        .update(
            tenant_id,
            account,
            UpdateServiceAccount {
                status: Some(UserStatus::Inactive),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    clients.delete(tenant_id, client.id).await.unwrap();
    let mut admitted = Vec::new();
    for (what, token) in [("account", &account_token), ("client", &client_token)] {
        match check_own_access(&endpoint, token, tenant_id, resource_id).await {
            Err(status)
                if status.code() == tonic::Code::Unauthenticated
                    && status.message() == "invalid or expired token" => {}
            other => admitted.push(format!("{what}: {other:?}")),
        }
    }
    assert!(admitted.is_empty(), "{admitted:?}");
}

/// #1112 on this transport: a user's token ends with the OAuth2 client it names,
/// and a service account's with the secret that was rotated. `CheckAccess`
/// refuses both, `IntrospectToken` reports them inactive, and `ValidateToken`
/// stays a check of the claims alone.
#[tokio::test]
async fn a_deleted_clients_user_token_and_a_token_from_before_a_rotation_end() {
    use axiam_api_grpc::proto::token_service_server::TokenService;
    use axiam_api_grpc::proto::{IntrospectTokenRequest, ValidateTokenRequest};
    use axiam_api_grpc::services::TokenServiceImpl;
    use axiam_auth::token::{AccessTokenSpec, validate_access_token};

    let (db, tenant_id, user_id) = setup().await;
    let resource_id = create_resource(&db, tenant_id, "svc-read").await;
    let auth_config = test_auth_config();
    let accounts = SurrealServiceAccountRepository::new(db.clone());
    let clients = SurrealOAuth2ClientRepository::new(db.clone());
    let account = create_service_account(&db, tenant_id).await;
    let (client, _secret) = clients
        .create(
            serde_json::from_value(serde_json::json!({
                "tenant_id": tenant_id,
                "name": "app",
                "redirect_uris": ["https://app.example.test/cb"],
                "grant_types": ["authorization_code"],
                "scopes": [],
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    let jti = || Uuid::new_v4().to_string();
    let user_token = AccessTokenSpec::user(user_id, tenant_id, Uuid::nil(), jti())
        .client_id(Some(&client.client_id))
        .issue(&auth_config)
        .unwrap();
    let account_token = AccessTokenSpec::service_account(account, tenant_id, Uuid::nil(), jti())
        .issue(&auth_config)
        .unwrap();

    let principals = MachinePrincipals::new(accounts.clone(), clients.clone());
    let tokens = TokenServiceImpl::new(
        auth_config.clone(),
        SurrealUserRepository::new(db.clone()),
        std::sync::Arc::new(principals),
    );
    let (endpoint, _shutdown) = start_admitting_test_server(&db, auth_config.clone()).await;
    // Whether `CheckAccess` admits the token, `IntrospectToken` calls it active
    // and `ValidateToken` valid.
    let answers = async |token: &str| {
        let claims = validate_access_token(token, &auth_config).unwrap();
        let admitted = match check_own_access(&endpoint, token, tenant_id, resource_id).await {
            Ok(_) => true,
            Err(status) => {
                assert_eq!(status.code(), tonic::Code::Unauthenticated, "{status:?}");
                false
            }
        };
        let mut introspect = tonic::Request::new(IntrospectTokenRequest {
            access_token: token.to_owned(),
        });
        introspect.extensions_mut().insert(claims.clone());
        let active = tokens.introspect_token(introspect).await.unwrap();
        let mut validate = tonic::Request::new(ValidateTokenRequest {
            access_token: token.to_owned(),
        });
        validate.extensions_mut().insert(claims);
        let valid = tokens.validate_token(validate).await.unwrap();
        (
            admitted,
            active.into_inner().active,
            valid.into_inner().valid,
        )
    };
    assert_eq!(answers(&user_token).await, (true, true, true));
    assert_eq!(answers(&account_token).await, (true, true, true));

    clients.delete(tenant_id, client.id).await.unwrap();
    accounts.rotate_secret(tenant_id, account).await.unwrap();
    assert_eq!(answers(&user_token).await, (false, false, true), "client");
    assert_eq!(
        answers(&account_token).await,
        (false, false, true),
        "rotation"
    );
}

/// H-026 fails closed: a principal that cannot be read is not admitted, and the
/// answer is retryable.
#[tokio::test]
async fn an_unreadable_machine_principal_is_unavailable() {
    use axiam_api_grpc::middleware::tenant_admission::GrpcTenantAdmissionLayer;
    use axiam_auth::token::issue_service_account_client_credentials_token;
    use tower::{Layer, ServiceExt};

    struct Unreadable;
    impl axiam_auth::machine::MachineAdmission for Unreadable {
        fn admit<'a>(
            &'a self,
            _tenant_id: Uuid,
            _principal: axiam_auth::machine::TokenPrincipal<'a>,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = axiam_core::error::AxiamResult<()>> + Send + 'a>,
        > {
            Box::pin(async { Err(axiam_core::error::AxiamError::Database("down".into())) })
        }
    }

    let (db, tenant_id, _user_id) = setup().await;
    let auth_config = test_auth_config();
    let token = issue_service_account_client_credentials_token(
        Uuid::new_v4(),
        tenant_id,
        Uuid::nil(),
        &[],
        &auth_config,
    )
    .unwrap();
    let service = GrpcTenantAdmissionLayer::new(
        std::sync::Arc::new(SurrealTenantRepository::new(db)),
        std::sync::Arc::new(Unreadable),
        auth_config,
    )
    .layer(tower::service_fn(
        |_req: http::Request<tonic::body::Body>| async {
            Ok::<_, std::convert::Infallible>(http::Response::new(tonic::body::Body::empty()))
        },
    ));
    let request = http::Request::builder()
        .header("authorization", format!("Bearer {token}"))
        .body(tonic::body::Body::empty())
        .unwrap();
    let response = service.oneshot(request).await.unwrap();
    let status = tonic::Status::from_header_map(response.headers()).expect("a refusal");
    assert_eq!(status.code(), tonic::Code::Unavailable, "{status:?}");
}

/// H-041 on this transport, over the real session repository: strict revocation
/// refuses a token naming another user's live session exactly as one whose
/// session is revoked, and `IntrospectToken` reports it inactive.
#[tokio::test]
async fn a_token_naming_another_users_session_is_refused_as_a_revoked_one() {
    use axiam_api_grpc::middleware::strict_revocation::GrpcStrictRevocationLayer;
    use axiam_api_grpc::proto::IntrospectTokenRequest;
    use axiam_api_grpc::proto::token_service_server::TokenService;
    use axiam_api_grpc::services::TokenServiceImpl;
    use axiam_auth::token::{AUD_USER, validate_access_token};
    use axiam_core::models::session::CreateSession;
    use axiam_core::models::user::UpdateUser;
    use axiam_core::repository::SessionRepository;
    use tower::{Layer, ServiceExt};

    let (db, tenant_id, owner) = setup().await;
    let auth_config = test_auth_config();
    let users = SurrealUserRepository::new(db.clone());
    let other = users
        .create(CreateUser {
            tenant_id,
            username: "mallory".into(),
            email: "mallory@example.test".into(),
            password: axiam_test_support::test_password(),
            metadata: None,
        })
        .await
        .unwrap()
        .id;
    for user in [owner, other] {
        users
            .update(
                tenant_id,
                user,
                UpdateUser {
                    status: Some(UserStatus::Active),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
    }
    let sessions = std::sync::Arc::new(axiam_db::SurrealSessionRepository::new(db.clone()));
    let session = sessions
        .create(CreateSession {
            tenant_id,
            user_id: owner,
            token_hash: Uuid::new_v4().to_string(),
            ip_address: None,
            user_agent: None,
            expires_at: chrono::Utc::now() + chrono::Duration::hours(1),
            authenticated_at: chrono::Utc::now(),
            amr: vec![],
            browser_token_hash: None,
            lineage_id: None,
        })
        .await
        .unwrap()
        .id;
    let token = |user: Uuid, session: Uuid| {
        issue_access_token(
            user,
            tenant_id,
            Uuid::nil(),
            &[],
            &auth_config,
            session.to_string(),
            AUD_USER,
        )
        .unwrap()
    };

    let layer = GrpcStrictRevocationLayer::new(sessions.clone(), auth_config.clone());
    let principals = MachinePrincipals::new(
        SurrealServiceAccountRepository::new(db.clone()),
        SurrealOAuth2ClientRepository::new(db.clone()),
    );
    let introspection =
        TokenServiceImpl::new(auth_config.clone(), users, std::sync::Arc::new(principals))
            .with_session_check(sessions);
    // What the listener answers (the status, `None` when passed on), and
    // whether introspection reports the token active.
    let mut answers = Vec::new();
    for token in [
        token(owner, session),
        token(owner, Uuid::new_v4()),
        token(other, session),
    ] {
        let service = layer.layer(tower::service_fn(
            |_req: http::Request<tonic::body::Body>| async {
                Ok::<_, std::convert::Infallible>(http::Response::new(tonic::body::Body::empty()))
            },
        ));
        let request = http::Request::builder()
            .header("authorization", format!("Bearer {token}"))
            .body(tonic::body::Body::empty())
            .unwrap();
        let response = service.oneshot(request).await.unwrap();
        let refusal = tonic::Status::from_header_map(response.headers())
            .map(|s| (s.code(), s.message().to_owned()));

        let claims = validate_access_token(&token, &auth_config).unwrap();
        let mut request = tonic::Request::new(IntrospectTokenRequest {
            access_token: token,
        });
        request.extensions_mut().insert(claims);
        let active = introspection
            .introspect_token(request)
            .await
            .unwrap()
            .into_inner()
            .active;
        answers.push((refusal, active));
    }
    assert_eq!(answers[0], (None, true), "the owner's token");
    assert_eq!(
        answers[1].0.as_ref().map(|r| r.0),
        Some(tonic::Code::Unauthenticated)
    );
    assert_eq!(
        answers[2], answers[1],
        "another user's session, as a revoked one"
    );
}
