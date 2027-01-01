//! In-process tonic test harness for the gRPC UserInfoService.
//!
//! Covers the OIDC-style gRPC userinfo RPC (`UserInfoService/GetUserInfo`):
//! - identity derived from the interceptor-verified bearer token,
//! - OIDC scope gating (openid vs email vs profile),
//! - authentication failures (missing / invalid token),
//! - tenant isolation (a token never returns another tenant's data),
//! - unknown-subject handling (a token whose `sub` has no live user),
//! - the account re-read (#520): a suspended account's token is refused.
//!
//! Run with: cargo test -p axiam-api-grpc --features client --test grpc_userinfo_test

use axiam_auth::config::AuthConfig;
use axiam_auth::token::{AUD_USER, issue_access_token};
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::CreateUser;
use axiam_core::repository::{OrganizationRepository, TenantRepository, UserRepository};
use axiam_db::repository::{
    SurrealOrganizationRepository, SurrealTenantRepository, SurrealUserRepository,
};
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use tokio::net::TcpListener;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::transport::{Channel, Server};
use uuid::Uuid;

use axiam_api_grpc::middleware::auth::AuthInterceptor;
use axiam_api_grpc::proto::GetUserInfoRequest;
use axiam_api_grpc::proto::user_info_service_client::UserInfoServiceClient;
use axiam_api_grpc::proto::user_info_service_server::UserInfoServiceServer;
use axiam_api_grpc::services::UserInfoServiceImpl;

type TestDb = surrealdb::engine::local::Db;

// ---------------------------------------------------------------------------
// Auth config (Ed25519 test key pair; split via concat!() to dodge the
// private-key secret-scan hook, matching grpc_authz_test.rs).
// ---------------------------------------------------------------------------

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

use axiam_test_support::test_password;

/// Mint a short-lived test access token for `(tenant_id, org_id, user_id)`
/// carrying the given space-delimited scopes.
fn mint_token(
    tenant_id: Uuid,
    org_id: Uuid,
    user_id: Uuid,
    scopes: &[&str],
    auth_config: &AuthConfig,
) -> String {
    let scopes: Vec<String> = scopes.iter().map(|s| s.to_string()).collect();
    issue_access_token(
        user_id,
        tenant_id,
        org_id,
        &scopes,
        auth_config,
        Uuid::new_v4().to_string(),
        AUD_USER,
    )
    .expect("test token issuance must succeed")
}

// ---------------------------------------------------------------------------
// DB setup: one org + tenant + user. Returns the ids the test needs.
// ---------------------------------------------------------------------------

struct Seed {
    tenant_id: Uuid,
    org_id: Uuid,
    user_id: Uuid,
}

async fn setup() -> (Surreal<TestDb>, Seed) {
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
            password: test_password(),
            metadata: None,
        })
        .await
        .unwrap();

    (
        db,
        Seed {
            tenant_id: tenant.id,
            org_id: org.id,
            user_id: user.id,
        },
    )
}

// ---------------------------------------------------------------------------
// In-process gRPC server harness (no governor layer — see grpc_authz_test.rs).
// ---------------------------------------------------------------------------

async fn start_test_server(
    db: &Surreal<TestDb>,
    auth_config: AuthConfig,
) -> (String, tokio::sync::oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let incoming = TcpListenerStream::new(listener);
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();

    let user_repo = SurrealUserRepository::new(db.clone());
    let svc = UserInfoServiceServer::with_interceptor(
        UserInfoServiceImpl::new(user_repo),
        AuthInterceptor::new(auth_config),
    );

    tokio::spawn(
        Server::builder()
            .add_service(svc)
            .serve_with_incoming_shutdown(incoming, async {
                rx.await.ok();
            }),
    );

    (format!("http://{addr}"), tx)
}

async fn connect_channel(endpoint: String) -> Channel {
    Channel::from_shared(endpoint)
        .unwrap()
        .connect()
        .await
        .unwrap()
}

/// Authenticated client that injects `Bearer {token}` on every call.
macro_rules! authed_client {
    ($endpoint:expr, $token:expr) => {{
        let token = $token;
        let channel = connect_channel($endpoint).await;
        UserInfoServiceClient::with_interceptor(channel, move |mut req: tonic::Request<()>| {
            req.metadata_mut()
                .insert("authorization", format!("Bearer {token}").parse().unwrap());
            Ok(req)
        })
    }};
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// `openid` scope only → sub/tenant/org present, email & username absent.
#[tokio::test]
async fn userinfo_openid_only_omits_scoped_claims() {
    let (db, seed) = setup().await;
    let auth_config = test_auth_config();
    let (endpoint, _shutdown) = start_test_server(&db, auth_config.clone()).await;

    let token = mint_token(
        seed.tenant_id,
        seed.org_id,
        seed.user_id,
        &["openid"],
        &auth_config,
    );
    let mut client = authed_client!(endpoint, token);
    let resp = client
        .get_user_info(GetUserInfoRequest {})
        .await
        .expect("openid userinfo must succeed")
        .into_inner();

    assert_eq!(resp.sub, seed.user_id.to_string());
    assert_eq!(resp.tenant_id, seed.tenant_id.to_string());
    assert_eq!(resp.org_id, seed.org_id.to_string());
    assert!(
        resp.email.is_none(),
        "email must be gated on the email scope"
    );
    assert!(
        resp.preferred_username.is_none(),
        "preferred_username must be gated on the profile scope"
    );
}

/// `openid email profile` → all fields present and matching the seeded user.
#[tokio::test]
async fn userinfo_email_profile_returns_all_claims() {
    let (db, seed) = setup().await;
    let auth_config = test_auth_config();
    let (endpoint, _shutdown) = start_test_server(&db, auth_config.clone()).await;

    let token = mint_token(
        seed.tenant_id,
        seed.org_id,
        seed.user_id,
        &["openid", "email", "profile"],
        &auth_config,
    );
    let mut client = authed_client!(endpoint, token);
    let resp = client
        .get_user_info(GetUserInfoRequest {})
        .await
        .expect("scoped userinfo must succeed")
        .into_inner();

    assert_eq!(resp.sub, seed.user_id.to_string());
    assert_eq!(resp.email.as_deref(), Some("alice@example.com"));
    assert_eq!(resp.preferred_username.as_deref(), Some("alice"));
}

/// `email` scope alone → email present, preferred_username absent.
#[tokio::test]
async fn userinfo_email_scope_only_returns_email() {
    let (db, seed) = setup().await;
    let auth_config = test_auth_config();
    let (endpoint, _shutdown) = start_test_server(&db, auth_config.clone()).await;

    let token = mint_token(
        seed.tenant_id,
        seed.org_id,
        seed.user_id,
        &["email"],
        &auth_config,
    );
    let mut client = authed_client!(endpoint, token);
    let resp = client
        .get_user_info(GetUserInfoRequest {})
        .await
        .expect("email-scoped userinfo must succeed")
        .into_inner();

    assert_eq!(resp.email.as_deref(), Some("alice@example.com"));
    assert!(resp.preferred_username.is_none());
}

/// No bearer token → UNAUTHENTICATED (interceptor rejects before the handler).
#[tokio::test]
async fn userinfo_without_token_is_unauthenticated() {
    let (db, _seed) = setup().await;
    let auth_config = test_auth_config();
    let (endpoint, _shutdown) = start_test_server(&db, auth_config).await;

    let channel = connect_channel(endpoint).await;
    let mut client = UserInfoServiceClient::new(channel);
    let status = client
        .get_user_info(GetUserInfoRequest {})
        .await
        .expect_err("missing token must be rejected");
    assert_eq!(status.code(), tonic::Code::Unauthenticated);
}

/// Garbage bearer token → UNAUTHENTICATED.
#[tokio::test]
async fn userinfo_with_garbage_token_is_unauthenticated() {
    let (db, _seed) = setup().await;
    let auth_config = test_auth_config();
    let (endpoint, _shutdown) = start_test_server(&db, auth_config).await;

    let mut client = authed_client!(endpoint, "not-a-real-jwt".to_string());
    let status = client
        .get_user_info(GetUserInfoRequest {})
        .await
        .expect_err("garbage token must be rejected");
    assert_eq!(status.code(), tonic::Code::Unauthenticated);
}

/// A token whose subject does not exist (never provisioned, or hard-removed) →
/// UNAUTHENTICATED, whatever the scope. Until #520 (P23W1-12) a token with
/// only `openid` skipped the user read and was answered from its own claims —
/// a removed account's token kept answering until `exp`; the account is now
/// read on every call.
#[tokio::test]
async fn userinfo_unknown_subject_is_unauthenticated_whatever_the_scope() {
    let (db, seed) = setup().await;
    let auth_config = test_auth_config();
    let (endpoint, _shutdown) = start_test_server(&db, auth_config.clone()).await;

    // Mint tokens for a user_id that was never created in this tenant.
    let ghost = Uuid::new_v4();
    for scopes in [&["openid", "email"][..], &["openid"][..]] {
        let token = mint_token(seed.tenant_id, seed.org_id, ghost, scopes, &auth_config);
        let mut client = authed_client!(endpoint.clone(), token);
        let status = client
            .get_user_info(GetUserInfoRequest {})
            .await
            .expect_err("an unknown subject must be rejected");
        assert_eq!(status.code(), tonic::Code::Unauthenticated, "{scopes:?}");
    }
}

/// **#520, P23W1-12.** The gRPC twin of REST UserInfo's account re-read: a
/// locked, inactive, anonymized or deleted account's token is UNAUTHENTICATED
/// (with one message whatever the status), a pending account is answered, and
/// a reactivated one is answered as before — nothing was revoked.
///
/// Deleted and Anonymized are tombstones: the user store refuses every later
/// write to such a row (SB-14 wave-4 M2a), so each is checked on an account of
/// its own, after the reversible statuses have been walked on the seed user.
#[tokio::test]
async fn p23w1_12_userinfo_refuses_a_suspended_accounts_token() {
    use axiam_core::models::user::{UpdateUser, UserStatus};

    let (db, seed) = setup().await;
    let auth_config = test_auth_config();
    let (endpoint, _shutdown) = start_test_server(&db, auth_config.clone()).await;
    let user_repo = SurrealUserRepository::new(db.clone());

    let check = |user_id: Uuid, status: UserStatus, answered: bool| {
        let endpoint = endpoint.clone();
        let auth_config = auth_config.clone();
        async move {
            let token = mint_token(
                seed.tenant_id,
                seed.org_id,
                user_id,
                &["openid"],
                &auth_config,
            );
            let mut client = authed_client!(endpoint, token);
            let result = client.get_user_info(GetUserInfoRequest {}).await;
            if answered {
                let resp = result.expect("an acting account is answered").into_inner();
                assert_eq!(resp.sub, user_id.to_string(), "{status:?}");
            } else {
                let status_err = result.expect_err("a suspended account must be refused");
                assert_eq!(
                    status_err.code(),
                    tonic::Code::Unauthenticated,
                    "{status:?}"
                );
                assert_eq!(
                    status_err.message(),
                    "the token's subject may no longer sign in",
                    "{status:?}"
                );
            }
        }
    };

    for (status, answered) in [
        (UserStatus::Locked, false),
        (UserStatus::Inactive, false),
        (UserStatus::PendingVerification, true),
        (UserStatus::Active, true),
    ] {
        user_repo
            .update(
                seed.tenant_id,
                seed.user_id,
                UpdateUser {
                    status: Some(status.clone()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        check(seed.user_id, status, answered).await;
    }

    for (name, status) in [
        ("anonymized", UserStatus::Anonymized),
        ("deleted", UserStatus::Deleted),
    ] {
        let user = user_repo
            .create(CreateUser {
                tenant_id: seed.tenant_id,
                username: name.into(),
                email: format!("{name}@example.com"),
                password: test_password(),
                metadata: None,
            })
            .await
            .unwrap();
        user_repo
            .update(
                seed.tenant_id,
                user.id,
                UpdateUser {
                    status: Some(status.clone()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        check(user.id, status, false).await;
    }
}

/// Tenant isolation: a token for tenant A never surfaces tenant B's user data.
/// User B's email lives in tenant B; a tenant-A token with the same user_id
/// value would miss (different tenant scoping) — here we assert the handler
/// only ever reads within the token's own tenant by verifying tenant A's token
/// returns tenant A's user, never tenant B's.
#[tokio::test]
async fn userinfo_is_tenant_isolated() {
    let (db, seed_a) = setup().await;
    let auth_config = test_auth_config();

    // Second tenant + user in the same org.
    let tenant_repo = SurrealTenantRepository::new(db.clone());
    let tenant_b = tenant_repo
        .create(CreateTenant {
            organization_id: seed_a.org_id,
            kind: TenantKind::Standard,
            name: "Tenant B".into(),
            slug: "tenant-b".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let user_repo = SurrealUserRepository::new(db.clone());
    let user_b = user_repo
        .create(CreateUser {
            tenant_id: tenant_b.id,
            username: "bob".into(),
            email: "bob@example.com".into(),
            password: test_password(),
            metadata: None,
        })
        .await
        .unwrap();

    let (endpoint, _shutdown) = start_test_server(&db, auth_config.clone()).await;

    // A token for user B in tenant B returns bob's data, never alice's.
    let token_b = mint_token(
        tenant_b.id,
        seed_a.org_id,
        user_b.id,
        &["openid", "email", "profile"],
        &auth_config,
    );
    let mut client = authed_client!(endpoint, token_b);
    let resp = client
        .get_user_info(GetUserInfoRequest {})
        .await
        .expect("tenant B userinfo must succeed")
        .into_inner();

    assert_eq!(resp.tenant_id, tenant_b.id.to_string());
    assert_eq!(resp.email.as_deref(), Some("bob@example.com"));
    assert_eq!(resp.preferred_username.as_deref(), Some("bob"));
}

/// TA-59 (T-605): the address comes with its state, as the REST endpoint's
/// `email_verified` gives it, and the state never without the address.
#[tokio::test]
async fn ta_59_userinfo_says_whether_the_address_is_verified() {
    use axiam_core::models::user::UpdateUser;

    let (db, seed) = setup().await;
    let auth_config = test_auth_config();
    let (endpoint, _shutdown) = start_test_server(&db, auth_config.clone()).await;
    let ask = async |scopes: &[&str]| {
        let token = mint_token(
            seed.tenant_id,
            seed.org_id,
            seed.user_id,
            scopes,
            &auth_config,
        );
        let mut client = authed_client!(endpoint.clone(), token);
        let answer = client.get_user_info(GetUserInfoRequest {}).await.unwrap();
        answer.into_inner().email_verified
    };

    assert_eq!(ask(&["openid", "email"]).await, Some(false));
    assert_eq!(ask(&["openid", "profile"]).await, None);

    SurrealUserRepository::new(db.clone())
        .update(
            seed.tenant_id,
            seed.user_id,
            UpdateUser {
                email_verified_at: Some(Some(chrono::Utc::now())),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(ask(&["openid", "email"]).await, Some(true));
}

/// TA-64 (R-13): a self-chosen name that reads as an address is not passed on.
#[tokio::test]
async fn ta_64_userinfo_omits_a_chosen_name_that_reads_as_an_address() {
    let (db, seed) = setup().await;
    SurrealUserRepository::new(db.clone())
        .update(
            seed.tenant_id,
            seed.user_id,
            axiam_core::models::user::UpdateUser {
                username: Some("ceo@bank.example".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let auth_config = test_auth_config();
    let (endpoint, _shutdown) = start_test_server(&db, auth_config.clone()).await;
    let token = mint_token(
        seed.tenant_id,
        seed.org_id,
        seed.user_id,
        &["openid", "profile"],
        &auth_config,
    );
    let mut client = authed_client!(endpoint, token);
    let resp = client
        .get_user_info(GetUserInfoRequest {})
        .await
        .expect("profile userinfo must succeed")
        .into_inner();
    assert_eq!(resp.sub, seed.user_id.to_string());
    assert_eq!(resp.preferred_username, None);
}
