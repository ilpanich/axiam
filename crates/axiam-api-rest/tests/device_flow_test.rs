//! Integration tests for the Device Authorization Grant's REST surface (B2).
//!
//! The state machine itself is covered by `axiam-oauth2`'s own tests. What
//! this file exercises is the part that only exists once the endpoints are
//! mounted: that the token endpoint routes the device-code grant to the right
//! service, that every RFC 8628 §3.5 answer reaches the wire with the right
//! error code, that the verification endpoints refuse anonymous callers, and
//! that none of the three endpoints leaks which user codes exist.

use actix_web::{App, test, web};
use axiam_api_rest::RateLimitConfig;
use axiam_api_rest::authz::{AllowAllAuthzChecker, AuthzChecker};
use axiam_api_rest::register_api_v1_routes;
use axiam_api_rest::state::AppState;
use axiam_auth::config::AuthConfig;
use axiam_auth::token::{AUD_USER, issue_access_token};
use axiam_core::models::oauth2_client::{
    AuthnRequestParamsMode, ClientAuthMethod, ClientProfile, CreateDeviceGrant, CreateOAuth2Client,
    DeviceGrantStatus,
};
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::{CreateUser, UpdateUser, UserStatus};
use axiam_core::repository::{
    DeviceGrantRepository, OAuth2ClientRepository, OrganizationRepository, TenantRepository,
    UserRepository,
};
use axiam_db::repository::{
    SurrealDeviceGrantRepository, SurrealOAuth2ClientRepository, SurrealOrganizationRepository,
    SurrealTenantRepository, SurrealUserRepository,
};
use axiam_oauth2::device::{
    DEFAULT_EXPIRES_IN_SECS, generate_user_code, hash_device_code, normalize_user_code,
};
use axiam_oauth2::device_service::DEVICE_CODE_GRANT_TYPE;
use chrono::{Duration, Utc};
use serde_json::Value;
use std::net::SocketAddr;
use std::sync::Arc;
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;

type TestDb = surrealdb::engine::local::Db;

#[path = "support/live_session.rs"]
mod live_session;
use live_session::live_session;

const TEST_PASSWORD: &str = "test-only-placeholder-not-a-real-password"; // gitleaks:allow
const CSRF_TOKEN: &str = "test-csrf-token";
/// Every device endpoint sits behind a per-IP governor, and the governor's key
/// extractor fails the request outright when there is no peer address —
/// `TestRequest` supplies none by default. Same constant/pattern as
/// `auth_test.rs`.
const TEST_PEER: &str = "127.0.0.1:34567";

fn test_keypair() -> (String, String) {
    let kp =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("ed25519 keypair generation");
    (kp.serialize_pem(), kp.public_key_pem())
}

fn test_auth_config() -> AuthConfig {
    let (private_key, public_key) = test_keypair();
    AuthConfig {
        jwt_private_key_pem: private_key,
        jwt_public_key_pem: public_key,
        access_token_lifetime_secs: 900,
        jwt_issuer: "axiam-test".into(),
        oauth2_issuer_url: "https://id.test.example".into(),
        sso_spa_origins: Vec::new(),
        ..AuthConfig::default()
    }
}

struct Fixture {
    db: Surreal<TestDb>,
    auth: AuthConfig,
    tenant_id: Uuid,
    org_id: Uuid,
    user_id: Uuid,
    client_id: String,
}

async fn setup() -> Fixture {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();

    let org = SurrealOrganizationRepository::new(db.clone())
        .create(CreateOrganization {
            name: "Device Org".into(),
            slug: "org-device".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let tenant = SurrealTenantRepository::new(db.clone())
        .create(CreateTenant {
            organization_id: org.id,
            kind: TenantKind::Standard,
            name: "Device Tenant".into(),
            slug: "tenant-device".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let user_repo = SurrealUserRepository::new(db.clone());
    let user = user_repo
        .create(CreateUser {
            tenant_id: tenant.id,
            username: "device-user".into(),
            email: "device-user@example.com".into(),
            password: TEST_PASSWORD.into(),
            metadata: None,
        })
        .await
        .unwrap();
    user_repo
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

    // A television: public (`token_endpoint_auth_method: none`), the client
    // RFC 8628 was written for and the shape every SDK's device flow drives.
    let (client_id, _) = create_device_client(
        &db,
        tenant.id,
        "living-room-tv",
        ClientAuthMethod::None,
        |_| {},
    )
    .await;

    Fixture {
        db,
        auth: test_auth_config(),
        tenant_id: tenant.id,
        org_id: org.id,
        user_id: user.id,
        client_id,
    }
}

/// Register a client for the device grant directly in the store, as `name`,
/// authenticating by `method`; `edit` adjusts the row before it is written
/// (binding flags, profile, keys). Returns `(client_id, client_secret)`.
async fn create_device_client(
    db: &Surreal<TestDb>,
    tenant_id: Uuid,
    name: &str,
    method: ClientAuthMethod,
    edit: impl FnOnce(&mut CreateOAuth2Client),
) -> (String, String) {
    let mut input = CreateOAuth2Client {
        tenant_id,
        name: name.into(),
        redirect_uris: vec![],
        grant_types: vec![DEVICE_CODE_GRANT_TYPE.into()],
        scopes: vec!["openid".into()],
        post_logout_redirect_uris: Vec::new(),
        backchannel_logout_uri: None,
        require_par: false,
        profile: ClientProfile::Standard,
        token_endpoint_auth_method: method,
        tls_client_auth_subject_dn: None,
        tls_client_auth_san_dns: None,
        tls_client_auth_san_uri: None,
        self_signed_tls_client_auth_thumbprints: vec![],
        tls_client_certificate_bound_access_tokens: false,
        jwks: None,
        jwks_uri: None,
        dpop_bound_access_tokens: false,
        dpop_require_nonce: false,
        authn_request_params: AuthnRequestParamsMode::Ignore,
        browser_sso: false,
        allowed_resources: Vec::new(),
        managed_by: axiam_core::models::oauth2_client::ManagedBy::Admin,
        registered_with_initial_access_token: false,
        ciba: Default::default(),
        default_idp: None,
        id_token_signed_response_alg: None,
    };
    edit(&mut input);
    let (client, secret) = SurrealOAuth2ClientRepository::new(db.clone())
        .create(input)
        .await
        .unwrap();
    (client.client_id, secret)
}

fn mint_token(f: &Fixture) -> String {
    token_in_session(f, Uuid::new_v4())
}

fn token_in_session(f: &Fixture, session_id: Uuid) -> String {
    issue_access_token(
        f.user_id,
        f.tenant_id,
        f.org_id,
        &[],
        &f.auth,
        session_id.to_string(),
        AUD_USER,
    )
    .unwrap()
}

macro_rules! test_app {
    ($f:expr) => {
        test_app!($f, RateLimitConfig::default())
    };
    ($f:expr, $limits:expr) => {
        test::init_service(
            App::new()
                .app_data(web::Data::new($f.auth.clone()))
                .app_data(web::Data::new(AppState::for_test(
                    $f.db.clone(),
                    $f.auth.clone(),
                )))
                .app_data(web::Data::new(
                    Arc::new(AllowAllAuthzChecker) as Arc<dyn AuthzChecker>
                ))
                .configure(|cfg| register_api_v1_routes::<TestDb>(cfg, &$limits)),
        )
        .await
    };
}

/// [`test_app!`] over a state the test has adjusted (the `private_key_jwt`
/// verifier `axiam-server` wires, for the FAPI test).
macro_rules! test_app_with_state {
    ($f:expr, $state:expr) => {
        test::init_service(
            App::new()
                .app_data(web::Data::new($f.auth.clone()))
                .app_data(web::Data::new($state))
                .app_data(web::Data::new(
                    Arc::new(AllowAllAuthzChecker) as Arc<dyn AuthzChecker>
                ))
                .configure(|cfg| {
                    register_api_v1_routes::<TestDb>(cfg, &RateLimitConfig::default())
                }),
        )
        .await
    };
}

#[path = "support/event_gate.rs"]
mod event_gate;

/// Seed a grant directly, so a test can start from any state in the machine
/// without driving the whole ceremony. Returns the raw device code.
async fn seed_grant(
    f: &Fixture,
    status: DeviceGrantStatus,
    expires_in_secs: i64,
) -> (String, String) {
    seed_grant_with_interval(f, status, expires_in_secs, 5).await
}

/// As [`seed_grant`], with control over the poll interval.
///
/// `interval_secs: 0` disables RFC 8628 §3.5 poll-interval enforcement for a
/// test that needs two polls back to back. Without it the second poll is
/// answered `slow_down` — correctly, since the interval is checked *before*
/// the grant's state — which is the right product behaviour and the wrong
/// thing for a test isolating single-use redemption.
async fn seed_grant_with_interval(
    f: &Fixture,
    status: DeviceGrantStatus,
    expires_in_secs: i64,
    interval_secs: u64,
) -> (String, String) {
    seed_grant_for(f, &f.client_id, status, expires_in_secs, interval_secs).await
}

/// As [`seed_grant_with_interval`], for a client other than the fixture's.
async fn seed_grant_for(
    f: &Fixture,
    client_id: &str,
    status: DeviceGrantStatus,
    expires_in_secs: i64,
    interval_secs: u64,
) -> (String, String) {
    let repo = SurrealDeviceGrantRepository::new(f.db.clone());
    let device_code = format!("dc-{}", Uuid::new_v4().simple());
    // Generate through the real generator rather than inventing a string. The
    // user-code alphabet is unambiguous CONSONANTS only (no vowels, no
    // digits), so a hand-written "TEST1000" survives neither the charset nor
    // normalisation.
    //
    // Two forms, exactly as `DeviceAuthorizationService::authorize` keeps
    // them: the DISPLAY form (dashed, what a human reads off a screen) is
    // returned to the caller, and the NORMALISED form is what gets stored,
    // because every lookup normalises what the user typed before querying.
    // Storing the dashed form would make every verification lookup miss.
    let user_code_display = generate_user_code();
    let user_code = normalize_user_code(&user_code_display);
    repo.create(CreateDeviceGrant {
        tenant_id: f.tenant_id,
        client_id: client_id.to_owned(),
        device_code_hash: hash_device_code(&device_code),
        user_code: user_code.clone(),
        scopes: vec!["openid".into()],
        expires_at: Utc::now() + Duration::seconds(expires_in_secs),
        interval_secs,
        resource: None,
    })
    .await
    .unwrap();

    if status != DeviceGrantStatus::Pending {
        let approved = status == DeviceGrantStatus::Approved;
        assert!(
            repo.decide(f.tenant_id, &user_code, approved, f.user_id)
                .await
                .unwrap(),
            "seeding a {status:?} grant should transition from pending"
        );
    }
    (device_code, user_code_display)
}

/// POST a form body to the token endpoint and read back `(status, json)`.
///
/// A macro rather than a generic function: `test::init_service` returns an
/// opaque `Service` whose body type depends on the middleware stack, so
/// spelling the bound out here would break every time a wrapper is added.
macro_rules! post_token {
    ($app:expr, $tenant_id:expr, $body:expr) => {{
        let req = test::TestRequest::post()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri(&format!("/oauth2/token?tenant_id={}", $tenant_id))
            .insert_header(("content-type", "application/x-www-form-urlencoded"))
            .set_payload($body.to_string())
            .to_request();
        let resp = test::call_service(&$app, req).await;
        let status = resp.status().as_u16();
        let body: Value = test::read_body_json(resp).await;
        (status, body)
    }};
}

/// The form body of a device's poll: the grant, the device code and — RFC
/// 8628 §3.4, required since #635 — the client it was issued to.
fn poll_body(client_id: &str, device_code: &str) -> String {
    format!(
        "grant_type={}&device_code={device_code}&client_id={client_id}",
        urlencoding(DEVICE_CODE_GRANT_TYPE)
    )
}

// ---------------------------------------------------------------------------
// /oauth2/device_authorization
// ---------------------------------------------------------------------------

#[actix_web::test]
async fn device_authorization_issues_both_codes_and_a_verification_uri() {
    let f = setup().await;
    let app = test_app!(f);

    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!(
            "/oauth2/device_authorization?tenant_id={}",
            f.tenant_id
        ))
        .insert_header(("content-type", "application/x-www-form-urlencoded"))
        .set_payload(format!("client_id={}", f.client_id))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);
    let body: Value = test::read_body_json(resp).await;

    assert!(body["device_code"].as_str().unwrap().len() >= 32);
    assert!(!body["user_code"].as_str().unwrap().is_empty());
    // The verification URI must live on the issuer's own origin — a code typed
    // on a different origin from the issuer is the phishing shape.
    assert!(
        body["verification_uri"]
            .as_str()
            .unwrap()
            .starts_with("https://id.test.example/device"),
        "verification_uri was {:?}",
        body["verification_uri"]
    );
    // §3.3.1: the pre-filled variant is what turns eight typed characters
    // into a scanned QR code.
    assert!(
        body["verification_uri_complete"]
            .as_str()
            .unwrap()
            .contains(body["user_code"].as_str().unwrap())
    );
    assert_eq!(
        body["expires_in"].as_u64().unwrap(),
        DEFAULT_EXPIRES_IN_SECS
    );
    assert!(body["interval"].as_u64().unwrap() >= 1);
}

#[actix_web::test]
async fn device_authorization_rejects_an_unknown_client() {
    let f = setup().await;
    let app = test_app!(f);

    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!(
            "/oauth2/device_authorization?tenant_id={}",
            f.tenant_id
        ))
        .insert_header(("content-type", "application/x-www-form-urlencoded"))
        .set_payload("client_id=not-a-real-client")
        .to_request();
    let resp = test::call_service(&app, req).await;
    // Without this check any string could mint pending grants and exhaust the
    // user-code space — a denial of service against every real device at once.
    assert!(
        resp.status().is_client_error(),
        "unknown client was accepted"
    );
}

// ---------------------------------------------------------------------------
// The token endpoint's device_code arm — RFC 8628 §3.5's answer table
// ---------------------------------------------------------------------------

#[actix_web::test]
async fn polling_without_a_device_code_is_invalid_request() {
    let f = setup().await;
    let app = test_app!(f);
    let (status, body) = post_token!(
        app,
        f.tenant_id,
        format!(
            "grant_type={}&client_id={}",
            urlencoding(DEVICE_CODE_GRANT_TYPE),
            f.client_id
        )
    );
    assert_eq!(status, 400);
    assert_eq!(body["error"], "invalid_request");
}

#[actix_web::test]
async fn polling_a_pending_grant_answers_authorization_pending() {
    let f = setup().await;
    let app = test_app!(f);
    let (device_code, _) = seed_grant(&f, DeviceGrantStatus::Pending, 600).await;

    let (status, body) = post_token!(app, f.tenant_id, poll_body(&f.client_id, &device_code));
    // This is the NORMAL answer for most of a device flow's life, and it is
    // still an HTTP 400 with an OAuth2 error body per the RFC.
    assert_eq!(status, 400);
    assert_eq!(body["error"], "authorization_pending");
}

#[actix_web::test]
async fn polling_a_denied_grant_answers_access_denied_so_the_device_can_stop() {
    let f = setup().await;
    let app = test_app!(f);
    let (device_code, _) = seed_grant(&f, DeviceGrantStatus::Denied, 600).await;

    let (status, body) = post_token!(app, f.tenant_id, poll_body(&f.client_id, &device_code));
    assert_eq!(status, 400);
    // Distinct from `authorization_pending` on purpose: a device that has
    // been refused should stop immediately rather than poll out the full
    // grant lifetime.
    assert_eq!(body["error"], "access_denied");
}

#[actix_web::test]
async fn polling_an_expired_grant_answers_expired_token() {
    let f = setup().await;
    let app = test_app!(f);
    let (device_code, _) = seed_grant(&f, DeviceGrantStatus::Pending, -1).await;

    let (status, body) = post_token!(app, f.tenant_id, poll_body(&f.client_id, &device_code));
    assert_eq!(status, 400);
    assert_eq!(body["error"], "expired_token");
}

#[actix_web::test]
async fn an_unknown_device_code_is_invalid_grant() {
    let f = setup().await;
    let app = test_app!(f);
    let (status, body) = post_token!(
        app,
        f.tenant_id,
        poll_body(&f.client_id, "nothing-like-a-real-code")
    );
    assert_eq!(status, 400);
    assert_eq!(body["error"], "invalid_grant");
}

#[actix_web::test]
async fn an_approved_grant_mints_tokens_exactly_once() {
    let f = setup().await;
    let app = test_app!(f);
    let (device_code, _) = seed_grant_with_interval(&f, DeviceGrantStatus::Approved, 600, 0).await;

    let body_str = poll_body(&f.client_id, &device_code);
    let (status, body) = post_token!(app, f.tenant_id, body_str);
    assert_eq!(status, 200, "approved poll returned");
    assert!(!body["access_token"].as_str().unwrap().is_empty());
    assert!(!body["refresh_token"].as_str().unwrap().is_empty());
    assert_eq!(body["token_type"], "Bearer");

    // Single use: the second poll on the same code must not mint a second
    // token set from one human approval.
    //
    // The assertion is "no tokens", not a specific error code. A device that
    // polls twice in quick succession can legitimately be answered
    // `slow_down` instead of `invalid_grant` — interval enforcement runs
    // BEFORE the grant's state is examined, by design — and pinning the code
    // would make this test a function of how fast the machine ran it. What
    // must never happen is a second token set, and that is what is checked.
    let (status2, body2) = post_token!(app, f.tenant_id, body_str);
    assert_eq!(status2, 400, "second poll returned {body2:?}");
    assert!(
        body2.get("access_token").is_none(),
        "one approval minted a second token set: {body2:?}"
    );
    assert!(
        matches!(
            body2["error"].as_str(),
            Some("invalid_grant") | Some("slow_down")
        ),
        "unexpected refusal for a redeemed code: {body2:?}"
    );
}

/// Rows in `oauth2_refresh_token`: "nothing minted" is asserted against the
/// store, not only against the response body.
async fn refresh_token_rows(f: &Fixture) -> u64 {
    use surrealdb::types::SurrealValue;

    #[derive(SurrealValue)]
    struct CountRow {
        total: u64,
    }
    let mut res =
        f.db.query("SELECT count() AS total FROM oauth2_refresh_token GROUP ALL")
            .await
            .unwrap();
    let rows: Vec<CountRow> = res.take(0).unwrap();
    rows.first().map(|r| r.total).unwrap_or(0)
}

/// Approve a device grant, let `change` happen to the approving user, then
/// poll twice. R1W1-06 / #604: the account is asked `account_may_act` and
/// the lockout question (CIBA's `user_may_be_subject`) after the approval is
/// spent, so a user who stopped being a valid subject between approval and
/// the device's next poll gets `invalid_grant`, no access token and no
/// refresh-token row, and the grant stays consumed.
async fn assert_redemption_refused_after<F, Fut>(change: F)
where
    F: FnOnce(SurrealUserRepository<TestDb>, Uuid, Uuid) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let f = setup().await;
    let app = test_app!(f);
    let (device_code, _) = seed_grant_with_interval(&f, DeviceGrantStatus::Approved, 600, 0).await;
    change(
        SurrealUserRepository::new(f.db.clone()),
        f.tenant_id,
        f.user_id,
    )
    .await;

    let body_str = poll_body(&f.client_id, &device_code);
    let (status, body) = post_token!(app, f.tenant_id, body_str);
    assert_eq!(status, 400, "poll after the change returned");
    assert_eq!(
        body["error"], "invalid_grant",
        "unexpected answer (body withheld)"
    );
    assert!(body.get("access_token").is_none(), "a token was minted");
    assert!(body.get("refresh_token").is_none(), "a token was minted");
    assert_eq!(
        refresh_token_rows(&f).await,
        0,
        "a refused redemption must leave no refresh-token row"
    );

    // The approval is spent: the grant is consumed, so a further poll is
    // refused as a used code and still mints nothing.
    let stored = SurrealDeviceGrantRepository::new(f.db.clone())
        .get_by_device_code_hash(f.tenant_id, &hash_device_code(&device_code))
        .await
        .unwrap()
        .expect("the grant row survives");
    assert_eq!(stored.status, DeviceGrantStatus::Redeemed);
    let (status2, body2) = post_token!(app, f.tenant_id, body_str);
    assert_eq!(status2, 400, "second poll returned {body2:?}");
    // `slow_down` is as good an answer as `invalid_grant` here: interval
    // enforcement runs before the grant's state is read (see
    // `an_approved_grant_mints_tokens_exactly_once`). The `Redeemed` status
    // above is what proves consumption; this proves nothing was minted.
    assert!(
        matches!(
            body2["error"].as_str(),
            Some("invalid_grant") | Some("slow_down")
        ),
        "unexpected refusal for a consumed code: {body2:?}"
    );
    assert!(body2.get("access_token").is_none(), "minted: {body2:?}");
    assert_eq!(refresh_token_rows(&f).await, 0);
}

/// Approve, suspend, poll: `invalid_grant`, nothing minted.
#[actix_web::test]
async fn a_user_suspended_after_approval_gets_no_tokens() {
    assert_redemption_refused_after(|users, tenant_id, user_id| async move {
        users
            .update(
                tenant_id,
                user_id,
                UpdateUser {
                    status: Some(UserStatus::Inactive),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
    })
    .await;
}

/// The lockout half of the predicate: brute-force lockout is read by the
/// device grant exactly as it is by CIBA (`ciba_test.rs`,
/// `a_lockout_after_approval_refuses_the_redemption`).
#[actix_web::test]
async fn a_user_locked_out_after_approval_gets_no_tokens() {
    assert_redemption_refused_after(|users, tenant_id, user_id| async move {
        users
            .update(
                tenant_id,
                user_id,
                UpdateUser {
                    locked_until: Some(Some(Utc::now() + Duration::minutes(15))),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
    })
    .await;
}

/// A deleted user is a tombstone row (`status = Deleted`), which the re-read
/// returns; it must not be a subject either.
#[actix_web::test]
async fn a_user_deleted_after_approval_gets_no_tokens() {
    assert_redemption_refused_after(|users, tenant_id, user_id| async move {
        users.delete(tenant_id, user_id).await.unwrap();
    })
    .await;
}

/// A credential change of the kind a reset or a password change makes: a new
/// Argon2 hash, which the repository stamps with `credential_changed_at` and
/// the credential version in the same statement.
async fn change_credential(users: &SurrealUserRepository<TestDb>, tenant_id: Uuid, user_id: Uuid) {
    users
        .update(
            tenant_id,
            user_id,
            UpdateUser {
                password_hash: Some("$argon2id$replacement".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
}

/// QR18-1 — a credential change that lands AFTER the pre-check and AT the
/// refresh-token write: a datastore event stamps the user's credential epoch
/// (and bumps the version) in the very transaction that creates the refresh
/// token, exactly what a reset committing in that window does. The pre-check has
/// already passed, so only the post-mint re-read can see it.
async fn change_credential_when_a_refresh_token_is_written(f: &Fixture) {
    f.db.query(
        "DEFINE EVENT qr18_1_race ON TABLE oauth2_refresh_token WHEN $event = 'CREATE' THEN { \
             UPDATE type::record('user', $after.user_id) SET \
                 credential_changed_at = time::now(), credential_version += 1; \
         }",
    )
    .await
    .unwrap()
    .check()
    .unwrap();
}

/// Refresh-token rows that are not revoked.
async fn live_refresh_token_rows(f: &Fixture) -> u64 {
    use surrealdb::types::SurrealValue;

    #[derive(SurrealValue)]
    struct CountRow {
        total: u64,
    }
    let mut res = f
        .db
        .query("SELECT count() AS total FROM oauth2_refresh_token WHERE revoked = false GROUP ALL")
        .await
        .unwrap();
    let rows: Vec<CountRow> = res.take(0).unwrap();
    rows.first().map(|r| r.total).unwrap_or(0)
}

/// SR17-1: an approval given before a password reset or change is not
/// redeemable after it. Nothing minted, no refresh-token row, grant consumed.
#[actix_web::test]
async fn sr17_1_a_device_approval_given_before_a_credential_change_gets_no_tokens() {
    assert_redemption_refused_after(|users, tenant_id, user_id| async move {
        change_credential(&users, tenant_id, user_id).await;
    })
    .await;
}

/// The control: an approval given after the credential change still mints.
#[actix_web::test]
async fn sr17_1_a_device_approval_given_after_a_credential_change_still_mints() {
    let f = setup().await;
    let app = test_app!(f);
    change_credential(
        &SurrealUserRepository::new(f.db.clone()),
        f.tenant_id,
        f.user_id,
    )
    .await;
    let (device_code, _) = seed_grant_with_interval(&f, DeviceGrantStatus::Approved, 600, 0).await;
    let (status, body) = post_token!(app, f.tenant_id, poll_body(&f.client_id, &device_code));
    assert_eq!(status, 200, "poll returned {body:?}");
    assert!(body["refresh_token"].is_string());
    assert_eq!(refresh_token_rows(&f).await, 1);
}

/// QR18-1: the post-mint re-check on the device path. The pre-check passes (no
/// change yet); the change lands with the refresh-token write; the re-read
/// revokes the token just minted and answers `invalid_grant`, and no access
/// token or refresh token reaches the device.
#[actix_web::test]
async fn qr18_1_a_credential_change_landing_with_the_refresh_token_write_revokes_it() {
    let f = setup().await;
    let app = test_app!(f);
    change_credential_when_a_refresh_token_is_written(&f).await;
    let (device_code, _) = seed_grant_with_interval(&f, DeviceGrantStatus::Approved, 600, 0).await;
    let (status, body) = post_token!(app, f.tenant_id, poll_body(&f.client_id, &device_code));
    assert_eq!(status, 400, "poll returned {body:?}");
    assert_eq!(
        body["error"], "invalid_grant",
        "unexpected answer: {body:?}"
    );
    assert!(body.get("access_token").is_none(), "minted: {body:?}");
    assert!(body.get("refresh_token").is_none(), "minted: {body:?}");
    // The token WAS written (so the pre-check passed) and then revoked.
    assert_eq!(refresh_token_rows(&f).await, 1, "the write happened");
    assert_eq!(live_refresh_token_rows(&f).await, 0, "and was revoked");
}

/// TA-07 (F-15): an approved device grant names no session, so an MFA reset
/// voids it together with the user's sessions and refresh tokens.
#[actix_web::test]
async fn ta07_a_device_approval_given_before_an_mfa_reset_gets_no_tokens() {
    let f = setup().await;
    let app = test_app!(f);
    let (device_code, _) = seed_grant_with_interval(&f, DeviceGrantStatus::Approved, 600, 0).await;
    AppState::for_test(f.db.clone(), f.auth.clone())
        .mfa_method_service
        .reset_mfa(f.tenant_id, f.user_id)
        .await
        .unwrap();
    let (status, body) = post_token!(app, f.tenant_id, poll_body(&f.client_id, &device_code));
    assert_eq!(status, 400, "poll returned {body:?}");
    assert_eq!(body["error"], "invalid_grant", "{body:?}");
    assert!(body.get("access_token").is_none(), "minted: {body:?}");
    assert_eq!(refresh_token_rows(&f).await, 0);

    // An approval given after the reset is a new decision.
    let (device_code, _) = seed_grant_with_interval(&f, DeviceGrantStatus::Approved, 600, 0).await;
    let (status, body) = post_token!(app, f.tenant_id, poll_body(&f.client_id, &device_code));
    assert_eq!(status, 200, "poll returned {body:?}");
}

/// The same when the grant is voided between its redemption and the write of
/// the refresh token: the event does it in the transaction of that write.
#[actix_web::test]
async fn ta07_a_device_grant_voided_with_the_refresh_token_write_revokes_it() {
    let f = setup().await;
    let app = test_app!(f);
    let (device_code, _) = seed_grant_with_interval(&f, DeviceGrantStatus::Approved, 600, 0).await;
    f.db.query(
        "DEFINE EVENT ta07_race ON TABLE oauth2_refresh_token WHEN $event = 'CREATE' THEN { \
             DELETE device_grant WHERE user_id = $after.user_id; }",
    )
    .await
    .unwrap()
    .check()
    .unwrap();
    let (status, body) = post_token!(app, f.tenant_id, poll_body(&f.client_id, &device_code));
    assert_eq!(status, 400, "poll returned {body:?}");
    assert_eq!(body["error"], "invalid_grant", "{body:?}");
    assert_eq!(refresh_token_rows(&f).await, 1, "the write happened");
    assert_eq!(live_refresh_token_rows(&f).await, 0, "and was revoked");
}

// ---------------------------------------------------------------------------
// TA-61 (R-05, R-08) — an approval overtaken by a revocation, a code used twice
// ---------------------------------------------------------------------------

/// `POST /api/v1/device/decide`: `(status, ok)`.
macro_rules! decide_device {
    ($app:expr, $token:expr, $user_code:expr, $approved:expr) => {{
        let req = test::TestRequest::post()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri("/api/v1/device/decide")
            .insert_header(("Authorization", format!("Bearer {}", $token)))
            .insert_header(("X-CSRF-Token", CSRF_TOKEN))
            .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
            .set_json(serde_json::json!({"user_code": $user_code, "approved": $approved}))
            .to_request();
        let resp = test::call_service(&$app, req).await;
        let status = resp.status().as_u16();
        let body = test::read_body(resp).await;
        let body = serde_json::from_slice::<Value>(&body).unwrap_or(Value::Null);
        (status, body["ok"].as_bool())
    }};
}

/// The approval passed authentication (this app registers no session
/// validator, so the token stands for a request that is past it), then every
/// session of the user ended and the voiding pass ran, then the approval is
/// written. It grants nothing, and the same user can still decide afresh.
#[actix_web::test]
async fn ta61_an_approval_overtaken_by_an_mfa_reset_grants_nothing() {
    let f = setup().await;
    let app = test_app!(f);
    let (device_code, user_code) =
        seed_grant_with_interval(&f, DeviceGrantStatus::Pending, 600, 0).await;
    let token = token_in_session(&f, live_session(&f.db, f.tenant_id, f.user_id).await);
    AppState::for_test(f.db.clone(), f.auth.clone())
        .mfa_method_service
        .reset_mfa(f.tenant_id, f.user_id)
        .await
        .unwrap();

    assert_eq!(decide_device!(app, token, user_code, true), (401, None));
    let (status, body) = post_token!(app, f.tenant_id, poll_body(&f.client_id, &device_code));
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("authorization_pending")),
        "minted after the reset"
    );
    assert_eq!(refresh_token_rows(&f).await, 0);

    // The interval has passed.
    run(&f, "UPDATE device_grant SET last_polled_at = NONE").await;
    let token = token_in_session(&f, live_session(&f.db, f.tenant_id, f.user_id).await);
    assert_eq!(
        decide_device!(app, token, user_code, true),
        (200, Some(true))
    );
    let (status, body) = post_token!(app, f.tenant_id, poll_body(&f.client_id, &device_code));
    assert_eq!(
        status, 200,
        "a decision taken after the reset stands: {body}"
    );
}

/// The same while the approval is being written: the event ends the session in
/// the transaction of the approval's first write, after the handler looked the
/// session up. With the voiding pass in the same gap the grant itself is gone.
#[actix_web::test]
async fn ta61_an_approval_overtaken_while_it_is_written_grants_nothing() {
    for (revocation, decided, polled) in [
        (
            "DELETE session WHERE user_id = $after.user_id",
            (401, None),
            "authorization_pending",
        ),
        (
            "DELETE session WHERE user_id = $after.user_id; \
             DELETE device_grant WHERE user_id = $after.user_id",
            (401, None),
            "invalid_grant",
        ),
    ] {
        let f = setup().await;
        let app = test_app!(f);
        let (device_code, user_code) =
            seed_grant_with_interval(&f, DeviceGrantStatus::Pending, 600, 0).await;
        let token = token_in_session(&f, live_session(&f.db, f.tenant_id, f.user_id).await);
        run(
            &f,
            &format!(
                "DEFINE EVENT ta61_race ON TABLE device_grant \
                 WHEN $event = 'UPDATE' AND $before.user_id IS NONE AND $after.user_id != NONE \
                 THEN {{ {revocation}; }}"
            ),
        )
        .await;
        assert_eq!(decide_device!(app, token, user_code, true), decided);
        let (_, body) = post_token!(app, f.tenant_id, poll_body(&f.client_id, &device_code));
        assert_eq!(body["error"], polled, "{revocation}");
        assert_eq!(refresh_token_rows(&f).await, 0, "{revocation}");
    }
}

/// An approval under way names its user before it asks for the session, so the
/// voiding pass that follows the end of the sessions finds the grant.
#[actix_web::test]
async fn ta61_the_voiding_pass_finds_an_approval_under_way() {
    use axiam_core::repository::RefreshTokenRepository;

    let f = setup().await;
    let (device_code, user_code) = seed_grant(&f, DeviceGrantStatus::Pending, 600).await;
    let token = token_in_session(&f, live_session(&f.db, f.tenant_id, f.user_id).await);
    let app = test_app!(f);
    // The approval stops between its two writes, with the session still live.
    run(
        &f,
        "DEFINE EVENT ta61_stop ON TABLE device_grant \
         WHEN $event = 'UPDATE' AND $after.status = 'approved' THEN { THROW 'stopped here'; }",
    )
    .await;
    assert_eq!(decide_device!(app, token, user_code, true), (500, None));
    axiam_db::repository::SurrealRefreshTokenRepository::new(f.db.clone())
        .revoke_all_for_user(f.tenant_id, f.user_id)
        .await
        .unwrap();
    let left = SurrealDeviceGrantRepository::new(f.db.clone())
        .get_by_device_code_hash(f.tenant_id, &hash_device_code(&device_code))
        .await
        .unwrap();
    assert!(left.is_none(), "{left:?}");
}

/// A suspension needs no more than it has: it deletes every device grant of
/// the tenant, the undecided ones included, so a late approval finds none.
#[actix_web::test]
async fn ta61_an_approval_after_a_suspensions_pass_finds_no_grant() {
    let f = setup().await;
    let app = test_app!(f);
    let (_, user_code) = seed_grant(&f, DeviceGrantStatus::Pending, 600).await;
    let token = token_in_session(&f, live_session(&f.db, f.tenant_id, f.user_id).await);
    axiam_db::repository::SurrealRefreshTokenRepository::new(f.db.clone())
        .revoke_all_for_tenant(f.tenant_id)
        .await
        .unwrap();
    assert_eq!(
        decide_device!(app, token, user_code, true),
        (200, Some(false))
    );
}

/// A device code that was redeemed and comes again is in the tenant's audit
/// log once, however often it comes, and without the code. The answers are
/// those of RFC 8628.
#[actix_web::test]
async fn ta61_a_redeemed_device_code_presented_again_is_audited_once() {
    let f = setup().await;
    let app = test_app!(f);
    // The regular interval: the first repetition is answered `slow_down`.
    let (device_code, _) = seed_grant(&f, DeviceGrantStatus::Approved, 600).await;
    let poll = poll_body(&f.client_id, &device_code);
    let (status, _) = post_token!(app, f.tenant_id, poll);
    assert_eq!(status, 200);
    assert!(device_code_replays(&f).await.is_empty(), "the redemption");

    for expected in ["slow_down", "invalid_grant", "invalid_grant"] {
        let (status, body) = post_token!(app, f.tenant_id, poll);
        assert_eq!((status, body["error"].as_str()), (400, Some(expected)));
        // The interval has passed.
        run(&f, "UPDATE device_grant SET last_polled_at = NONE").await;
    }

    let rows = device_code_replays(&f).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    let row = &rows[0];
    assert_eq!(row.tenant_id, f.tenant_id);
    assert_eq!(row.actor_id, f.user_id);
    assert_eq!(
        row.outcome,
        axiam_core::models::audit::AuditOutcome::Failure
    );
    assert_eq!(row.metadata["client_id"], f.client_id);
    assert_eq!(row.metadata["response"], "refused");
    assert_eq!(
        row.metadata["cause"],
        "retry_after_lost_response_or_copied_code"
    );
    assert!(row.metadata["previous_poll_at"].is_string(), "{row:?}");
    let stored = serde_json::to_string(row).unwrap();
    for secret in [device_code.clone(), hash_device_code(&device_code)] {
        assert!(!stored.contains(&secret), "the row holds the code");
    }
}

/// Neither polling on, nor a code of another client, is a repetition.
#[actix_web::test]
async fn ta61_other_refused_polls_write_no_replay_row() {
    let f = setup().await;
    let app = test_app!(f);
    let (pending, _) = seed_grant_with_interval(&f, DeviceGrantStatus::Pending, 600, 0).await;
    let (denied, _) = seed_grant_with_interval(&f, DeviceGrantStatus::Denied, 600, 0).await;
    for code in [
        pending.as_str(),
        pending.as_str(),
        denied.as_str(),
        "no-such-code",
    ] {
        let (status, _) = post_token!(app, f.tenant_id, poll_body(&f.client_id, code));
        assert_eq!(status, 400);
    }
    let other = refreshing_client(&f, "ta61-other").await;
    let (redeemed, _) = seed_grant_with_interval(&f, DeviceGrantStatus::Approved, 600, 0).await;
    let (status, _) = post_token!(app, f.tenant_id, poll_body(&f.client_id, &redeemed));
    assert_eq!(status, 200);
    let (_, body) = post_token!(app, f.tenant_id, poll_body(&other, &redeemed));
    assert_eq!(body["error"], "invalid_grant");
    assert!(device_code_replays(&f).await.is_empty());
}

async fn device_code_replays(f: &Fixture) -> Vec<axiam_core::models::audit::AuditLogEntry> {
    use axiam_core::repository::{AuditLogFilter, AuditLogRepository, Pagination};

    axiam_db::repository::SurrealAuditLogRepository::new(f.db.clone())
        .list(
            f.tenant_id,
            AuditLogFilter {
                action: Some("oauth2.device_code_replayed".into()),
                ..Default::default()
            },
            Pagination::default(),
        )
        .await
        .unwrap()
        .items
}

// ---------------------------------------------------------------------------
// #635 (R101W3-01) — the grant authenticates its client
// ---------------------------------------------------------------------------

/// POST a form to `path` with extra headers: `(status, json)`.
macro_rules! post_form_with {
    ($app:expr, $path:expr, $tenant_id:expr, $body:expr, [$($header:expr),* $(,)?]) => {{
        let req = test::TestRequest::post()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri(&format!("{}?tenant_id={}", $path, $tenant_id))
            .insert_header(("content-type", "application/x-www-form-urlencoded"))
            $(.insert_header($header))*
            .set_payload($body.to_string())
            .to_request();
        let resp = test::call_service(&$app, req).await;
        let status = resp.status().as_u16();
        let body = test::read_body(resp).await;
        (
            status,
            serde_json::from_slice::<Value>(&body).unwrap_or(Value::Null),
        )
    }};
}

/// #683 — RFC 6749 §2.3.1: a `client_secret_basic` client names itself in the
/// header, so the body carries no `client_id`; a body that disagrees with the
/// header is still refused, and an unreadable body is a JSON error.
#[actix_web::test]
async fn a_basic_client_without_a_body_client_id_gets_a_user_code() {
    use base64::Engine;
    let f = setup().await;
    let app = test_app!(f);
    let (client_id, secret) = create_device_client(
        &f.db,
        f.tenant_id,
        "basic-kiosk",
        ClientAuthMethod::ClientSecretBasic,
        |_| {},
    )
    .await;
    let basic = |id: &str, secret: &str| {
        let token = base64::engine::general_purpose::STANDARD.encode(format!("{id}:{secret}"));
        ("authorization", format!("Basic {token}"))
    };

    let (status, body) = post_form_with!(
        app,
        "/oauth2/device_authorization",
        f.tenant_id,
        "scope=openid",
        [basic(&client_id, &secret)]
    );
    assert_eq!(status, 200, "unexpected answer (body withheld)");
    assert!(!body["user_code"].as_str().unwrap().is_empty());

    // A wrong secret is still the one refusal.
    let (status, body) = post_form_with!(
        app,
        "/oauth2/device_authorization",
        f.tenant_id,
        "scope=openid",
        [basic(&client_id, "wrong")]
    );
    assert_eq!(
        (status, body["error"].as_str()),
        (401, Some("invalid_client")),
        "unexpected answer (body withheld)"
    );

    // Two claims of identity are refused, not arbitrated.
    let (status, body) = post_form_with!(
        app,
        "/oauth2/device_authorization",
        f.tenant_id,
        "client_id=someone-else",
        [basic(&client_id, &secret)]
    );
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_request")),
        "unexpected answer (body withheld)"
    );
}

#[actix_web::test]
async fn a_malformed_device_authorization_body_is_a_json_invalid_request() {
    let f = setup().await;
    let app = test_app!(f);
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!(
            "/oauth2/device_authorization?tenant_id={}",
            f.tenant_id
        ))
        .insert_header(("content-type", "application/x-www-form-urlencoded"))
        .set_payload(vec![0xff, 0xfe, 0x3d, 0xff])
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
    let content_type = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    assert!(
        content_type.starts_with("application/json"),
        "{content_type}"
    );
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(body["error"], "invalid_request");
}

/// The stored grant behind a device code.
async fn stored_grant(
    f: &Fixture,
    device_code: &str,
) -> axiam_core::models::oauth2_client::DeviceGrant {
    SurrealDeviceGrantRepository::new(f.db.clone())
        .get_by_device_code_hash(f.tenant_id, &hash_device_code(device_code))
        .await
        .unwrap()
        .expect("the grant row exists")
}

/// The grant is exactly as it was approved: not spent, and no poll recorded
/// (a recorded poll is what would make the real device's next one
/// `slow_down`).
async fn assert_untouched(f: &Fixture, device_code: &str, status: DeviceGrantStatus) {
    let grant = stored_grant(f, device_code).await;
    assert_eq!(grant.status, status, "the grant's state changed");
    assert!(
        grant.last_polled_at.is_none(),
        "a refused poll was recorded against the grant"
    );
}

/// RFC 8628 §3.4: the token request names its client. A poll without
/// `client_id` is `invalid_request`, decided before the grant is read, so the
/// device that then sends it still collects its tokens.
#[actix_web::test]
async fn a_poll_without_a_client_id_is_invalid_request_and_spends_nothing() {
    let f = setup().await;
    let app = test_app!(f);
    let (device_code, _) = seed_grant(&f, DeviceGrantStatus::Approved, 600).await;

    let (status, body) = post_token!(
        app,
        f.tenant_id,
        format!(
            "grant_type={}&device_code={device_code}",
            urlencoding(DEVICE_CODE_GRANT_TYPE)
        )
    );
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_request")),
        "unexpected answer (body withheld)"
    );
    assert_untouched(&f, &device_code, DeviceGrantStatus::Approved).await;

    let (status, _body) = post_token!(app, f.tenant_id, poll_body(&f.client_id, &device_code));
    assert_eq!(status, 200, "unexpected answer (body withheld)");
}

/// A confidential client's device grant needs the client's secret at both
/// endpoints (RFC 8628 §3.1 and §3.4 → RFC 6749 §3.2.1). Without it, or with
/// a wrong one, the start is refused and the poll is refused **before the
/// grant is touched**: the approval is neither spent nor slowed, and the
/// client holding its secret then redeems it. An unknown client and a wrong
/// secret get one answer.
#[actix_web::test]
async fn a_confidential_clients_device_grant_needs_its_secret_at_the_poll() {
    let f = setup().await;
    let app = test_app!(f);
    let (client_id, secret) = create_device_client(
        &f.db,
        f.tenant_id,
        "kiosk",
        ClientAuthMethod::ClientSecretPost,
        |_| {},
    )
    .await;

    // The start: refused without the secret and with a wrong one; served with
    // it.
    for credential in [String::new(), "&client_secret=wrong".to_owned()] {
        let (status, body) = post_form_with!(
            app,
            "/oauth2/device_authorization",
            f.tenant_id,
            format!("client_id={client_id}&scope=openid{credential}"),
            []
        );
        assert_eq!(
            (status, body["error"].as_str()),
            (401, Some("invalid_client")),
            "unexpected answer (body withheld)"
        );
    }
    let (status, body) = post_form_with!(
        app,
        "/oauth2/device_authorization",
        f.tenant_id,
        format!("client_id={client_id}&scope=openid&client_secret={secret}"),
        []
    );
    assert_eq!(status, 200, "unexpected answer (body withheld)");
    let device_code = body["device_code"].as_str().unwrap().to_owned();
    let user_code = normalize_user_code(body["user_code"].as_str().unwrap());
    assert!(
        SurrealDeviceGrantRepository::new(f.db.clone())
            .decide(f.tenant_id, &user_code, true, f.user_id)
            .await
            .unwrap()
    );

    // The poll: the device code alone, a wrong secret and an unknown client
    // are one refusal, and none of them touches the approved grant.
    let unknown_client = poll_body("oa_nobody", &device_code) + "&client_secret=wrong";
    let mut refusals = Vec::new();
    for body in [
        poll_body(&client_id, &device_code),
        poll_body(&client_id, &device_code) + "&client_secret=wrong",
        unknown_client,
    ] {
        let (status, body) = post_token!(app, f.tenant_id, body);
        assert_eq!(status, 401, "unexpected answer (body withheld)");
        assert!(body.get("access_token").is_none(), "a token was minted");
        refusals.push(body);
    }
    assert_eq!(
        refusals[1], refusals[2],
        "a wrong secret and an unknown client must answer alike"
    );
    assert_eq!(refusals[0]["error"], "invalid_client");
    assert_untouched(&f, &device_code, DeviceGrantStatus::Approved).await;

    let (status, body) = post_token!(
        app,
        f.tenant_id,
        poll_body(&client_id, &device_code) + &format!("&client_secret={secret}")
    );
    assert_eq!(status, 200, "unexpected answer (body withheld)");
    assert!(!body["access_token"].as_str().unwrap().is_empty());
}

/// A poll naming a client other than the grant's is `invalid_grant` — the
/// answer an unknown code gets — whatever the grant's state, so a caller who
/// holds a leaked device code and a client of its own learns nothing about
/// the grant, records no poll against it and cannot redeem it. The device's
/// own poll, inside the interval the foreign one would have started, still
/// redeems.
#[actix_web::test]
async fn a_foreign_client_id_is_invalid_grant_and_leaves_the_grant_untouched() {
    let f = setup().await;
    let app = test_app!(f);
    let (other, _) = create_device_client(
        &f.db,
        f.tenant_id,
        "attacker-tv",
        ClientAuthMethod::None,
        |_| {},
    )
    .await;

    for state in [
        DeviceGrantStatus::Pending,
        DeviceGrantStatus::Denied,
        DeviceGrantStatus::Approved,
    ] {
        let (device_code, _) = seed_grant(&f, state, 600).await;
        let (status, body) = post_token!(app, f.tenant_id, poll_body(&other, &device_code));
        assert_eq!(
            (status, body["error"].as_str()),
            (400, Some("invalid_grant")),
            "{state:?}"
        );
        assert_eq!(
            body["error_description"], "unknown device code",
            "{state:?}: a foreign client is told what an unknown code is told"
        );
        assert_untouched(&f, &device_code, state).await;

        if state == DeviceGrantStatus::Approved {
            let (status, _body) =
                post_token!(app, f.tenant_id, poll_body(&f.client_id, &device_code));
            assert_eq!(status, 200, "the device's own poll");
        }
    }
}

/// Removing the device grant from a client refuses a grant its user already
/// approved (`invalid_client`), without spending it; a client that is gone is
/// refused the same way. Put back, the grant redeems.
#[actix_web::test]
async fn removing_the_grant_type_refuses_an_already_approved_grant() {
    let f = setup().await;
    let app = test_app!(f);
    let (device_code, _) = seed_grant_with_interval(&f, DeviceGrantStatus::Approved, 600, 0).await;
    let set_grants = |grants: Vec<&'static str>| {
        let db = f.db.clone();
        let client_id = f.client_id.clone();
        async move {
            db.query("UPDATE oauth2_client SET grant_types = $g WHERE client_id = $c")
                .bind(("g", grants))
                .bind(("c", client_id))
                .await
                .unwrap()
                .check()
                .unwrap();
        }
    };

    set_grants(vec!["authorization_code"]).await;
    let (status, body) = post_token!(app, f.tenant_id, poll_body(&f.client_id, &device_code));
    assert_eq!(
        (status, body["error"].as_str()),
        (401, Some("invalid_client")),
        "unexpected answer (body withheld)"
    );
    assert_eq!(
        stored_grant(&f, &device_code).await.status,
        DeviceGrantStatus::Approved
    );
    assert_eq!(refresh_token_rows(&f).await, 0);

    set_grants(vec![DEVICE_CODE_GRANT_TYPE]).await;
    let (status, _body) = post_token!(app, f.tenant_id, poll_body(&f.client_id, &device_code));
    assert_eq!(status, 200, "unexpected answer (body withheld)");
}

/// A tombstoned tenant's client gets no user code and its approved grant does
/// not redeem: the client's authentication reads the tenant, so both answer
/// the `invalid_client` every other grant answers (#641 (a), (b)), and the
/// poll no longer reaches the `server_error` its own tenant read gave.
#[actix_web::test]
async fn a_tombstoned_tenants_device_client_is_refused_at_both_endpoints() {
    let f = setup().await;
    let app = test_app!(f);
    let (device_code, _) = seed_grant_with_interval(&f, DeviceGrantStatus::Approved, 600, 0).await;
    SurrealTenantRepository::new(f.db.clone())
        .delete(f.tenant_id)
        .await
        .unwrap();

    let (status, body) = post_form_with!(
        app,
        "/oauth2/device_authorization",
        f.tenant_id,
        format!("client_id={}&scope=openid", f.client_id),
        []
    );
    assert_eq!(
        (status, body["error"].as_str()),
        (401, Some("invalid_client")),
        "unexpected answer (body withheld)"
    );
    let (status, body) = post_token!(app, f.tenant_id, poll_body(&f.client_id, &device_code));
    assert_eq!(
        (status, body["error"].as_str()),
        (401, Some("invalid_client")),
        "unexpected answer (body withheld)"
    );
    assert!(body.get("access_token").is_none(), "a token was minted");
}

/// #641 (W3.7, c): tombstoning a tenant deletes its `device_grant` rows in the
/// deletion's own transaction, as it does its CIBA requests, rather than
/// leaving them to the purge: an approved grant is a bearer for an access
/// token, and a user code is the tenant's own. Another tenant's grant stays.
#[actix_web::test]
async fn tombstoning_a_tenant_deletes_its_device_grants_and_no_other_tenants() {
    let f = setup().await;
    let (device_code, _) = seed_grant_with_interval(&f, DeviceGrantStatus::Approved, 600, 0).await;
    seed_grant_with_interval(&f, DeviceGrantStatus::Pending, 600, 5).await;
    let bystander = Uuid::new_v4();
    SurrealDeviceGrantRepository::new(f.db.clone())
        .create(CreateDeviceGrant {
            tenant_id: bystander,
            client_id: f.client_id.clone(),
            device_code_hash: hash_device_code("a-bystanders-device-code"),
            user_code: normalize_user_code(&generate_user_code()),
            scopes: vec!["openid".into()],
            expires_at: Utc::now() + Duration::seconds(600),
            interval_secs: 5,
            resource: None,
        })
        .await
        .unwrap();
    let rows = |tenant: Uuid| {
        let db = f.db.clone();
        async move {
            let mut r = db
                .query(
                    "SELECT count() AS total FROM device_grant \
                     WHERE tenant_id = $tenant GROUP ALL",
                )
                .bind(("tenant", tenant.to_string()))
                .await
                .unwrap();
            let r: Vec<axiam_db::CountRow> = r.take(0).unwrap();
            r.first().map_or(0, |r| r.total)
        }
    };
    assert_eq!(rows(f.tenant_id).await, 2);

    SurrealTenantRepository::new(f.db.clone())
        .delete(f.tenant_id)
        .await
        .unwrap();

    // Before any purge: the row is gone, so there is no grant left to redeem
    // and no user code left to approve, whatever the tenant read does.
    assert_eq!(rows(f.tenant_id).await, 0, "the tombstoned tenant's grants");
    assert_eq!(rows(bystander).await, 1, "another tenant's grant");
    let app = test_app!(f);
    let (status, body) = post_token!(app, f.tenant_id, poll_body(&f.client_id, &device_code));
    assert_eq!(
        (status, body["error"].as_str()),
        (401, Some("invalid_client")),
        "unexpected answer (body withheld)"
    );
}

/// A public client that presents a credential is refused, at the start and at
/// the poll, as at every other endpoint (T21.2): its registration names none
/// to check it against.
#[actix_web::test]
async fn a_public_device_client_presenting_a_secret_is_refused() {
    let f = setup().await;
    let app = test_app!(f);
    let (device_code, _) = seed_grant_with_interval(&f, DeviceGrantStatus::Approved, 600, 0).await;

    let (status, body) = post_form_with!(
        app,
        "/oauth2/device_authorization",
        f.tenant_id,
        format!("client_id={}&client_secret=anything", f.client_id),
        []
    );
    assert_eq!(
        (status, body["error"].as_str()),
        (401, Some("invalid_client")),
        "unexpected answer (body withheld)"
    );
    let (status, body) = post_token!(
        app,
        f.tenant_id,
        poll_body(&f.client_id, &device_code) + "&client_secret=anything"
    );
    assert_eq!(
        (status, body["error"].as_str()),
        (401, Some("invalid_client")),
        "unexpected answer (body withheld)"
    );
    assert_untouched(&f, &device_code, DeviceGrantStatus::Approved).await;
}

/// An Ed25519 keypair, its public JWK and that JWK's RFC 7638 thumbprint.
struct ProofKey {
    encoding: jsonwebtoken::EncodingKey,
    jwk: Value,
    jkt: String,
}

fn proof_key() -> ProofKey {
    use base64::Engine;
    let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("generate Ed25519");
    let encoding = jsonwebtoken::EncodingKey::from_ed_pem(kp.serialize_pem().as_bytes())
        .expect("encoding key");
    let raw = kp.public_key_raw();
    let x = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&raw[raw.len() - 32..]);
    let jwk = serde_json::json!({ "kty": "OKP", "crv": "Ed25519", "x": x });
    let parsed: jsonwebtoken::jwk::Jwk =
        serde_json::from_value(jwk.clone()).expect("a well-formed OKP JWK");
    let jkt = axiam_oauth2::jose::jwk_thumbprint(&parsed).expect("thumbprint");
    ProofKey { encoding, jwk, jkt }
}

/// A DPoP proof for the token endpoint (RFC 9449 §4.2).
fn dpop_proof(key: &ProofKey) -> String {
    let header: jsonwebtoken::Header = serde_json::from_value(serde_json::json!({
        "typ": axiam_oauth2::dpop::DPOP_TYP,
        "alg": "EdDSA",
        "jwk": key.jwk,
    }))
    .expect("proof header");
    let claims = serde_json::json!({
        "jti": Uuid::new_v4().to_string(),
        "htm": "POST",
        "htu": "https://id.test.example/oauth2/token",
        "iat": Utc::now().timestamp(),
    });
    jsonwebtoken::encode(&header, &claims, &key.encoding).expect("sign the proof")
}

/// A client registered for DPoP-bound access tokens gets one from the device
/// grant too: `cnf.jkt` names the proof's key and the token is announced as
/// `DPoP`. Without a proof the poll is refused rather than downgraded to a
/// bearer token, and the grant is not spent.
#[actix_web::test]
async fn a_dpop_bound_clients_device_token_carries_cnf_jkt() {
    let f = setup().await;
    let app = test_app!(f);
    let (client_id, _) = create_device_client(
        &f.db,
        f.tenant_id,
        "bound-tv",
        ClientAuthMethod::None,
        |c| c.dpop_bound_access_tokens = true,
    )
    .await;
    let (device_code, _) =
        seed_grant_for(&f, &client_id, DeviceGrantStatus::Approved, 600, 0).await;

    let (status, body) = post_token!(app, f.tenant_id, poll_body(&client_id, &device_code));
    assert_eq!(
        (status, body["error"].as_str()),
        (401, Some("invalid_client")),
        "unexpected answer (body withheld)"
    );
    assert_untouched(&f, &device_code, DeviceGrantStatus::Approved).await;

    let key = proof_key();
    let (status, body) = post_form_with!(
        app,
        "/oauth2/token",
        f.tenant_id,
        poll_body(&client_id, &device_code),
        [("DPoP", dpop_proof(&key))]
    );
    assert_eq!(status, 200, "unexpected answer (body withheld)");
    assert_eq!(
        body["token_type"], "DPoP",
        "unexpected answer (body withheld)"
    );
    let claims = decode_unverified(body["access_token"].as_str().unwrap());
    assert_eq!(
        claims["cnf"]["jkt"].as_str(),
        Some(key.jkt.as_str()),
        "{claims}"
    );
}

/// An unbound client's device token is exactly what it always was: `Bearer`,
/// no `cnf`.
#[actix_web::test]
async fn an_unbound_clients_device_token_stays_a_bearer_token() {
    let f = setup().await;
    let app = test_app!(f);
    let (device_code, _) = seed_grant_with_interval(&f, DeviceGrantStatus::Approved, 600, 0).await;
    let (status, body) = post_token!(app, f.tenant_id, poll_body(&f.client_id, &device_code));
    assert_eq!(status, 200, "unexpected answer (body withheld)");
    assert_eq!(body["token_type"], "Bearer");
    let claims = decode_unverified(body["access_token"].as_str().unwrap());
    assert!(claims.get("cnf").is_none(), "{claims}");
}

/// #681 (R110W3-08, RFC 9068 §2.2) — a device-grant access token names the
/// client it was granted to, as a CIBA token does, and no session: the
/// approval happened in another browser, and the device has none.
#[actix_web::test]
async fn a_device_grant_token_names_its_client_and_no_session() {
    let f = setup().await;
    let app = test_app!(f);
    let (device_code, _) = seed_grant_with_interval(&f, DeviceGrantStatus::Approved, 600, 0).await;
    let (status, body) = post_token!(app, f.tenant_id, poll_body(&f.client_id, &device_code));
    assert_eq!(status, 200, "unexpected answer (body withheld)");
    let claims = decode_unverified(body["access_token"].as_str().unwrap());
    assert_eq!(
        claims["client_id"].as_str(),
        Some(f.client_id.as_str()),
        "{claims}"
    );
    assert!(claims.get("sid").is_none(), "{claims}");
}

/// [`test_app!`] with the session check the production server registers, so a
/// token is admitted only while the session it names is live.
macro_rules! test_app_with_session_check {
    ($f:expr) => {
        test::init_service(
            App::new()
                .app_data(web::Data::new($f.auth.clone()))
                .app_data(web::Data::new(Arc::new(
                    axiam_db::repository::SurrealSessionRepository::new($f.db.clone()),
                )
                    as Arc<dyn axiam_api_rest::SessionValidator>))
                .app_data(web::Data::new(AppState::for_test(
                    $f.db.clone(),
                    $f.auth.clone(),
                )))
                .app_data(web::Data::new(
                    Arc::new(AllowAllAuthzChecker) as Arc<dyn AuthzChecker>
                ))
                .configure(|cfg| {
                    register_api_v1_routes::<TestDb>(cfg, &RateLimitConfig::default())
                }),
        )
        .await
    };
}

/// #681, T-447 — with the session check in place, as in production, the
/// device's own token is refused at the approval surface with `403
/// authorization_denied` because it is a client's token, not `401` because it
/// names no session. Everywhere else it is refused by the session check
/// exactly as before: the claim opens no route.
#[actix_web::test]
async fn a_device_grant_token_is_refused_403_at_the_device_routes_and_401_elsewhere() {
    let f = setup().await;
    let app = test_app_with_session_check!(f);
    let (device_code, _) = seed_grant_with_interval(&f, DeviceGrantStatus::Approved, 600, 0).await;
    let (status, body) = post_token!(app, f.tenant_id, poll_body(&f.client_id, &device_code));
    assert_eq!(status, 200, "unexpected answer (body withheld)");
    let device_token = body["access_token"].as_str().unwrap().to_owned();
    let (pending_code, user_code) = seed_grant(&f, DeviceGrantStatus::Pending, 600).await;

    let resp = test::call_service(
        &app,
        test::TestRequest::get()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri(&format!("/api/v1/device/verify?user_code={user_code}"))
            .insert_header(("Authorization", format!("Bearer {device_token}")))
            .to_request(),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 403);
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(
        body["error"], "authorization_denied",
        "unexpected answer (body withheld)"
    );

    let resp = test::call_service(
        &app,
        test::TestRequest::post()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri("/api/v1/device/decide")
            .insert_header(("Authorization", format!("Bearer {device_token}")))
            .insert_header(("X-CSRF-Token", CSRF_TOKEN))
            .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
            .set_json(serde_json::json!({"user_code": user_code, "approved": true}))
            .to_request(),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 403);
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(
        body["error"], "authorization_denied",
        "unexpected answer (body withheld)"
    );
    assert_eq!(
        stored_grant(&f, &pending_code).await.status,
        DeviceGrantStatus::Pending,
        "the device token decided a grant"
    );

    let resp = test::call_service(
        &app,
        test::TestRequest::get()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri("/api/v1/auth/me")
            .insert_header(("Authorization", format!("Bearer {device_token}")))
            .to_request(),
    )
    .await;
    assert_eq!(
        resp.status().as_u16(),
        401,
        "the device token reached a session-validated route"
    );
}

/// A refresh request for `client_id`, with whatever `extra` the client needs.
fn refresh_body(client_id: &str, refresh_token: &str, extra: &str) -> String {
    format!(
        "grant_type=refresh_token&refresh_token={}&client_id={client_id}{extra}",
        urlencoding(refresh_token)
    )
}

/// Poll an approved grant of `client_id` with a proof by `key`, and return
/// the token response.
async fn poll_with_key(
    f: &Fixture,
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
    client_id: &str,
    key: &ProofKey,
    extra: &str,
) -> Value {
    let (device_code, _) = seed_grant_for(f, client_id, DeviceGrantStatus::Approved, 600, 0).await;
    let (status, body) = post_form_with!(
        app,
        "/oauth2/token",
        f.tenant_id,
        poll_body(client_id, &device_code) + extra,
        [("DPoP", dpop_proof(key))]
    );
    assert_eq!(status, 200, "unexpected answer (body withheld)");
    body
}

/// #681 (ii), D-6, RFC 9449 §5 — a public DPoP-bound client's refresh token
/// is bound to the key its device proved at the poll. A refresh with another
/// key — a stolen token under the thief's key — is `invalid_grant` and spends
/// nothing; with the same key it is admitted, and the successor is bound to
/// that key again.
#[actix_web::test]
async fn a_public_dpop_clients_refresh_token_is_bound_to_its_key() {
    let f = setup().await;
    let app = test_app!(f);
    let (client_id, _) = create_device_client(
        &f.db,
        f.tenant_id,
        "bound-tv-refresh",
        ClientAuthMethod::None,
        |c| {
            c.dpop_bound_access_tokens = true;
            c.grant_types.push("refresh_token".into());
        },
    )
    .await;
    let device_key = proof_key();
    let thief_key = proof_key();
    let tokens = poll_with_key(&f, &app, &client_id, &device_key, "").await;
    let refresh = tokens["refresh_token"].as_str().unwrap().to_owned();

    let (status, body) = post_form_with!(
        app,
        "/oauth2/token",
        f.tenant_id,
        refresh_body(&client_id, &refresh, ""),
        [("DPoP", dpop_proof(&thief_key))]
    );
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_grant")),
        "another key refreshed the token"
    );

    let (status, body) = post_form_with!(
        app,
        "/oauth2/token",
        f.tenant_id,
        refresh_body(&client_id, &refresh, ""),
        [("DPoP", dpop_proof(&device_key))]
    );
    assert_eq!(status, 200, "the refused attempt spent the token");
    assert_eq!(body["token_type"], "DPoP");
    let claims = decode_unverified(body["access_token"].as_str().unwrap());
    assert_eq!(claims["cnf"]["jkt"].as_str(), Some(device_key.jkt.as_str()));
    let successor = body["refresh_token"].as_str().unwrap().to_owned();

    let (status, body) = post_form_with!(
        app,
        "/oauth2/token",
        f.tenant_id,
        refresh_body(&client_id, &successor, ""),
        [("DPoP", dpop_proof(&thief_key))]
    );
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_grant")),
        "the successor lost the binding"
    );
    let (status, _body) = post_form_with!(
        app,
        "/oauth2/token",
        f.tenant_id,
        refresh_body(&client_id, &successor, ""),
        [("DPoP", dpop_proof(&device_key))]
    );
    assert_eq!(status, 200, "unexpected answer (body withheld)");
}

/// #681 (ii) — a refresh token bound to no key (written before v109, or while
/// the client was confidential, before W3.1's conversion) is refused for a
/// public DPoP-bound client rather than bound to whichever key presents it
/// first.
#[actix_web::test]
async fn a_public_dpop_clients_unbound_refresh_token_is_refused() {
    use axiam_core::models::oauth2_client::CreateRefreshToken;
    use axiam_core::repository::RefreshTokenRepository;

    let f = setup().await;
    let app = test_app!(f);
    let (client_id, _) = create_device_client(
        &f.db,
        f.tenant_id,
        "converted-tv",
        ClientAuthMethod::None,
        |c| {
            c.dpop_bound_access_tokens = true;
            c.grant_types.push("refresh_token".into());
        },
    )
    .await;
    let raw = axiam_auth::token::generate_refresh_token();
    axiam_db::repository::SurrealRefreshTokenRepository::new(f.db.clone())
        .create(CreateRefreshToken {
            tenant_id: f.tenant_id,
            token_hash: axiam_auth::token::hash_refresh_token(&raw),
            client_id: client_id.clone(),
            user_id: Some(f.user_id),
            scopes: vec!["openid".into()],
            session_id: None,
            requested_userinfo_claims: Vec::new(),
            resource: None,
            auth_time: None,
            acr: None,
            amr: Vec::new(),
            dpop_jkt: None,
            expires_at: Utc::now() + Duration::days(1),
            lineage_id: None,
            family_id: None,
            approved_singly: false,
        })
        .await
        .unwrap();

    let (status, body) = post_form_with!(
        app,
        "/oauth2/token",
        f.tenant_id,
        refresh_body(&client_id, &raw, ""),
        [("DPoP", dpop_proof(&proof_key()))]
    );
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_grant")),
        "unexpected answer (body withheld)"
    );
}

/// #681 (ii) — a confidential DPoP-bound client's refresh is unchanged: it
/// proves itself by its secret, and each refresh binds the new access token to
/// whatever key that request proves. A public client registered without DPoP
/// refreshes as before too.
#[actix_web::test]
async fn a_confidential_or_bearer_clients_refresh_is_unchanged() {
    let f = setup().await;
    let app = test_app!(f);
    let (client_id, secret) = create_device_client(
        &f.db,
        f.tenant_id,
        "confidential-bound-tv",
        ClientAuthMethod::ClientSecretPost,
        |c| {
            c.dpop_bound_access_tokens = true;
            c.grant_types.push("refresh_token".into());
        },
    )
    .await;
    let secret_param = format!("&client_secret={}", urlencoding(&secret));
    let tokens = poll_with_key(&f, &app, &client_id, &proof_key(), &secret_param).await;
    let other_key = proof_key();
    let (status, body) = post_form_with!(
        app,
        "/oauth2/token",
        f.tenant_id,
        refresh_body(
            &client_id,
            tokens["refresh_token"].as_str().unwrap(),
            &secret_param
        ),
        [("DPoP", dpop_proof(&other_key))]
    );
    assert_eq!(status, 200, "unexpected answer (body withheld)");
    let claims = decode_unverified(body["access_token"].as_str().unwrap());
    assert_eq!(claims["cnf"]["jkt"].as_str(), Some(other_key.jkt.as_str()));

    let (bearer_id, _) = create_device_client(
        &f.db,
        f.tenant_id,
        "bearer-tv",
        ClientAuthMethod::None,
        |c| c.grant_types.push("refresh_token".into()),
    )
    .await;
    let (device_code, _) =
        seed_grant_for(&f, &bearer_id, DeviceGrantStatus::Approved, 600, 0).await;
    let (status, body) = post_token!(app, f.tenant_id, poll_body(&bearer_id, &device_code));
    assert_eq!(status, 200, "unexpected answer (body withheld)");
    let (status, body) = post_token!(
        app,
        f.tenant_id,
        refresh_body(&bearer_id, body["refresh_token"].as_str().unwrap(), "")
    );
    assert_eq!(status, 200, "unexpected answer (body withheld)");
    assert_eq!(body["token_type"], "Bearer");
}

// ---------------------------------------------------------------------------
// TA-08 (F-16, M-10) — a replayed device refresh token ends its family
// ---------------------------------------------------------------------------

/// A public client that may refresh, with its `client_id`.
async fn refreshing_client(f: &Fixture, name: &str) -> String {
    create_device_client(&f.db, f.tenant_id, name, ClientAuthMethod::None, |c| {
        c.grant_types.push("refresh_token".into())
    })
    .await
    .0
}

/// Approve and poll a device of `$client`: its first refresh token.
macro_rules! enrol_device {
    ($f:expr, $app:expr, $client:expr) => {{
        let (code, _) = seed_grant_for(&$f, $client, DeviceGrantStatus::Approved, 600, 0).await;
        let (status, body) = post_token!($app, $f.tenant_id, poll_body($client, &code));
        assert_eq!(status, 200, "unexpected answer (body withheld)");
        body["refresh_token"].as_str().unwrap().to_owned()
    }};
}

/// Present a refresh token: the successor, or the error code.
macro_rules! refresh {
    ($f:expr, $app:expr, $client:expr, $token:expr) => {{
        let (_, body) = post_token!($app, $f.tenant_id, refresh_body($client, $token, ""));
        match body["refresh_token"].as_str() {
            Some(successor) => Ok(successor.to_owned()),
            None => Err(body["error"].as_str().unwrap_or_default().to_owned()),
        }
    }};
}

/// The `response` of every refresh-replay audit row, in order.
async fn replay_responses(f: &Fixture) -> Vec<String> {
    let mut res =
        f.db.query(
            "SELECT VALUE metadata.response FROM \
             (SELECT metadata, timestamp FROM audit_log \
              WHERE action = 'oauth2.refresh_token_replayed' ORDER BY timestamp)",
        )
        .await
        .unwrap();
    res.take(0).unwrap()
}

async fn run(f: &Fixture, statement: &str) {
    f.db.query(statement).await.unwrap().check().unwrap();
}

#[actix_web::test]
async fn ta08_a_replayed_device_refresh_token_ends_its_family_only() {
    let f = setup().await;
    let app = test_app!(f);
    let client = refreshing_client(&f, "ta08-tv").await;
    let first = enrol_device!(f, app, &client);
    let other_device = enrol_device!(f, app, &client);
    let second = refresh!(f, app, &client, &first).unwrap();
    let third = refresh!(f, app, &client, &second).unwrap();

    assert_eq!(
        refresh!(f, app, &client, &first),
        Err("invalid_grant".into())
    );
    assert_eq!(
        refresh!(f, app, &client, &third),
        Err("invalid_grant".into()),
        "the live successor of a replayed token"
    );
    assert_eq!(replay_responses(&f).await, ["revoked_family"]);
    assert!(
        refresh!(f, app, &client, &other_device).is_ok(),
        "the same user's other device keeps its grant"
    );
}

/// Rows that 1.9.0 wrote name no family and no successor. A replay ends every
/// grant that the user gave this client's devices before the upgrade, whether
/// or not it was rotated since, and nothing else.
#[actix_web::test]
async fn ta08_a_replay_of_a_1_9_0_row_leaves_no_live_successor() {
    let f = setup().await;
    // More requests than a client first seen late in a minute may send.
    let app = test_app!(
        f,
        RateLimitConfig {
            token_per_min: 100_000,
            ..RateLimitConfig::default()
        }
    );
    let client = refreshing_client(&f, "ta08-old-tv").await;
    let other_client = refreshing_client(&f, "ta08-old-radio").await;
    for rotated_after_the_upgrade in [false, true] {
        let first = enrol_device!(f, app, &client);
        let radio = enrol_device!(f, app, &other_client);
        let mut latest = refresh!(f, app, &client, &first).unwrap();
        run(&f, "UPDATE oauth2_refresh_token UNSET family_id").await;
        let new_device = enrol_device!(f, app, &client);
        if rotated_after_the_upgrade {
            latest = refresh!(f, app, &client, &latest).unwrap();
        }

        assert!(refresh!(f, app, &client, &first).is_err());
        assert_eq!(
            refresh!(f, app, &client, &latest),
            Err("invalid_grant".into()),
            "rotated after the upgrade: {rotated_after_the_upgrade}"
        );
        refresh!(f, app, &client, &new_device).expect("a grant made after the upgrade");
        refresh!(f, app, &other_client, &radio).expect("another client's grant");
    }
}

/// N-096: the loser of two overlapping refreshes of one token. The event is
/// the winner: it retires the token after this request read it as live.
#[actix_web::test]
async fn ta08_a_lost_concurrent_refresh_is_a_replay() {
    let f = setup().await;
    let app = test_app!(f);
    let client = refreshing_client(&f, "ta08-racing-tv").await;
    let first = enrol_device!(f, app, &client);
    let winners = refresh!(f, app, &client, &first).unwrap();
    // Before the retirement: `first` is live again beside the winner's token.
    run(
        &f,
        &format!(
            "LET $first = (SELECT VALUE id FROM oauth2_refresh_token WHERE revoked = true); \
             UPDATE $first SET revoked = false, rotated_at = NONE; \
             DEFINE EVENT ta08_winner ON TABLE oauth2_refresh_token WHEN $event = 'CREATE' THEN {{ \
                 UPDATE oauth2_refresh_token SET revoked = true, rotated_at = time::now() \
                     WHERE token_hash = '{}'; }}",
            axiam_auth::token::hash_refresh_token(&first)
        ),
    )
    .await;
    assert_eq!(
        refresh!(f, app, &client, &first),
        Err("invalid_grant".into())
    );
    assert_eq!(refresh_token_rows(&f).await, 3, "the loser wrote its own");
    assert_eq!(live_refresh_token_rows(&f).await, 0);
    assert!(refresh!(f, app, &client, &winners).is_err());
    assert_eq!(replay_responses(&f).await, ["revoked_family"]);
}

/// A replay's revocation that runs while the successor is being written: it
/// revokes the predecessor and cannot see the successor yet. The rotation then
/// finds its predecessor gone and takes the successor back.
#[actix_web::test]
async fn ta08_a_successor_written_during_the_revocation_does_not_survive() {
    let f = setup().await;
    let app = test_app!(f);
    let client = refreshing_client(&f, "ta08-revoked-tv").await;
    let first = enrol_device!(f, app, &client);
    run(
        &f,
        "DEFINE EVENT ta08_revocation ON TABLE oauth2_refresh_token \
         WHEN $event = 'CREATE' THEN { \
             UPDATE oauth2_refresh_token SET revoked = true WHERE id != $after.id; }",
    )
    .await;
    assert_eq!(
        refresh!(f, app, &client, &first),
        Err("invalid_grant".into())
    );
    assert_eq!(refresh_token_rows(&f).await, 2, "the successor was written");
    assert_eq!(live_refresh_token_rows(&f).await, 0, "and taken back");
    assert!(
        replay_responses(&f).await.is_empty(),
        "a token revoked and not rotated is no replay"
    );
}

/// The same races without a stand-in: a replay beside a rotation of the live
/// token, and one token sent twice at once. However they interleave, nothing
/// of the family is left.
#[actix_web::test]
async fn ta08_no_interleaving_leaves_a_live_token() {
    let f = setup().await;
    // A request the limiter refuses never reaches the grant, and a client first
    // seen late in a minute has little of its allowance left.
    let app = test_app!(
        f,
        RateLimitConfig {
            token_per_min: 100_000,
            ..RateLimitConfig::default()
        }
    );
    let client = refreshing_client(&f, "ta08-busy-tv").await;
    for round in 0..5 {
        let first = enrol_device!(f, app, &client);
        let second = refresh!(f, app, &client, &first).unwrap();
        let (_, replay): (Result<String, String>, Result<String, String>) =
            tokio::join!(async { refresh!(f, app, &client, &second) }, async {
                refresh!(f, app, &client, &first)
            });
        assert_eq!(replay, Err("invalid_grant".into()));
        assert_eq!(live_refresh_token_rows(&f).await, 0, "replay, {round}");

        let token = enrol_device!(f, app, &client);
        let (a, b): (Result<String, String>, Result<String, String>) =
            tokio::join!(async { refresh!(f, app, &client, &token) }, async {
                refresh!(f, app, &client, &token)
            });
        let refused = Err("invalid_grant".to_owned());
        assert!(
            a == refused || b == refused,
            "one token, two successors: {a:?} {b:?}"
        );
        assert_eq!(live_refresh_token_rows(&f).await, 0, "twice, {round}");
    }
}

/// A dead token in the hands of another client of the tenant signs nobody out.
#[actix_web::test]
async fn ta08_a_replay_by_another_client_leaves_the_device_signed_in() {
    let f = setup().await;
    let app = test_app!(f);
    let client = refreshing_client(&f, "ta08-owner").await;
    let stranger = refreshing_client(&f, "ta08-stranger").await;
    let first = enrol_device!(f, app, &client);
    let second = refresh!(f, app, &client, &first).unwrap();
    assert_eq!(
        refresh!(f, app, &stranger, &first),
        Err("invalid_grant".into())
    );
    assert_eq!(replay_responses(&f).await, ["refused_unverified_presenter"]);
    assert!(refresh!(f, app, &client, &second).is_ok());
}

const ISSUER: &str = "https://id.test.example";

/// A `private_key_jwt` client assertion for `client_id`.
fn client_assertion(key: &ProofKey, client_id: &str) -> String {
    let header: jsonwebtoken::Header =
        serde_json::from_value(serde_json::json!({ "alg": "EdDSA" })).unwrap();
    let now = Utc::now().timestamp();
    let assertion = jsonwebtoken::encode(
        &header,
        &serde_json::json!({
            "iss": client_id, "sub": client_id, "aud": ISSUER,
            "iat": now, "exp": now + 60, "jti": Uuid::new_v4().to_string(),
        }),
        &key.encoding,
    )
    .unwrap();
    format!(
        "&client_assertion_type={}&client_assertion={assertion}",
        urlencoding("urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
    )
}

/// FAPI 2.0: a `fapi2` device client must meet `fapi::enforce_token_request`
/// at the poll as at every other grant — strong client authentication
/// (`private_key_jwt` here), and the sender constraint its registration names
/// (a DPoP proof, refused `invalid_dpop_proof` without one, the grant not
/// spent). A `fapi2` row edited onto a shared secret is refused even with the
/// right secret.
#[actix_web::test]
async fn a_fapi2_device_client_must_meet_the_profile_at_the_poll() {
    let f = setup().await;
    let mut state = AppState::for_test(f.db.clone(), f.auth.clone());
    state.oauth2.token_service =
        state
            .oauth2
            .token_service
            .clone()
            .with_assertion_verifier(Arc::new(
                axiam_oauth2::private_key_jwt::JwksAssertionVerifier::new(
                    axiam_federation::jwks_cache::JwksCache::new(),
                    reqwest::Client::new(),
                    axiam_db::repository::SurrealProofReplayRepository::new(f.db.clone()),
                    f.auth.clone(),
                ),
            ));
    let app = test_app_with_state!(f, state);

    let signing = proof_key();
    let jwks = serde_json::json!({ "keys": [signing.jwk.clone()] }).to_string();
    let (client_id, _) = create_device_client(
        &f.db,
        f.tenant_id,
        "fapi-terminal",
        ClientAuthMethod::PrivateKeyJwt,
        |c| {
            c.profile = ClientProfile::Fapi2;
            c.jwks = Some(jwks);
            c.dpop_bound_access_tokens = true;
        },
    )
    .await;

    // The start authenticates the assertion.
    let (status, body) = post_form_with!(
        app,
        "/oauth2/device_authorization",
        f.tenant_id,
        format!("client_id={client_id}&scope=openid"),
        []
    );
    assert_eq!(
        (status, body["error"].as_str()),
        (401, Some("invalid_client")),
        "unexpected answer (body withheld)"
    );
    let (status, body) = post_form_with!(
        app,
        "/oauth2/device_authorization",
        f.tenant_id,
        format!(
            "client_id={client_id}&scope=openid{}",
            client_assertion(&signing, &client_id)
        ),
        []
    );
    assert_eq!(status, 200, "unexpected answer (body withheld)");
    let device_code = body["device_code"].as_str().unwrap().to_owned();
    let user_code = normalize_user_code(body["user_code"].as_str().unwrap());
    let repo = SurrealDeviceGrantRepository::new(f.db.clone());
    assert!(
        repo.decide(f.tenant_id, &user_code, true, f.user_id)
            .await
            .unwrap()
    );

    // Authenticated, but without the DPoP proof the profile requires.
    let (status, body) = post_token!(
        app,
        f.tenant_id,
        poll_body(&client_id, &device_code) + &client_assertion(&signing, &client_id)
    );
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_dpop_proof")),
        "unexpected answer (body withheld)"
    );
    assert_untouched(&f, &device_code, DeviceGrantStatus::Approved).await;

    // Everything the profile asks for: a sender-constrained token.
    let key = proof_key();
    let (status, body) = post_form_with!(
        app,
        "/oauth2/token",
        f.tenant_id,
        poll_body(&client_id, &device_code) + &client_assertion(&signing, &client_id),
        [("DPoP", dpop_proof(&key))]
    );
    assert_eq!(status, 200, "unexpected answer (body withheld)");
    assert_eq!(body["token_type"], "DPoP");
    let claims = decode_unverified(body["access_token"].as_str().unwrap());
    assert_eq!(
        claims["cnf"]["jkt"].as_str(),
        Some(key.jkt.as_str()),
        "{claims}"
    );

    // A `fapi2` row on a shared secret — which registration validation never
    // admits — is refused at the poll even with its secret and a proof.
    let (edited, secret) = create_device_client(
        &f.db,
        f.tenant_id,
        "edited-terminal",
        ClientAuthMethod::ClientSecretPost,
        |c| {
            c.profile = ClientProfile::Fapi2;
            c.dpop_bound_access_tokens = true;
        },
    )
    .await;
    let (device_code, _) = seed_grant_for(&f, &edited, DeviceGrantStatus::Approved, 600, 0).await;
    let (status, body) = post_form_with!(
        app,
        "/oauth2/token",
        f.tenant_id,
        poll_body(&edited, &device_code) + &format!("&client_secret={secret}"),
        [("DPoP", dpop_proof(&key))]
    );
    assert_eq!(
        (status, body["error"].as_str()),
        (401, Some("invalid_client")),
        "unexpected answer (body withheld)"
    );
    assert_untouched(&f, &device_code, DeviceGrantStatus::Approved).await;
}

// ---------------------------------------------------------------------------
// The verification endpoints
// ---------------------------------------------------------------------------

#[actix_web::test]
async fn verification_endpoints_refuse_anonymous_callers() {
    let f = setup().await;
    let app = test_app!(f);

    let req = test::TestRequest::get()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/device/verify?user_code=ANYTHING")
        .to_request();
    assert_eq!(test::call_service(&app, req).await.status().as_u16(), 401);

    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/device/decide")
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .set_json(serde_json::json!({"user_code": "ANYTHING", "approved": true}))
        .to_request();
    assert_eq!(test::call_service(&app, req).await.status().as_u16(), 401);
}

#[actix_web::test]
async fn verify_returns_the_pending_grants_client_and_scopes() {
    let f = setup().await;
    let app = test_app!(f);
    let (_, user_code) = seed_grant(&f, DeviceGrantStatus::Pending, 600).await;
    let token = mint_token(&f);

    let req = test::TestRequest::get()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!("/api/v1/device/verify?user_code={user_code}"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(body["found"], true);
    assert_eq!(body["client_id"], f.client_id);
    assert_eq!(body["scopes"][0], "openid");
}

#[actix_web::test]
async fn verify_answers_identically_for_unknown_expired_and_decided_codes() {
    let f = setup().await;
    let app = test_app!(f);
    let token = mint_token(&f);
    let (_, expired) = seed_grant(&f, DeviceGrantStatus::Pending, -1).await;
    let (_, denied) = seed_grant(&f, DeviceGrantStatus::Denied, 600).await;

    // The three failure modes must be indistinguishable. Anything else turns
    // this page into an oracle for which of the small, human-typable codes an
    // attacker is guessing are live.
    for code in [expired.as_str(), denied.as_str(), "ZZZZ9999"] {
        let req = test::TestRequest::get()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri(&format!("/api/v1/device/verify?user_code={code}"))
            .insert_header(("Authorization", format!("Bearer {token}")))
            .to_request();
        let resp = test::call_service(&app, req).await;
        assert_eq!(resp.status().as_u16(), 200, "code {code}");
        let body: Value = test::read_body_json(resp).await;
        assert_eq!(body["found"], false, "code {code} leaked its state");
        assert!(
            body.get("client_id").is_none(),
            "code {code} leaked a client"
        );
    }
}

#[actix_web::test]
async fn approving_lets_the_device_collect_its_tokens() {
    let f = setup().await;
    let app = test_app!(f);
    let (device_code, user_code) = seed_grant(&f, DeviceGrantStatus::Pending, 600).await;
    let token = token_in_session(&f, live_session(&f.db, f.tenant_id, f.user_id).await);

    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/device/decide")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .set_json(serde_json::json!({"user_code": user_code, "approved": true}))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(body["ok"], true);

    // End to end: the poll that was answering `authorization_pending` a moment
    // ago now returns tokens.
    let (status, tokens) = post_token!(app, f.tenant_id, poll_body(&f.client_id, &device_code));
    assert_eq!(status, 200, "the post-approval poll returns tokens");
    assert!(!tokens["access_token"].as_str().unwrap().is_empty());
}

#[actix_web::test]
async fn deciding_twice_reports_failure_rather_than_overwriting() {
    let f = setup().await;
    let app = test_app!(f);
    let (_, user_code) = seed_grant(&f, DeviceGrantStatus::Pending, 600).await;
    let token = token_in_session(&f, live_session(&f.db, f.tenant_id, f.user_id).await);

    let decide = |approved: bool| {
        let token = token.clone();
        let user_code = user_code.clone();
        test::TestRequest::post()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri("/api/v1/device/decide")
            .insert_header(("Authorization", format!("Bearer {token}")))
            .insert_header(("X-CSRF-Token", CSRF_TOKEN))
            .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
            .set_json(serde_json::json!({"user_code": user_code, "approved": approved}))
            .to_request()
    };

    let body: Value = test::read_body_json(test::call_service(&app, decide(false)).await).await;
    assert_eq!(body["ok"], true);
    // A refusal is final. Re-deciding must not flip it to an approval.
    let body: Value = test::read_body_json(test::call_service(&app, decide(true)).await).await;
    assert_eq!(body["ok"], false);
}

/// A relying party that holds a user's access token — one AXIAM minted for it
/// through the authorization-code grant — starts a device authorization for a
/// device client it controls, so it knows the user code. That token is not a
/// console sign-in: it can neither read the grant nor approve or refuse it
/// (T-447, the rule the CIBA approval routes apply). The user's own console
/// sign-in still can.
#[actix_web::test]
async fn a_token_minted_for_a_client_cannot_verify_or_approve_a_device() {
    let f = setup().await;
    let app = test_app!(f);
    let console = token_in_session(&f, live_session(&f.db, f.tenant_id, f.user_id).await);
    let client_held = redeem_code_grant_token(&f, &app, &console).await;

    let (_, user_code) = seed_grant(&f, DeviceGrantStatus::Pending, 600).await;
    let verify = |token: &str| {
        test::TestRequest::get()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri(&format!("/api/v1/device/verify?user_code={user_code}"))
            .insert_header(("Authorization", format!("Bearer {token}")))
            .to_request()
    };
    let decide = |token: &str, approved: bool| {
        test::TestRequest::post()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri("/api/v1/device/decide")
            .insert_header(("Authorization", format!("Bearer {token}")))
            .insert_header(("X-CSRF-Token", CSRF_TOKEN))
            .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
            .set_json(serde_json::json!({"user_code": user_code, "approved": approved}))
            .to_request()
    };

    let resp = test::call_service(&app, verify(&client_held)).await;
    assert_eq!(
        resp.status().as_u16(),
        403,
        "a client's token read the grant"
    );
    for approved in [true, false] {
        let resp = test::call_service(&app, decide(&client_held, approved)).await;
        assert_eq!(
            resp.status().as_u16(),
            403,
            "a client's token decided approved={approved}"
        );
    }

    // The grant is untouched: the console sign-in still finds it pending and
    // approves it.
    let body: Value = test::read_body_json(test::call_service(&app, verify(&console)).await).await;
    assert_eq!(body["found"], true);
    let body: Value =
        test::read_body_json(test::call_service(&app, decide(&console, true)).await).await;
    assert_eq!(body["ok"], true);
}

/// Register a confidential authorization-code client, authorize it with the
/// user's console sign-in and redeem the code: the access token AXIAM mints
/// for that client in the user's name.
async fn redeem_code_grant_token(
    f: &Fixture,
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
    console: &str,
) -> String {
    let redirect_uri = "https://rp.example.com/callback";
    let (client, secret) = SurrealOAuth2ClientRepository::new(f.db.clone())
        .create(CreateOAuth2Client {
            tenant_id: f.tenant_id,
            name: "relying-party".into(),
            redirect_uris: vec![redirect_uri.into()],
            grant_types: vec!["authorization_code".into()],
            scopes: vec!["openid".into()],
            post_logout_redirect_uris: Vec::new(),
            backchannel_logout_uri: None,
            require_par: false,
            profile: axiam_core::models::oauth2_client::ClientProfile::Standard,
            token_endpoint_auth_method:
                axiam_core::models::oauth2_client::ClientAuthMethod::ClientSecretPost,
            tls_client_auth_subject_dn: None,
            tls_client_auth_san_dns: None,
            tls_client_auth_san_uri: None,
            self_signed_tls_client_auth_thumbprints: vec![],
            tls_client_certificate_bound_access_tokens: false,
            jwks: None,
            jwks_uri: None,
            dpop_bound_access_tokens: false,
            dpop_require_nonce: false,
            authn_request_params: AuthnRequestParamsMode::Ignore,
            browser_sso: false,
            allowed_resources: Vec::new(),
            managed_by: axiam_core::models::oauth2_client::ManagedBy::Admin,
            registered_with_initial_access_token: false,
            ciba: Default::default(),
            default_idp: None,
            id_token_signed_response_alg: None,
        })
        .await
        .unwrap();

    let req = test::TestRequest::get()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!(
            "/oauth2/authorize?response_type=code&client_id={}&redirect_uri={redirect_uri}&scope=openid",
            client.client_id
        ))
        .insert_header(("Authorization", format!("Bearer {console}")))
        .to_request();
    let resp = test::call_service(app, req).await;
    assert_eq!(resp.status().as_u16(), 302, "authorize must redirect");
    let location = resp.headers().get("Location").unwrap().to_str().unwrap();
    let code = url::Url::parse(location)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .expect("a code in the redirect");

    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!("/oauth2/token?tenant_id={}", f.tenant_id))
        .insert_header(("content-type", "application/x-www-form-urlencoded"))
        .set_payload(format!(
            "grant_type=authorization_code&code={code}&redirect_uri={redirect_uri}\
             &client_id={}&client_secret={secret}",
            client.client_id
        ))
        .to_request();
    let resp = test::call_service(app, req).await;
    assert_eq!(resp.status().as_u16(), 200, "the code redeems");
    let body: Value = test::read_body_json(resp).await;
    let token = body["access_token"].as_str().unwrap().to_owned();
    assert_eq!(
        decode_unverified(&token)["client_id"],
        client.client_id,
        "the token is the relying party's"
    );
    token
}

fn decode_unverified(jwt: &str) -> Value {
    use base64::Engine;
    let payload = jwt.split('.').nth(1).expect("a JWT has a payload");
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

// ---------------------------------------------------------------------------
// Discovery
// ---------------------------------------------------------------------------

#[actix_web::test]
async fn discovery_advertises_the_device_endpoint_and_grant() {
    let f = setup().await;
    let app = test_app!(f);

    let req = test::TestRequest::get()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/.well-known/openid-configuration")
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);
    let body: Value = test::read_body_json(resp).await;

    // A device that can read discovery is precisely the client that cannot be
    // told the URL out of band.
    assert_eq!(
        body["device_authorization_endpoint"],
        "https://id.test.example/oauth2/device_authorization"
    );
    let grants: Vec<String> =
        serde_json::from_value(body["grant_types_supported"].clone()).unwrap();
    assert!(
        grants.iter().any(|g| g == DEVICE_CODE_GRANT_TYPE),
        "discovery advertises {grants:?}, missing {DEVICE_CODE_GRANT_TYPE}"
    );
}

/// Minimal `application/x-www-form-urlencoded` escaping for the one value in
/// these tests that needs it — the grant-type URN's colons.
fn urlencoding(s: &str) -> String {
    s.replace(':', "%3A")
}

// ---------------------------------------------------------------------------
// A public client behind a reverse proxy (#685, D-3)
//
// There is no per-`(client_id, address)` bucket for a credential-less token
// request: the route's own limiter is the answer, `429 rate_limit_exceeded`.
// The device grant's poll-interval `slow_down` is a different answer, tested
// last.
// ---------------------------------------------------------------------------

/// The route limiters' allowance in these tests.
const ROUTE_TOKEN_PER_MIN: u32 = 3;

/// A forwarded address the flood comes from, and another a device sits at.
/// Both reach the server through the same reverse proxy, [`TEST_PEER`].
const ADDRESS_A: &str = "198.51.100.9";
const ADDRESS_B: &str = "203.0.113.7";

/// An app whose `/oauth2/token` route limiters allow [`ROUTE_TOKEN_PER_MIN`]
/// and whose handler state is the shipped one, so a `429` below can only be
/// the route's.
macro_rules! low_route_limit_app {
    ($f:expr) => {{
        let state = AppState::for_test($f.db.clone(), $f.auth.clone());
        test::init_service(
            App::new()
                .app_data(web::Data::new($f.auth.clone()))
                .app_data(web::Data::new(state))
                .app_data(web::Data::new(
                    Arc::new(AllowAllAuthzChecker) as Arc<dyn AuthzChecker>
                ))
                .configure(|cfg| {
                    register_api_v1_routes::<TestDb>(
                        cfg,
                        &RateLimitConfig {
                            token_per_min: ROUTE_TOKEN_PER_MIN,
                            ..RateLimitConfig::default()
                        },
                    )
                }),
        )
        .await
    }};
}

/// As [`post_token!`], through the proxy at [`TEST_PEER`], which appended
/// `xff` (`X-Forwarded-For`, exactly as received by the server).
macro_rules! post_token_via_proxy {
    ($app:expr, $tenant_id:expr, $body:expr, $xff:expr) => {{
        let req = test::TestRequest::post()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri(&format!("/oauth2/token?tenant_id={}", $tenant_id))
            .insert_header(("content-type", "application/x-www-form-urlencoded"))
            .insert_header(("X-Forwarded-For", $xff))
            .set_payload($body.to_string())
            .to_request();
        let resp = test::call_service(&$app, req).await;
        let status = resp.status().as_u16();
        let body: Value = test::read_body_json(resp).await;
        (status, body)
    }};
}

/// A token request naming the fixture's public client and carrying no
/// credential: what an unauthenticated caller can send for any public client.
fn credential_less_body(client_id: &str) -> String {
    format!("grant_type=authorization_code&code=guess&code_verifier=guess&client_id={client_id}")
}

/// #685: a credential-less flood from one address against one public client
/// meets the route limiter's `429 rate_limit_exceeded` — and no request of the
/// flood, before or after the limit, is answered `slow_down`.
#[actix_web::test]
async fn a_credential_less_flood_from_one_address_meets_rate_limit_exceeded() {
    let f = setup().await;
    let app = low_route_limit_app!(f);
    let mut limited = None;
    for _ in 0..(ROUTE_TOKEN_PER_MIN * 20) {
        let (status, body) = post_token_via_proxy!(
            app,
            f.tenant_id,
            credential_less_body(&f.client_id),
            ADDRESS_A
        );
        assert_ne!(
            body["error"].as_str(),
            Some("slow_down"),
            "a public client's token request is never answered slow_down by a bucket"
        );
        if status == 429 {
            limited = Some(body);
            break;
        }
        assert_eq!(status, 400, "the grant refuses the guessed code");
    }
    let body = limited.expect("the route limiter never refused the flood");
    assert_eq!(body["error"].as_str(), Some("rate_limit_exceeded"));
}

/// Behind one proxy, an address that spends the route's allowance spends its
/// own: another address's device poll for the same public client is answered
/// by the grant, not `429`.
#[actix_web::test]
async fn a_flood_from_one_address_does_not_limit_another_addresss_device() {
    let f = setup().await;
    let app = low_route_limit_app!(f);
    let mut limited = false;
    for _ in 0..(ROUTE_TOKEN_PER_MIN * 20) {
        let (status, _) = post_token_via_proxy!(
            app,
            f.tenant_id,
            credential_less_body(&f.client_id),
            ADDRESS_A
        );
        if status == 429 {
            limited = true;
            break;
        }
    }
    assert!(limited, "the flooding address is limited");

    let (device_code, _) = seed_grant(&f, DeviceGrantStatus::Pending, 600).await;
    let (status, body) = post_token_via_proxy!(
        app,
        f.tenant_id,
        poll_body(&f.client_id, &device_code),
        ADDRESS_B
    );
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("authorization_pending")),
        "the device at another address polls through"
    );
}

/// The device grant's own `slow_down` (RFC 8628 §3.5) is unchanged: a poll
/// faster than the grant's interval is a `400 slow_down`, not a `429`.
#[actix_web::test]
async fn a_device_polling_faster_than_its_interval_is_still_told_slow_down() {
    let f = setup().await;
    let app = test_app!(f);
    let (device_code, _) = seed_grant(&f, DeviceGrantStatus::Pending, 600).await;
    let (status, body) = post_token_via_proxy!(
        app,
        f.tenant_id,
        poll_body(&f.client_id, &device_code),
        ADDRESS_B
    );
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("authorization_pending"))
    );
    let (status, body) = post_token_via_proxy!(
        app,
        f.tenant_id,
        poll_body(&f.client_id, &device_code),
        ADDRESS_B
    );
    assert_eq!((status, body["error"].as_str()), (400, Some("slow_down")));
}

// ---------------------------------------------------------------------------
// A confidential device client made public by the admin PUT (#675, D-4)
// ---------------------------------------------------------------------------

/// The stored row behind a `client_id`.
async fn stored_client(
    f: &Fixture,
    client_id: &str,
) -> axiam_core::models::oauth2_client::OAuth2Client {
    SurrealOAuth2ClientRepository::new(f.db.clone())
        .get_by_client_id(f.tenant_id, client_id)
        .await
        .unwrap()
}

/// `PUT /api/v1/oauth2-clients/{id}` with `patch`, as an administrator.
macro_rules! put_client {
    ($app:expr, $f:expr, $id:expr, $patch:expr) => {{
        let req = test::TestRequest::put()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri(&format!("/api/v1/oauth2-clients/{}", $id))
            .insert_header(("Authorization", format!("Bearer {}", mint_token(&$f))))
            .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
            .insert_header(("X-CSRF-Token", CSRF_TOKEN))
            .set_json($patch)
            .to_request();
        let resp = test::call_service(&$app, req).await;
        let status = resp.status().as_u16();
        let body = test::read_body(resp).await;
        (
            status,
            serde_json::from_slice::<Value>(&body).unwrap_or(Value::Null),
        )
    }};
}

/// The audit rows of conversions to public written for `client_id`.
async fn conversion_rows(f: &Fixture, client_id: &str) -> Vec<Value> {
    let mut result =
        f.db.query(
            "SELECT action, outcome, metadata FROM audit_log \
             WHERE action = $action AND metadata.client_id = $client_id",
        )
        .bind((
            "action",
            axiam_api_rest::handlers::oauth2_clients::CLIENT_CONVERTED_TO_PUBLIC_ACTION,
        ))
        .bind(("client_id", client_id.to_owned()))
        .await
        .unwrap();
    result.take(0).unwrap()
}

/// The 1.0.x quickstart's shape: a device client registered with the default
/// `client_secret_post`, whose devices send `client_id` alone and are refused
/// since #635. The `PUT` makes it public, clears the hash in the same write,
/// writes one audit row naming the conversion, and the device flow then runs
/// end to end on `client_id` alone; the old secret is refused like any other
/// credential a public client presents.
///
/// #749 (R111W3-01) — what the client was issued while confidential does not
/// survive the conversion: a refresh token minted with the secret is
/// `invalid_grant` afterwards (it would otherwise redeem on `client_id`
/// alone), a pending device grant is gone, and the audit row counts both. A
/// device flow run after the conversion refreshes.
#[actix_web::test]
async fn a_confidential_device_client_converts_to_public_and_its_flow_needs_only_its_client_id() {
    let f = setup().await;
    let app = test_app!(f);
    let (client_id, secret) = create_device_client(
        &f.db,
        f.tenant_id,
        "quickstart-device",
        ClientAuthMethod::ClientSecretPost,
        |c| c.grant_types.push("refresh_token".into()),
    )
    .await;
    let before = stored_client(&f, &client_id).await;
    assert!(!before.client_secret_hash.is_empty());

    // While confidential: a flow run with the secret yields a refresh token
    // that redeems only with the secret, and another device's start is pending.
    let secret_param = format!("&client_secret={}", urlencoding(&secret));
    let (approved, _) = seed_grant_for(&f, &client_id, DeviceGrantStatus::Approved, 600, 0).await;
    let (status, body) = post_token!(
        app,
        f.tenant_id,
        poll_body(&client_id, &approved) + &secret_param
    );
    assert_eq!(status, 200, "unexpected answer (body withheld)");
    let confidential_era = body["refresh_token"].as_str().unwrap().to_owned();
    let (status, body) = post_token!(
        app,
        f.tenant_id,
        refresh_body(&client_id, &confidential_era, "")
    );
    assert_eq!(
        (status, body["error"].as_str()),
        (401, Some("invalid_client"))
    );
    let (pending, _) = seed_grant_for(&f, &client_id, DeviceGrantStatus::Pending, 600, 0).await;

    // Before: the device's own request is refused.
    let (status, body) = post_form_with!(
        app,
        "/oauth2/device_authorization",
        f.tenant_id,
        format!("client_id={client_id}&scope=openid"),
        []
    );
    assert_eq!(
        (status, body["error"].as_str()),
        (401, Some("invalid_client"))
    );

    let (status, body) = put_client!(
        app,
        f,
        before.id,
        serde_json::json!({ "token_endpoint_auth_method": "none" })
    );
    assert_eq!(status, 200, "unexpected answer (body withheld)");
    assert_eq!(body["token_endpoint_auth_method"], "none");
    assert!(
        body.get("client_secret").is_none(),
        "the client secret was echoed"
    );
    let after = stored_client(&f, &client_id).await;
    assert!(after.token_endpoint_auth_method.is_public());
    assert_eq!(
        after.client_secret_hash, "",
        "the secret is cleared in the write that makes the client public"
    );
    assert_eq!(
        after.client_id, client_id,
        "the devices keep their client_id"
    );

    let rows = conversion_rows(&f, &client_id).await;
    assert_eq!(
        rows.len(),
        1,
        "one audit row names the conversion: {rows:?}"
    );
    assert_eq!(rows[0]["metadata"]["from"], "client_secret_post");
    assert_eq!(rows[0]["metadata"]["to"], "none");
    assert_eq!(rows[0]["metadata"]["refresh_tokens_revoked"], 1);
    assert_eq!(
        rows[0]["metadata"]["device_grants_deleted"], 2,
        "the redeemed grant and the pending one"
    );
    assert_eq!(rows[0]["metadata"]["revocation_complete"], true);

    // The confidential-era grants are gone: the refresh token is refused like
    // an unknown one, and the pending device code no longer exists.
    let (status, body) = post_token!(
        app,
        f.tenant_id,
        refresh_body(&client_id, &confidential_era, "")
    );
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_grant")),
        "unexpected answer (body withheld)"
    );
    assert!(
        SurrealDeviceGrantRepository::new(f.db.clone())
            .get_by_device_code_hash(f.tenant_id, &hash_device_code(&pending))
            .await
            .unwrap()
            .is_none()
    );

    // After: the start and the poll on `client_id` alone.
    let (status, body) = post_form_with!(
        app,
        "/oauth2/device_authorization",
        f.tenant_id,
        format!("client_id={client_id}&scope=openid"),
        []
    );
    assert_eq!(status, 200, "unexpected answer (body withheld)");
    let device_code = body["device_code"].as_str().unwrap().to_owned();
    let user_code = normalize_user_code(body["user_code"].as_str().unwrap());
    assert!(
        SurrealDeviceGrantRepository::new(f.db.clone())
            .decide(f.tenant_id, &user_code, true, f.user_id)
            .await
            .unwrap()
    );

    // The secret it held is now a credential on a public client: refused, and
    // the approved grant is left as it was.
    let (status, body) = post_token!(
        app,
        f.tenant_id,
        poll_body(&client_id, &device_code) + &format!("&client_secret={secret}")
    );
    assert_eq!(
        (status, body["error"].as_str()),
        (401, Some("invalid_client"))
    );
    assert_untouched(&f, &device_code, DeviceGrantStatus::Approved).await;

    let (status, body) = post_token!(app, f.tenant_id, poll_body(&client_id, &device_code));
    assert_eq!(status, 200, "unexpected answer (body withheld)");
    assert!(!body["access_token"].as_str().unwrap().is_empty());

    // A refresh token issued after the conversion refreshes on `client_id`.
    let (status, body) = post_token!(
        app,
        f.tenant_id,
        refresh_body(&client_id, body["refresh_token"].as_str().unwrap(), "")
    );
    assert_eq!(status, 200, "unexpected answer (body withheld)");
    assert!(!body["access_token"].as_str().unwrap().is_empty());
}

/// Every other conversion stays refused, and a refusal writes nothing: a
/// client that also holds `client_credentials` or CIBA, a client that tries to
/// shed such a grant in the same request, a client without the device grant,
/// and the converse — a public device client made confidential.
#[actix_web::test]
async fn every_other_change_across_the_public_line_is_still_refused() {
    let f = setup().await;
    let app = test_app!(f);

    let mut cases = Vec::new();
    for (name, grants, patch) in [
        (
            "with-client-credentials",
            vec![DEVICE_CODE_GRANT_TYPE, "client_credentials"],
            serde_json::json!({ "token_endpoint_auth_method": "none" }),
        ),
        (
            "with-ciba",
            vec![
                DEVICE_CODE_GRANT_TYPE,
                axiam_core::models::ciba::CIBA_GRANT_TYPE,
            ],
            serde_json::json!({ "token_endpoint_auth_method": "none" }),
        ),
        (
            "shedding-client-credentials",
            vec![DEVICE_CODE_GRANT_TYPE, "client_credentials"],
            serde_json::json!({
                "token_endpoint_auth_method": "none",
                "grant_types": [DEVICE_CODE_GRANT_TYPE],
            }),
        ),
        (
            "refresh-only",
            vec!["refresh_token"],
            serde_json::json!({ "token_endpoint_auth_method": "none" }),
        ),
    ] {
        let (client_id, _) = create_device_client(
            &f.db,
            f.tenant_id,
            name,
            ClientAuthMethod::ClientSecretPost,
            |c| {
                c.grant_types = grants.iter().map(|g| (*g).to_owned()).collect();
                if c.grant_types
                    .iter()
                    .any(|g| g == axiam_core::models::ciba::CIBA_GRANT_TYPE)
                {
                    c.ciba.backchannel_token_delivery_mode =
                        Some(axiam_core::models::ciba::CibaDeliveryMode::Poll);
                }
            },
        )
        .await;
        cases.push((client_id, patch));
    }
    // The converse: the fixture's public device client.
    cases.push((
        f.client_id.clone(),
        serde_json::json!({ "token_endpoint_auth_method": "client_secret_post" }),
    ));

    for (client_id, patch) in cases {
        let before = stored_client(&f, &client_id).await;
        let (status, body) = put_client!(app, f, before.id, patch.clone());
        assert_eq!(status, 400, "{client_id} {patch}");
        assert!(
            body.to_string()
                .contains("token_endpoint_auth_method cannot be changed"),
            "refused by the public-line rule, not another"
        );
        let after = stored_client(&f, &client_id).await;
        assert_eq!(
            after.token_endpoint_auth_method, before.token_endpoint_auth_method,
            "{patch}"
        );
        assert_eq!(after.client_secret_hash, before.client_secret_hash);
        assert_eq!(after.grant_types, before.grant_types);
        assert!(conversion_rows(&f, &client_id).await.is_empty());
    }
}

/// D-12 (#758 (c)): the request row's `authenticated` is the session
/// extractor's verdict. A device-grant token is validly signed, so the audit
/// middleware names its subject — but `ConsoleSignIn` refuses it `403` at the
/// verification page, and the row says `authenticated: false` with the denial;
/// the console sign-in on the same route stays `authenticated: true`.
#[actix_web::test]
async fn a_refused_device_token_is_recorded_unauthenticated_at_the_verify_page() {
    use axiam_core::models::audit::AuditOutcome;
    use axiam_core::repository::{AuditLogFilter, AuditLogRepository, Pagination};
    use axiam_db::repository::SurrealAuditLogRepository;

    let f = setup().await;
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(f.auth.clone()))
            .app_data(web::Data::new(AppState::for_test(
                f.db.clone(),
                f.auth.clone(),
            )))
            .app_data(web::Data::new(
                Arc::new(AllowAllAuthzChecker) as Arc<dyn AuthzChecker>
            ))
            .wrap(axiam_audit::middleware::AuditMiddleware::spawn(
                SurrealAuditLogRepository::new(f.db.clone()),
            ))
            .configure(|cfg| register_api_v1_routes::<TestDb>(cfg, &RateLimitConfig::default())),
    )
    .await;
    let (device_code, _) = seed_grant_with_interval(&f, DeviceGrantStatus::Approved, 600, 0).await;
    let (status, body) = post_token!(app, f.tenant_id, poll_body(&f.client_id, &device_code));
    assert_eq!(status, 200, "device token poll refused");
    let device_token = body["access_token"].as_str().unwrap().to_owned();
    let console = mint_token(&f);
    let (_, user_code) = seed_grant(&f, DeviceGrantStatus::Pending, 600).await;

    let mut statuses = Vec::new();
    for token in [&device_token, &console] {
        let resp = test::call_service(
            &app,
            test::TestRequest::get()
                .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
                .uri(&format!("/api/v1/device/verify?user_code={user_code}"))
                .insert_header(("Authorization", format!("Bearer {token}")))
                .to_request(),
        )
        .await;
        statuses.push(resp.status().as_u16());
    }
    assert_eq!(statuses, [403, 200]);

    let repo = SurrealAuditLogRepository::new(f.db.clone());
    let mut rows = Vec::new();
    for _ in 0..100 {
        rows = repo
            .list(
                f.tenant_id,
                AuditLogFilter::default(),
                Pagination::default(),
            )
            .await
            .unwrap()
            .items
            .into_iter()
            .filter(|e| e.action == "GET /api/v1/device/verify")
            .collect();
        if rows.len() >= 2 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(rows.len(), 2, "{rows:?}");
    let by_status = |code: u64| {
        rows.iter()
            .find(|e| e.metadata["http_status"] == code)
            .unwrap_or_else(|| panic!("no row with http_status {code}"))
    };
    let refused = by_status(403);
    assert_eq!(refused.outcome, AuditOutcome::Denied);
    assert_eq!(refused.metadata["authenticated"], false);
    let admitted = by_status(200);
    assert_eq!(admitted.outcome, AuditOutcome::Success);
    assert_eq!(admitted.metadata["authenticated"], true);
    assert_eq!(admitted.actor_id, f.user_id);
}

/// #787, probe A: the verdict is the extractor's on the principal route too.
/// One validly signed token whose session id is not a UUID is refused `401` by
/// `AuthenticatedUser` and by `AuthenticatedPrincipal` alike, and both request
/// rows say `authenticated: false`. Before, only the first did.
#[actix_web::test]
async fn a_refused_token_is_recorded_unauthenticated_on_the_user_and_principal_routes() {
    use axiam_api_rest::extractors::auth::{AuthenticatedPrincipal, AuthenticatedUser};
    use axiam_core::repository::{AuditLogFilter, AuditLogRepository, Pagination};
    use axiam_db::repository::SurrealAuditLogRepository;

    async fn probe_user(_caller: AuthenticatedUser) -> actix_web::HttpResponse {
        actix_web::HttpResponse::Ok().finish()
    }
    async fn probe_principal(_caller: AuthenticatedPrincipal) -> actix_web::HttpResponse {
        actix_web::HttpResponse::Ok().finish()
    }

    let f = setup().await;
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(f.auth.clone()))
            .wrap(axiam_audit::middleware::AuditMiddleware::spawn(
                SurrealAuditLogRepository::new(f.db.clone()),
            ))
            .route("/probe/user", web::get().to(probe_user))
            .route("/probe/principal", web::get().to(probe_principal)),
    )
    .await;
    let token = issue_access_token(
        f.user_id,
        f.tenant_id,
        f.org_id,
        &[],
        &f.auth,
        "not-a-uuid".to_owned(),
        AUD_USER,
    )
    .unwrap();
    for path in ["/probe/user", "/probe/principal"] {
        let resp = test::call_service(
            &app,
            test::TestRequest::get()
                .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
                .uri(path)
                .insert_header(("Authorization", format!("Bearer {token}")))
                .to_request(),
        )
        .await;
        assert_eq!(resp.status().as_u16(), 401, "{path}");
    }

    let repo = SurrealAuditLogRepository::new(f.db.clone());
    let mut rows = Vec::new();
    for _ in 0..100 {
        rows = repo
            .list(
                f.tenant_id,
                AuditLogFilter::default(),
                Pagination::default(),
            )
            .await
            .unwrap()
            .items
            .into_iter()
            .filter(|e| e.action.starts_with("GET /probe/"))
            .collect();
        if rows.len() >= 2 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(rows.len(), 2, "{rows:?}");
    for row in &rows {
        assert_eq!(row.metadata["http_status"], 401, "{row:?}");
        assert_eq!(row.metadata["authenticated"], false, "{}", row.action);
    }
}

// ---------------------------------------------------------------------------
// SB-18 (N17) — `token.pre_issue` on the device grant (audit D-3)
// ---------------------------------------------------------------------------

/// The state the composition root builds: a reactor gate on the device
/// service, and on the shared slot the REST hooks read.
fn state_with_gate(
    f: &Fixture,
    gate: axiam_core::models::reactor::SharedReactorGate,
) -> AppState<TestDb> {
    let mut state = AppState::for_test(f.db.clone(), f.auth.clone());
    state.oauth2.device_authorization_service = state
        .oauth2
        .device_authorization_service
        .clone()
        .with_reactor_gate(gate.clone());
    state.events.reactor_gate = gate;
    state
}

/// The device grant mints an access token, so `token.pre_issue` can refuse it:
/// `invalid_grant`, no access token, no refresh token row.
#[actix_web::test]
async fn a_token_pre_issue_veto_refuses_the_device_grant() {
    let f = setup().await;
    let (gate, seen) = event_gate::denying(&["token.pre_issue"]);
    let app = test_app_with_state!(f, state_with_gate(&f, gate));
    let (device_code, _) = seed_grant_with_interval(&f, DeviceGrantStatus::Approved, 600, 0).await;

    let (status, body) = post_token!(app, f.tenant_id, poll_body(&f.client_id, &device_code));

    assert_eq!(status, 400, "a veto must refuse the poll: {body:?}");
    assert_eq!(body["error"], "invalid_grant", "{body:?}");
    assert!(body.get("access_token").is_none(), "{body:?}");
    assert!(body.get("refresh_token").is_none(), "{body:?}");
    assert_eq!(
        refresh_token_rows(&f).await,
        0,
        "a vetoed device grant left a refresh token behind"
    );
    let calls = event_gate::calls(&seen, "token.pre_issue");
    assert_eq!(
        calls.len(),
        1,
        "the gate was not asked: {:?}",
        event_gate::events(&seen)
    );
    assert_eq!(calls[0]["sub"], f.user_id.to_string());
    assert_eq!(calls[0]["sub_kind"], "user");
    assert_eq!(calls[0]["client_id"], f.client_id);
    assert_eq!(calls[0]["scopes"], serde_json::json!(["openid"]));
}

/// An enriching reactor's claims reach the device token.
#[actix_web::test]
async fn a_token_pre_issue_patch_enriches_the_device_grant() {
    let f = setup().await;
    let (gate, _) = event_gate::enriching(&[("ext.region", "eu")]);
    let app = test_app_with_state!(f, state_with_gate(&f, gate));
    let (device_code, _) = seed_grant_with_interval(&f, DeviceGrantStatus::Approved, 600, 0).await;

    let (status, body) = post_token!(app, f.tenant_id, poll_body(&f.client_id, &device_code));

    assert_eq!(status, 200, "{body:?}");
    let claims =
        axiam_auth::token::validate_access_token(body["access_token"].as_str().unwrap(), &f.auth)
            .expect("the enriched token still validates")
            .0;
    assert_eq!(claims.ext.expect("ext claims")["region"], "eu");
}

// ---------------------------------------------------------------------------
// TA-19 (F-07) — an external client that an administrator gave the device grant
// ---------------------------------------------------------------------------

/// The user approved the device itself, so its refreshes ask for no consent
/// record, those of a row from 1.9.0 neither. A withdrawal ends them.
#[actix_web::test]
async fn f07_a_device_grant_of_an_external_client_needs_no_consent_but_can_be_ended() {
    let f = setup().await;
    axiam_core::repository::SettingsRepository::set_org_settings(
        &axiam_db::repository::SurrealSettingsRepository::new(f.db.clone()),
        f.org_id,
        axiam_core::models::settings::SetOrgSettings {
            dcr_allowed_scopes: vec!["openid".into()],
            ..axiam_core::models::settings::system_defaults()
        },
    )
    .await
    .unwrap();
    let app = test_app!(f);
    let (client, _) = create_device_client(
        &f.db,
        f.tenant_id,
        "self-registered-tv",
        ClientAuthMethod::None,
        |c| {
            c.grant_types.push("refresh_token".into());
            c.managed_by = axiam_core::models::oauth2_client::ManagedBy::Dcr;
        },
    )
    .await;
    let mut token = enrol_device!(f, app, &client);
    for _ in 0..2 {
        run(&f, "UPDATE oauth2_refresh_token UNSET approved_singly").await;
        token = refresh!(f, app, &client, &token).unwrap();
    }

    let (open, _) = seed_grant_for(&f, &client, DeviceGrantStatus::Approved, 600, 0).await;
    axiam_db::SurrealRefreshTokenRepository::new(f.db.clone())
        .revoke_all_for_user_and_client(f.tenant_id, f.user_id, &client)
        .await
        .unwrap();
    assert_eq!(
        refresh!(f, app, &client, &token),
        Err("invalid_grant".into())
    );
    let (status, body) = post_token!(app, f.tenant_id, poll_body(&client, &open));
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_grant"))
    );
}

/// TA-76: the device token is bound to the `resource` the device asked for, so
/// the page is told which service it is. Absent when none was asked.
#[actix_web::test]
async fn ta76_verify_names_the_resource_the_grant_is_bound_to() {
    let f = setup().await;
    let app = test_app!(f);
    let token = mint_token(&f);
    let user_code = generate_user_code();
    SurrealDeviceGrantRepository::new(f.db.clone())
        .create(CreateDeviceGrant {
            tenant_id: f.tenant_id,
            client_id: f.client_id.clone(),
            device_code_hash: hash_device_code("dc-ta76"),
            user_code: normalize_user_code(&user_code),
            scopes: vec!["openid".into()],
            expires_at: Utc::now() + Duration::seconds(600),
            interval_secs: 5,
            resource: Some("https://mcp.example.com/tools".into()),
        })
        .await
        .unwrap();
    let (_, unbound) = seed_grant(&f, DeviceGrantStatus::Pending, 600).await;

    for (code, resource) in [
        (user_code, Some("https://mcp.example.com/tools")),
        (unbound, None),
    ] {
        let req = test::TestRequest::get()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri(&format!("/api/v1/device/verify?user_code={code}"))
            .insert_header(("Authorization", format!("Bearer {token}")))
            .to_request();
        let body: Value = test::read_body_json(test::call_service(&app, req).await).await;
        assert_eq!(body["found"], true);
        assert_eq!(body.get("resource").and_then(Value::as_str), resource);
    }
}
