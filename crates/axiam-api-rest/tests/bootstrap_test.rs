//! Integration tests for the admin bootstrap endpoint.
//!
//! Covers the first-run flow:
//!
//! - `POST /api/v1/admin/bootstrap` creates the organization, the default
//!   tenant AND the first admin user in one call on a fresh, empty database.
//! - After the first admin is created, a later call is refused 403 by the gate
//!   (the first call consumed the setup token); 409 Conflict — the global
//!   `bootstrap_lock` uniqueness invariant — reaches only a concurrent race
//!   loser.
//! - The one-time setup token is always required (SA-01); when
//!   `AXIAM_BOOTSTRAP_ADMIN_EMAIL` is set a mismatching email additionally
//!   returns 403, with the same reason as every other gate refusal.
//! - The mandatory gate refuses bootstrap when no valid setup token is
//!   presented (SECHRD-04 / D-03a).
//! - Two concurrent first-run requests create at most one super-admin
//!   (SECHRD-04 / D-03c).
//! - The newly-bootstrapped admin can authenticate via `/auth/login`.

use std::net::SocketAddr;
use std::sync::OnceLock;
use tokio::sync::Mutex;

use actix_web::{App, test, web};
use axiam_api_rest::RateLimitConfig;
use axiam_api_rest::authz::AuthzChecker;
use axiam_api_rest::register_api_v1_routes;
use axiam_api_rest::state::AppState;
use axiam_auth::config::AuthConfig;
use axiam_authz::AuthorizationEngine;
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::tenant::CreateTenant;
use axiam_core::repository::{OrganizationRepository, TenantRepository};
use axiam_db::repository::{
    SurrealGroupRepository, SurrealOrganizationRepository, SurrealPermissionRepository,
    SurrealResourceRepository, SurrealRoleRepository, SurrealScopeRepository,
    SurrealTenantRepository, SurrealUserRepository,
};
use serde_json::Value;
use std::sync::Arc;
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;

type TestDb = surrealdb::engine::local::Db;

const TEST_PEER: &str = "127.0.0.1:12345";
/// Test-only placeholder password — not a real credential.
const TEST_PASSWORD: &str = "Bootstrap-test-placeholder-password-1"; // gitleaks:allow

// ---------------------------------------------------------------------------
// Global env-mutation lock.
//
// `std::env::set_var` is process-global. Rust 2024 requires `unsafe` for env
// mutation because another thread may be reading env simultaneously. We
// serialize the bootstrap email test with this mutex so it cannot race with
// other tests in the same test binary.
// ---------------------------------------------------------------------------

fn env_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

/// Acquire the env-mutation lock for the duration of a test. Using
/// `tokio::sync::Mutex` is deliberate: the guard is held across `await`
/// points inside the test body, which clippy (rightly) forbids for
/// `std::sync::Mutex`.
async fn env_guard() -> tokio::sync::MutexGuard<'static, ()> {
    env_lock().lock().await
}

// ---------------------------------------------------------------------------
// Shared setup
// ---------------------------------------------------------------------------

fn test_keypair() -> (String, String) {
    // Test-only non-secret Ed25519 key pair used solely for JWT signing in unit tests.
    let pem_header = "-----BEGIN PRIVATE KEY-----"; // nosemgrep: generic.secrets.security.detected-private-key
    let pem_body = "MC4CAQAwBQYDK2VwBCIEINvQFIZqeI5OX7TDEFKcYhLxO5R75FOv/nC4+o+HHPfM";
    let pem_footer = "-----END PRIVATE KEY-----";
    let private_key = format!("{pem_header}\n{pem_body}\n{pem_footer}");
    let public_key = "\
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAcweT2rPwpUxadO56wIhW1XBoMF63aWOE2UMAVsRudhs=
-----END PUBLIC KEY-----"
        .to_owned();
    (private_key, public_key)
}

/// A fresh 32-byte key. Two calls give two different keys, which is what the
/// two OPAQUE slots want.
fn opaque_key() -> [u8; 32] {
    let mut key = [0u8; 32];
    getrandom::fill(&mut key).expect("a CSPRNG");
    key
}

fn test_auth_config() -> AuthConfig {
    let (priv_pem, pub_pem) = test_keypair();
    AuthConfig {
        jwt_private_key_pem: priv_pem,
        jwt_public_key_pem: pub_pem,
        access_token_lifetime_secs: 900,
        jwt_issuer: "axiam-test".into(),
        // Bootstrap runs both halves of an OPAQUE registration itself, so it
        // needs both keys present even though no client is involved. Minted
        // per process rather than written as literals — see
        // `opaque_login_test::keys` for why.
        opaque_session_key: Some(opaque_key()),
        opaque_setup_key: Some(opaque_key()),
        ..AuthConfig::default()
    }
}

fn make_authz(db: &Surreal<TestDb>) -> Arc<dyn AuthzChecker> {
    Arc::new(AuthorizationEngine::new(
        SurrealRoleRepository::new(db.clone()),
        SurrealPermissionRepository::new(db.clone()),
        SurrealResourceRepository::new(db.clone()),
        SurrealScopeRepository::new(db.clone()),
        SurrealGroupRepository::new(db.clone()),
    ))
}

/// Fresh, empty in-memory DB: migrations only, NO organization, tenant, users
/// or seeded roles. The bootstrap handler creates the organization, the default
/// tenant, and seeds permissions/roles itself.
async fn setup_empty_db() -> Surreal<TestDb> {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    db
}

/// Fresh DB pre-seeded with an org + default tenant (no users). Used by the
/// concurrency test so bootstrap's get-or-create reuses them and the only
/// contention under test is the global `bootstrap_lock`.
async fn setup_with_org_tenant() -> (Surreal<TestDb>, Uuid, Uuid) {
    let db = setup_empty_db().await;
    let org = SurrealOrganizationRepository::new(db.clone())
        .create(CreateOrganization {
            name: "Race Org".into(),
            slug: "race-org".into(),
            metadata: None,
        })
        .await
        .unwrap();
    // The organization's own reserved scope — where bootstrap puts the
    // super-admin. Pre-seeding it (rather than an ordinary tenant) keeps the
    // only contention in the race test the global bootstrap lock.
    let tenant = SurrealTenantRepository::new(db.clone())
        .create(CreateTenant::organization_scope(org.id))
        .await
        .unwrap();
    (db, org.id, tenant.id)
}

macro_rules! test_app {
    ($db:expr, $auth:expr, $authz:expr) => {
        test::init_service(
            App::new()
                .app_data(web::Data::new($auth.clone()))
                .app_data(web::Data::new($authz.clone()))
                .app_data(web::Data::new(AppState::for_test(
                    $db.clone(),
                    $auth.clone(),
                )))
                .configure(|cfg| {
                    register_api_v1_routes::<TestDb>(cfg, &RateLimitConfig::default())
                }),
        )
        .await
    };
}

/// The one-time setup token the server logs at first boot (SA-01 / C1).
///
/// Bootstrap always requires it, whether or not `AXIAM_BOOTSTRAP_ADMIN_EMAIL`
/// is set, so every test that bootstraps mints it here — the same routine the
/// server runs at start-up — and sends it as `setup_token`.
async fn first_boot_token(db: &Surreal<TestDb>) -> String {
    axiam_db::mint_bootstrap_setup_token_if_needed(db)
        .await
        .unwrap()
        .expect("a fresh DB must mint a first-boot setup token")
}

/// SA-01 (C1): `AXIAM_BOOTSTRAP_ADMIN_EMAIL` is an additional restriction,
/// never a substitute for the setup token.
#[actix_rt::test]
async fn bootstrap_email_gate_still_requires_setup_token() {
    let _guard = env_guard().await;
    // SAFETY: serialized via env_lock.
    unsafe {
        std::env::set_var("AXIAM_BOOTSTRAP_ADMIN_EMAIL", "gate@example.com");
    }
    let db = setup_empty_db().await;
    let token = first_boot_token(&db).await;

    let no_token = post_bootstrap_status(&db, "gate@example.com", None).await;
    let garbage = post_bootstrap_status(&db, "gate@example.com", Some("garbage")).await;
    let wrong_email = post_bootstrap_status(&db, "other@example.com", Some(&token)).await;
    // Nothing above may have consumed the token or created an admin.
    let right = post_bootstrap_status(&db, "gate@example.com", Some(&token)).await;

    // SAFETY: serialized via env_lock.
    unsafe {
        std::env::remove_var("AXIAM_BOOTSTRAP_ADMIN_EMAIL");
    }
    assert_eq!(no_token, 403, "email set + no token must be 403");
    assert_eq!(garbage, 403, "email set + garbage token must be 403");
    assert_eq!(wrong_email, 403, "valid token + wrong email must be 403");
    assert_eq!(right, 201, "valid token + right email must be 201");
}

/// POST a bootstrap request for `email` with an optional `setup_token` and
/// return the HTTP status and the raw response body. Shared by the SA-01 gate
/// tests that compare refusals byte for byte.
async fn post_bootstrap_raw(
    db: &Surreal<TestDb>,
    email: &str,
    setup_token: Option<&str>,
) -> (u16, Vec<u8>) {
    let auth = test_auth_config();
    let authz = make_authz(db);
    let app = test_app!(db.clone(), auth, authz);
    let mut body = serde_json::json!({
        "organization_name": "Gate Org",
        "email": email,
        "username": "gateadmin",
        "password": TEST_PASSWORD,
    });
    if let Some(t) = setup_token {
        body["setup_token"] = serde_json::json!(t);
    }
    let peer: SocketAddr = TEST_PEER.parse().unwrap();
    let req = test::TestRequest::post()
        .uri("/api/v1/admin/bootstrap")
        .peer_addr(peer)
        .set_json(body)
        .to_request();
    let resp = test::call_service(&app, req).await;
    let status = resp.status().as_u16();
    let bytes = test::read_body(resp).await.to_vec();
    (status, bytes)
}

/// POST a bootstrap request for `email` with an optional `setup_token` and
/// return the HTTP status. Shared by the SA-01 gate tests.
async fn post_bootstrap_status(
    db: &Surreal<TestDb>,
    email: &str,
    setup_token: Option<&str>,
) -> u16 {
    post_bootstrap_raw(db, email, setup_token).await.0
}

/// SA-01 review (QR2-1): a deployment first bootstrapped through the pre-SA-01
/// email-only gate holds a minted setup token that was never consumed. Once an
/// admin exists (`bootstrap_lock:global`), presenting that token must still be
/// refused by the gate — 403 with the one gate reason — not reach the lock
/// pre-check and answer 409.
#[actix_rt::test]
async fn bootstrap_after_admin_with_unconsumed_token_is_refused_by_the_gate() {
    let _guard = env_guard().await;
    // SAFETY: serialized via env_lock.
    unsafe {
        std::env::remove_var("AXIAM_BOOTSTRAP_ADMIN_EMAIL");
    }
    let db = setup_empty_db().await;
    let token = first_boot_token(&db).await;
    // The state an email-only bootstrap left behind: the deployment is
    // bootstrapped, the minted token is not marked consumed.
    db.query("CREATE type::record('bootstrap_lock', 'global') SET locked_at = time::now()")
        .await
        .unwrap()
        .check()
        .unwrap();

    let with_old_token = post_bootstrap_raw(&db, "late@example.com", Some(&token)).await;
    let no_token = post_bootstrap_raw(&db, "late@example.com", None).await;

    let show = |r: &(u16, Vec<u8>)| format!("{} {}", r.0, String::from_utf8_lossy(&r.1));
    assert_eq!(
        with_old_token.0,
        403,
        "a bootstrap after an admin exists must be 403 even with an unconsumed \
         token, got {}",
        show(&with_old_token)
    );
    assert_eq!(
        show(&with_old_token),
        show(&no_token),
        "the post-bootstrap refusal must carry the one gate reason"
    );
}

/// SA-01 review (Q-6 / S-4): without a valid setup token the gate must not
/// reveal whether `AXIAM_BOOTSTRAP_ADMIN_EMAIL` is set, nor whether a guessed
/// address is the configured one. The token is checked first and every gate
/// refusal carries one reason, so a matching and a non-matching email get
/// byte-identical answers.
#[actix_rt::test]
async fn bootstrap_gate_refusals_do_not_reveal_the_email_restriction() {
    let _guard = env_guard().await;
    // SAFETY: serialized via env_lock.
    unsafe {
        std::env::set_var("AXIAM_BOOTSTRAP_ADMIN_EMAIL", "gate@example.com");
    }
    let db = setup_empty_db().await;
    let token = first_boot_token(&db).await;

    let match_no_token = post_bootstrap_raw(&db, "gate@example.com", None).await;
    let other_no_token = post_bootstrap_raw(&db, "guess@example.com", None).await;
    let match_garbage = post_bootstrap_raw(&db, "gate@example.com", Some("garbage")).await;
    let other_garbage = post_bootstrap_raw(&db, "guess@example.com", Some("garbage")).await;
    // With the operator's token a wrong email is still refused, and with the
    // same reason as every other gate refusal.
    let other_valid = post_bootstrap_raw(&db, "guess@example.com", Some(&token)).await;

    // SAFETY: serialized via env_lock.
    unsafe {
        std::env::remove_var("AXIAM_BOOTSTRAP_ADMIN_EMAIL");
    }
    // Without the restriction, an unauthenticated refusal looks the same too.
    let unset_no_token = post_bootstrap_raw(&db, "guess@example.com", None).await;

    let show = |r: &(u16, Vec<u8>)| format!("{} {}", r.0, String::from_utf8_lossy(&r.1));
    assert_eq!(match_no_token.0, 403, "{}", show(&match_no_token));
    assert_eq!(
        show(&match_no_token),
        show(&other_no_token),
        "no token: a matching and a non-matching email must get identical responses"
    );
    assert_eq!(
        show(&match_garbage),
        show(&other_garbage),
        "garbage token: a matching and a non-matching email must get identical responses"
    );
    assert_eq!(
        show(&match_no_token),
        show(&match_garbage),
        "every gate refusal carries the same reason"
    );
    assert_eq!(
        show(&match_no_token),
        show(&other_valid),
        "every gate refusal carries the same reason"
    );
    assert_eq!(
        show(&match_no_token),
        show(&unset_no_token),
        "the refusal must not reveal whether the email restriction is set"
    );
}

/// TA-31 (M-14): the first administrator's password has at least 15
/// characters, as nothing enforces MFA yet.
#[actix_rt::test]
async fn bootstrap_refuses_a_password_of_14_characters() {
    let _guard = env_guard().await;
    // SAFETY: serialized via env_lock.
    unsafe {
        std::env::remove_var("AXIAM_BOOTSTRAP_ADMIN_EMAIL");
    }
    let db = setup_empty_db().await;
    let token = first_boot_token(&db).await;
    let auth = test_auth_config();
    let authz = make_authz(&db);
    let app = test_app!(db.clone(), auth, authz);
    let mut statuses = Vec::new();
    for password in ["Fourteen-Char1", "Fifteen-Chars1x"] {
        let req = test::TestRequest::post()
            .uri("/api/v1/admin/bootstrap")
            .peer_addr(TEST_PEER.parse().unwrap())
            .set_json(serde_json::json!({
                "organization_name": "Floor Org",
                "email": "floor@example.com",
                "username": "flooradmin",
                "password": password,
                "setup_token": token,
            }))
            .to_request();
        statuses.push(test::call_service(&app, req).await.status().as_u16());
    }
    assert_eq!(statuses, [400, 201]);
}

/// SA-01 (C1): with no email gate, a valid token alone still bootstraps.
#[actix_rt::test]
async fn bootstrap_valid_token_without_email_gate_succeeds() {
    let _guard = env_guard().await;
    // SAFETY: serialized via env_lock.
    unsafe {
        std::env::remove_var("AXIAM_BOOTSTRAP_ADMIN_EMAIL");
    }
    let db = setup_empty_db().await;
    let token = first_boot_token(&db).await;
    let status = post_bootstrap_status(&db, "anyone@example.com", Some(&token)).await;
    assert_eq!(status, 201, "email unset + valid token must be 201");
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// `bootstrap_setup_token`
///
/// SECHRD-04 (Task 1, D-03b): on a fresh, never-bootstrapped database the
/// mint routine mints a first-run setup token exactly once and persists
/// only its sha256 hash — the plaintext token is never written to the
/// database. Once minted (or once any user exists), subsequent calls are a
/// no-op.
#[actix_rt::test]
async fn bootstrap_setup_token() {
    use chrono::{DateTime, Utc};
    use sha2::{Digest, Sha256};
    use surrealdb::types::SurrealValue;

    #[derive(Debug, SurrealValue)]
    struct CountRow {
        total: u64,
    }

    #[derive(Debug, SurrealValue)]
    struct TokenRow {
        #[allow(dead_code)]
        created_at: DateTime<Utc>,
    }

    let db = setup_empty_db().await;

    // Fresh DB, no users: mint must produce a token.
    let minted = axiam_db::mint_bootstrap_setup_token_if_needed(&db)
        .await
        .unwrap();
    let token = minted.expect("first mint on a fresh DB must produce a token");

    // The persisted record ID is the token's sha256 hash, never the
    // plaintext — verify the record exists at exactly that hash.
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    let expected_hash = hex::encode(hasher.finalize());

    let mut result = db
        .query("SELECT created_at FROM type::record('bootstrap_setup_token', $hash)")
        .bind(("hash", expected_hash))
        .await
        .unwrap();
    let rows: Vec<TokenRow> = result.take(0).unwrap();
    assert_eq!(
        rows.len(),
        1,
        "the setup token's sha256 hash must be the exact persisted record ID"
    );

    // Second call: already minted -> no-op, no new token returned.
    let second = axiam_db::mint_bootstrap_setup_token_if_needed(&db)
        .await
        .unwrap();
    assert!(
        second.is_none(),
        "a setup token must be minted at most once per database"
    );

    // Exactly one row exists in the table overall after two mint calls.
    let mut count_result = db
        .query("SELECT count() AS total FROM bootstrap_setup_token GROUP ALL")
        .await
        .unwrap();
    let counts: Vec<CountRow> = count_result.take(0).unwrap();
    assert_eq!(
        counts.first().map(|c| c.total).unwrap_or(0),
        1,
        "exactly one setup token row must exist after two mint calls"
    );
}

/// `bootstrap_creates_org_tenant_admin`
///
/// A fresh, empty database accepts the bootstrap request and creates the
/// organization, the default tenant AND the first admin — 201 Created with the
/// created ids/slugs in the body.
#[actix_rt::test]
async fn bootstrap_creates_org_tenant_admin() {
    let _guard = env_guard().await;
    // The gate is mandatory — set the env var to match the request email.
    // SAFETY: serialized via env_lock; no other thread reads env in this binary.
    unsafe {
        std::env::set_var("AXIAM_BOOTSTRAP_ADMIN_EMAIL", "first-admin@example.com");
    }

    let db = setup_empty_db().await;
    let token = first_boot_token(&db).await;
    let auth = test_auth_config();
    let authz = make_authz(&db);
    let app = test_app!(db, auth, authz);

    let peer: SocketAddr = TEST_PEER.parse().unwrap();
    let req = test::TestRequest::post()
        .uri("/api/v1/admin/bootstrap")
        .peer_addr(peer)
        .set_json(serde_json::json!({
            "organization_name": "First Org",
            "organization_slug": "first-org",
            "tenant_name": "Default",
            "tenant_slug": "default",
            "email": "first-admin@example.com",
            "username": "firstadmin",
            "password": TEST_PASSWORD,
            "setup_token": token,
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    let status = resp.status().as_u16();
    let body = test::read_body(resp).await;

    // SAFETY: serialized via env_lock.
    unsafe {
        std::env::remove_var("AXIAM_BOOTSTRAP_ADMIN_EMAIL");
    }

    assert_eq!(
        status,
        201,
        "bootstrap should return 201 on a fresh database, got {status}. body = {}",
        String::from_utf8_lossy(&body)
    );

    let body_json: Value = serde_json::from_slice(&body).unwrap();
    assert!(
        body_json.get("user_id").is_some(),
        "response body must include user_id, got {body_json}"
    );
    assert_eq!(
        body_json.get("organization_slug").and_then(Value::as_str),
        Some("first-org")
    );
    // The organization's own reserved scope, not a tenant the request named.
    // Bootstrap no longer creates an ordinary tenant: the administrator it
    // provisions is organization-level, so it reaches every tenant created
    // afterwards. `tenant_name`/`tenant_slug` in the request above are accepted
    // and ignored, which is why "default" is not what comes back.
    assert_eq!(
        body_json.get("tenant_slug").and_then(Value::as_str),
        Some(axiam_core::models::tenant::ORGANIZATION_TENANT_SLUG)
    );

    // The organization and its reserved scope were actually created.
    let org = SurrealOrganizationRepository::new(db.clone())
        .get_by_slug("first-org")
        .await
        .expect("bootstrap must create the organization");
    let scope = SurrealTenantRepository::new(db.clone())
        .get_organization_tenant(org.id)
        .await
        .expect("bootstrap must create the organization tenant");
    assert!(
        scope.is_organization_scope(),
        "the tenant bootstrap creates must be the organization's own scope — an \
         ordinary tenant here is what left every LATER tenant unreachable"
    );

    // And no ordinary tenant, whatever the request asked for.
    assert!(
        SurrealTenantRepository::new(db.clone())
            .get_by_slug(org.id, "default")
            .await
            .is_err(),
        "bootstrap must not create a tenant from `tenant_slug`; the field is \
         accepted for wire compatibility and ignored"
    );
}

/// `bootstrap_refused_after_admin`
///
/// A second bootstrap call, once the system has been initialized, must be
/// refused and must not create a second admin. With the setup token consumed by
/// the first call the gate answers 403; the global `bootstrap_lock` 409 is
/// covered by the concurrent-race test.
#[actix_rt::test]
async fn bootstrap_refused_after_admin() {
    let _guard = env_guard().await;
    // SAFETY: serialized via env_lock.
    unsafe {
        std::env::set_var("AXIAM_BOOTSTRAP_ADMIN_EMAIL", "first@example.com");
    }

    let db = setup_empty_db().await;
    let token = first_boot_token(&db).await;
    let auth = test_auth_config();
    let authz = make_authz(&db);
    let app = test_app!(db, auth, authz);

    let peer: SocketAddr = TEST_PEER.parse().unwrap();

    // First bootstrap — must succeed.
    let req = test::TestRequest::post()
        .uri("/api/v1/admin/bootstrap")
        .peer_addr(peer)
        .set_json(serde_json::json!({
            "organization_name": "First Org",
            "email": "first@example.com",
            "username": "firstadmin",
            "password": TEST_PASSWORD,
            "setup_token": token,
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 201, "first bootstrap must succeed");

    // Second bootstrap with the SAME (now consumed) token — refused by the
    // gate, which runs before the lock. The 409 `bootstrap_lock` path is what
    // `bootstrap_concurrent_race_single_admin` exercises: both racers present a
    // still-unconsumed token and the loser hits the lock.
    let req = test::TestRequest::post()
        .uri("/api/v1/admin/bootstrap")
        .peer_addr(peer)
        .set_json(serde_json::json!({
            "organization_name": "Second Org",
            "email": "first@example.com",
            "username": "secondadmin",
            "password": TEST_PASSWORD,
            "setup_token": token,
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let status = resp.status().as_u16();

    // SAFETY: serialized via env_lock.
    unsafe {
        std::env::remove_var("AXIAM_BOOTSTRAP_ADMIN_EMAIL");
    }

    assert_eq!(
        status, 403,
        "second bootstrap with a consumed setup token must be refused (403), got {status}"
    );
    use surrealdb::types::SurrealValue;
    #[derive(Debug, SurrealValue)]
    struct CountRow {
        total: u64,
    }
    let mut result = db
        .query("SELECT count() AS total FROM user GROUP ALL")
        .await
        .unwrap();
    let users: Vec<CountRow> = result.take(0).unwrap();
    assert_eq!(
        users.first().map(|c| c.total).unwrap_or(0),
        1,
        "exactly one admin may exist after a refused second bootstrap"
    );
}

/// `bootstrap_concurrent_race_single_admin`
///
/// SECHRD-04 (Task 3, D-03c): two concurrent first-run bootstrap requests must
/// produce AT MOST ONE super-admin. The race loser gets 409 and its whole
/// transaction rolls back. The org/tenant are pre-seeded (with the slugs both
/// racers reference) so the only contention under test is the global lock.
#[actix_rt::test]
async fn bootstrap_concurrent_race_single_admin() {
    let _guard = env_guard().await;
    // SAFETY: serialized via env_lock.
    unsafe {
        std::env::remove_var("AXIAM_BOOTSTRAP_ADMIN_EMAIL");
    }

    let (db, _org_id, tenant_id) = setup_with_org_tenant().await;

    // Mint a single setup token both racers present.
    let token = axiam_db::mint_bootstrap_setup_token_if_needed(&db)
        .await
        .unwrap()
        .expect("fresh DB should mint a setup token");

    let auth = test_auth_config();
    let authz = make_authz(&db);
    let app = test_app!(db, auth, authz);

    let peer: SocketAddr = TEST_PEER.parse().unwrap();

    let make_req = |username: &str, email: &str, token: &str| {
        test::TestRequest::post()
            .uri("/api/v1/admin/bootstrap")
            .peer_addr(peer)
            .set_json(serde_json::json!({
                "organization_name": "Race Org",
                "organization_slug": "race-org",
                "tenant_name": "Default",
                "tenant_slug": "default",
                "email": email,
                "username": username,
                "password": TEST_PASSWORD,
                "setup_token": token,
            }))
            .to_request()
    };

    let req1 = make_req("racer-one", "racer-one@example.com", &token);
    let req2 = make_req("racer-two", "racer-two@example.com", &token);

    let (resp1, resp2) = tokio::join!(
        test::call_service(&app, req1),
        test::call_service(&app, req2)
    );

    let statuses = [resp1.status().as_u16(), resp2.status().as_u16()];
    let created_count = statuses.iter().filter(|s| **s == 201).count();
    let conflict_count = statuses.iter().filter(|s| **s == 409).count();

    assert_eq!(
        created_count, 1,
        "exactly one concurrent bootstrap request must succeed (201), got statuses {statuses:?}"
    );
    assert_eq!(
        conflict_count, 1,
        "the race loser must get 409 AlreadyExists, got statuses {statuses:?}"
    );

    // Exactly one super-admin exists after the race.
    use axiam_core::repository::{Pagination, UserRepository};
    let users = SurrealUserRepository::new(db.clone())
        .list(
            tenant_id,
            Pagination {
                offset: 0,
                limit: 10,
                search: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        users.total, 1,
        "exactly one super-admin must exist after a concurrent bootstrap race, got {}",
        users.total
    );
}

/// `bootstrap_rejects_wrong_email`
///
/// When `AXIAM_BOOTSTRAP_ADMIN_EMAIL` is set, requests whose email does not
/// match the expected value are rejected with 403 (D-10).
#[actix_rt::test]
async fn bootstrap_rejects_wrong_email() {
    let _guard = env_guard().await;
    // SAFETY: serialized via env_lock.
    unsafe {
        std::env::set_var("AXIAM_BOOTSTRAP_ADMIN_EMAIL", "only-me@example.com");
    }

    let db = setup_empty_db().await;
    let token = first_boot_token(&db).await;
    let auth = test_auth_config();
    let authz = make_authz(&db);
    let app = test_app!(db, auth, authz);

    let peer: SocketAddr = TEST_PEER.parse().unwrap();
    let req = test::TestRequest::post()
        .uri("/api/v1/admin/bootstrap")
        .peer_addr(peer)
        .set_json(serde_json::json!({
            "organization_name": "Gated Org",
            "email": "someone-else@example.com",
            "username": "impostor",
            "password": TEST_PASSWORD,
            "setup_token": token,
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    let status = resp.status().as_u16();

    // Clean up before asserting so a failure here doesn't leak state to
    // sibling tests.
    // SAFETY: serialized via env_lock.
    unsafe {
        std::env::remove_var("AXIAM_BOOTSTRAP_ADMIN_EMAIL");
    }

    assert_eq!(
        status, 403,
        "bootstrap with email-mismatch must return 403, got {status}"
    );
}

/// `bootstrap_refused_when_gate_unset`
///
/// SECHRD-04 (Task 2, D-03a): when `AXIAM_BOOTSTRAP_ADMIN_EMAIL` is unset
/// AND no (valid) setup token is presented, bootstrap must fail closed —
/// a non-2xx response and nothing created.
#[actix_rt::test]
async fn bootstrap_refused_when_gate_unset() {
    use surrealdb::types::SurrealValue;

    #[derive(Debug, SurrealValue)]
    struct CountRow {
        total: u64,
    }

    let _guard = env_guard().await;
    // SAFETY: serialized via env_lock; ensure the email gate is OFF.
    unsafe {
        std::env::remove_var("AXIAM_BOOTSTRAP_ADMIN_EMAIL");
    }

    let db = setup_empty_db().await;
    let auth = test_auth_config();
    let authz = make_authz(&db);
    let app = test_app!(db, auth, authz);

    let peer: SocketAddr = TEST_PEER.parse().unwrap();

    // No setup_token field at all — neither gate is satisfied.
    let req = test::TestRequest::post()
        .uri("/api/v1/admin/bootstrap")
        .peer_addr(peer)
        .set_json(serde_json::json!({
            "organization_name": "Nobody Org",
            "email": "nobody@example.com",
            "username": "nobody",
            "password": TEST_PASSWORD,
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let status = resp.status().as_u16();
    assert!(
        !(200..300).contains(&status),
        "bootstrap with no gate satisfied must be refused (non-2xx), got {status}"
    );

    // An invalid/unknown setup token must also be refused.
    let req = test::TestRequest::post()
        .uri("/api/v1/admin/bootstrap")
        .peer_addr(peer)
        .set_json(serde_json::json!({
            "organization_name": "Nobody Org 2",
            "email": "nobody2@example.com",
            "username": "nobody2",
            "password": TEST_PASSWORD,
            "setup_token": "not-a-real-token",
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let status = resp.status().as_u16();
    assert!(
        !(200..300).contains(&status),
        "bootstrap with an invalid setup token must be refused (non-2xx), got {status}"
    );

    // Nothing was created by either attempt (no users, no organizations).
    let mut result = db
        .query("SELECT count() AS total FROM user GROUP ALL")
        .await
        .unwrap();
    let users: Vec<CountRow> = result.take(0).unwrap();
    assert_eq!(
        users.first().map(|c| c.total).unwrap_or(0),
        0,
        "no admin should be created when the gate is unset/invalid"
    );
    let mut result = db
        .query("SELECT count() AS total FROM organization GROUP ALL")
        .await
        .unwrap();
    let orgs: Vec<CountRow> = result.take(0).unwrap();
    assert_eq!(
        orgs.first().map(|c| c.total).unwrap_or(0),
        0,
        "no organization should be created when the gate is unset/invalid"
    );
}

/// `bootstrap_admin_can_login`
///
/// After a successful bootstrap, the new admin can log in via `/auth/login`
/// with the bootstrap credentials, resolving the workspace by the created
/// org/tenant.
#[actix_rt::test]
async fn bootstrap_admin_can_login() {
    let _guard = env_guard().await;
    // SAFETY: serialized via env_lock.
    unsafe {
        std::env::set_var("AXIAM_BOOTSTRAP_ADMIN_EMAIL", "root@example.com");
    }

    let db = setup_empty_db().await;
    let token = first_boot_token(&db).await;
    let auth = test_auth_config();
    let authz = make_authz(&db);
    let app = test_app!(db, auth, authz);

    let peer: SocketAddr = TEST_PEER.parse().unwrap();

    // 1. Bootstrap — creates org "login-org", its organization scope and the admin.
    let req = test::TestRequest::post()
        .uri("/api/v1/admin/bootstrap")
        .peer_addr(peer)
        .set_json(serde_json::json!({
            "organization_name": "Login Org",
            "organization_slug": "login-org",
            "tenant_name": "Default",
            "tenant_slug": "default",
            "email": "root@example.com",
            "username": "rootadmin",
            "password": TEST_PASSWORD,
            "setup_token": token,
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    // SAFETY: serialized via env_lock.
    unsafe {
        std::env::remove_var("AXIAM_BOOTSTRAP_ADMIN_EMAIL");
    }
    assert_eq!(resp.status().as_u16(), 201, "bootstrap must succeed");

    // 2. Resolve the created org/tenant ids to drive the login request. The
    //    admin is created Active, so no extra activation step is needed.
    let org = SurrealOrganizationRepository::new(db.clone())
        .get_by_slug("login-org")
        .await
        .unwrap();
    // The administrator bootstrap created is organization-level, so it lives in
    // the organization's own reserved scope — not in a tenant named by the
    // request. Logging in as it means presenting that scope's id.
    let tenant = SurrealTenantRepository::new(db.clone())
        .get_organization_tenant(org.id)
        .await
        .unwrap();

    // 3. Login with the bootstrap credentials.
    let req = test::TestRequest::post()
        .uri("/api/v1/auth/login")
        .peer_addr(peer)
        .set_json(serde_json::json!({
            "tenant_id": tenant.id,
            "org_id": org.id,
            "username_or_email": "rootadmin",
            "password": TEST_PASSWORD,
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let status = resp.status().as_u16();
    let cookies: Vec<String> = resp
        .headers()
        .get_all("set-cookie")
        .filter_map(|set| set.to_str().ok()?.split(';').next())
        .map(str::to_owned)
        .collect();
    let body = test::read_body(resp).await;
    assert_eq!(
        status,
        200,
        "bootstrapped admin must be able to log in, got {status}. body = {}",
        String::from_utf8_lossy(&body)
    );

    // 4. With the cookies of that sign-in, which is what the console sends, it
    //    creates the next organization (H-105, S4-AB9).
    let csrf = cookies
        .iter()
        .find_map(|cookie| cookie.strip_prefix("axiam_csrf="))
        .expect("a CSRF cookie");
    let req = test::TestRequest::post()
        .uri("/api/v1/organizations")
        .peer_addr(peer)
        .insert_header(("X-CSRF-Token", csrf))
        .insert_header(("Cookie", cookies.join("; ")))
        .set_json(serde_json::json!({ "name": "Next", "slug": "next" }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 201);
}

// ---------------------------------------------------------------------------
// OPAQUE at bootstrap
// ---------------------------------------------------------------------------
//
// The first admin is the one account for which "enrol later" is not an option:
// there is no second administrator to repair a deployment whose only login is
// broken. These tests pin the outcomes that matter.
//
// Note what bootstrap does NOT take: an `opaque` object. Every other enrolment
// path requires a client-built record, because the server must never hold the
// plaintext. Bootstrap already receives it — it has to, to compute the
// Argon2id hash — so it runs both halves of the registration itself. See
// `BootstrapRequest::opaque_mode` for the full argument.

/// Bootstrap seeds an OPAQUE-required organization and enrols the admin in the
/// same call, with no extra round trip.
#[actix_rt::test]
async fn bootstrap_seeds_opaque_policy_and_enrolls_the_admin() {
    let _guard = env_guard().await;
    // SAFETY: serialized via env_lock.
    unsafe {
        std::env::set_var("AXIAM_BOOTSTRAP_ADMIN_EMAIL", "opaque-admin@example.com");
    }

    let db = setup_empty_db().await;
    let token = first_boot_token(&db).await;
    let auth = test_auth_config();
    let authz = make_authz(&db);
    let app = test_app!(db, auth, authz);

    let req = test::TestRequest::post()
        .uri("/api/v1/admin/bootstrap")
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .set_json(serde_json::json!({
            "organization_name": "OPAQUE Org",
            "organization_slug": "opaque-org",
            "tenant_slug": "default",
            "email": "opaque-admin@example.com",
            "username": "opaqueadmin",
            "password": TEST_PASSWORD,
            "setup_token": token,
            "opaque_mode": "required",
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    let status = resp.status().as_u16();
    let body = test::read_body(resp).await;
    // SAFETY: serialized via env_lock.
    unsafe {
        std::env::remove_var("AXIAM_BOOTSTRAP_ADMIN_EMAIL");
    }
    assert_eq!(
        status,
        201,
        "bootstrap with OPAQUE failed: {}",
        String::from_utf8_lossy(&body)
    );

    let body_json: Value = serde_json::from_slice(&body).unwrap();
    let user_id: Uuid = body_json["user_id"].as_str().unwrap().parse().unwrap();
    let tenant_id: Uuid = body_json["tenant_id"].as_str().unwrap().parse().unwrap();
    let org_id: Uuid = body_json["organization_id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    // The policy landed as the org baseline...
    use axiam_core::repository::{OpaqueCredentialRepository, SettingsRepository};
    let settings = axiam_db::repository::SurrealSettingsRepository::new(db.clone())
        .get_effective_settings(org_id, tenant_id)
        .await
        .unwrap();
    assert_eq!(
        settings.opaque.opaque_mode,
        axiam_core::models::opaque::OpaqueMode::Required
    );

    // ...and the admin's record was written in the same transaction.
    let credential = axiam_db::SurrealOpaqueCredentialRepository::new(db.clone())
        .get_by_user(tenant_id, user_id)
        .await
        .expect("the bootstrap admin must have a record under opaque_mode=required");
    assert_eq!(
        credential.suite,
        axiam_core::models::opaque::OpaqueSuite::Ristretto255Sha512
    );
    assert_eq!(
        credential.credential_identifier.len(),
        64,
        "a 32-byte identifier, hex"
    );
    assert_eq!(
        credential.record.len(),
        credential.suite.record_len() * 2,
        "the stored record must be the suite's full width"
    );
}

/// The admin enrolled at bootstrap can actually log in through OPAQUE.
///
/// This is the assertion that matters: a record that exists but does not
/// authenticate is exactly the unrecoverable deployment `required` is supposed
/// to prevent, and only an end-to-end exchange proves it does not happen.
#[actix_rt::test]
async fn the_bootstrap_admin_can_log_in_through_opaque() {
    let _guard = env_guard().await;
    // SAFETY: serialized via env_lock.
    unsafe {
        std::env::set_var("AXIAM_BOOTSTRAP_ADMIN_EMAIL", "e2e-admin@example.com");
    }

    let db = setup_empty_db().await;
    let token = first_boot_token(&db).await;
    let auth = test_auth_config();
    let authz = make_authz(&db);
    let app = test_app!(db, auth, authz);

    let req = test::TestRequest::post()
        .uri("/api/v1/admin/bootstrap")
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .set_json(serde_json::json!({
            "organization_name": "E2E Org",
            "organization_slug": "e2e-org",
            "tenant_slug": "default",
            "email": "e2e-admin@example.com",
            "username": "e2eadmin",
            "password": TEST_PASSWORD,
            "setup_token": token,
            "opaque_mode": "required",
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let body = test::read_body(resp).await;
    // SAFETY: serialized via env_lock.
    unsafe {
        std::env::remove_var("AXIAM_BOOTSTRAP_ADMIN_EMAIL");
    }
    let body_json: Value = serde_json::from_slice(&body).unwrap();
    let tenant_id: Uuid = body_json["tenant_id"].as_str().unwrap().parse().unwrap();
    let org_id: Uuid = body_json["organization_id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    let (state, ke1) = axiam_opaque::ClientLoginState::start(TEST_PASSWORD).unwrap();
    let req = test::TestRequest::post()
        .uri("/api/v1/auth/opaque/login/start")
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .set_json(serde_json::json!({
            "org_id": org_id,
            "tenant_id": tenant_id,
            "username_or_email": "e2eadmin",
            "ke1": ke1,
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);
    let started: Value = test::read_body_json(resp).await;

    let ksf = axiam_opaque::AxiamKsf::argon2id(
        started["memory_kib"].as_u64().unwrap() as u32,
        started["iterations"].as_u64().unwrap() as u32,
        started["parallelism"].as_u64().unwrap() as u32,
    )
    .unwrap();
    let finished = state
        .finish(TEST_PASSWORD, started["ke2"].as_str().unwrap(), &ksf)
        .expect("the server-built record must open under the admin's password");

    let req = test::TestRequest::post()
        .uri("/api/v1/auth/opaque/login/finish")
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .set_json(serde_json::json!({
            "opaque_session": started["opaque_session"].as_str().unwrap(),
            "ke3": finished.ke3,
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        200,
        "the bootstrap admin must be able to authenticate through OPAQUE"
    );
}

/// Enabling OPAQUE without the server keys is refused, because it would create
/// a deployment whose only administrator can never authenticate.
#[actix_rt::test]
async fn bootstrap_refuses_opaque_without_the_server_keys() {
    let _guard = env_guard().await;
    // SAFETY: serialized via env_lock.
    unsafe {
        std::env::set_var("AXIAM_BOOTSTRAP_ADMIN_EMAIL", "locked-out@example.com");
    }

    let db = setup_empty_db().await;
    let token = first_boot_token(&db).await;
    let auth = AuthConfig {
        opaque_session_key: None,
        opaque_setup_key: None,
        ..test_auth_config()
    };
    let authz = make_authz(&db);
    let app = test_app!(db, auth, authz);

    let req = test::TestRequest::post()
        .uri("/api/v1/admin/bootstrap")
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .set_json(serde_json::json!({
            "organization_name": "Locked Out Org",
            "email": "locked-out@example.com",
            "username": "lockedout",
            "password": TEST_PASSWORD,
            "setup_token": token,
            "opaque_mode": "required",
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    let status = resp.status().as_u16();
    // SAFETY: serialized via env_lock.
    unsafe {
        std::env::remove_var("AXIAM_BOOTSTRAP_ADMIN_EMAIL");
    }
    assert_eq!(status, 400, "an unrecoverable deployment must be refused");

    // Nothing was created — the refusal happens before any write.
    assert!(
        SurrealOrganizationRepository::new(db.clone())
            .get_by_slug("locked-out-org")
            .await
            .is_err(),
        "a refused bootstrap must not leave a half-created organization"
    );
}

/// Omitting OPAQUE entirely leaves it disabled, so an operator who has never
/// heard of it gets exactly today's behaviour.
#[actix_rt::test]
async fn bootstrap_without_opaque_leaves_it_disabled() {
    let _guard = env_guard().await;
    // SAFETY: serialized via env_lock.
    unsafe {
        std::env::set_var("AXIAM_BOOTSTRAP_ADMIN_EMAIL", "plain@example.com");
    }

    let db = setup_empty_db().await;
    let token = first_boot_token(&db).await;
    let auth = test_auth_config();
    let authz = make_authz(&db);
    let app = test_app!(db, auth, authz);

    let req = test::TestRequest::post()
        .uri("/api/v1/admin/bootstrap")
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .set_json(serde_json::json!({
            "organization_name": "Plain Org",
            "email": "plain@example.com",
            "username": "plainadmin",
            "password": TEST_PASSWORD,
            "setup_token": token,
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    let status = resp.status().as_u16();
    let body = test::read_body(resp).await;
    // SAFETY: serialized via env_lock.
    unsafe {
        std::env::remove_var("AXIAM_BOOTSTRAP_ADMIN_EMAIL");
    }
    assert_eq!(status, 201, "{}", String::from_utf8_lossy(&body));

    let body_json: Value = serde_json::from_slice(&body).unwrap();
    let tenant_id: Uuid = body_json["tenant_id"].as_str().unwrap().parse().unwrap();
    let org_id: Uuid = body_json["organization_id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    use axiam_core::repository::SettingsRepository;
    let settings = axiam_db::repository::SurrealSettingsRepository::new(db.clone())
        .get_effective_settings(org_id, tenant_id)
        .await
        .unwrap();
    assert_eq!(
        settings.opaque.opaque_mode,
        axiam_core::models::opaque::OpaqueMode::Disabled
    );
}

/// TA-67 — the baseline bootstrap writes carries the deployment's own
/// lifetimes, not the built-in ones, which would shorten a raised value.
#[actix_rt::test]
async fn bootstrap_seeds_the_deployments_lifetimes() {
    let _guard = env_guard().await;
    // SAFETY: serialized via env_lock.
    unsafe {
        std::env::set_var("AXIAM_BOOTSTRAP_ADMIN_EMAIL", "raised@example.com");
    }

    let db = setup_empty_db().await;
    let token = first_boot_token(&db).await;
    let auth = AuthConfig {
        access_token_lifetime_secs: 3600,
        refresh_token_lifetime_secs: 5_184_000,
        mfa_challenge_lifetime_secs: 900,
        email_verification_grace_period_hours: 72,
        ..test_auth_config()
    };
    let authz = make_authz(&db);
    let app = test_app!(db, auth, authz);

    let req = test::TestRequest::post()
        .uri("/api/v1/admin/bootstrap")
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .set_json(serde_json::json!({
            "organization_name": "Raised Org",
            "email": "raised@example.com",
            "username": "raisedadmin",
            "password": TEST_PASSWORD,
            "setup_token": token,
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let status = resp.status().as_u16();
    let body = test::read_body(resp).await;
    // SAFETY: serialized via env_lock.
    unsafe {
        std::env::remove_var("AXIAM_BOOTSTRAP_ADMIN_EMAIL");
    }
    assert_eq!(status, 201, "{}", String::from_utf8_lossy(&body));
    let body: Value = serde_json::from_slice(&body).unwrap();
    let org_id: Uuid = body["organization_id"].as_str().unwrap().parse().unwrap();

    use axiam_core::repository::SettingsRepository;
    let stored = axiam_db::repository::SurrealSettingsRepository::new(db.clone())
        .get_org_settings(org_id)
        .await
        .unwrap();
    assert_eq!(stored.token.access_token_lifetime_secs, 3600);
    assert_eq!(stored.token.refresh_token_lifetime_secs, 5_184_000);
    assert_eq!(stored.mfa.mfa_challenge_lifetime_secs, 900);
    assert_eq!(stored.email.email_verification_grace_period_hours, 72);
}

// ---------------------------------------------------------------------------
// Signing in the way the browser actually does, after a first-run bootstrap
// ---------------------------------------------------------------------------
//
// Bootstrap creates an **organization-level** administrator and sends the
// browser to `/login?bootstrapped=1&org=<slug>` with no tenant, because there
// is no tenant yet — the whole point of the organization scope is that the
// first admin is an administrator of every tenant created later.
//
// The login page then probes OPAQUE before it tries the password endpoint.
// That order is deliberate (`optional` mode would otherwise never produce a
// single OPAQUE login), and it is only safe because "OPAQUE is not offered
// here" is a `404` the client can fall back from.
//
// These two tests pin the seam between those facts: `/auth/opaque/login/start`
// must resolve a workspace exactly as `/auth/login` does, or the probe fails
// on the workspace *before* the policy is read, answers `401`, and the only
// administrator of a fresh deployment cannot sign in at all — including, and
// most confusingly, when OPAQUE was left disabled.

/// With OPAQUE disabled, the browser's probe must answer `404` — the one
/// status the client falls back from — and the password login that follows it
/// must succeed naming only the organization.
#[actix_rt::test]
async fn organization_level_login_survives_the_opaque_probe_when_disabled() {
    let _guard = env_guard().await;
    // SAFETY: serialized via env_lock.
    unsafe {
        std::env::set_var("AXIAM_BOOTSTRAP_ADMIN_EMAIL", "probe@example.com");
    }

    let db = setup_empty_db().await;
    let token = first_boot_token(&db).await;
    let auth = test_auth_config();
    let authz = make_authz(&db);
    let app = test_app!(db, auth, authz);
    let peer: SocketAddr = TEST_PEER.parse().unwrap();

    let req = test::TestRequest::post()
        .uri("/api/v1/admin/bootstrap")
        .peer_addr(peer)
        .set_json(serde_json::json!({
            "organization_name": "Probe Org",
            "organization_slug": "probe-org",
            "email": "probe@example.com",
            "username": "probeadmin",
            "password": TEST_PASSWORD,
            "setup_token": token,
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    // SAFETY: serialized via env_lock.
    unsafe {
        std::env::remove_var("AXIAM_BOOTSTRAP_ADMIN_EMAIL");
    }
    assert_eq!(resp.status().as_u16(), 201, "bootstrap must succeed");

    // 1. The probe, byte for byte as the login page sends it: the organization
    //    slug from the redirect, no tenant, and a real KE1.
    let (_state, ke1) = axiam_opaque::ClientLoginState::start(TEST_PASSWORD).unwrap();
    let req = test::TestRequest::post()
        .uri("/api/v1/auth/opaque/login/start")
        .peer_addr(peer)
        .set_json(serde_json::json!({
            "org_slug": "probe-org",
            "username_or_email": "probeadmin",
            "ke1": ke1,
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        404,
        "an organization-level probe under `disabled` must report the policy, \
         not fail on the workspace — 401 here is a fallback the client will not take"
    );

    // 2. A client that posts its empty tenant field verbatim must get the same
    //    answer. A blank slug matches no row, so reading it literally is only
    //    ever a 401 — and here it would be the wrong one.
    let (_state, ke1) = axiam_opaque::ClientLoginState::start(TEST_PASSWORD).unwrap();
    let req = test::TestRequest::post()
        .uri("/api/v1/auth/opaque/login/start")
        .peer_addr(peer)
        .set_json(serde_json::json!({
            "org_slug": "probe-org",
            "tenant_slug": "",
            "username_or_email": "probeadmin",
            "ke1": ke1,
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        404,
        "a blank tenant slug is not a tenant"
    );

    // 3. The fallback the client takes on that 404 — and the same request with
    //    a blank tenant field, which the password path must also tolerate.
    for body in [
        serde_json::json!({
            "org_slug": "probe-org",
            "username": "probeadmin",
            "password": TEST_PASSWORD,
        }),
        serde_json::json!({
            "org_slug": "probe-org",
            "tenant_slug": "",
            "username": "probeadmin",
            "password": TEST_PASSWORD,
        }),
    ] {
        let req = test::TestRequest::post()
            .uri("/api/v1/auth/login")
            .peer_addr(peer)
            .set_json(&body)
            .to_request();
        let resp = test::call_service(&app, req).await;
        let status = resp.status().as_u16();
        let out = test::read_body(resp).await;
        assert_eq!(
            status,
            200,
            "the bootstrapped administrator must sign in naming only the \
             organization. body = {}",
            String::from_utf8_lossy(&out)
        );
    }
}

/// The same sequence with OPAQUE required: the probe must reach the exchange,
/// naming only the organization, and carry it through to a session.
#[actix_rt::test]
async fn organization_level_opaque_login_by_slug_alone() {
    let _guard = env_guard().await;
    // SAFETY: serialized via env_lock.
    unsafe {
        std::env::set_var("AXIAM_BOOTSTRAP_ADMIN_EMAIL", "slug@example.com");
    }

    let db = setup_empty_db().await;
    let token = first_boot_token(&db).await;
    let auth = test_auth_config();
    let authz = make_authz(&db);
    let app = test_app!(db, auth, authz);
    let peer: SocketAddr = TEST_PEER.parse().unwrap();

    let req = test::TestRequest::post()
        .uri("/api/v1/admin/bootstrap")
        .peer_addr(peer)
        .set_json(serde_json::json!({
            "organization_name": "Slug Org",
            "organization_slug": "slug-org",
            "email": "slug@example.com",
            "username": "slugadmin",
            "password": TEST_PASSWORD,
            "setup_token": token,
            "opaque_mode": "required",
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    // SAFETY: serialized via env_lock.
    unsafe {
        std::env::remove_var("AXIAM_BOOTSTRAP_ADMIN_EMAIL");
    }
    assert_eq!(resp.status().as_u16(), 201, "bootstrap must succeed");

    let (state, ke1) = axiam_opaque::ClientLoginState::start(TEST_PASSWORD).unwrap();
    let req = test::TestRequest::post()
        .uri("/api/v1/auth/opaque/login/start")
        .peer_addr(peer)
        .set_json(serde_json::json!({
            "org_slug": "slug-org",
            "username_or_email": "slugadmin",
            "ke1": ke1,
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let status = resp.status().as_u16();
    let started: Value = test::read_body_json(resp).await;
    assert_eq!(status, 200, "started = {started}");

    let ksf = axiam_opaque::AxiamKsf::argon2id(
        started["memory_kib"].as_u64().unwrap() as u32,
        started["iterations"].as_u64().unwrap() as u32,
        started["parallelism"].as_u64().unwrap() as u32,
    )
    .unwrap();
    let finished = state
        .finish(TEST_PASSWORD, started["ke2"].as_str().unwrap(), &ksf)
        .expect("the organization-level exchange must open under the admin's password");

    let req = test::TestRequest::post()
        .uri("/api/v1/auth/opaque/login/finish")
        .peer_addr(peer)
        .set_json(serde_json::json!({
            "opaque_session": started["opaque_session"].as_str().unwrap(),
            "ke3": finished.ke3,
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        200,
        "an organization-level principal must be able to authenticate through \
         OPAQUE without naming a tenant"
    );
}

/// CA-02: the first administrator's hash follows the setting that keeps the
/// form of 1.7, like every other.
#[actix_rt::test]
async fn bootstrap_hashes_in_the_configured_form() {
    let _guard = env_guard().await;
    for (compat, form) in [(true, "$argon2id$"), (false, "v2.")] {
        let db = setup_empty_db().await;
        let token = first_boot_token(&db).await;
        let auth = AuthConfig {
            pepper: Some(hex::encode(opaque_key()).into()),
            password_hash_1_7_compat: compat,
            ..test_auth_config()
        };
        let authz = make_authz(&db);
        let app = test_app!(db, auth, authz);
        let req = test::TestRequest::post()
            .uri("/api/v1/admin/bootstrap")
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .set_json(serde_json::json!({
                "organization_name": "Form Org",
                "email": "form@example.com",
                "username": "formadmin",
                "password": TEST_PASSWORD,
                "setup_token": token,
            }))
            .to_request();
        let resp = test::call_service(&app, req).await;
        assert_eq!(resp.status().as_u16(), 201);

        let hashes: Vec<String> = db
            .query("SELECT VALUE password_hash FROM user")
            .await
            .unwrap()
            .take(0)
            .unwrap();
        assert_eq!(hashes.len(), 1);
        assert!(hashes[0].starts_with(form), "not in the form {form}");
        assert!(
            auth.peppers()
                .verify(TEST_PASSWORD, &hashes[0])
                .unwrap()
                .is_match()
        );
    }
}

/// H-105: the bootstrap records the account it creates, and that account may
/// create an organization without being listed. A second `super-admin` of the
/// same organization may not, and on a deployment that holds no such record
/// nobody may.
#[actix_rt::test]
async fn h105_the_bootstrap_account_is_a_deployment_operator() {
    use axiam_core::models::role::AssignmentScope;
    use axiam_core::models::user::CreateUser;
    use axiam_core::repository::{Pagination, RoleRepository, UserRepository};
    use axiam_db::deployment_operator::{BootstrapAccount, bootstrap_account};

    let _guard = env_guard().await;
    let db = setup_empty_db().await;
    assert_eq!(
        bootstrap_account(&db).await.unwrap(),
        BootstrapAccount::None
    );
    let token = first_boot_token(&db).await;
    let auth = test_auth_config();
    let authz = make_authz(&db);
    let app = test_app!(db, auth, authz);

    let req = test::TestRequest::post()
        .uri("/api/v1/admin/bootstrap")
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .set_json(serde_json::json!({
            "organization_name": "First Org",
            "email": "root@example.com",
            "username": "root",
            "password": TEST_PASSWORD,
            "setup_token": token,
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 201);
    let made: Value = test::read_body_json(resp).await;
    let id = |field: &str| Uuid::parse_str(made[field].as_str().unwrap()).unwrap();
    let (root, scope, org) = (id("user_id"), id("tenant_id"), id("organization_id"));
    assert_eq!(
        bootstrap_account(&db).await.unwrap(),
        BootstrapAccount::Recorded(root)
    );

    let second = SurrealUserRepository::new(db.clone())
        .create(CreateUser {
            tenant_id: scope,
            username: "second".into(),
            email: "second@example.com".into(),
            password: TEST_PASSWORD.into(),
            metadata: None,
        })
        .await
        .unwrap()
        .id;
    let roles = SurrealRoleRepository::new(db.clone());
    let page = Pagination {
        offset: 0,
        limit: 100,
        search: None,
    };
    let super_admin = roles
        .list(scope, page)
        .await
        .unwrap()
        .items
        .into_iter()
        .find(|r| r.name == "super-admin")
        .unwrap()
        .id;
    roles
        .assign_to_user(scope, second, super_admin, AssignmentScope::global())
        .await
        .unwrap();

    let create = async |user: Uuid, slug: &str| {
        let bearer = axiam_auth::token::issue_access_token(
            user,
            scope,
            org,
            &[],
            &auth,
            Uuid::new_v4().to_string(),
            axiam_auth::token::AUD_USER,
        )
        .unwrap();
        let req = test::TestRequest::post()
            .uri("/api/v1/organizations")
            .insert_header(("Authorization", format!("Bearer {bearer}")))
            .insert_header(("Cookie", "axiam_csrf=t"))
            .insert_header(("X-CSRF-Token", "t"))
            .set_json(serde_json::json!({ "name": "Next", "slug": slug }))
            .to_request();
        test::call_service(&app, req).await.status().as_u16()
    };
    assert_eq!(create(second, "by-second").await, 403);
    assert_eq!(create(root, "by-root").await, 201);

    // As v137 finds a deployment that was bootstrapped before it.
    db.query("DELETE bootstrap_lock; CREATE bootstrap_lock:global SET locked_at = time::now()")
        .await
        .unwrap()
        .check()
        .unwrap();
    assert_eq!(
        bootstrap_account(&db).await.unwrap(),
        BootstrapAccount::Unrecorded
    );
    assert_eq!(create(root, "by-root-again").await, 403);
}

/// H-105: nothing rewrites the record of who bootstrapped the deployment.
#[actix_rt::test]
async fn h105_the_bootstrap_record_is_read_only() {
    let db = setup_empty_db().await;
    db.query("CREATE bootstrap_lock:global SET admin_user_id = 'first'")
        .await
        .unwrap()
        .check()
        .unwrap();
    let rewritten = db
        .query("UPDATE bootstrap_lock:global SET admin_user_id = 'second'")
        .await
        .unwrap()
        .check();
    assert!(rewritten.is_err());
}

/// R-01: bootstrap hashes under a permit, and a busy gate writes nothing.
#[actix_rt::test]
async fn bootstrap_waits_for_a_hash_permit() {
    let _guard = env_guard().await;
    // SAFETY: serialized via env_lock.
    unsafe {
        std::env::remove_var("AXIAM_BOOTSTRAP_ADMIN_EMAIL");
    }
    let db = setup_empty_db().await;
    let token = first_boot_token(&db).await;
    let auth = AuthConfig {
        max_concurrent_hashes: 1,
        hash_acquire_timeout_secs: 0,
        ..test_auth_config()
    };
    let state = AppState::for_test(db.clone(), auth.clone());
    let permits = state.crypto_semaphore.clone();
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(auth.clone()))
            .app_data(web::Data::new(make_authz(&db)))
            .app_data(web::Data::new(state))
            .configure(|cfg| register_api_v1_routes::<TestDb>(cfg, &RateLimitConfig::default())),
    )
    .await;
    let bootstrap = || {
        test::TestRequest::post()
            .uri("/api/v1/admin/bootstrap")
            .peer_addr(TEST_PEER.parse().unwrap())
            .set_json(serde_json::json!({
                "organization_name": "Gate Org",
                "email": "admin@example.com",
                "username": "gateadmin",
                "password": TEST_PASSWORD,
                "setup_token": token,
            }))
            .to_request()
    };

    let held = permits.clone().try_acquire_owned().expect("the one permit");
    assert_eq!(
        test::call_service(&app, bootstrap())
            .await
            .status()
            .as_u16(),
        503
    );
    assert!(
        SurrealOrganizationRepository::new(db.clone())
            .get_by_slug("gate-org")
            .await
            .is_err(),
        "a busy gate writes nothing"
    );

    drop(held);
    assert_eq!(
        test::call_service(&app, bootstrap())
            .await
            .status()
            .as_u16(),
        201
    );
}

/// H-005 — the first administrator's password meets the baseline policy that
/// bootstrap itself writes, and a refusal writes nothing.
#[actix_rt::test]
async fn a_password_the_baseline_policy_refuses_bootstraps_nothing() {
    let _guard = env_guard().await;
    let db = setup_empty_db().await;
    let token = first_boot_token(&db).await;
    let auth = test_auth_config();
    let authz = make_authz(&db);
    let app = test_app!(db.clone(), auth, authz);

    let req = test::TestRequest::post()
        .uri("/api/v1/admin/bootstrap")
        .peer_addr(TEST_PEER.parse().unwrap())
        .set_json(serde_json::json!({
            "organization_name": "Weak Org",
            "email": "weak@example.com",
            "username": "weakadmin",
            "password": "alllowercaseletters",
            "setup_token": token,
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;

    assert_eq!(resp.status().as_u16(), 400);
    let orgs: Vec<String> = db
        .query("SELECT VALUE slug FROM organization")
        .await
        .unwrap()
        .take(0)
        .unwrap();
    assert!(orgs.is_empty(), "nothing was written: {orgs:?}");
}
