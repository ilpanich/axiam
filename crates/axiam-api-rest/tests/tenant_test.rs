//! Integration tests for tenant CRUD endpoints.

use actix_web::{App, test, web};
use axiam_api_rest::RateLimitConfig;
use axiam_api_rest::authz::{AllowAllAuthzChecker, AuthzChecker};
use axiam_api_rest::register_api_v1_routes;
use axiam_api_rest::state::AppState;
use axiam_auth::config::AuthConfig;
use axiam_auth::token::issue_access_token;
use axiam_core::models::audit::{ActorType, AuditOutcome, CreateAuditLogEntry};
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::CreateUser;
use axiam_core::repository::{
    AuditLogFilter, AuditLogRepository, OrganizationRepository, Pagination, TenantRepository,
    UserRepository,
};
use axiam_db::repository::{
    SurrealAuditLogRepository, SurrealOrganizationRepository, SurrealTenantRepository,
    SurrealUserRepository,
};
use chrono::{Duration, Utc};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;

type TestDb = surrealdb::engine::local::Db;

mod org_scope_support;
use org_scope_support::{org_operator_token, real_authz, seed_tenant, tenant_user};

/// Arbitrary CSRF token for the double-submit check (SEC-046). These
/// Bearer-token tests have no login/`axiam_csrf` cookie, so we send a matching
/// `axiam_csrf` cookie + `X-CSRF-Token` header; the middleware only checks they
/// are equal (no session lookup). Safe (GET) requests ignore it.
const CSRF_TOKEN: &str = "test-csrf-token";

fn test_keypair() -> (String, String) {
    // Test-only non-secret Ed25519 key pair used solely for JWT signing in unit tests.
    let private_key = [
        "-----BEGIN PRIVATE KEY-----\n", // nosemgrep: generic.secrets.security.detected-private-key
        "MC4CAQAwBQYDK2VwBCIEINvQFIZqeI5OX7TDEFKcYhLxO5R75FOv/nC4+o+HHPfM\n",
        "-----END PRIVATE KEY-----",
    ]
    .concat();
    let public_key = [
        "-----BEGIN PUBLIC KEY-----\n",
        "MCowBQYDK2VwAyEAcweT2rPwpUxadO56wIhW1XBoMF63aWOE2UMAVsRudhs=\n",
        "-----END PUBLIC KEY-----",
    ]
    .concat();
    (private_key, public_key)
}

fn test_auth_config() -> AuthConfig {
    let (priv_pem, pub_pem) = test_keypair();
    AuthConfig {
        jwt_private_key_pem: priv_pem,
        jwt_public_key_pem: pub_pem,
        access_token_lifetime_secs: 900,
        jwt_issuer: "axiam-test".into(),
        ..AuthConfig::default()
    }
}

/// A fresh organization, its reserved scope tenant, one ordinary tenant, and an
/// administrator **in the reserved tenant**.
///
/// Returns `(db, org_id, tenant_id, user_id, org_tenant_id)`, where `tenant_id`
/// is the ordinary tenant these tests act *on* and `org_tenant_id` is where the
/// caller lives.
///
/// The split is the point. Tenant create, update and delete are
/// organization-level actions, and `require_organization_principal` refuses
/// them to any caller whose own record does not live in the organization's
/// reserved tenant, whatever permissions it holds (B-04) — a tenant
/// administrator creating sibling tenants is exactly what that guard exists to
/// stop. So the caller moves into the reserved tenant, and the subject stays an
/// ordinary tenant, because acting on the organization's own scope tenant is a
/// different thing from acting on one of its tenants.
async fn setup_db() -> (Surreal<TestDb>, Uuid, Uuid, Uuid, Uuid) {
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
    let org_tenant = tenant_repo
        .create(CreateTenant::organization_scope(org.id))
        .await
        .unwrap();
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
            tenant_id: org_tenant.id,
            username: "admin".into(),
            email: "admin@example.com".into(),
            password: axiam_test_support::test_password(),
            metadata: None,
        })
        .await
        .unwrap();

    (db, org.id, tenant.id, user.id, org_tenant.id)
}

fn mint_token(auth: &AuthConfig, user_id: Uuid, tenant_id: Uuid, org_id: Uuid) -> String {
    issue_access_token(
        user_id,
        tenant_id,
        org_id,
        &[],
        auth,
        uuid::Uuid::new_v4().to_string(),
        axiam_auth::token::AUD_USER,
    )
    .unwrap()
}

macro_rules! test_app {
    ($db:expr, $auth:expr) => {
        test::init_service(
            App::new()
                .app_data(web::Data::new($auth.clone()))
                .app_data(web::Data::new(AppState::for_test(
                    $db.clone(),
                    $auth.clone(),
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

/// Run the audit export for `tenant_id` and return the response body as text.
///
/// Asserts 200 on the way through: every caller here needs the export to have
/// happened, and a silent non-200 would turn a real regression into a
/// confusing failure three assertions later.
macro_rules! export_audit_body {
    ($app:expr, $token:expr, $org_id:expr, $tenant_id:expr) => {{
        let req = test::TestRequest::post()
            .uri(&format!(
                "/api/v1/organizations/{}/tenants/{}/audit-export",
                $org_id, $tenant_id
            ))
            .insert_header(("Authorization", format!("Bearer {}", $token)))
            .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
            .insert_header(("X-CSRF-Token", CSRF_TOKEN))
            .to_request();
        let resp = test::call_service(&$app, req).await;
        assert_eq!(resp.status().as_u16(), 200, "audit export must succeed");
        let body = test::read_body(resp).await;
        String::from_utf8(body.to_vec()).expect("export is UTF-8")
    }};
}

/// The export's trailing manifest line, parsed.
fn manifest_of(body: &str) -> serde_json::Value {
    let last = body
        .lines()
        .rfind(|l| !l.trim().is_empty())
        .expect("export has at least the manifest line");
    serde_json::from_str(last).expect("manifest line is JSON")
}

#[actix_rt::test]
async fn create_tenant_returns_201() {
    let (db, org_id, _tenant_id, user_id, org_tenant) = setup_db().await;
    let auth = test_auth_config();
    let token = mint_token(&auth, user_id, org_tenant, org_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri(&format!("/api/v1/organizations/{org_id}/tenants"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "name": "New Tenant",
            "slug": "new-tenant"
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 201);

    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["name"], "New Tenant");
    assert_eq!(body["slug"], "new-tenant");
    assert_eq!(body["organization_id"], org_id.to_string());
}

/// #664: `orphan_purge` has no meaning in a tenant's `metadata`; create and
/// update refuse it with a `422` and write nothing.
#[actix_rt::test]
async fn the_reserved_orphan_purge_metadata_key_is_refused_on_create_and_update() {
    let (db, org_id, tenant_id, user_id, org_tenant) = setup_db().await;
    let auth = test_auth_config();
    let token = mint_token(&auth, user_id, org_tenant, org_id);
    let app = test_app!(db, auth);

    let create = test::TestRequest::post()
        .uri(&format!("/api/v1/organizations/{org_id}/tenants"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "name": "Marked",
            "slug": "marked",
            "metadata": { "orphan_purge": true }
        }))
        .to_request();
    let resp = test::call_service(&app, create).await;
    assert_eq!(resp.status().as_u16(), 422);
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["error"], "reserved_metadata_key");

    let update = test::TestRequest::put()
        .uri(&format!(
            "/api/v1/organizations/{org_id}/tenants/{tenant_id}"
        ))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({ "metadata": { "orphan_purge": false } }))
        .to_request();
    let resp = test::call_service(&app, update).await;
    assert_eq!(resp.status().as_u16(), 422);

    let ok = test::TestRequest::put()
        .uri(&format!(
            "/api/v1/organizations/{org_id}/tenants/{tenant_id}"
        ))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({ "metadata": { "team": "payments" } }))
        .to_request();
    assert_eq!(test::call_service(&app, ok).await.status().as_u16(), 200);
}

#[actix_rt::test]
async fn list_tenants_returns_200() {
    let (db, org_id, _tenant_id, user_id, org_tenant) = setup_db().await;
    let auth = test_auth_config();
    let token = mint_token(&auth, user_id, org_tenant, org_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::get()
        .uri(&format!("/api/v1/organizations/{org_id}/tenants"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);

    let body: serde_json::Value = test::read_body_json(resp).await;
    // Two: the ordinary tenant and the organization's own reserved scope, which
    // `setup_db` creates because the caller has to live somewhere.
    //
    // The reserved tenant is deliberately *in* the roster rather than filtered
    // out of it. It is a real tenant of the organization and an organization
    // administrator acts on it, so hiding it server-side would make it
    // unreachable through the API; the admin console filters it where offering
    // it would be wrong instead (`useReachableTenants` drops `kind ==
    // "organization"` from the tenant-scope picker, because scoping a grant to
    // the organization scope is the unrestricted grant).
    assert_eq!(body["total"], 2);
    let items = body["items"].as_array().expect("items must be an array");
    assert_eq!(items.len(), 2);
    let kinds: Vec<&str> = items
        .iter()
        .map(|t| t["kind"].as_str().unwrap_or_default())
        .collect();
    assert!(
        kinds.contains(&"organization"),
        "the organization's own scope is a tenant of it and must be listed: {kinds:?}"
    );
    assert!(
        kinds.contains(&"standard"),
        "the ordinary tenant must be listed: {kinds:?}"
    );
}

#[actix_rt::test]
async fn get_tenant_returns_200() {
    let (db, org_id, tenant_id, user_id, org_tenant) = setup_db().await;
    let auth = test_auth_config();
    let token = mint_token(&auth, user_id, org_tenant, org_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::get()
        .uri(&format!(
            "/api/v1/organizations/{org_id}/tenants/{tenant_id}"
        ))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);

    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["name"], "Test Tenant");
}

#[actix_rt::test]
async fn update_tenant_returns_200() {
    let (db, org_id, tenant_id, user_id, org_tenant) = setup_db().await;
    let auth = test_auth_config();
    let token = mint_token(&auth, user_id, org_tenant, org_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::put()
        .uri(&format!(
            "/api/v1/organizations/{org_id}/tenants/{tenant_id}"
        ))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({ "name": "Updated Tenant" }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);

    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["name"], "Updated Tenant");
}

#[actix_rt::test]
async fn delete_tenant_returns_204() {
    let (db, org_id, _tenant_id, user_id, org_tenant) = setup_db().await;
    let auth = test_auth_config();
    let token = mint_token(&auth, user_id, org_tenant, org_id);
    let app = test_app!(db, auth);

    // Create a second tenant to delete
    let req = test::TestRequest::post()
        .uri(&format!("/api/v1/organizations/{org_id}/tenants"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "name": "To Delete",
            "slug": "to-delete"
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let created: serde_json::Value = test::read_body_json(resp).await;
    let delete_id = created["id"].as_str().unwrap();

    let req = test::TestRequest::delete()
        .uri(&format!(
            "/api/v1/organizations/{org_id}/tenants/{delete_id}"
        ))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        409,
        "T-118: deleting a tenant without a fresh audit export must be refused"
    );

    // Export the trail, then the same DELETE succeeds.
    let _ = export_audit_body!(app, token, org_id, delete_id);

    let req = test::TestRequest::delete()
        .uri(&format!(
            "/api/v1/organizations/{org_id}/tenants/{delete_id}"
        ))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 204);
}

// ---------------------------------------------------------------------------
// T-118: a tenant's audit trail must be exported before it can be destroyed
// ---------------------------------------------------------------------------

/// The export writes a receipt, and that receipt is what unblocks DELETE.
#[actix_rt::test]
async fn audit_export_emits_a_manifest_and_unblocks_delete() {
    let (db, org_id, _tenant_id, user_id, org_tenant) = setup_db().await;
    let auth = test_auth_config();
    let token = mint_token(&auth, user_id, org_tenant, org_id);
    let app = test_app!(db, auth);

    let tenant_repo = SurrealTenantRepository::new(db.clone());
    let doomed = tenant_repo
        .create(CreateTenant {
            organization_id: org_id,
            kind: TenantKind::Standard,
            name: "Doomed".into(),
            slug: "doomed".into(),
            metadata: None,
        })
        .await
        .unwrap();

    let body = export_audit_body!(app, token, org_id, doomed.id);
    let manifest = manifest_of(&body);
    assert_eq!(manifest["axiam_export"], "tenant_audit");
    assert_eq!(manifest["tenant_id"], doomed.id.to_string());
    assert_eq!(manifest["exported_by"], user_id.to_string());
    assert_eq!(manifest["record_count"], 0, "a fresh tenant has no entries");
    assert!(
        manifest["digest"].as_str().unwrap().starts_with("sha256:"),
        "manifest carries a digest over the exported entries"
    );
    assert!(manifest["receipt_id"].is_string());

    let req = test::TestRequest::delete()
        .uri(&format!(
            "/api/v1/organizations/{org_id}/tenants/{}",
            doomed.id
        ))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .to_request();
    assert_eq!(test::call_service(&app, req).await.status().as_u16(), 204);
}

/// The export streams the tenant's entries, one JSON object per line, and the
/// digest in the manifest is over exactly those lines.
#[actix_rt::test]
async fn audit_export_streams_every_entry_and_digests_them() {
    let (db, org_id, tenant_id, user_id, org_tenant) = setup_db().await;
    let auth = test_auth_config();
    let token = mint_token(&auth, user_id, org_tenant, org_id);

    let audit_repo = SurrealAuditLogRepository::new(db.clone());
    for i in 0..3 {
        audit_repo
            .append(CreateAuditLogEntry {
                tenant_id,
                actor_id: user_id,
                actor_type: ActorType::User,
                action: format!("test.action_{i}"),
                resource_id: None,
                outcome: AuditOutcome::Success,
                ip_address: None,
                metadata: None,
                organization_id: None,
            })
            .await
            .unwrap();
    }

    let app = test_app!(db, auth);
    let body = export_audit_body!(app, token, org_id, tenant_id);

    let lines: Vec<&str> = body.lines().filter(|l| !l.trim().is_empty()).collect();
    let manifest = manifest_of(&body);
    assert_eq!(manifest["record_count"], 3);
    assert_eq!(lines.len(), 4, "three entries plus the manifest");

    let actions: Vec<String> = lines[..3]
        .iter()
        .map(|l| {
            serde_json::from_str::<serde_json::Value>(l).unwrap()["action"]
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();
    for i in 0..3 {
        assert!(
            actions.contains(&format!("test.action_{i}")),
            "entry {i} missing from the export: {actions:?}"
        );
    }

    // The digest must cover the entry lines and NOT the manifest line — so
    // re-hashing the file minus its last line reproduces it.
    let entry_bytes = lines[..3]
        .iter()
        .map(|l| format!("{l}\n"))
        .collect::<String>();
    let mut hasher = Sha256::new();
    hasher.update(entry_bytes.as_bytes());
    assert_eq!(
        manifest["digest"].as_str().unwrap(),
        format!("sha256:{}", hex::encode(hasher.finalize())),
        "the manifest digest must be reproducible from the exported lines"
    );
}

/// An export receipt older than the six-hour window does not unblock DELETE.
///
/// Written straight to the audit log with a backdated timestamp — going
/// through the endpoint and waiting six hours is not a test.
#[actix_rt::test]
async fn a_stale_export_receipt_does_not_unblock_delete() {
    let (db, org_id, _tenant_id, user_id, org_tenant) = setup_db().await;
    let auth = test_auth_config();
    let token = mint_token(&auth, user_id, org_tenant, org_id);

    let tenant_repo = SurrealTenantRepository::new(db.clone());
    let doomed = tenant_repo
        .create(CreateTenant {
            organization_id: org_id,
            kind: TenantKind::Standard,
            name: "Stale".into(),
            slug: "stale-receipt".into(),
            metadata: None,
        })
        .await
        .unwrap();

    let audit_repo = SurrealAuditLogRepository::new(db.clone());
    let receipt = audit_repo
        .append(CreateAuditLogEntry {
            tenant_id: doomed.id,
            actor_id: user_id,
            actor_type: ActorType::User,
            action: axiam_api_rest::handlers::tenants::AUDIT_EXPORT_ACTION.to_string(),
            resource_id: Some(doomed.id),
            outcome: AuditOutcome::Success,
            ip_address: None,
            metadata: None,
            organization_id: None,
        })
        .await
        .unwrap();

    // Backdate it past the window. `timestamp` is set by the datastore on
    // insert, so this is the one place the test has to reach around the
    // repository — the append-only rule is about the API surface, not about
    // what a test may set up.
    let stale = Utc::now()
        - Duration::hours(axiam_api_rest::handlers::tenants::AUDIT_EXPORT_MAX_AGE_HOURS + 1);
    db.query("UPDATE type::record('audit_log', $id) SET timestamp = $ts")
        .bind(("id", receipt.id.to_string()))
        .bind(("ts", stale))
        .await
        .unwrap()
        .check()
        .unwrap();

    let app = test_app!(db, auth);
    let req = test::TestRequest::delete()
        .uri(&format!(
            "/api/v1/organizations/{org_id}/tenants/{}",
            doomed.id
        ))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        409,
        "an export older than the window must not authorise a deletion"
    );
}

/// R101W3-03 (#637): a receipt whose `exported_through` is later than its own
/// `timestamp` — one no export writes, since an export starts before its
/// receipt — does not unblock DELETE: the same `409` as no receipt, and the
/// tenant is left exactly as it was. A fresh export, written by the server,
/// then does.
///
/// Before the fix such a receipt (written through the AMQP audit ingestion,
/// which a tenant's producers sign) was accepted, and its `exported_through`
/// set how much of the trail the purge deleted.
#[actix_rt::test]
async fn a_receipt_claiming_rows_after_itself_does_not_unblock_delete() {
    let (db, org_id, _tenant_id, user_id, org_tenant) = setup_db().await;
    let auth = test_auth_config();
    let token = mint_token(&auth, user_id, org_tenant, org_id);

    let tenant_repo = SurrealTenantRepository::new(db.clone());
    let doomed = tenant_repo
        .create(CreateTenant {
            organization_id: org_id,
            kind: TenantKind::Standard,
            name: "Forged".into(),
            slug: "forged-receipt".into(),
            metadata: None,
        })
        .await
        .unwrap();

    SurrealAuditLogRepository::new(db.clone())
        .append(CreateAuditLogEntry {
            tenant_id: doomed.id,
            actor_id: user_id,
            actor_type: ActorType::User,
            action: axiam_api_rest::handlers::tenants::AUDIT_EXPORT_ACTION.to_string(),
            resource_id: Some(doomed.id),
            outcome: AuditOutcome::Success,
            ip_address: None,
            metadata: Some(serde_json::json!({
                "record_count": 0,
                "exported_through": Utc::now() + Duration::days(1),
            })),
            organization_id: None,
        })
        .await
        .unwrap();

    let app = test_app!(db, auth);
    let delete = || {
        test::TestRequest::delete()
            .uri(&format!(
                "/api/v1/organizations/{org_id}/tenants/{}",
                doomed.id
            ))
            .insert_header(("Authorization", format!("Bearer {token}")))
            .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
            .insert_header(("X-CSRF-Token", CSRF_TOKEN))
            .to_request()
    };
    assert_eq!(
        test::call_service(&app, delete()).await.status().as_u16(),
        409,
        "a receipt covering rows after itself must not authorise a deletion"
    );
    assert!(
        tenant_repo.get_by_id(doomed.id).await.is_ok(),
        "the refusal leaves the tenant live"
    );
    let deletions = SurrealAuditLogRepository::new(db.clone())
        .list_system(
            org_id,
            AuditLogFilter {
                action: Some(axiam_api_rest::handlers::tenants::TENANT_DELETED_ACTION.to_string()),
                ..Default::default()
            },
            Pagination {
                offset: 0,
                limit: 10,
                search: None,
            },
        )
        .await
        .unwrap();
    assert!(deletions.items.is_empty(), "no deletion is recorded");

    // The server's own export is newer, honest, and unblocks it.
    let _ = export_audit_body!(app, token, org_id, doomed.id);
    assert_eq!(
        test::call_service(&app, delete()).await.status().as_u16(),
        204
    );
}

/// An export of a DIFFERENT tenant must not unblock this one.
#[actix_rt::test]
async fn an_export_of_another_tenant_does_not_unblock_delete() {
    let (db, org_id, tenant_id, user_id, org_tenant) = setup_db().await;
    let auth = test_auth_config();
    let token = mint_token(&auth, user_id, org_tenant, org_id);

    let tenant_repo = SurrealTenantRepository::new(db.clone());
    let doomed = tenant_repo
        .create(CreateTenant {
            organization_id: org_id,
            kind: TenantKind::Standard,
            name: "Doomed".into(),
            slug: "doomed-other".into(),
            metadata: None,
        })
        .await
        .unwrap();

    let app = test_app!(db, auth);
    // Export the CALLER's tenant, not the one about to be deleted.
    let _ = export_audit_body!(app, token, org_id, tenant_id);

    let req = test::TestRequest::delete()
        .uri(&format!(
            "/api/v1/organizations/{org_id}/tenants/{}",
            doomed.id
        ))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .to_request();
    assert_eq!(
        test::call_service(&app, req).await.status().as_u16(),
        409,
        "an export receipt is scoped to the tenant it was taken from"
    );
}

/// The deletion is recorded in the SYSTEM audit log — the tenant's own entries
/// are gone, so this is the only record that survives it.
#[actix_rt::test]
async fn deleting_a_tenant_records_it_in_the_system_audit_log() {
    let (db, org_id, _tenant_id, user_id, org_tenant) = setup_db().await;
    let auth = test_auth_config();
    let token = mint_token(&auth, user_id, org_tenant, org_id);

    let tenant_repo = SurrealTenantRepository::new(db.clone());
    let doomed = tenant_repo
        .create(CreateTenant {
            organization_id: org_id,
            kind: TenantKind::Standard,
            name: "Doomed".into(),
            slug: "doomed-audited".into(),
            metadata: None,
        })
        .await
        .unwrap();

    let app = test_app!(db, auth);
    let manifest = manifest_of(&export_audit_body!(app, token, org_id, doomed.id));

    let req = test::TestRequest::delete()
        .uri(&format!(
            "/api/v1/organizations/{org_id}/tenants/{}",
            doomed.id
        ))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .to_request();
    assert_eq!(test::call_service(&app, req).await.status().as_u16(), 204);

    let audit_repo = SurrealAuditLogRepository::new(db.clone());
    let system = audit_repo
        .list_system(
            org_id,
            AuditLogFilter {
                action: Some(axiam_api_rest::handlers::tenants::TENANT_DELETED_ACTION.to_string()),
                ..Default::default()
            },
            Pagination {
                offset: 0,
                limit: 10,
                search: None,
            },
        )
        .await
        .unwrap();
    let entry = system
        .items
        .iter()
        .find(|e| e.resource_id == Some(doomed.id))
        .expect("tenant deletion must be recorded in the system audit log");
    assert_eq!(entry.actor_id, user_id);
    assert_eq!(entry.metadata["tenant_slug"], "doomed-audited");
    assert!(
        entry.metadata["audit_export_receipt_id"].is_string(),
        "the deletion record names the export that authorised it"
    );
    // R1W1-04: and the instant that export covered up to — the export's
    // `exported_through`, not the receipt's later timestamp — which is the
    // newest audit row of the tenant the purge may delete.
    assert_eq!(
        entry.metadata["audit_exported_through"], manifest["exported_through"],
        "the deletion record carries the export's own bound"
    );
    assert_ne!(
        entry.metadata["audit_exported_through"],
        entry.metadata["audit_exported_at"]
    );
}

/// SA-02 (N1, review Q-3/S-2): the `tenants.deleted` record of organization
/// Y's tenant lives in the system partition, and only Y's organization-level
/// principals read it through `GET /api/v1/audit-logs/system`. Organization
/// X's administrator, as organization-level in X as Y's is in Y, does not see
/// it.
#[actix_rt::test]
async fn a_deleted_tenants_system_record_is_read_by_its_own_organization_only() {
    let (db, org_y, _tenant_id, y_admin, y_scope) = setup_db().await;
    let auth = test_auth_config();
    let y_token = mint_token(&auth, y_admin, y_scope, org_y);

    let org_x = SurrealOrganizationRepository::new(db.clone())
        .create(CreateOrganization {
            name: "Org X".into(),
            slug: "org-x".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let tenant_repo = SurrealTenantRepository::new(db.clone());
    let x_token = org_operator_token(&db, &auth, org_x.id, "x-admin").await;

    let doomed = tenant_repo
        .create(CreateTenant {
            organization_id: org_y,
            kind: TenantKind::Standard,
            name: "Doomed Y".into(),
            slug: "doomed-y".into(),
            metadata: None,
        })
        .await
        .unwrap();

    let app = test_app!(db, auth);
    export_audit_body!(app, y_token, org_y, doomed.id);
    let req = test::TestRequest::delete()
        .uri(&format!(
            "/api/v1/organizations/{org_y}/tenants/{}",
            doomed.id
        ))
        .insert_header(("Authorization", format!("Bearer {y_token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .to_request();
    assert_eq!(test::call_service(&app, req).await.status().as_u16(), 204);

    let system_log = |token: String| {
        test::TestRequest::get()
            .uri("/api/v1/audit-logs/system?limit=100")
            .insert_header(("Authorization", format!("Bearer {token}")))
            .to_request()
    };
    let resp = test::call_service(&app, system_log(x_token)).await;
    assert_eq!(resp.status().as_u16(), 200);
    let body = String::from_utf8(test::read_body(resp).await.to_vec()).unwrap();
    assert!(
        !body.contains(&doomed.id.to_string()),
        "organization X's administrator read organization Y's tenant deletion: {body}"
    );

    let resp = test::call_service(&app, system_log(y_token)).await;
    assert_eq!(resp.status().as_u16(), 200);
    let body: serde_json::Value = test::read_body_json(resp).await;
    let rows = body["items"].as_array().expect("a page of rows");
    let deletion = rows
        .iter()
        .find(|r| r["resource_id"] == doomed.id.to_string())
        .unwrap_or_else(|| panic!("Y's own deletion record is missing: {body}"));
    assert_eq!(
        deletion["action"],
        axiam_api_rest::handlers::tenants::TENANT_DELETED_ACTION
    );
}

/// Cross-org probing is refused on the export endpoint too — otherwise it
/// would be a read of another organization's audit trail.
#[actix_rt::test]
async fn cross_org_audit_export_returns_403() {
    let (db, org_a_id, _tenant_id, user_id, org_tenant) = setup_db().await;
    let auth = test_auth_config();

    let org_repo = SurrealOrganizationRepository::new(db.clone());
    let org_b = org_repo
        .create(CreateOrganization {
            name: "Org B".into(),
            slug: "org-b-export".into(),
            metadata: None,
        })
        .await
        .unwrap();

    let token = mint_token(&auth, user_id, org_tenant, org_a_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri(&format!(
            "/api/v1/organizations/{}/tenants/{}/audit-export",
            org_b.id,
            Uuid::new_v4()
        ))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .to_request();
    assert_eq!(test::call_service(&app, req).await.status().as_u16(), 403);
}

// ---------------------------------------------------------------------------
// SEC-002: Cross-org 403 negative tests
// ---------------------------------------------------------------------------

/// A caller authenticated for org A gets 403 on GET /organizations/{org_B_id}/tenants.
/// Regression guard: same-org caller gets 200.
#[actix_rt::test]
async fn cross_org_list_tenants_returns_403() {
    let (db, org_a_id, _tenant_id, user_id, org_tenant) = setup_db().await;
    let auth = test_auth_config();

    // Create org B with a distinct id.
    let org_repo = SurrealOrganizationRepository::new(db.clone());
    let org_b = org_repo
        .create(CreateOrganization {
            name: "Org B".into(),
            slug: "org-b".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let org_b_id = org_b.id;

    // Token claims org A.
    let token = mint_token(&auth, user_id, org_tenant, org_a_id);
    let app = test_app!(db, auth);

    // Cross-org list: path org_id = org_B, JWT org_id = org_A -> 403.
    let req = test::TestRequest::get()
        .uri(&format!("/api/v1/organizations/{org_b_id}/tenants"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        403,
        "cross-org tenant list must return 403"
    );

    // Same-org regression guard.
    let req = test::TestRequest::get()
        .uri(&format!("/api/v1/organizations/{org_a_id}/tenants"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        200,
        "same-org tenant list must return 200"
    );
}

/// A caller authenticated for org A gets 403 on POST /organizations/{org_B_id}/tenants.
#[actix_rt::test]
async fn cross_org_create_tenant_returns_403() {
    let (db, org_a_id, _tenant_id, user_id, org_tenant) = setup_db().await;
    let auth = test_auth_config();

    let org_repo = SurrealOrganizationRepository::new(db.clone());
    let org_b = org_repo
        .create(CreateOrganization {
            name: "Org B".into(),
            slug: "org-b-create".into(),
            metadata: None,
        })
        .await
        .unwrap();

    let token = mint_token(&auth, user_id, org_tenant, org_a_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri(&format!("/api/v1/organizations/{}/tenants", org_b.id))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "name": "Sneaky Tenant",
            "slug": "sneaky-tenant"
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        403,
        "cross-org tenant create must return 403"
    );
}

/// A caller authenticated for org A gets 403 on GET a single tenant under org B.
/// The ownership guard must reject before any DB read.
#[actix_rt::test]
async fn cross_org_get_tenant_returns_403() {
    let (db, org_a_id, _tenant_id, user_id, org_tenant) = setup_db().await;
    let auth = test_auth_config();

    let org_repo = SurrealOrganizationRepository::new(db.clone());
    let org_b = org_repo
        .create(CreateOrganization {
            name: "Org B".into(),
            slug: "org-b-get".into(),
            metadata: None,
        })
        .await
        .unwrap();

    let token = mint_token(&auth, user_id, org_tenant, org_a_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::get()
        .uri(&format!(
            "/api/v1/organizations/{}/tenants/{}",
            org_b.id,
            Uuid::new_v4()
        ))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        403,
        "cross-org tenant get must return 403"
    );
}

/// A caller authenticated for org A gets 403 on PUT a single tenant under org B
/// (the same top-of-handler ownership guard as GET, exercised for `update`).
#[actix_rt::test]
async fn cross_org_update_tenant_returns_403() {
    let (db, org_a_id, _tenant_id, user_id, org_tenant) = setup_db().await;
    let auth = test_auth_config();

    let org_repo = SurrealOrganizationRepository::new(db.clone());
    let org_b = org_repo
        .create(CreateOrganization {
            name: "Org B".into(),
            slug: "org-b-update".into(),
            metadata: None,
        })
        .await
        .unwrap();

    let token = mint_token(&auth, user_id, org_tenant, org_a_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::put()
        .uri(&format!(
            "/api/v1/organizations/{}/tenants/{}",
            org_b.id,
            Uuid::new_v4()
        ))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({ "name": "Sneaky Update" }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        403,
        "cross-org tenant update must return 403"
    );
}

/// A caller authenticated for org A gets 403 on DELETE a single tenant under
/// org B (same top-of-handler ownership guard, exercised for `delete`).
#[actix_rt::test]
async fn cross_org_delete_tenant_returns_403() {
    let (db, org_a_id, _tenant_id, user_id, org_tenant) = setup_db().await;
    let auth = test_auth_config();

    let org_repo = SurrealOrganizationRepository::new(db.clone());
    let org_b = org_repo
        .create(CreateOrganization {
            name: "Org B".into(),
            slug: "org-b-delete".into(),
            metadata: None,
        })
        .await
        .unwrap();

    let token = mint_token(&auth, user_id, org_tenant, org_a_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::delete()
        .uri(&format!(
            "/api/v1/organizations/{}/tenants/{}",
            org_b.id,
            Uuid::new_v4()
        ))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        403,
        "cross-org tenant delete must return 403"
    );
}

// ---------------------------------------------------------------------------
// Tenant-belongs-to-a-different-org 404s: distinct from the 403 guards above.
// The caller's org DOES match the URL's org_id (passes the ownership guard),
// but the tenant_id in the URL names a tenant that actually belongs to some
// OTHER organization — the handler must look the tenant up and then 404
// rather than trusting the path alone.
// ---------------------------------------------------------------------------

/// GET a tenant that exists but under a different org than the URL/token's
/// org_id -> 404 (not 200), even though the ownership guard itself passes.
#[actix_rt::test]
async fn get_tenant_wrong_org_returns_404() {
    let (db, org_a_id, _tenant_id, user_id, org_tenant) = setup_db().await;
    let auth = test_auth_config();

    let org_repo = SurrealOrganizationRepository::new(db.clone());
    let org_b = org_repo
        .create(CreateOrganization {
            name: "Org B".into(),
            slug: "org-b-tenant-mismatch-get".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let tenant_repo = SurrealTenantRepository::new(db.clone());
    let other_tenant = tenant_repo
        .create(CreateTenant {
            organization_id: org_b.id,
            kind: TenantKind::Standard,
            name: "Org B's Tenant".into(),
            slug: "org-b-tenant".into(),
            metadata: None,
        })
        .await
        .unwrap();

    // Token's org_id is org A, and the URL's org_id is also org A (guard
    // passes), but the tenant_id in the path belongs to org B.
    let token = mint_token(&auth, user_id, org_tenant, org_a_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::get()
        .uri(&format!(
            "/api/v1/organizations/{}/tenants/{}",
            org_a_id, other_tenant.id
        ))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        404,
        "a tenant belonging to a different org must 404, not leak via 200"
    );
}

/// PUT a tenant that exists but under a different org -> 404.
#[actix_rt::test]
async fn update_tenant_wrong_org_returns_404() {
    let (db, org_a_id, _tenant_id, user_id, org_tenant) = setup_db().await;
    let auth = test_auth_config();

    let org_repo = SurrealOrganizationRepository::new(db.clone());
    let org_b = org_repo
        .create(CreateOrganization {
            name: "Org B".into(),
            slug: "org-b-tenant-mismatch-update".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let tenant_repo = SurrealTenantRepository::new(db.clone());
    let other_tenant = tenant_repo
        .create(CreateTenant {
            organization_id: org_b.id,
            kind: TenantKind::Standard,
            name: "Org B's Tenant".into(),
            slug: "org-b-tenant-update".into(),
            metadata: None,
        })
        .await
        .unwrap();

    let token = mint_token(&auth, user_id, org_tenant, org_a_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::put()
        .uri(&format!(
            "/api/v1/organizations/{}/tenants/{}",
            org_a_id, other_tenant.id
        ))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({ "name": "Should Not Apply" }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        404,
        "updating a tenant belonging to a different org must 404"
    );
}

/// DELETE a tenant that exists but under a different org -> 404 (and it must
/// NOT actually be deleted).
#[actix_rt::test]
async fn delete_tenant_wrong_org_returns_404() {
    let (db, org_a_id, _tenant_id, user_id, org_tenant) = setup_db().await;
    let auth = test_auth_config();

    let org_repo = SurrealOrganizationRepository::new(db.clone());
    let org_b = org_repo
        .create(CreateOrganization {
            name: "Org B".into(),
            slug: "org-b-tenant-mismatch-delete".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let tenant_repo = SurrealTenantRepository::new(db.clone());
    let other_tenant = tenant_repo
        .create(CreateTenant {
            organization_id: org_b.id,
            kind: TenantKind::Standard,
            name: "Org B's Tenant".into(),
            slug: "org-b-tenant-delete".into(),
            metadata: None,
        })
        .await
        .unwrap();

    let token = mint_token(&auth, user_id, org_tenant, org_a_id);
    let app = test_app!(db, auth);

    let req = test::TestRequest::delete()
        .uri(&format!(
            "/api/v1/organizations/{}/tenants/{}",
            org_a_id, other_tenant.id
        ))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        404,
        "deleting a tenant belonging to a different org must 404"
    );

    // Still there, under its real org.
    let still_there = tenant_repo.get_by_id(other_tenant.id).await.unwrap();
    assert_eq!(still_there.organization_id, org_b.id);
}

/// `create`'s permission-seeding step (`seed_permissions`) is best-effort but
/// its failure must be surfaced as a mapped 500, not silently swallowed or a
/// raw internal error. Forced by redefining the `permission.action` field to
/// an incompatible type so the seeder's UPSERT fails with a genuine SurrealDB
/// coercion error — no production code changes, just DB-level fault
/// injection ahead of the request.
#[actix_rt::test]
async fn create_tenant_seed_permissions_failure_returns_500() {
    let (db, org_id, _tenant_id, user_id, org_tenant) = setup_db().await;
    let auth = test_auth_config();
    let token = mint_token(&auth, user_id, org_tenant, org_id);

    // Force every subsequent `permission` UPSERT (including the one
    // `seed_permissions` issues for the newly-created tenant) to fail.
    db.query("DEFINE FIELD OVERWRITE action ON TABLE permission TYPE int PERMISSIONS FULL")
        .await
        .unwrap();

    let app = test_app!(db, auth);

    let req = test::TestRequest::post()
        .uri(&format!("/api/v1/organizations/{org_id}/tenants"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({
            "name": "Broken Seed Tenant",
            "slug": "broken-seed-tenant"
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        500,
        "a seed_permissions failure must map to a 500, not succeed or panic"
    );
}

// ---------------------------------------------------------------------------
// #523 (P23W2-04, D-4): a deleted tenant is tombstoned, its sessions and
// refresh tokens are revoked in the request, and the purge removes every
// tenant-scoped row
// ---------------------------------------------------------------------------

const TEST_PEER: &str = "127.0.0.1:12345";

/// `test_app!` plus the per-request session check the production server
/// registers, so an access token whose session was revoked is refused.
macro_rules! session_checked_app {
    ($db:expr, $auth:expr) => {
        session_checked_app!($db, $auth, AppState::for_test($db.clone(), $auth.clone()))
    };
    ($db:expr, $auth:expr, $state:expr) => {
        test::init_service(
            App::new()
                .app_data(web::Data::new($auth.clone()))
                .app_data(web::Data::new(Arc::new(
                    axiam_db::repository::SurrealSessionRepository::new($db.clone()),
                )
                    as Arc<dyn axiam_api_rest::SessionValidator>))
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

/// Create a tenant through the API, as an administrator does (so it carries
/// the seeded permissions and seeder state too), and return its id.
macro_rules! create_tenant_via_api {
    ($app:expr, $token:expr, $org_id:expr, $slug:expr) => {{
        let req = test::TestRequest::post()
            .uri(&format!("/api/v1/organizations/{}/tenants", $org_id))
            .insert_header(("Authorization", format!("Bearer {}", $token)))
            .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
            .insert_header(("X-CSRF-Token", CSRF_TOKEN))
            .set_json(serde_json::json!({ "name": $slug, "slug": $slug }))
            .to_request();
        let resp = test::call_service(&$app, req).await;
        let status = resp.status().as_u16();
        if status == 201 {
            let body: serde_json::Value = test::read_body_json(resp).await;
            Ok(Uuid::parse_str(body["id"].as_str().unwrap()).unwrap())
        } else {
            Err(status)
        }
    }};
}

/// Sign `alice` in to `tenant_id` and return `(access token, refresh token)`.
macro_rules! sign_in {
    ($app:expr, $org_id:expr, $tenant_id:expr) => {{
        let req = test::TestRequest::post()
            .peer_addr(TEST_PEER.parse().unwrap())
            .uri("/api/v1/auth/login")
            .set_json(serde_json::json!({
                "tenant_id": $tenant_id,
                "org_id": $org_id,
                "username_or_email": "alice",
                "password": axiam_test_support::test_password()
            }))
            .to_request();
        let resp = test::call_service(&$app, req).await;
        let status = resp.status().as_u16();
        let cookie = |name: &str| {
            resp.response()
                .cookies_0_18()
                .find(|c| c.name() == name)
                .map(|c| c.value().to_owned())
        };
        match (cookie("axiam_access"), cookie("axiam_refresh")) {
            (Some(access), Some(refresh)) if status == 200 => Ok((access, refresh)),
            _ => Err(status),
        }
    }};
}

/// One refresh rotation; `Ok(new refresh token)` or the status it was refused
/// with.
macro_rules! refresh {
    ($app:expr, $tenant_id:expr, $refresh:expr) => {{
        let req = test::TestRequest::post()
            .peer_addr(TEST_PEER.parse().unwrap())
            .uri("/api/v1/auth/refresh")
            .insert_header((
                "Cookie",
                format!("axiam_refresh={}; axiam_csrf={CSRF_TOKEN}", $refresh),
            ))
            .insert_header(("X-CSRF-Token", CSRF_TOKEN))
            .set_json(serde_json::json!({ "tenant_id": $tenant_id }))
            .to_request();
        let resp = test::call_service(&$app, req).await;
        let status = resp.status().as_u16();
        let rotated = resp
            .response()
            .cookies_0_18()
            .find(|c| c.name() == "axiam_refresh")
            .map(|c| c.value().to_owned());
        match rotated {
            Some(r) if status == 200 => Ok(r),
            _ => Err(status),
        }
    }};
}

/// An access token for the organization administrator backed by a real
/// session, so it passes the per-request session check `session_checked_app!`
/// registers.
async fn session_backed_token(
    db: &Surreal<TestDb>,
    auth: &AuthConfig,
    user_id: Uuid,
    tenant_id: Uuid,
    org_id: Uuid,
) -> String {
    use axiam_core::models::session::CreateSession;
    use axiam_core::repository::SessionRepository;
    let session = axiam_db::repository::SurrealSessionRepository::new(db.clone())
        .create(CreateSession {
            tenant_id,
            user_id,
            token_hash: format!("admin-{user_id}"),
            ip_address: None,
            user_agent: None,
            expires_at: Utc::now() + Duration::hours(1),
            authenticated_at: Utc::now(),
            amr: Vec::new(),
            browser_token_hash: None,
            lineage_id: None,
        })
        .await
        .unwrap();
    issue_access_token(
        user_id,
        tenant_id,
        org_id,
        &[],
        auth,
        session.id.to_string(),
        axiam_auth::token::AUD_USER,
    )
    .unwrap()
}

/// The status of an authenticated read made with `access`.
macro_rules! whoami_status {
    ($app:expr, $access:expr) => {{
        let req = test::TestRequest::get()
            .uri("/api/v1/auth/me")
            .insert_header(("Authorization", format!("Bearer {}", $access)))
            .to_request();
        test::call_service(&$app, req).await.status().as_u16()
    }};
}

/// Fill `tenant_id` the way a tenant in use is filled: an active `alice` who
/// can sign in, a second account, a group and a role (with their graph edges),
/// a permission and a resource, an OAuth2 client with two refresh tokens, a
/// webhook, a certificate, a federation configuration, an e-mail configuration,
/// a consent and audit entries.
///
/// Returns the OAuth2 client's `(client_id, client_secret)`: a confidential
/// `client_secret_post` client that also holds `client_credentials` and the
/// CIBA grant (poll mode), so the tests can drive every client-authenticating
/// endpoint with it.
async fn populate_tenant(db: &Surreal<TestDb>, tenant_id: Uuid) -> (String, String) {
    use axiam_core::models::certificate::{CertificateType, KeyAlgorithm, StoreCertificate};
    use axiam_core::models::federation::CreateFederationConfig;
    use axiam_core::models::gdpr::CreateConsent;
    use axiam_core::models::group::CreateGroup;
    use axiam_core::models::oauth2_client::{CreateOAuth2Client, CreateRefreshToken};
    use axiam_core::models::permission::CreatePermission;
    use axiam_core::models::resource::CreateResource;
    use axiam_core::models::role::{AssignmentScope, CreateRole};
    use axiam_core::models::user::{UpdateUser, UserStatus};
    use axiam_core::models::webhook::CreateWebhook;
    use axiam_core::repository::{
        CertificateRepository, ConsentRepository, FederationConfigRepository, GroupRepository,
        OAuth2ClientRepository, PermissionRepository, RefreshTokenRepository, ResourceRepository,
        RoleRepository, WebhookRepository,
    };
    use axiam_db::repository::{
        SurrealCertificateRepository, SurrealConsentRepository, SurrealFederationConfigRepository,
        SurrealGroupRepository, SurrealOAuth2ClientRepository, SurrealPermissionRepository,
        SurrealRefreshTokenRepository, SurrealResourceRepository, SurrealRoleRepository,
        SurrealWebhookRepository,
    };

    let users = SurrealUserRepository::new(db.clone());
    let mut user_ids = Vec::new();
    for name in ["alice", "bob"] {
        let user = users
            .create(CreateUser {
                tenant_id,
                username: name.into(),
                email: format!("{name}@example.com"),
                password: axiam_test_support::test_password(),
                metadata: None,
            })
            .await
            .unwrap();
        users
            .update(
                tenant_id,
                user.id,
                UpdateUser {
                    status: Some(UserStatus::Active),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        user_ids.push(user.id);
    }
    let alice = user_ids[0];

    let group = SurrealGroupRepository::new(db.clone())
        .create(CreateGroup {
            tenant_id,
            name: "staff".into(),
            description: String::new(),
            metadata: None,
        })
        .await
        .unwrap();
    SurrealGroupRepository::new(db.clone())
        .add_member(tenant_id, alice, group.id)
        .await
        .unwrap();
    let roles = SurrealRoleRepository::new(db.clone());
    let role = roles
        .create(CreateRole {
            tenant_id,
            name: "editor".into(),
            description: String::new(),
            is_global: true,
        })
        .await
        .unwrap();
    roles
        .assign_to_user(tenant_id, alice, role.id, AssignmentScope::global())
        .await
        .unwrap();
    SurrealPermissionRepository::new(db.clone())
        .create(CreatePermission {
            tenant_id,
            action: "documents:edit".into(),
            description: String::new(),
        })
        .await
        .unwrap();
    SurrealResourceRepository::new(db.clone())
        .create(CreateResource {
            tenant_id,
            name: "documents".into(),
            resource_type: "collection".into(),
            parent_id: None,
            metadata: None,
        })
        .await
        .unwrap();

    let client_input: CreateOAuth2Client = serde_json::from_value(serde_json::json!({
        "tenant_id": tenant_id,
        "name": "portal",
        "redirect_uris": ["https://portal.example.com/cb"],
        "grant_types": [
            "authorization_code",
            "refresh_token",
            "client_credentials",
            "urn:openid:params:grant-type:ciba"
        ],
        "scopes": ["openid"],
        "ciba": { "backchannel_token_delivery_mode": "poll" },
    }))
    .unwrap();
    let (client, secret) = SurrealOAuth2ClientRepository::new(db.clone())
        .create(client_input)
        .await
        .unwrap();
    let refresh_tokens = SurrealRefreshTokenRepository::new(db.clone());
    for n in 0..2 {
        refresh_tokens
            .create(CreateRefreshToken {
                tenant_id,
                token_hash: format!("hash-{tenant_id}-{n}"),
                client_id: client.client_id.clone(),
                user_id: Some(alice),
                scopes: vec!["openid".into()],
                session_id: None,
                requested_userinfo_claims: Vec::new(),
                resource: None,
                auth_time: None,
                acr: None,
                amr: Vec::new(),
                dpop_jkt: None,
                expires_at: Utc::now() + Duration::days(30),
                lineage_id: None,
                family_id: None,
                approved_singly: false,
            })
            .await
            .unwrap();
    }

    SurrealWebhookRepository::new(db.clone())
        .create(CreateWebhook {
            id: None,
            tenant_id,
            url: "https://hooks.example.com/axiam".into(),
            events: vec!["user.created".into()],
            secret: "whsec-0123456789abcdef".into(),
            retry_policy: None,
        })
        .await
        .unwrap();
    SurrealCertificateRepository::new(db.clone())
        .create(StoreCertificate {
            tenant_id,
            issuer_ca_id: Uuid::new_v4(),
            subject: "device-001".into(),
            public_cert_pem: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----".into(),
            fingerprint: format!("fp-{tenant_id}"),
            cert_type: CertificateType::User,
            key_algorithm: KeyAlgorithm::Ed25519,
            not_before: Utc::now() - Duration::minutes(1),
            not_after: Utc::now() + Duration::days(365),
            metadata: serde_json::json!({}),
            user_id: None,
        })
        .await
        .unwrap();
    let federation: CreateFederationConfig = serde_json::from_value(serde_json::json!({
        "tenant_id": tenant_id,
        "provider": "okta",
        "protocol": "OidcConnect",
        "metadata_url": "https://idp.example.com/.well-known/openid-configuration",
        "client_id": "cid",
        "client_secret": "federation-secret",
    }))
    .unwrap();
    SurrealFederationConfigRepository::new(db.clone())
        .create(federation)
        .await
        .unwrap();
    // The tenant-scoped e-mail configuration, as an override row holds it.
    db.query(
        "CREATE email_config SET scope = 'tenant', scope_id = $tenant, \
         from_name = 'Tenant', from_email = 'noreply@example.com', \
         provider_kind = 'smtp', smtp_host = 'smtp.example.com', \
         smtp_password_ciphertext = 'sealed', smtp_password_nonce = 'nonce'",
    )
    .bind(("tenant", tenant_id.to_string()))
    .await
    .unwrap()
    .check()
    .unwrap();
    SurrealConsentRepository::new(db.clone())
        .create(CreateConsent {
            tenant_id,
            user_id: alice,
            consent_type: "terms".into(),
            version: "1".into(),
            ip_address: None,
            user_agent: None,
        })
        .await
        .unwrap();
    SurrealAuditLogRepository::new(db.clone())
        .append(CreateAuditLogEntry {
            tenant_id,
            actor_id: alice,
            actor_type: ActorType::User,
            action: "documents.edited".into(),
            resource_id: None,
            outcome: AuditOutcome::Success,
            ip_address: Some("192.0.2.1".into()),
            metadata: None,
            organization_id: None,
        })
        .await
        .unwrap();
    (client.client_id, secret)
}

/// A notifier that records what it was asked to send: the user-facing mail of
/// a `bc-authorize` request.
#[derive(Default)]
struct RecordingNotifier {
    sent: std::sync::Mutex<Vec<axiam_core::models::ciba::CibaUserNotification>>,
}

impl axiam_core::models::ciba::CibaUserNotifier for RecordingNotifier {
    fn notify(
        &self,
        notification: axiam_core::models::ciba::CibaUserNotification,
    ) -> axiam_core::models::ciba::CibaNotifyFuture<'_> {
        self.sent.lock().unwrap().push(notification);
        Box::pin(async { Ok(()) })
    }
}

impl RecordingNotifier {
    /// What has been sent, waiting a moment first: the notification is detached
    /// from the request that triggers it.
    async fn sent_after_settling(&self) -> usize {
        for _ in 0..100 {
            if !self.sent.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        self.sent.lock().unwrap().len()
    }
}

/// POST a form to an OAuth2 endpoint of `tenant_id`; the status and the
/// `error` member of the JSON answer (empty when there is none).
async fn post_oauth2_form(
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
    path: &str,
    tenant_id: Uuid,
    body: String,
) -> (u16, serde_json::Value) {
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse().unwrap())
        .uri(&format!("{path}?tenant_id={tenant_id}"))
        .insert_header(("content-type", "application/x-www-form-urlencoded"))
        .set_payload(body)
        .to_request();
    let resp = test::call_service(app, req).await;
    let status = resp.status().as_u16();
    let bytes = test::read_body(resp).await;
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
    )
}

/// Every endpoint at which a client authenticates, called with the tenant's
/// client: `client_credentials`, `bc-authorize`, introspection, revocation, PAR,
/// the UMA ticket grant and token exchange (R1W1-03, T-472). Returns
/// `(endpoint, status, answer)` for each.
///
/// `token` is the access token introspection is asked about. The bodies are the
/// least that gets past client authentication; what lies beyond it (a ticket
/// that does not exist, a subject token that is not one) answers something other
/// than `invalid_client`, which is the whole of what the callers compare.
async fn client_authenticated_calls(
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
    tenant_id: Uuid,
    (client_id, secret): &(String, String),
    token: &str,
) -> Vec<(&'static str, u16, serde_json::Value)> {
    let enc = |s: &str| -> String { url::form_urlencoded::byte_serialize(s.as_bytes()).collect() };
    let creds = format!("client_id={client_id}&client_secret={secret}");
    let calls = [
        (
            "client_credentials",
            "/oauth2/token",
            format!("grant_type=client_credentials&{creds}"),
        ),
        (
            "bc-authorize",
            "/oauth2/bc-authorize",
            format!("{creds}&scope=openid&login_hint=alice"),
        ),
        (
            "introspection",
            "/oauth2/introspect",
            format!("{creds}&token={token}"),
        ),
        (
            "revocation",
            "/oauth2/revoke",
            format!("{creds}&token=not-a-refresh-token"),
        ),
        (
            "PAR",
            "/oauth2/par",
            format!(
                "{creds}&response_type=code&redirect_uri={}&scope=openid\
                 &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM\
                 &code_challenge_method=S256",
                enc("https://portal.example.com/cb")
            ),
        ),
        (
            "uma-ticket",
            "/oauth2/token",
            format!(
                "grant_type={}&{creds}&ticket=no-such-ticket",
                enc("urn:ietf:params:oauth:grant-type:uma-ticket")
            ),
        ),
        (
            "token-exchange",
            "/oauth2/token",
            format!(
                "grant_type={}&{creds}&subject_token=not-a-token&subject_token_type={}",
                enc("urn:ietf:params:oauth:grant-type:token-exchange"),
                enc("urn:ietf:params:oauth:token-type:access_token")
            ),
        ),
    ];
    let mut answers = Vec::new();
    for (name, path, body) in calls {
        let (status, json) = post_oauth2_form(app, path, tenant_id, body).await;
        answers.push((name, status, json));
    }
    answers
}

/// How many rows of each tenant-scoped table name `tenant_id`, in purge order.
async fn tenant_rows(db: &Surreal<TestDb>, tenant_id: Uuid) -> Vec<(&'static str, u64)> {
    use axiam_db::repository::tenant_purge::{TENANT_PURGE_ORDER, TenantKey};
    let mut counts = Vec::new();
    for step in TENANT_PURGE_ORDER {
        let filter = match step.key {
            TenantKey::TenantId => "tenant_id = $tenant",
            TenantKey::Scope => "scope = 'tenant' AND scope_id = $tenant",
        };
        let mut result = db
            .query(format!(
                "SELECT count() AS total FROM {} WHERE {filter} GROUP ALL",
                step.table
            ))
            .bind(("tenant", tenant_id.to_string()))
            .await
            .unwrap()
            .check()
            .unwrap();
        let rows: Vec<axiam_db::CountRow> = result.take(0).unwrap();
        counts.push((step.table, rows.first().map_or(0, |r| r.total)));
    }
    counts
}

/// The status of `tenant_id`'s one certificate.
async fn certificate_status(db: &Surreal<TestDb>, tenant_id: Uuid) -> String {
    let mut result = db
        .query("SELECT VALUE status FROM certificate WHERE tenant_id = $tenant")
        .bind(("tenant", tenant_id.to_string()))
        .await
        .unwrap()
        .check()
        .unwrap();
    let statuses: Vec<String> = result.take(0).unwrap();
    assert_eq!(statuses.len(), 1, "one certificate per populated tenant");
    statuses.into_iter().next().unwrap()
}

/// Rows of a graph edge table, all tenants together.
async fn edges(db: &Surreal<TestDb>, table: &str) -> u64 {
    let mut result = db
        .query(format!("SELECT count() AS total FROM {table} GROUP ALL"))
        .await
        .unwrap();
    let rows: Vec<axiam_db::CountRow> = result.take(0).unwrap();
    rows.first().map_or(0, |r| r.total)
}

/// The issue's test (#523): delete a populated tenant; its last session can no
/// longer refresh, its access token is refused and nobody can sign in to it,
/// from the `204` on; the purge then leaves every tenant-scoped table empty for
/// it but for its revoked certificate (R1W1-01) — and another tenant of the
/// organization keeps every row and its own sessions.
#[actix_rt::test]
async fn deleting_a_populated_tenant_revokes_its_last_session_and_the_purge_empties_every_table() {
    let (db, org_id, _tenant_id, user_id, org_tenant) = setup_db().await;
    let auth = test_auth_config();
    let token = session_backed_token(&db, &auth, user_id, org_tenant, org_id).await;
    let notifier = Arc::new(RecordingNotifier::default());
    let mut state = AppState::for_test(db.clone(), auth.clone());
    state.oauth2.ciba_notifier = notifier.clone();
    let app = session_checked_app!(db, auth, state);

    let doomed = create_tenant_via_api!(app, token, org_id, "doomed-populated").unwrap();
    let bystander = create_tenant_via_api!(app, token, org_id, "bystander").unwrap();
    let doomed_client = populate_tenant(&db, doomed).await;
    populate_tenant(&db, bystander).await;

    // Both tenants are in use: alice is signed in to each, and her session in
    // the doomed tenant refreshes once — its LAST session is the rotated one.
    let (doomed_access, doomed_refresh) = sign_in!(app, org_id, doomed).unwrap();
    let doomed_refresh = refresh!(app, doomed, doomed_refresh).expect("refresh before delete");
    let (bystander_access, bystander_refresh) = sign_in!(app, org_id, bystander).unwrap();
    assert_eq!(whoami_status!(app, bystander_access), 200);
    let bystander_before = tenant_rows(&db, bystander).await;
    for table in [
        "user",
        "session",
        "oauth2_refresh_token",
        "webhook",
        "email_config",
    ] {
        let (_, n) = bystander_before.iter().find(|(t, _)| *t == table).unwrap();
        assert!(*n > 0, "the bystander tenant has {table} rows to keep");
    }
    let doomed_before = tenant_rows(&db, doomed).await;
    assert!(
        doomed_before.iter().filter(|(_, n)| *n > 0).count() >= 15,
        "the doomed tenant is populated: {doomed_before:?}"
    );

    // R1W1-03 (#601): the tenant's client works, at every endpoint a client
    // authenticates at, until the tenant is deleted. `bc-authorize` mails the
    // user once; the access token the client minted is `active` to introspection.
    let (status, minted) = post_oauth2_form(
        &app,
        "/oauth2/token",
        doomed,
        format!(
            "grant_type=client_credentials&client_id={}&client_secret={}",
            doomed_client.0, doomed_client.1
        ),
    )
    .await;
    assert_eq!(status, 200, "token endpoint");
    let client_token = minted["access_token"].as_str().unwrap().to_owned();
    for (endpoint, status, answer) in
        client_authenticated_calls(&app, doomed, &doomed_client, &client_token).await
    {
        assert!(
            (200..300).contains(&status) || answer["error"] != "invalid_client",
            "{endpoint} before the delete: {status}"
        );
        if endpoint == "introspection" {
            assert_eq!(answer["active"], true, "the client's own token is active");
        }
        if endpoint == "bc-authorize" {
            assert_eq!(status, 200, "bc-authorize");
        }
    }
    assert_eq!(
        notifier.sent_after_settling().await,
        1,
        "bc-authorize mailed the user once while the tenant was live"
    );
    notifier.sent.lock().unwrap().clear();
    let ciba_requests = |rows: Vec<(&'static str, u64)>| {
        rows.into_iter()
            .find(|(table, _)| *table == "ciba_request")
            .unwrap()
            .1
    };
    let ciba_stored = ciba_requests(tenant_rows(&db, doomed).await);
    assert_eq!(ciba_stored, 1, "the live bc-authorize stored its request");

    let exported_through: chrono::DateTime<Utc> = serde_json::from_value(
        manifest_of(&export_audit_body!(app, token, org_id, doomed))["exported_through"].clone(),
    )
    .unwrap();
    let req = test::TestRequest::delete()
        .uri(&format!("/api/v1/organizations/{org_id}/tenants/{doomed}"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .to_request();
    assert_eq!(
        test::call_service(&app, req).await.status().as_u16(),
        204,
        "the status code is unchanged: the purge is not the caller's to wait for"
    );

    // R1W1-03 (#601, T-472): from the `204` on, the tenant's client — whose row
    // survives until the purge — authenticates nowhere. Every endpoint answers
    // `invalid_client`, the introspection of a token the tenant minted included
    // (it would have reported it `active` for up to its lifetime), and the user
    // is mailed nothing and no request is stored for them.
    let refused = client_authenticated_calls(&app, doomed, &doomed_client, &client_token).await;
    assert_eq!(refused.len(), 7);
    for (endpoint, status, answer) in refused {
        assert_eq!(status, 401, "{endpoint} after the delete");
        assert_eq!(
            answer["error"], "invalid_client",
            "{endpoint} after the delete"
        );
    }
    assert_eq!(
        notifier.sent_after_settling().await,
        0,
        "bc-authorize sent the deleted tenant's user no mail"
    );
    assert_eq!(
        ciba_requests(tenant_rows(&db, doomed).await),
        0,
        "the deletion cleared the live request and bc-authorize stored nothing after it"
    );

    // Immediately, before any purge: the last session cannot refresh, the
    // access token fails the session check, nobody can sign in, and every
    // OAuth2 refresh token of the tenant is revoked.
    assert_eq!(refresh!(app, doomed, doomed_refresh), Err(401));
    assert_eq!(whoami_status!(app, doomed_access), 401);
    assert!(
        sign_in!(app, org_id, doomed).is_err(),
        "no sign-in to a deleted tenant"
    );
    let mut live = db
        .query(
            "SELECT count() AS total FROM oauth2_refresh_token \
             WHERE tenant_id = $tenant AND revoked = false GROUP ALL",
        )
        .bind(("tenant", doomed.to_string()))
        .await
        .unwrap();
    let live: Vec<axiam_db::CountRow> = live.take(0).unwrap();
    assert_eq!(
        live.first().map_or(0, |r| r.total),
        0,
        "refresh tokens revoked"
    );
    let tenants = SurrealTenantRepository::new(db.clone());
    assert!(
        tenants.get_by_id(doomed).await.is_err(),
        "gone from every read"
    );
    // R1W1-01: its certificate is revoked by the deletion, the bystander's is
    // not.
    assert_eq!(certificate_status(&db, doomed).await, "Revoked");
    assert_eq!(certificate_status(&db, bystander).await, "Active");

    // The purge (the cleanup job's `tenant_purge` sweep) empties every
    // tenant-scoped table for the tenant, then removes its row — except the
    // revoked, unexpired certificate, which its issuer's revocation list must
    // keep naming until it expires (R1W1-01), and the audit rows written after
    // the export, which no export holds and the retention sweep governs
    // (R1W1-04).
    let audit_before_purge = tenant_rows(&db, doomed)
        .await
        .into_iter()
        .find(|(table, _)| *table == "audit_log")
        .unwrap()
        .1;
    let report = tenants.purge_tombstoned(doomed).await.unwrap();
    assert_eq!(report.audit_exported_through, Some(exported_through));
    assert!(
        report.audit_rows_deleted > 0,
        "the rows the export holds went"
    );
    assert_eq!(
        report.audit_rows_deleted + report.audit_rows_kept,
        audit_before_purge
    );
    for (table, n) in tenant_rows(&db, doomed).await {
        let kept = match table {
            "certificate" => 1,
            "audit_log" => report.audit_rows_kept,
            _ => 0,
        };
        assert_eq!(n, kept, "{table} holds the deleted tenant's rows");
    }
    let mut late = db
        .query(
            "SELECT count() AS total FROM audit_log \
             WHERE tenant_id = $tenant AND timestamp > $through GROUP ALL",
        )
        .bind(("tenant", doomed.to_string()))
        .bind(("through", exported_through))
        .await
        .unwrap();
    let late: Vec<axiam_db::CountRow> = late.take(0).unwrap();
    assert_eq!(
        late.first().map_or(0, |r| r.total),
        report.audit_rows_kept,
        "every kept audit row was written after the export, the receipt among them"
    );
    assert!(report.audit_rows_kept >= 1);
    assert_eq!(certificate_status(&db, doomed).await, "Revoked");
    assert!(tenants.list_tombstoned().await.unwrap().is_empty());
    // The graph edges went with their records: only the bystander's remain.
    assert_eq!(edges(&db, "member_of").await, 1);
    let has_role = edges(&db, "has_role").await;
    assert!(has_role >= 1, "the bystander keeps its role assignment");

    // The system-log record of the deletion is kept.
    let system = SurrealAuditLogRepository::new(db.clone())
        .list_system(
            org_id,
            AuditLogFilter {
                action: Some(axiam_api_rest::handlers::tenants::TENANT_DELETED_ACTION.to_string()),
                ..Default::default()
            },
            Pagination {
                offset: 0,
                limit: 10,
                search: None,
            },
        )
        .await
        .unwrap();
    assert!(system.items.iter().any(|e| e.resource_id == Some(doomed)));

    // The other tenant is untouched: every row, and its session.
    assert_eq!(tenant_rows(&db, bystander).await, bystander_before);
    assert_eq!(whoami_status!(app, bystander_access), 200);
    assert!(refresh!(app, bystander, bystander_refresh).is_ok());
}

/// #523: a tombstoned tenant keeps its slug until it is purged — a new tenant
/// asking for it is refused with `409` — and the slug is free once the purge
/// has removed the old tenant's rows.
#[actix_rt::test]
async fn a_deleted_tenants_slug_is_refused_until_the_purge_frees_it() {
    let (db, org_id, _tenant_id, user_id, org_tenant) = setup_db().await;
    let auth = test_auth_config();
    let token = mint_token(&auth, user_id, org_tenant, org_id);
    let app = test_app!(db, auth);

    let doomed = create_tenant_via_api!(app, token, org_id, "reused-slug").unwrap();
    let _ = export_audit_body!(app, token, org_id, doomed);
    let req = test::TestRequest::delete()
        .uri(&format!("/api/v1/organizations/{org_id}/tenants/{doomed}"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .to_request();
    assert_eq!(test::call_service(&app, req).await.status().as_u16(), 204);

    assert_eq!(
        create_tenant_via_api!(app, token, org_id, "reused-slug"),
        Err(409),
        "the slug of a tenant whose rows are still there is not reused"
    );
    // Nor does the tombstoned tenant appear in the organization's list.
    let req = test::TestRequest::get()
        .uri(&format!("/api/v1/organizations/{org_id}/tenants"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .to_request();
    let listed: serde_json::Value = test::call_and_read_body_json(&app, req).await;
    assert!(
        !listed.to_string().contains(&doomed.to_string()),
        "a deleted tenant is not listed"
    );

    SurrealTenantRepository::new(db.clone())
        .purge_tombstoned(doomed)
        .await
        .unwrap();
    let reborn = create_tenant_via_api!(app, token, org_id, "reused-slug")
        .expect("the slug is free once the old tenant is purged");
    assert_ne!(reborn, doomed);
}

/// The issue's test at the API (R1W1-04, #602, D-5): an audit row of the tenant
/// written after the export — here between the export and the deletion, and
/// after the deletion — survives the purge under the tenant id, as does the
/// export receipt; the row the export holds is gone. Before the fix the purge
/// deleted all of them.
#[actix_rt::test]
async fn an_audit_row_written_after_the_export_survives_the_purge() {
    let (db, org_id, _tenant_id, user_id, org_tenant) = setup_db().await;
    let auth = test_auth_config();
    let token = mint_token(&auth, user_id, org_tenant, org_id);
    let app = test_app!(db, auth);
    let doomed = create_tenant_via_api!(app, token, org_id, "doomed-late-rows").unwrap();

    let audit_repo = SurrealAuditLogRepository::new(db.clone());
    let entry = |action: &'static str| CreateAuditLogEntry {
        tenant_id: doomed,
        actor_id: user_id,
        actor_type: ActorType::User,
        action: action.into(),
        resource_id: None,
        outcome: AuditOutcome::Success,
        ip_address: None,
        metadata: None,
        organization_id: None,
    };
    let held = audit_repo.append(entry("users.updated")).await.unwrap();
    let body = export_audit_body!(app, token, org_id, doomed);
    assert!(
        body.contains(&held.id.to_string()),
        "the export holds the row"
    );
    let receipt_id: Uuid = manifest_of(&body)["receipt_id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let before_delete = audit_repo.append(entry("users.created")).await.unwrap();

    let req = test::TestRequest::delete()
        .uri(&format!("/api/v1/organizations/{org_id}/tenants/{doomed}"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .to_request();
    assert_eq!(test::call_service(&app, req).await.status().as_u16(), 204);
    let after_delete = audit_repo.append(entry("auth.login_failed")).await.unwrap();

    let report = SurrealTenantRepository::new(db.clone())
        .purge_tombstoned(doomed)
        .await
        .unwrap();

    let ids = [held.id, receipt_id, before_delete.id, after_delete.id];
    let mut left: Vec<Uuid> = audit_repo
        .get_by_ids(doomed, &ids)
        .await
        .unwrap()
        .into_iter()
        .map(|e| e.id)
        .collect();
    left.sort();
    let mut expected = vec![receipt_id, before_delete.id, after_delete.id];
    expected.sort();
    assert_eq!(
        left, expected,
        "every row the export does not hold survives"
    );
    assert_eq!(report.audit_rows_kept, 3);
    assert!(report.audit_rows_deleted >= 1);
    assert!(report.audit_exported_through.is_some());
}

// ---------------------------------------------------------------------------
// SA-02 (N9): a sibling tenant's audit trail and record are not a tenant
// administrator's to read
// ---------------------------------------------------------------------------

macro_rules! real_authz_app {
    ($db:expr, $auth:expr) => {
        test::init_service(
            App::new()
                .app_data(web::Data::new($auth.clone()))
                .app_data(web::Data::new({
                    let mut state = AppState::for_test($db.clone(), $auth.clone());
                    // C1 (SB-01): a CA service that can sign, so the
                    // signing-CA routes reach their outcome, and an
                    // email-config repository, so the shared
                    // `email_config:*` actions answer at both levels.
                    state.pki.ca_service = axiam_pki::CaService::new(
                        axiam_db::SurrealCaCertificateRepository::new($db.clone()),
                        axiam_pki::PkiConfig {
                            encryption_key: Some([0u8; 32]), // gitleaks:allow
                            ..Default::default()
                        },
                        Arc::new(tokio::sync::Semaphore::new(4)),
                        Arc::new(
                            axiam_pki::custodians_from_env(Some([0u8; 32])) // gitleaks:allow
                                .expect("test CA key custodians"),
                        ),
                    );
                    state.mail.email_config_repo =
                        Some(axiam_db::SurrealEmailConfigRepository::new(
                            $db.clone(),
                            [7u8; 32].into(), // gitleaks:allow
                        ));
                    state
                }))
                .app_data(web::Data::new(real_authz(&$db)))
                // The production tenant and reach resolvers, so
                // `X-Axiam-Tenant` is decided as `main.rs` decides it.
                .app_data(web::Data::new(
                    Arc::new(SurrealTenantRepository::new($db.clone()))
                        as Arc<dyn axiam_api_rest::TenantScopeResolver>,
                ))
                .app_data(web::Data::new(
                    Arc::new(axiam_db::repository::SurrealRoleRepository::new(
                        $db.clone(),
                    )) as Arc<dyn axiam_api_rest::PrincipalReachResolver>,
                ))
                .configure(|cfg| {
                    register_api_v1_routes::<TestDb>(cfg, &RateLimitConfig::default())
                }),
        )
        .await
    };
}

/// An ordinary tenant of `org_id`, seeded with the permission registry and the
/// default roles — the two calls `handlers::tenants::create` makes.
async fn seeded_standard_tenant(db: &Surreal<TestDb>, org_id: Uuid, slug: &str) -> Uuid {
    let tenant = SurrealTenantRepository::new(db.clone())
        .create(CreateTenant {
            organization_id: org_id,
            kind: TenantKind::Standard,
            name: slug.into(),
            slug: slug.into(),
            metadata: None,
        })
        .await
        .unwrap();
    seed_tenant(db, tenant.id).await;
    tenant.id
}

/// An organization-level principal of `org_tenant` (the organization scope,
/// seeded here) holding `super-admin` restricted to `reach` alone.
async fn restricted_org_principal(db: &Surreal<TestDb>, org_tenant: Uuid, reach: Uuid) -> Uuid {
    use axiam_core::models::role::AssignmentScope;
    use axiam_core::repository::RoleRepository;
    use axiam_db::repository::SurrealRoleRepository;

    seed_tenant(db, org_tenant).await;
    let user = SurrealUserRepository::new(db.clone())
        .create(CreateUser {
            tenant_id: org_tenant,
            username: "scoped-org-admin".into(),
            email: "scoped-org-admin@example.com".into(),
            password: axiam_test_support::test_password(),
            metadata: None,
        })
        .await
        .unwrap();
    let role_repo = SurrealRoleRepository::new(db.clone());
    let super_admin = role_repo
        .list(
            org_tenant,
            Pagination {
                offset: 0,
                limit: 100,
                search: None,
            },
        )
        .await
        .unwrap()
        .items
        .into_iter()
        .find(|r| r.name == "super-admin")
        .unwrap();
    role_repo
        .assign_to_user(
            org_tenant,
            user.id,
            super_admin.id,
            AssignmentScope {
                tenant_scope: Some(vec![reach]),
                ..AssignmentScope::global()
            },
        )
        .await
        .unwrap();
    user.id
}

/// The `tenants.audit_exported` receipts in `tenant_id`'s log.
async fn export_receipts(db: &Surreal<TestDb>, tenant_id: Uuid) -> u64 {
    SurrealAuditLogRepository::new(db.clone())
        .list(
            tenant_id,
            AuditLogFilter {
                action: Some("tenants.audit_exported".into()),
                ..Default::default()
            },
            Pagination {
                offset: 0,
                limit: 100,
                search: None,
            },
        )
        .await
        .unwrap()
        .total
}

/// N9: tenant A's seeded admin cannot export sibling tenant B's audit trail,
/// and no receipt lands in B's log.
///
/// The second caller holds `tenants:export_audit` explicitly in tenant A — an
/// operator-made role, or a grant an older seeder made — and only the scope
/// guard refuses it.
#[actix_rt::test]
async fn standard_tenant_admin_cannot_export_a_sibling_tenants_audit_trail() {
    let (db, org_id, _tenant_id, _user_id, _org_tenant) = setup_db().await;
    let tenant_a = seeded_standard_tenant(&db, org_id, "tenant-a").await;
    let tenant_b = seeded_standard_tenant(&db, org_id, "tenant-b").await;
    SurrealAuditLogRepository::new(db.clone())
        .append(CreateAuditLogEntry {
            tenant_id: tenant_b,
            actor_id: Uuid::new_v4(),
            actor_type: ActorType::User,
            action: "users.created".into(),
            resource_id: None,
            outcome: AuditOutcome::Success,
            ip_address: Some("198.51.100.7".into()),
            metadata: None,
            organization_id: None,
        })
        .await
        .unwrap();

    let seeded_admin = tenant_user(&db, tenant_a, "a-admin", Some("admin"), None).await;
    let explicit = tenant_user(
        &db,
        tenant_a,
        "a-exporter",
        None,
        Some("tenants:export_audit"),
    )
    .await;

    let auth = test_auth_config();
    let app = real_authz_app!(db, auth);
    for (who, user_id) in [("seeded admin", seeded_admin), ("explicit grant", explicit)] {
        let token = mint_token(&auth, user_id, tenant_a, org_id);
        let req = test::TestRequest::post()
            .uri(&format!(
                "/api/v1/organizations/{org_id}/tenants/{tenant_b}/audit-export"
            ))
            .insert_header(("Authorization", format!("Bearer {token}")))
            .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
            .insert_header(("X-CSRF-Token", CSRF_TOKEN))
            .to_request();
        let resp = test::call_service(&app, req).await;
        let status = resp.status().as_u16();
        let body = String::from_utf8(test::read_body(resp).await.to_vec()).unwrap();
        assert_eq!(
            status, 403,
            "tenant A's {who} must not export tenant B's audit trail"
        );
        assert!(
            !body.contains("198.51.100.7"),
            "tenant B's audit rows leaked to tenant A's {who}"
        );
    }
    assert_eq!(
        export_receipts(&db, tenant_b).await,
        0,
        "a refused export must not write a receipt into tenant B's log"
    );
}

/// N9, metadata variant: tenant A's seeded admin cannot read sibling tenant
/// B's record through `GET /organizations/{org}/tenants/{B}`.
#[actix_rt::test]
async fn standard_tenant_admin_cannot_read_a_sibling_tenant() {
    let (db, org_id, _tenant_id, _user_id, _org_tenant) = setup_db().await;
    let tenant_a = seeded_standard_tenant(&db, org_id, "tenant-a").await;
    let tenant_b = seeded_standard_tenant(&db, org_id, "tenant-b").await;
    let seeded_admin = tenant_user(&db, tenant_a, "a-admin", Some("admin"), None).await;

    let auth = test_auth_config();
    let app = real_authz_app!(db, auth);
    let token = mint_token(&auth, seeded_admin, tenant_a, org_id);
    let req = test::TestRequest::get()
        .uri(&format!(
            "/api/v1/organizations/{org_id}/tenants/{tenant_b}"
        ))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let status = resp.status().as_u16();
    let body = String::from_utf8(test::read_body(resp).await.to_vec()).unwrap();
    assert_eq!(
        status, 403,
        "tenant A's seeded admin must not read sibling tenant B; body: {body}"
    );
    assert!(!body.contains("tenant-b"), "tenant B's slug leaked: {body}");
}

/// N9, the other side: an organization-level principal whose reach is
/// restricted to tenant A may export A's trail but not B's
/// (`require_organization_principal_for_tenant`).
#[actix_rt::test]
async fn a_restricted_organization_principal_exports_only_the_tenants_it_reaches() {
    let (db, org_id, _tenant_id, _user_id, org_tenant) = setup_db().await;
    let tenant_a = seeded_standard_tenant(&db, org_id, "tenant-a").await;
    let tenant_b = seeded_standard_tenant(&db, org_id, "tenant-b").await;
    let user = restricted_org_principal(&db, org_tenant, tenant_a).await;
    let auth = test_auth_config();
    let app = real_authz_app!(db, auth);
    let token = mint_token(&auth, user, org_tenant, org_id);
    let export = |tenant: Uuid| {
        test::TestRequest::post()
            .uri(&format!(
                "/api/v1/organizations/{org_id}/tenants/{tenant}/audit-export"
            ))
            .insert_header(("Authorization", format!("Bearer {token}")))
            .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
            .insert_header(("X-CSRF-Token", CSRF_TOKEN))
            // The permission is answered in tenant A, where the restricted
            // assignment applies; the path names the tenant acted on.
            .insert_header(("X-Axiam-Tenant", tenant_a.to_string()))
            .to_request()
    };
    let own = test::call_service(&app, export(tenant_a)).await;
    let own_status = own.status().as_u16();
    let own_body = String::from_utf8(test::read_body(own).await.to_vec()).unwrap();
    assert_eq!(
        own_status, 200,
        "an organization principal restricted to tenant A exports tenant A: {own_body}"
    );
    assert_eq!(
        test::call_service(&app, export(tenant_b))
            .await
            .status()
            .as_u16(),
        403,
        "an organization principal restricted to tenant A must not export tenant B"
    );
    assert_eq!(export_receipts(&db, tenant_b).await, 0);
}

/// SA-02 (N9 sibling, review S-5): `GET /organizations/{org}/tenants/{T}/signing-cas`
/// is bound to the caller's tenant. Tenant A's seeded admin lists its own
/// tenant's signing CAs and is refused its sibling B's; an organization-level
/// principal restricted to tenant A lists A's and is refused B's.
#[actix_rt::test]
async fn signing_cas_are_listed_only_for_a_tenant_the_caller_reaches() {
    let (db, org_id, _tenant_id, _user_id, org_tenant) = setup_db().await;
    let tenant_a = seeded_standard_tenant(&db, org_id, "tenant-a").await;
    let tenant_b = seeded_standard_tenant(&db, org_id, "tenant-b").await;
    let a_admin = tenant_user(&db, tenant_a, "a-admin", Some("admin"), None).await;
    let restricted = restricted_org_principal(&db, org_tenant, tenant_a).await;
    let auth = test_auth_config();
    let app = real_authz_app!(db, auth);
    let list = |token: &str, tenant: Uuid, act_in: Option<Uuid>| {
        let mut req = test::TestRequest::get()
            .uri(&format!(
                "/api/v1/organizations/{org_id}/tenants/{tenant}/signing-cas"
            ))
            .insert_header(("Authorization", format!("Bearer {token}")));
        if let Some(t) = act_in {
            req = req.insert_header(("X-Axiam-Tenant", t.to_string()));
        }
        req.to_request()
    };

    let a_token = mint_token(&auth, a_admin, tenant_a, org_id);
    let own = test::call_service(&app, list(&a_token, tenant_a, None)).await;
    assert_eq!(
        own.status().as_u16(),
        200,
        "tenant A's admin lists its own tenant's signing CAs"
    );
    let sibling = test::call_service(&app, list(&a_token, tenant_b, None)).await;
    assert_eq!(
        sibling.status().as_u16(),
        403,
        "tenant A's admin must not list sibling tenant B's signing CAs"
    );

    let r_token = mint_token(&auth, restricted, org_tenant, org_id);
    let reached = test::call_service(&app, list(&r_token, tenant_a, Some(tenant_a))).await;
    assert_eq!(
        reached.status().as_u16(),
        200,
        "an organization principal restricted to tenant A lists A's signing CAs"
    );
    let unreached = test::call_service(&app, list(&r_token, tenant_b, Some(tenant_a))).await;
    assert_eq!(
        unreached.status().as_u16(),
        403,
        "an organization principal restricted to tenant A must not list B's signing CAs"
    );
}

// ---------------------------------------------------------------------------
// C1 (SB-01, #929): the organization permission is asked where the act lands
// ---------------------------------------------------------------------------
//
// `RequirePermission` answers in the tenant `X-Axiam-Tenant` names. The scope
// guards used to test only the *union* reach of every assignment the caller
// holds, never which grant had answered the permission. So `super-admin`
// restricted to tenant A, beside a read-only `viewer` that reaches tenant B (or
// the whole organization), authorized acts on B — and on the organization —
// with header A. The guards now re-ask the handler's own action where the act
// lands: in the path tenant, or in the organization scope.

/// An organization-level principal of `org_tenant` holding each seeded role in
/// `grants`, restricted to the tenants given (`None` = no `tenant_scope`).
///
/// `org_tenant` must already be seeded (`seed_tenant`).
async fn org_principal_holding(
    db: &Surreal<TestDb>,
    org_tenant: Uuid,
    username: &str,
    grants: &[(&str, Option<Vec<Uuid>>)],
) -> Uuid {
    use axiam_core::models::role::AssignmentScope;
    use axiam_core::repository::RoleRepository;
    use axiam_db::repository::SurrealRoleRepository;

    let user = SurrealUserRepository::new(db.clone())
        .create(CreateUser {
            tenant_id: org_tenant,
            username: username.into(),
            email: format!("{username}@example.com"),
            password: axiam_test_support::test_password(),
            metadata: None,
        })
        .await
        .unwrap();
    let role_repo = SurrealRoleRepository::new(db.clone());
    let roles = role_repo
        .list(
            org_tenant,
            Pagination {
                offset: 0,
                limit: 100,
                search: None,
            },
        )
        .await
        .unwrap()
        .items;
    for (name, tenant_scope) in grants {
        let role = roles
            .iter()
            .find(|r| r.name == *name)
            .unwrap_or_else(|| panic!("default role `{name}` not seeded"));
        role_repo
            .assign_to_user(
                org_tenant,
                user.id,
                role.id,
                AssignmentScope {
                    tenant_scope: tenant_scope.clone(),
                    ..AssignmentScope::global()
                },
            )
            .await
            .unwrap();
    }
    user.id
}

/// One request through the app: `(status, body)`.
async fn call_org_route(
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
    method: actix_web::http::Method,
    uri: &str,
    token: &str,
    act_in: Option<Uuid>,
    body: Option<serde_json::Value>,
) -> (u16, String) {
    let mut req = test::TestRequest::default()
        .method(method)
        .uri(uri)
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN));
    if let Some(tenant) = act_in {
        req = req.insert_header(("X-Axiam-Tenant", tenant.to_string()));
    }
    if let Some(body) = body {
        req = req.set_json(body);
    }
    let resp = test::call_service(app, req.to_request()).await;
    let status = resp.status().as_u16();
    let body = String::from_utf8(test::read_body(resp).await.to_vec()).unwrap();
    (status, body)
}

/// A complete `SetOrgSettings` body (the struct is a whole-row replace).
fn org_settings_body() -> serde_json::Value {
    serde_json::json!({
        "min_length": 12,
        "require_uppercase": true,
        "require_lowercase": true,
        "require_digits": true,
        "require_symbols": false,
        "password_history_count": 5,
        "hibp_check_enabled": true,
        "mfa_enforced": false,
        "mfa_challenge_lifetime_secs": 300,
        "max_failed_login_attempts": 5,
        "lockout_duration_secs": 300,
        "lockout_backoff_multiplier": 2.0,
        "max_lockout_duration_secs": 3600,
        "access_token_lifetime_secs": 900,
        "refresh_token_lifetime_secs": 2592000,
        "email_verification_required": true,
        "email_verification_grace_period_hours": 24,
        "default_cert_validity_days": 365,
        "max_cert_validity_days": 730,
        "admin_notifications_enabled": true
    })
}

fn signing_ca_body(parent: &str) -> serde_json::Value {
    serde_json::json!({
        "parent_ca_id": parent,
        "subject": "Tenant Signing CA",
        "key_algorithm": "Ed25519",
        "validity_days": 300
    })
}

/// The CA certificates stored for `tenant_id`.
async fn tenant_cas(db: &Surreal<TestDb>, tenant_id: Uuid) -> u64 {
    let mut res = db
        .query("SELECT count() AS total FROM ca_certificate WHERE tenant_id = $tenant GROUP ALL")
        .bind(("tenant", tenant_id.to_string()))
        .await
        .unwrap()
        .check()
        .unwrap();
    let rows: Vec<axiam_db::CountRow> = res.take(0).unwrap();
    rows.first().map_or(0, |r| r.total)
}

/// Two tenants of the organization, the organization scope seeded, an
/// unscoped `super-admin` there (the bootstrap operator), and an organization
/// CA it minted. Returns `(db, org_id, org_tenant, tenant_a, tenant_b,
/// bootstrap_admin, org_ca_id)`.
async fn c1_fixture() -> (Surreal<TestDb>, Uuid, Uuid, Uuid, Uuid, Uuid, String) {
    use actix_web::http::Method;

    let (db, org_id, _tenant_id, _user_id, org_tenant) = setup_db().await;
    let tenant_a = seeded_standard_tenant(&db, org_id, "tenant-a").await;
    let tenant_b = seeded_standard_tenant(&db, org_id, "tenant-b").await;
    seed_tenant(&db, org_tenant).await;
    let bootstrap =
        org_principal_holding(&db, org_tenant, "bootstrap", &[("super-admin", None)]).await;

    let auth = test_auth_config();
    let app = real_authz_app!(db, auth);
    let token = mint_token(&auth, bootstrap, org_tenant, org_id);
    let (status, body) = call_org_route(
        &app,
        Method::POST,
        &format!("/api/v1/organizations/{org_id}/ca-certificates"),
        &token,
        None,
        Some(serde_json::json!({
            "subject": "C1 Org CA",
            "key_algorithm": "Ed25519",
            "validity_days": 365
        })),
    )
    .await;
    assert_eq!(
        status, 201,
        "the bootstrap super-admin mints the organization CA: {body}"
    );
    let org_ca = serde_json::from_str::<serde_json::Value>(&body).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    (
        db, org_id, org_tenant, tenant_a, tenant_b, bootstrap, org_ca,
    )
}

/// C1, per-tenant acts: `super-admin` restricted to tenant A plus `viewer`
/// restricted to tenant B, sending `X-Axiam-Tenant: A`, must not export B's
/// audit trail nor mint a signing CA for B. The permission is held only in A;
/// the viewer reaches B but grants neither action there.
#[actix_rt::test]
async fn a_grant_restricted_to_tenant_a_does_not_act_on_tenant_b_through_the_header() {
    use actix_web::http::Method;

    let (db, org_id, org_tenant, tenant_a, tenant_b, _bootstrap, org_ca) = c1_fixture().await;
    let mixed = org_principal_holding(
        &db,
        org_tenant,
        "mixed-a-b",
        &[
            ("super-admin", Some(vec![tenant_a])),
            ("viewer", Some(vec![tenant_b])),
        ],
    )
    .await;
    let auth = test_auth_config();
    let app = real_authz_app!(db, auth);
    let token = mint_token(&auth, mixed, org_tenant, org_id);

    let (status, body) = call_org_route(
        &app,
        Method::POST,
        &format!("/api/v1/organizations/{org_id}/tenants/{tenant_b}/audit-export"),
        &token,
        Some(tenant_a),
        None,
    )
    .await;
    assert_eq!(
        status, 403,
        "super-admin[A] + viewer[B] with header A must not export tenant B: {body}"
    );
    assert_eq!(export_receipts(&db, tenant_b).await, 0);

    let (status, body) = call_org_route(
        &app,
        Method::POST,
        &format!("/api/v1/organizations/{org_id}/tenants/{tenant_b}/signing-cas"),
        &token,
        Some(tenant_a),
        Some(signing_ca_body(&org_ca)),
    )
    .await;
    assert_eq!(
        status, 403,
        "super-admin[A] + viewer[B] with header A must not mint a signing CA for B: {body}"
    );
    assert_eq!(tenant_cas(&db, tenant_b).await, 0, "no CA written for B");

    // Still allowed where the grant does apply: tenant A, with header A.
    let (status, body) = call_org_route(
        &app,
        Method::POST,
        &format!("/api/v1/organizations/{org_id}/tenants/{tenant_a}/audit-export"),
        &token,
        Some(tenant_a),
        None,
    )
    .await;
    assert_eq!(
        status, 200,
        "the same caller still exports tenant A: {body}"
    );
}

/// C1, organization acts: `super-admin` restricted to tenant A plus an
/// *unscoped* `viewer`, sending `X-Axiam-Tenant: A`, must not create a tenant
/// (the tenant is named by the body — an organization act) nor rewrite the
/// organization baseline, nor reach the organization's email configuration.
/// The tenant-level email configuration of A, which shares the action, stays
/// open to it (pinned).
#[actix_rt::test]
async fn a_grant_restricted_to_tenant_a_does_not_act_on_the_organization_through_the_header() {
    use actix_web::http::Method;

    let (db, org_id, org_tenant, tenant_a, _tenant_b, _bootstrap, _org_ca) = c1_fixture().await;
    let mixed = org_principal_holding(
        &db,
        org_tenant,
        "mixed-a-org",
        &[("super-admin", Some(vec![tenant_a])), ("viewer", None)],
    )
    .await;
    let auth = test_auth_config();
    let app = real_authz_app!(db, auth);
    let token = mint_token(&auth, mixed, org_tenant, org_id);

    let (status, body) = call_org_route(
        &app,
        Method::POST,
        &format!("/api/v1/organizations/{org_id}/tenants"),
        &token,
        Some(tenant_a),
        Some(serde_json::json!({ "name": "Smuggled", "slug": "smuggled" })),
    )
    .await;
    assert_eq!(
        status, 403,
        "super-admin[A] + unscoped viewer with header A must not create a tenant: {body}"
    );
    assert!(
        SurrealTenantRepository::new(db.clone())
            .get_by_slug(org_id, "smuggled")
            .await
            .is_err(),
        "a refused create must write no tenant"
    );

    let (status, body) = call_org_route(
        &app,
        Method::PUT,
        &format!("/api/v1/organizations/{org_id}/settings"),
        &token,
        Some(tenant_a),
        Some(org_settings_body()),
    )
    .await;
    assert_eq!(
        status, 403,
        "super-admin[A] + unscoped viewer with header A must not rewrite the org baseline: {body}"
    );

    let (status, body) = call_org_route(
        &app,
        Method::GET,
        &format!("/api/v1/organizations/{org_id}/email-config"),
        &token,
        Some(tenant_a),
        None,
    )
    .await;
    assert_eq!(
        status, 403,
        "super-admin[A] + unscoped viewer with header A must not read the org email config: {body}"
    );

    // Pinned: `email_config:read` is shared with the tenant-level handler,
    // which the guard does not cover. In tenant A, where the grant applies,
    // it answers (404: no override set), not 403.
    let (status, body) = call_org_route(
        &app,
        Method::GET,
        &format!("/api/v1/tenants/{tenant_a}/email-config"),
        &token,
        Some(tenant_a),
        None,
    )
    .await;
    assert_eq!(
        status, 404,
        "tenant A's own email configuration stays reachable to its restricted operator: {body}"
    );
}

/// C1 controls: the bootstrap (unscoped) `super-admin` keeps every
/// organization act, with and without the header; and `super-admin`
/// restricted to tenant B keeps acting on B with header B.
#[actix_rt::test]
async fn organization_operators_keep_their_acts_after_the_c1_fix() {
    use actix_web::http::Method;

    let (db, org_id, org_tenant, tenant_a, tenant_b, bootstrap, org_ca) = c1_fixture().await;
    let b_admin = org_principal_holding(
        &db,
        org_tenant,
        "b-admin",
        &[("super-admin", Some(vec![tenant_b]))],
    )
    .await;
    let auth = test_auth_config();
    let app = real_authz_app!(db, auth);
    let boot = mint_token(&auth, bootstrap, org_tenant, org_id);

    for (n, act_in) in [(1, None), (2, Some(tenant_a))] {
        let (status, body) = call_org_route(
            &app,
            Method::POST,
            &format!("/api/v1/organizations/{org_id}/tenants"),
            &boot,
            act_in,
            Some(serde_json::json!({ "name": format!("Made {n}"), "slug": format!("made-{n}") })),
        )
        .await;
        assert_eq!(
            status, 201,
            "bootstrap creates a tenant (header {act_in:?}): {body}"
        );

        let (status, body) = call_org_route(
            &app,
            Method::PUT,
            &format!("/api/v1/organizations/{org_id}/settings"),
            &boot,
            act_in,
            Some(org_settings_body()),
        )
        .await;
        assert_eq!(
            status, 200,
            "bootstrap rewrites the baseline (header {act_in:?}): {body}"
        );

        let (status, body) = call_org_route(
            &app,
            Method::GET,
            &format!("/api/v1/organizations/{org_id}/email-config"),
            &boot,
            act_in,
            None,
        )
        .await;
        assert_eq!(
            status, 404,
            "bootstrap reads the org email config (none set) (header {act_in:?}): {body}"
        );

        let (status, body) = call_org_route(
            &app,
            Method::POST,
            &format!("/api/v1/organizations/{org_id}/tenants/{tenant_b}/audit-export"),
            &boot,
            act_in,
            None,
        )
        .await;
        assert_eq!(
            status, 200,
            "bootstrap exports tenant B (header {act_in:?}): {body}"
        );

        let (status, body) = call_org_route(
            &app,
            Method::POST,
            &format!("/api/v1/organizations/{org_id}/tenants/{tenant_b}/signing-cas"),
            &boot,
            act_in,
            Some(signing_ca_body(&org_ca)),
        )
        .await;
        assert_eq!(
            status, 201,
            "bootstrap mints B's signing CA (header {act_in:?}): {body}"
        );
    }

    let b_token = mint_token(&auth, b_admin, org_tenant, org_id);
    let (status, body) = call_org_route(
        &app,
        Method::POST,
        &format!("/api/v1/organizations/{org_id}/tenants/{tenant_b}/audit-export"),
        &b_token,
        Some(tenant_b),
        None,
    )
    .await;
    assert_eq!(
        status, 200,
        "super-admin[B] with header B exports B: {body}"
    );
    let (status, body) = call_org_route(
        &app,
        Method::POST,
        &format!("/api/v1/organizations/{org_id}/tenants/{tenant_b}/signing-cas"),
        &b_token,
        Some(tenant_b),
        Some(signing_ca_body(&org_ca)),
    )
    .await;
    assert_eq!(
        status, 201,
        "super-admin[B] with header B mints B's signing CA: {body}"
    );
    // Two by the bootstrap operator, one by super-admin[B]: the counter sees
    // them, so the zero the refusal test asserts is not a blind spot.
    assert_eq!(tenant_cas(&db, tenant_b).await, 3);
}

// ---------------------------------------------------------------------------
// C2 (SB-02, #930): the organization-wide CA list and get are bound to the
// caller's tenant
// ---------------------------------------------------------------------------

/// Stores a CA row directly: `tenant_id` `None` is an organization CA, `Some`
/// a tenant's signing CA. Returns its id.
async fn stored_ca(db: &Surreal<TestDb>, org_id: Uuid, tenant_id: Option<Uuid>, cn: &str) -> Uuid {
    use axiam_core::models::certificate::{KeyAlgorithm, StoreCaCertificate};
    use axiam_core::repository::CaCertificateRepository;

    let id = Uuid::new_v4();
    axiam_db::SurrealCaCertificateRepository::new(db.clone())
        .create(StoreCaCertificate {
            id,
            organization_id: org_id,
            tenant_id,
            parent_ca_id: None,
            subject: format!("CN={cn}"),
            public_cert_pem: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----".into(),
            chain_pem: None,
            fingerprint: format!("sha256:{id}"),
            key_algorithm: KeyAlgorithm::Ed25519,
            not_before: Utc::now() - Duration::minutes(1),
            not_after: Utc::now() + Duration::days(300),
            encrypted_private_key: Some(vec![1, 2, 3]),
            key_custody: axiam_core::ca_keys::CaKeyCustody::Database,
            key_locator: None,
        })
        .await
        .unwrap();
    id
}

/// The ids in a paginated CA list body.
fn listed_ca_ids(body: &str) -> Vec<String> {
    let v: serde_json::Value = serde_json::from_str(body).unwrap();
    v["items"]
        .as_array()
        .unwrap_or_else(|| panic!("no items in {body}"))
        .iter()
        .map(|c| c["id"].as_str().unwrap().to_string())
        .collect()
}

/// `GET /organizations/{org}/ca-certificates` and `…/{id}` answer an ordinary
/// tenant principal with the organization's CAs and its own tenant's signing
/// CAs only; a sibling tenant's signing CA is neither listed nor readable by
/// id. An organization principal sees what it reaches.
#[actix_rt::test]
async fn organization_ca_list_and_get_are_bound_to_the_callers_tenant() {
    use actix_web::http::Method;

    let (db, org_id, _tenant_id, _user_id, org_tenant) = setup_db().await;
    let tenant_a = seeded_standard_tenant(&db, org_id, "tenant-a").await;
    let tenant_b = seeded_standard_tenant(&db, org_id, "tenant-b").await;
    let org_ca = stored_ca(&db, org_id, None, "Org Root").await;
    let a_ca = stored_ca(&db, org_id, Some(tenant_a), "A Signing").await;
    let b_ca = stored_ca(&db, org_id, Some(tenant_b), "B Signing").await;

    let a_viewer = tenant_user(&db, tenant_a, "a-viewer", Some("viewer"), None).await;
    let restricted = restricted_org_principal(&db, org_tenant, tenant_a).await;
    let unrestricted =
        org_principal_holding(&db, org_tenant, "org-all", &[("super-admin", None)]).await;

    let auth = test_auth_config();
    let app = real_authz_app!(db, auth);
    let list_uri = format!("/api/v1/organizations/{org_id}/ca-certificates");
    let get_uri = |id: Uuid| format!("/api/v1/organizations/{org_id}/ca-certificates/{id}");

    // Tenant A's viewer.
    let a_token = mint_token(&auth, a_viewer, tenant_a, org_id);
    let (status, body) = call_org_route(&app, Method::GET, &list_uri, &a_token, None, None).await;
    assert_eq!(status, 200, "{body}");
    let ids = listed_ca_ids(&body);
    assert!(
        !ids.contains(&b_ca.to_string()),
        "tenant B's signing CA is visible to tenant A's viewer: {body}"
    );
    assert!(
        !body.contains("B Signing"),
        "tenant B's CA subject leaked: {body}"
    );
    assert!(
        ids.contains(&org_ca.to_string()),
        "the organization CA stays visible: {body}"
    );
    assert!(
        ids.contains(&a_ca.to_string()),
        "A's own signing CA stays visible: {body}"
    );
    assert_eq!(ids.len(), 2, "exactly the org CA and A's: {body}");
    // The count follows the filter, not the unfiltered table.
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["total"], 2, "total must not count the hidden row: {body}");

    let (status, body) =
        call_org_route(&app, Method::GET, &get_uri(b_ca), &a_token, None, None).await;
    assert_eq!(
        status, 404,
        "a sibling's signing CA is not readable by id: {body}"
    );
    assert!(!body.contains("B Signing"), "{body}");
    for visible in [org_ca, a_ca] {
        let (status, body) =
            call_org_route(&app, Method::GET, &get_uri(visible), &a_token, None, None).await;
        assert_eq!(status, 200, "{body}");
    }

    // An organization principal restricted to tenant A: org CA and A's.
    let r_token = mint_token(&auth, restricted, org_tenant, org_id);
    let (status, body) =
        call_org_route(&app, Method::GET, &list_uri, &r_token, Some(tenant_a), None).await;
    assert_eq!(status, 200, "{body}");
    let mut ids = listed_ca_ids(&body);
    ids.sort();
    let mut want = vec![org_ca.to_string(), a_ca.to_string()];
    want.sort();
    assert_eq!(
        ids, want,
        "a restricted org principal reaches A only: {body}"
    );
    let (status, _) = call_org_route(
        &app,
        Method::GET,
        &get_uri(b_ca),
        &r_token,
        Some(tenant_a),
        None,
    )
    .await;
    assert_eq!(status, 404, "B's CA is outside the restricted reach");

    // An unrestricted organization principal sees every CA.
    let u_token = mint_token(&auth, unrestricted, org_tenant, org_id);
    let (status, body) = call_org_route(&app, Method::GET, &list_uri, &u_token, None, None).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(listed_ca_ids(&body).len(), 3, "all three CAs: {body}");
    let (status, body) =
        call_org_route(&app, Method::GET, &get_uri(b_ca), &u_token, None, None).await;
    assert_eq!(status, 200, "{body}");
}

/// SB-02 review (R1): the CA list and get derive what the caller sees from
/// the grant that answers `ca_certificates:list` / `:get`, not from the union
/// reach of every assignment.
///
/// Two organization principals hold `super-admin` restricted to tenant A, and
/// beside it a custom role that grants nothing — unscoped in one case, scoped
/// to tenant B in the other. Acting in A, the permission check passes on the
/// restricted `super-admin`; the union reach is the whole organization in the
/// first case and {A, B} in the second. Neither grant that holds the action
/// reaches B, so B's signing CA must stay hidden — as the sibling route
/// `GET …/tenants/B/signing-cas` already refuses it (SB-01).
#[actix_rt::test]
async fn organization_ca_visibility_follows_the_grant_that_answered() {
    use actix_web::http::Method;
    use axiam_core::models::role::CreateRole;
    use axiam_core::repository::RoleRepository;
    use axiam_db::repository::SurrealRoleRepository;

    let (db, org_id, _tenant_id, _user_id, org_tenant) = setup_db().await;
    let tenant_a = seeded_standard_tenant(&db, org_id, "tenant-a").await;
    let tenant_b = seeded_standard_tenant(&db, org_id, "tenant-b").await;
    let org_ca = stored_ca(&db, org_id, None, "Org Root").await;
    let a_ca = stored_ca(&db, org_id, Some(tenant_a), "A Signing").await;
    let b_ca = stored_ca(&db, org_id, Some(tenant_b), "B Signing").await;

    seed_tenant(&db, org_tenant).await;
    SurrealRoleRepository::new(db.clone())
        .create(CreateRole {
            tenant_id: org_tenant,
            name: "no-ca-read".into(),
            description: "holds no permission".into(),
            is_global: true,
        })
        .await
        .unwrap();
    let with_unscoped = org_principal_holding(
        &db,
        org_tenant,
        "sa-a-plus-unscoped",
        &[("super-admin", Some(vec![tenant_a])), ("no-ca-read", None)],
    )
    .await;
    let with_b_scoped = org_principal_holding(
        &db,
        org_tenant,
        "sa-a-plus-b-scoped",
        &[
            ("super-admin", Some(vec![tenant_a])),
            ("no-ca-read", Some(vec![tenant_b])),
        ],
    )
    .await;

    let auth = test_auth_config();
    let app = real_authz_app!(db, auth);
    let list_uri = format!("/api/v1/organizations/{org_id}/ca-certificates");
    let get_uri = |id: Uuid| format!("/api/v1/organizations/{org_id}/ca-certificates/{id}");

    for (who, principal) in [
        ("unscoped grant-less role", with_unscoped),
        ("B-scoped grant-less role", with_b_scoped),
    ] {
        let token = mint_token(&auth, principal, org_tenant, org_id);
        let (status, body) =
            call_org_route(&app, Method::GET, &list_uri, &token, Some(tenant_a), None).await;
        assert_eq!(status, 200, "{who}: {body}");
        let mut ids = listed_ca_ids(&body);
        ids.sort();
        let mut want = vec![org_ca.to_string(), a_ca.to_string()];
        want.sort();
        assert_eq!(
            ids, want,
            "{who}: only the org CA and A's signing CA may be listed: {body}"
        );
        assert!(!body.contains("B Signing"), "{who}: {body}");

        let (status, body) = call_org_route(
            &app,
            Method::GET,
            &get_uri(b_ca),
            &token,
            Some(tenant_a),
            None,
        )
        .await;
        assert_eq!(
            status, 404,
            "{who}: B's signing CA must not be readable by id: {body}"
        );
        assert!(!body.contains("B Signing"), "{who}: {body}");
        for visible in [org_ca, a_ca] {
            let (status, body) = call_org_route(
                &app,
                Method::GET,
                &get_uri(visible),
                &token,
                Some(tenant_a),
                None,
            )
            .await;
            assert_eq!(status, 200, "{who}: {body}");
        }
    }
}
