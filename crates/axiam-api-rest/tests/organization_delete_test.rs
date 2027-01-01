//! SB-13 (N2, D-2): deleting an organization.
//!
//! `DELETE /api/v1/organizations/{org_id}` used to delete the organization row
//! and nothing else: its tenants, the principals in them, their sessions,
//! refresh tokens and OAuth2 clients, and its CAs — an mTLS trust anchor among
//! them — all stayed live, and the console stopped listing the tenants.
//!
//! The maintainer's answer to D-2: the delete is **refused with `409`** while
//! any tenant of the organization exists. Once only the organization's own
//! scope is left, the delete ends that scope the way a tenant deletion ends a
//! tenant (its principals' sessions, refresh tokens, certificates and signing
//! CAs, then a tombstone the purge removes), and the organization's CAs leave
//! the mTLS trust store and the database (plan §5.6).

use std::sync::Arc;

use actix_web::http::Method;
use actix_web::{App, test, web};
use axiam_api_rest::RateLimitConfig;
use axiam_api_rest::authz::{AllowAllAuthzChecker, AuthzChecker};
use axiam_api_rest::register_api_v1_routes;
use axiam_api_rest::state::AppState;
use axiam_auth::config::AuthConfig;
use axiam_core::models::oauth2_client::CreateOAuth2Client;
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::{CreateUser, UpdateUser, UserStatus};
use axiam_core::repository::{
    CaCertificateRepository, EmailConfigRepository, OAuth2ClientRepository, OrganizationRepository,
    TenantRepository, UserRepository,
};
use axiam_db::repository::{
    SurrealOAuth2ClientRepository, SurrealOrganizationRepository, SurrealSessionRepository,
    SurrealTenantRepository, SurrealUserRepository,
};
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;

type TestDb = surrealdb::engine::local::Db;

/// Arbitrary CSRF token for the double-submit check (SEC-046).
const CSRF_TOKEN: &str = "test-csrf-token";
const TEST_PEER: &str = "127.0.0.1:12345";

fn test_auth_config() -> AuthConfig {
    // Test-only non-secret Ed25519 key pair used solely for JWT signing in tests.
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
    AuthConfig {
        jwt_private_key_pem: private_key,
        jwt_public_key_pem: public_key,
        access_token_lifetime_secs: 900,
        jwt_issuer: "axiam-test".into(),
        ..AuthConfig::default()
    }
}

/// An organization with its own scope (holding an active `admin`), and, when
/// `with_tenant`, a Standard tenant `T` holding an active `alice` and a
/// confidential OAuth2 client.
struct Fixture {
    db: Surreal<TestDb>,
    org_id: Uuid,
    org_tenant: Uuid,
    tenant: Option<Uuid>,
    client: Option<(String, String)>,
}

async fn fixture(with_tenant: bool) -> Fixture {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();

    let org = SurrealOrganizationRepository::new(db.clone())
        .create(CreateOrganization {
            name: "Doomed Org".into(),
            slug: "doomed-org".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let tenants = SurrealTenantRepository::new(db.clone());
    let org_tenant = tenants
        .create(CreateTenant::organization_scope(org.id))
        .await
        .unwrap();
    let users = SurrealUserRepository::new(db.clone());
    let mut people = vec![(org_tenant.id, "admin")];

    let mut tenant = None;
    let mut client = None;
    if with_tenant {
        let t = tenants
            .create(CreateTenant {
                organization_id: org.id,
                kind: TenantKind::Standard,
                name: "Tenant T".into(),
                slug: "tenant-t".into(),
                metadata: None,
            })
            .await
            .unwrap();
        people.push((t.id, "alice"));
        let client_input: CreateOAuth2Client = serde_json::from_value(serde_json::json!({
            "tenant_id": t.id,
            "name": "portal",
            "redirect_uris": ["https://portal.example.com/cb"],
            "grant_types": ["authorization_code", "refresh_token", "client_credentials"],
            "scopes": ["openid"],
        }))
        .unwrap();
        let (c, secret) = SurrealOAuth2ClientRepository::new(db.clone())
            .create(client_input)
            .await
            .unwrap();
        tenant = Some(t.id);
        client = Some((c.client_id, secret));
    }

    for (tenant_id, name) in people {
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
    }

    Fixture {
        db,
        org_id: org.id,
        org_tenant: org_tenant.id,
        tenant,
        client,
    }
}

/// The app the production server composes, as far as authentication goes (the
/// per-request session check and the tenant resolver), with a CA service that
/// can sign.
macro_rules! app {
    ($db:expr, $auth:expr) => {
        app!($db, $auth, None)
    };
    ($db:expr, $auth:expr, $reloader:expr) => {
        test::init_service(
            App::new()
                .app_data(web::Data::new($auth.clone()))
                .app_data(web::Data::new(
                    Arc::new(SurrealSessionRepository::new($db.clone()))
                        as Arc<dyn axiam_api_rest::SessionValidator>,
                ))
                .app_data(web::Data::new(
                    Arc::new(SurrealTenantRepository::new($db.clone()))
                        as Arc<dyn axiam_api_rest::TenantScopeResolver>,
                ))
                .app_data(web::Data::new({
                    let mut state = AppState::for_test($db.clone(), $auth.clone());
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
                    state.pki.trust_anchor_reloader = $reloader;
                    state
                }))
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

type Status = u16;

/// Sign `username` in to `tenant_id`: `Ok((access, refresh))` or the status.
async fn sign_in(
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
    org_id: Uuid,
    tenant_id: Uuid,
    username: &str,
) -> Result<(String, String), Status> {
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse().unwrap())
        .uri("/api/v1/auth/login")
        .set_json(serde_json::json!({
            "tenant_id": tenant_id,
            "org_id": org_id,
            "username_or_email": username,
            "password": axiam_test_support::test_password()
        }))
        .to_request();
    let resp = test::call_service(app, req).await;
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
}

/// One refresh rotation: the status it answered.
async fn refresh(
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
    tenant_id: Uuid,
    refresh: &str,
) -> Status {
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse().unwrap())
        .uri("/api/v1/auth/refresh")
        .insert_header((
            "Cookie",
            format!("axiam_refresh={refresh}; axiam_csrf={CSRF_TOKEN}"),
        ))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({ "tenant_id": tenant_id }))
        .to_request();
    test::call_service(app, req).await.status().as_u16()
}

/// `client_credentials` at the token endpoint of `tenant_id`: the status.
async fn client_credentials(
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
    tenant_id: Uuid,
    (client_id, secret): &(String, String),
) -> Status {
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse().unwrap())
        .uri(&format!("/oauth2/token?tenant_id={tenant_id}"))
        .insert_header(("content-type", "application/x-www-form-urlencoded"))
        .set_payload(format!(
            "grant_type=client_credentials&client_id={client_id}&client_secret={secret}"
        ))
        .to_request();
    test::call_service(app, req).await.status().as_u16()
}

/// A request with `token` as bearer (and the CSRF pair): the status and JSON.
async fn send(
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
    method: Method,
    path: &str,
    token: &str,
    body: Option<serde_json::Value>,
) -> (Status, serde_json::Value) {
    let mut req = test::TestRequest::default()
        .method(method)
        .uri(path)
        .peer_addr(TEST_PEER.parse().unwrap())
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN));
    if let Some(body) = body {
        req = req.set_json(body);
    }
    let resp = test::call_service(app, req.to_request()).await;
    let status = resp.status().as_u16();
    let bytes = test::read_body(resp).await;
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
    )
}

/// An organization CA, minted by the administrator and flagged as an mTLS
/// trust anchor; its id.
async fn anchor_ca(
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
    org_id: Uuid,
    admin_token: &str,
) -> Uuid {
    let (status, body) = send(
        app,
        Method::POST,
        &format!("/api/v1/organizations/{org_id}/ca-certificates"),
        admin_token,
        Some(serde_json::json!({
            "subject": "Doomed Org CA",
            "key_algorithm": "Ed25519",
            "validity_days": 365
        })),
    )
    .await;
    assert_eq!(status, 201, "organization CA: {body}");
    let id: Uuid = body["id"].as_str().unwrap().parse().unwrap();
    let (status, body) = send(
        app,
        Method::PUT,
        &format!("/api/v1/organizations/{org_id}/ca-certificates/{id}/mtls-trust-anchor"),
        admin_token,
        Some(serde_json::json!({ "enabled": true })),
    )
    .await;
    assert_eq!(status, 200, "flag as mTLS trust anchor: {body}");
    id
}

async fn trust_anchors(db: &Surreal<TestDb>) -> Vec<Uuid> {
    axiam_db::SurrealCaCertificateRepository::new(db.clone())
        .list_mtls_trust_anchors()
        .await
        .unwrap()
        .into_iter()
        .map(|ca| ca.id)
        .collect()
}

async fn count(db: &Surreal<TestDb>, query: &str, id: Uuid) -> u64 {
    let mut result = db
        .query(query)
        .bind(("id", id.to_string()))
        .await
        .unwrap()
        .check()
        .unwrap();
    let rows: Vec<axiam_db::CountRow> = result.take(0).unwrap();
    rows.first().map_or(0, |r| r.total)
}

const ORG_CAS: &str =
    "SELECT count() AS total FROM ca_certificate WHERE organization_id = $id GROUP ALL";

/// The report's validation plan (N2, *Local*), with D-2's answer as the secure
/// expectation: the organization has a live tenant `T` with a user, a refresh
/// token and an OAuth2 client, and an organization CA flagged as an mTLS trust
/// anchor. Deleting the organization is refused `409`, and nothing changes:
/// the organization is still there and listed, and everything of `T` works.
///
/// Before the fix the delete answered `204`, and the assertion's message
/// records which of (a)–(f) were still live afterwards.
#[actix_rt::test]
async fn n2_deleting_an_organization_with_a_live_tenant_is_refused() {
    let fx = fixture(true).await;
    let tenant = fx.tenant.unwrap();
    let client = fx.client.clone().unwrap();
    let auth = test_auth_config();
    let app = app!(fx.db, auth);

    let (admin_token, _) = sign_in(&app, fx.org_id, fx.org_tenant, "admin")
        .await
        .expect("the administrator signs in");
    let ca = anchor_ca(&app, fx.org_id, &admin_token).await;
    let (alice_access, alice_refresh) = sign_in(&app, fx.org_id, tenant, "alice")
        .await
        .expect("alice signs in");

    let (status, body) = send(
        &app,
        Method::DELETE,
        &format!("/api/v1/organizations/{}", fx.org_id),
        &admin_token,
        None,
    )
    .await;

    // (a)–(f) of the validation plan, observed after the DELETE.
    let login = sign_in(&app, fx.org_id, tenant, "alice").await.map(|_| 200);
    let me = send(&app, Method::GET, "/api/v1/auth/me", &alice_access, None)
        .await
        .0;
    let rotated = refresh(&app, tenant, &alice_refresh).await;
    let cc = client_credentials(&app, tenant, &client).await;
    let anchored = trust_anchors(&fx.db).await.contains(&ca);
    let org_still_stored = SurrealOrganizationRepository::new(fx.db.clone())
        .get_by_id(fx.org_id)
        .await
        .is_ok();
    let observed = format!(
        "DELETE answered {status} {body}; afterwards: (a) alice login {login:?}, \
         (b) /auth/me with her token {me}, (c) refresh {rotated}, \
         (d) client_credentials {cc}, (e) CA still an mTLS anchor {anchored}, \
         (f) organization row still stored {org_still_stored}"
    );

    assert_eq!(status, 409, "{observed}");
    assert_eq!(body["error"], "conflict", "{observed}");
    assert!(org_still_stored, "a refused delete keeps the organization");
    assert_eq!(login, Ok(200), "{observed}");
    assert_eq!(me, 200, "{observed}");
    assert_eq!(rotated, 200, "{observed}");
    assert_eq!(cc, 200, "{observed}");
    assert!(anchored, "a refused delete keeps the CA: {observed}");
    assert_eq!(count(&fx.db, ORG_CAS, fx.org_id).await, 1);
}

/// A tenant that was deleted (tombstoned, awaiting its purge) is not a live
/// tenant: it does not hold the organization's deletion back.
#[actix_rt::test]
async fn a_deleted_tenant_does_not_hold_the_organization_delete_back() {
    let fx = fixture(true).await;
    let tenant = fx.tenant.unwrap();
    let auth = test_auth_config();
    let app = app!(fx.db, auth);
    let (admin_token, _) = sign_in(&app, fx.org_id, fx.org_tenant, "admin")
        .await
        .expect("the administrator signs in");

    let tenant_path = format!("/api/v1/organizations/{}/tenants/{tenant}", fx.org_id);
    let (status, body) = send(
        &app,
        Method::POST,
        &format!("{tenant_path}/audit-export"),
        &admin_token,
        None,
    )
    .await;
    assert_eq!(status, 200, "audit export: {body}");
    let (status, body) = send(&app, Method::DELETE, &tenant_path, &admin_token, None).await;
    assert_eq!(status, 204, "tenant delete: {body}");

    let (status, body) = send(
        &app,
        Method::DELETE,
        &format!("/api/v1/organizations/{}", fx.org_id),
        &admin_token,
        None,
    )
    .await;
    assert_eq!(status, 204, "organization delete: {body}");
}

/// D-2's other half, and plan §5.6: with only its own scope left, the
/// organization's deletion ends that scope and its CAs. Afterwards the
/// administrator's access token, refresh token and password are refused, as
/// is an organization-level service account's machine token; the scope tenant
/// is tombstoned for the purge; and no row of the organization's CA is left,
/// so it is out of the mTLS trust store.
///
/// Before the fix every one of these stayed live.
#[actix_rt::test]
async fn n2_deleting_an_organization_ends_its_scope_and_its_cas() {
    let fx = fixture(false).await;
    let auth = test_auth_config();
    let app = app!(fx.db, auth);

    let (admin_token, admin_refresh) = sign_in(&app, fx.org_id, fx.org_tenant, "admin")
        .await
        .expect("the administrator signs in");
    let ca = anchor_ca(&app, fx.org_id, &admin_token).await;
    assert!(trust_anchors(&fx.db).await.contains(&ca));
    // The organization's mail-provider credential, an organization-level row.
    let mail: axiam_core::models::email::SetOrgEmailConfig =
        serde_json::from_value(serde_json::json!({
            "enabled": true,
            "from_name": "AXIAM",
            "from_email": "noreply@example.com",
            "provider": {
                "kind": "smtp",
                "host": "smtp.example.com",
                "port": 587,
                "username": "mailer",
                "password": "smtp-password-for-the-test",
                "starttls": true
            }
        }))
        .unwrap();
    axiam_db::SurrealEmailConfigRepository::new(fx.db.clone(), [7u8; 32].into()) // gitleaks:allow
        .set_org_config(fx.org_id, mail)
        .await
        .unwrap();
    let machine = axiam_auth::token::issue_service_account_client_credentials_token(
        Uuid::new_v4(),
        fx.org_tenant,
        fx.org_id,
        &[],
        &auth,
    )
    .unwrap();
    let (status, body) = send(
        &app,
        Method::GET,
        "/api/v1/service-accounts",
        &machine,
        None,
    )
    .await;
    assert_eq!(status, 200, "before the delete: {body}");

    let (status, body) = send(
        &app,
        Method::DELETE,
        &format!("/api/v1/organizations/{}", fx.org_id),
        &admin_token,
        None,
    )
    .await;
    assert_eq!(status, 204, "organization delete: {body}");

    let me = send(&app, Method::GET, "/api/v1/auth/me", &admin_token, None)
        .await
        .0;
    let rotated = refresh(&app, fx.org_tenant, &admin_refresh).await;
    let login = sign_in(&app, fx.org_id, fx.org_tenant, "admin")
        .await
        .map(|_| 200);
    let (machine_status, _) = send(
        &app,
        Method::GET,
        "/api/v1/service-accounts",
        &machine,
        None,
    )
    .await;
    let anchored = trust_anchors(&fx.db).await.contains(&ca);
    let ca_rows = count(&fx.db, ORG_CAS, fx.org_id).await;
    let scope_live = SurrealTenantRepository::new(fx.db.clone())
        .get_by_id(fx.org_tenant)
        .await
        .is_ok();
    let observed = format!(
        "after the delete: admin /auth/me {me}, refresh {rotated}, login {login:?}, \
         machine token {machine_status}, CA still an mTLS anchor {anchored}, \
         organization CA rows {ca_rows}, scope tenant still live {scope_live}"
    );

    assert_eq!(me, 401, "{observed}");
    assert_eq!(rotated, 401, "{observed}");
    assert!(login.is_err(), "{observed}");
    assert_eq!(machine_status, 401, "{observed}");
    assert!(!anchored, "{observed}");
    assert_eq!(ca_rows, 0, "{observed}");
    assert!(!scope_live, "{observed}");
    let tombstoned = count(
        &fx.db,
        "SELECT count() AS total FROM tenant WHERE meta::id(id) = $id \
         AND deleted_at != NONE GROUP ALL",
        fx.org_tenant,
    )
    .await;
    assert_eq!(tombstoned, 1, "the scope is tombstoned for the purge");
    let mail_rows = count(
        &fx.db,
        "SELECT count() AS total FROM email_config WHERE scope = 'org' \
         AND scope_id = $id GROUP ALL",
        fx.org_id,
    )
    .await;
    assert_eq!(mail_rows, 0, "the mail-provider credential goes with it");
}

/// The refusal is also the repository's, inside the delete's own transaction,
/// so a tenant created after the handler's first check still holds the delete
/// back: the organization, its scope and its CA rows are left as they were.
#[actix_rt::test]
async fn the_repository_refuses_to_delete_an_organization_with_a_live_tenant() {
    let fx = fixture(true).await;
    let orgs = SurrealOrganizationRepository::new(fx.db.clone());

    let err = orgs.delete(fx.org_id).await.unwrap_err();
    assert!(
        matches!(err, axiam_core::error::AxiamError::Conflict { .. }),
        "expected Conflict, got {err:?}"
    );
    assert!(orgs.get_by_id(fx.org_id).await.is_ok());
    assert!(
        SurrealTenantRepository::new(fx.db.clone())
            .get_by_id(fx.org_tenant)
            .await
            .is_ok(),
        "a refused delete leaves the organization's scope live"
    );
}

// ---------------------------------------------------------------------------
// Wave-4 review of SB-13 (M1, L2)
// ---------------------------------------------------------------------------

/// A trust-anchor reloader that counts its calls.
#[derive(Default)]
struct CountingReloader(std::sync::atomic::AtomicUsize);

impl CountingReloader {
    fn calls(&self) -> usize {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl axiam_api_rest::TrustAnchorReloader for CountingReloader {
    fn reload<'a>(
        &'a self,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = axiam_api_rest::TrustAnchorsReloaded> + Send + 'a>,
    > {
        Box::pin(async move {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            axiam_api_rest::TrustAnchorsReloaded::default()
        })
    }
}

/// The reloader as `AppState` holds it, and a handle to read its count.
fn counting_reloader() -> (
    Arc<CountingReloader>,
    Option<Arc<dyn axiam_api_rest::TrustAnchorReloader>>,
) {
    let counter = Arc::new(CountingReloader::default());
    let as_state: Arc<dyn axiam_api_rest::TrustAnchorReloader> = counter.clone();
    (counter, Some(as_state))
}

/// M1: the organization's own scope is a tenant holding every organization
/// principal, the caller included; deleting it through the tenant route would
/// leave nobody able to delete the organization or revoke its CAs. The route
/// refuses it `409` and points at the organization delete — even with a fresh
/// audit export, so the refusal is not the export's — and nothing changes.
#[actix_rt::test]
async fn m1_the_scope_tenant_is_not_deleted_through_the_tenant_route() {
    let fx = fixture(false).await;
    let auth = test_auth_config();
    let app = app!(fx.db, auth);
    let (admin_token, _) = sign_in(&app, fx.org_id, fx.org_tenant, "admin")
        .await
        .expect("the administrator signs in");
    let scope_path = format!(
        "/api/v1/organizations/{}/tenants/{}",
        fx.org_id, fx.org_tenant
    );
    let (status, body) = send(
        &app,
        Method::POST,
        &format!("{scope_path}/audit-export"),
        &admin_token,
        None,
    )
    .await;
    assert_eq!(status, 200, "audit export: {body}");

    let (status, body) = send(&app, Method::DELETE, &scope_path, &admin_token, None).await;
    let me = send(&app, Method::GET, "/api/v1/auth/me", &admin_token, None)
        .await
        .0;
    let scope_live = SurrealTenantRepository::new(fx.db.clone())
        .get_by_id(fx.org_tenant)
        .await
        .is_ok();
    eprintln!("m1 observed: scope delete {status} {body}; /auth/me {me}; scope live {scope_live}");
    assert_eq!(status, 409, "{body}");
    assert!(
        body.to_string().contains("/api/v1/organizations/"),
        "the refusal points at the organization delete: {body}"
    );
    assert_eq!(me, 200, "the administrator is untouched");
    assert!(scope_live);

    // The organization delete still ends the scope.
    let (status, body) = send(
        &app,
        Method::DELETE,
        &format!("/api/v1/organizations/{}", fx.org_id),
        &admin_token,
        None,
    )
    .await;
    assert_eq!(status, 204, "organization delete: {body}");
}

/// L2: revoking an mTLS trust anchor reloads the live listener's anchors at
/// once, as flagging it does; revoking a CA that is not an anchor does not.
#[actix_rt::test]
async fn l2_revoking_an_anchor_ca_reloads_the_trust_store() {
    let fx = fixture(false).await;
    let auth = test_auth_config();
    let (counter, reloader) = counting_reloader();
    let app = app!(fx.db, auth, reloader);
    let (admin_token, _) = sign_in(&app, fx.org_id, fx.org_tenant, "admin")
        .await
        .expect("the administrator signs in");
    let ca = anchor_ca(&app, fx.org_id, &admin_token).await;
    let after_flag = counter.calls();

    let (status, body) = send(
        &app,
        Method::POST,
        &format!(
            "/api/v1/organizations/{}/ca-certificates/{ca}/revoke",
            fx.org_id
        ),
        &admin_token,
        None,
    )
    .await;
    assert_eq!(status, 200, "revoke: {body}");
    let after_revoke = counter.calls();
    eprintln!(
        "l2 observed (CA revoke): reloads after flag {after_flag}, after revoke {after_revoke}"
    );
    assert_eq!(after_flag, 1);
    assert_eq!(after_revoke, 2, "the revocation reloads the anchors");
}

/// A tenant signing CA of `tenant_id`, issued by the organization CA
/// `parent`, flagged as an mTLS trust anchor; its id.
async fn anchored_signing_ca(
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
    org_id: Uuid,
    tenant_id: Uuid,
    parent: Uuid,
    admin_token: &str,
) -> Uuid {
    let (status, body) = send(
        app,
        Method::POST,
        &format!("/api/v1/organizations/{org_id}/tenants/{tenant_id}/signing-cas"),
        admin_token,
        Some(serde_json::json!({
            "parent_ca_id": parent,
            "subject": "Tenant Signing CA",
            "key_algorithm": "Ed25519",
            "validity_days": 30
        })),
    )
    .await;
    assert_eq!(status, 201, "signing CA: {body}");
    let id: Uuid = body["id"].as_str().unwrap().parse().unwrap();
    let (status, body) = send(
        app,
        Method::PUT,
        &format!("/api/v1/organizations/{org_id}/ca-certificates/{id}/mtls-trust-anchor"),
        admin_token,
        Some(serde_json::json!({ "enabled": true })),
    )
    .await;
    assert_eq!(status, 200, "flag the signing CA: {body}");
    id
}

/// L2: deleting a tenant whose signing CA is an mTLS trust anchor, and
/// deleting an organization whose scope's signing CA is one, reload the
/// anchors: the count is taken across every CA the delete revokes, tenant
/// signing CAs included, not only the organization's own.
#[actix_rt::test]
async fn l2_tenant_and_organization_deletes_reload_for_an_anchored_signing_ca() {
    let fx = fixture(true).await;
    let tenant = fx.tenant.unwrap();
    let auth = test_auth_config();
    let (counter, reloader) = counting_reloader();
    let app = app!(fx.db, auth, reloader);
    let (admin_token, _) = sign_in(&app, fx.org_id, fx.org_tenant, "admin")
        .await
        .expect("the administrator signs in");
    // The organization CA is the parent only; it is not itself an anchor.
    let (status, body) = send(
        &app,
        Method::POST,
        &format!("/api/v1/organizations/{}/ca-certificates", fx.org_id),
        &admin_token,
        Some(serde_json::json!({
            "subject": "Parent CA",
            "key_algorithm": "Ed25519",
            "validity_days": 365
        })),
    )
    .await;
    assert_eq!(status, 201, "organization CA: {body}");
    let parent: Uuid = body["id"].as_str().unwrap().parse().unwrap();

    let tenant_ca = anchored_signing_ca(&app, fx.org_id, tenant, parent, &admin_token).await;
    let scope_ca = anchored_signing_ca(&app, fx.org_id, fx.org_tenant, parent, &admin_token).await;
    let flagged = counter.calls();

    let tenant_path = format!("/api/v1/organizations/{}/tenants/{tenant}", fx.org_id);
    let (status, body) = send(
        &app,
        Method::POST,
        &format!("{tenant_path}/audit-export"),
        &admin_token,
        None,
    )
    .await;
    assert_eq!(status, 200, "audit export: {body}");
    let (status, body) = send(&app, Method::DELETE, &tenant_path, &admin_token, None).await;
    assert_eq!(status, 204, "tenant delete: {body}");
    let after_tenant = counter.calls();

    let (status, body) = send(
        &app,
        Method::DELETE,
        &format!("/api/v1/organizations/{}", fx.org_id),
        &admin_token,
        None,
    )
    .await;
    assert_eq!(status, 204, "organization delete: {body}");
    let after_org = counter.calls();
    let anchors = trust_anchors(&fx.db).await;
    eprintln!(
        "l2 observed (deletes): reloads after flags {flagged}, after tenant delete \
         {after_tenant}, after organization delete {after_org}"
    );
    assert!(!anchors.contains(&tenant_ca) && !anchors.contains(&scope_ca));
    assert_eq!(flagged, 2);
    assert_eq!(after_tenant, 3, "the tenant delete reloads the anchors");
    assert_eq!(after_org, 4, "the organization delete reloads the anchors");
}

/// N-042 — deleting an organization ends the caller's own account too, so it
/// takes a console sign-in, as creating one does: a token AXIAM minted for an
/// OAuth2 client is refused and changes nothing.
#[actix_rt::test]
async fn a_client_token_cannot_delete_the_organization() {
    let fx = fixture(false).await;
    let auth = test_auth_config();
    let app = app!(fx.db, auth);
    let (admin_token, _) = sign_in(&app, fx.org_id, fx.org_tenant, "admin")
        .await
        .expect("the administrator signs in");
    let claims = axiam_auth::token::validate_access_token(&admin_token, &auth)
        .unwrap()
        .0;
    let client_token = axiam_auth::token::AccessTokenSpec::user(
        claims.sub.parse().unwrap(),
        fx.org_tenant,
        fx.org_id,
        claims.jti.clone(),
    )
    .client_id(Some("oa_app"))
    .issue(&auth)
    .unwrap();

    let path = format!("/api/v1/organizations/{}", fx.org_id);
    let (status, body) = send(&app, Method::DELETE, &path, &client_token, None).await;

    assert_eq!(status, 403, "{body}");
    SurrealOrganizationRepository::new(fx.db.clone())
        .get_by_id(fx.org_id)
        .await
        .expect("the organization is still there");
}
