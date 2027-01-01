//! The public "Sign in with X" surface: the providers listing, org→tenant
//! inheritance, the handoff-code exchange, and a full OAuth2/userinfo
//! round-trip against a mock provider.
//!
//! What each group is actually pinning:
//!
//! * **Providers listing** — the response is what a button needs and *nothing*
//!   else. The leak assertion is written against the raw body rather than the
//!   typed struct, because the failure it guards against is somebody widening
//!   the struct.
//! * **Inheritance** — the precedence table in
//!   `claude_dev/federation-sso-login-design.md` §4.3, including the row that
//!   is easiest to get wrong: a *disabled* tenant override still shadows the
//!   inherited organization config, because "disable" must not mean "re-enable
//!   the organization's".
//! * **Handoff codes** — single use, and a replay is refused with the same
//!   answer as an unknown code.
//! * **OAuth2** — GitHub's shape end to end: no discovery document, no ID
//!   token, a userinfo call, and the second call to `/user/emails` that is the
//!   only place a *verified* address comes from.
//!
//! Harness conventions (loopback wiremock, `JwksCache::new_allow_private_networks`,
//! the `test_app!` macro) mirror `federation_first_time_sso_test.rs`.

use std::net::SocketAddr;
use std::sync::Arc;

use actix_web::{App, test, web};
use axiam_api_rest::RateLimitConfig;
use axiam_api_rest::authz::{AllowAllAuthzChecker, AuthzChecker};
use axiam_api_rest::register_api_v1_routes;
use axiam_api_rest::state::AppState;
use axiam_auth::config::AuthConfig;
use axiam_auth::token::issue_access_token;
#[cfg(feature = "saml")]
use axiam_core::models::federation::UpdateFederationConfig;
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::CreateUser;
#[cfg(feature = "saml")]
use axiam_core::repository::FederationConfigRepository;
use axiam_core::repository::{OrganizationRepository, TenantRepository, UserRepository};
#[cfg(feature = "saml")]
use axiam_db::repository::SurrealFederationConfigRepository;
use axiam_db::repository::{
    SurrealOrganizationRepository, SurrealTenantRepository, SurrealUserRepository,
};
use axiam_federation::jwks_cache::JwksCache;
use axiam_federation::oidc::OidcFederationService;
use serde_json::{Value, json};
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;
use wiremock::matchers::{method, path};
use wiremock::{Mock, ResponseTemplate};

use axiam_test_support::MockServer;

/// #837 — the browser-binding cookie a start response set, to be carried to
/// the completion as a browser (or an SDK's cookie jar) would.
fn binding_of<B>(
    resp: &actix_web::dev::ServiceResponse<B>,
) -> actix_web::cookie_0_18::Cookie<'static> {
    resp.response()
        .cookies_0_18()
        .find(|c| c.name() == "axiam_fed_bind" || c.name() == "__Host-axiam_fed_bind")
        .map(|c| c.into_owned())
        .expect("a start response must set the browser-binding cookie")
}

/// #837 — a binding value and the digest a row stores for it.
fn fixed_binding() -> (&'static str, String) {
    use sha2::{Digest, Sha256};
    let value = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_AbCdE";
    assert_eq!(value.len(), 43);
    (value, hex::encode(Sha256::digest(value.as_bytes())))
}

type TestDb = surrealdb::engine::local::Db;

const TEST_PEER: &str = "127.0.0.1:12345";
const CSRF_TOKEN: &str = "test-csrf-token";
/// Test-only AES-256-GCM key (32 bytes of 0x2a) — not a secret. gitleaks:allow
const TEST_FED_ENC_KEY: [u8; 32] = [0x2a; 32];
/// A real 1×1 transparent PNG, base64. Small enough to inline, and a genuine
/// raster so the validator is exercised against something a browser would emit.
const TEST_ICON: &str = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==";

/// The provider id at the end of the callback URL a started sign-in sent to the
/// provider, which the callback page passes back (T-65).
fn callback_id(start: &Value) -> Value {
    let url = url::Url::parse(start["authorize_url"].as_str().unwrap()).unwrap();
    let (_, sent) = url
        .query_pairs()
        .find(|(k, _)| k == "redirect_uri")
        .unwrap();
    json!(
        sent.rsplit('/')
            .next()
            .and_then(|id| id.parse::<Uuid>().ok())
    )
}

// ---------------------------------------------------------------------------
// Scaffolding
// ---------------------------------------------------------------------------

// Test-only Ed25519 keypair with no real-world value. nosemgrep
fn test_auth_config() -> AuthConfig {
    AuthConfig {
        jwt_private_key_pem: concat!(
            "-----BEGIN PRIVATE KEY-----\n",
            "MC4CAQAwBQYDK2VwBCIEINvQFIZqeI5OX7TDEFKcYhLxO5R75FOv/nC4+o+HHPfM\n",
            "-----END PRIVATE KEY-----"
        )
        .into(),
        jwt_public_key_pem: concat!(
            "-----BEGIN PUBLIC KEY-----\n",
            "MCowBQYDK2VwAyEAcweT2rPwpUxadO56wIhW1XBoMF63aWOE2UMAVsRudhs=\n",
            "-----END PUBLIC KEY-----"
        )
        .into(),
        access_token_lifetime_secs: 900,
        jwt_issuer: "https://axiam.test".into(),
        // R-3: since the deployment-origin rule applies to all four federated
        // start paths (not only the cross-site two), a fixture whose SPA is on
        // a different origin than the issuer has to name it — exactly what a
        // real split-origin deployment does. Naming it here also keeps this
        // suite honest about the migration the change asks of operators.
        sso_spa_origins: vec!["https://spa.example.test".into()],
        federation_encryption_key: Some(TEST_FED_ENC_KEY),
        ..AuthConfig::default()
    }
}

struct Fixture {
    db: Surreal<TestDb>,
    org_id: Uuid,
    org_slug: String,
    /// The organization-scope tenant — where an inheritable provider lives.
    org_tenant_id: Uuid,
    /// An ordinary tenant that may inherit from it.
    tenant_id: Uuid,
    tenant_slug: String,
}

async fn setup(slug_prefix: &str) -> Fixture {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();

    let org_repo = SurrealOrganizationRepository::new(db.clone());
    let org_slug = format!("{slug_prefix}-org");
    let org = org_repo
        .create(CreateOrganization {
            name: "Test Org".into(),
            slug: org_slug.clone(),
            metadata: None,
        })
        .await
        .unwrap();

    let tenant_repo = SurrealTenantRepository::new(db.clone());
    let org_tenant = tenant_repo
        .create(CreateTenant::organization_scope(org.id))
        .await
        .unwrap();
    let tenant_slug = format!("{slug_prefix}-tenant");
    let tenant = tenant_repo
        .create(CreateTenant {
            organization_id: org.id,
            kind: TenantKind::Standard,
            name: "Test Tenant".into(),
            slug: tenant_slug.clone(),
            metadata: None,
        })
        .await
        .unwrap();

    Fixture {
        db,
        org_id: org.id,
        org_slug,
        org_tenant_id: org_tenant.id,
        tenant_id: tenant.id,
        tenant_slug,
    }
}

async fn admin_in(db: &Surreal<TestDb>, tenant_id: Uuid, username: &str) -> Uuid {
    SurrealUserRepository::new(db.clone())
        .create(CreateUser {
            tenant_id,
            username: username.into(),
            email: format!("{username}@example.com"),
            // Generated per test binary rather than a literal: this fixture
            // user is authenticated with a minted token, never with a
            // password, so nothing here needs a stable value — and a
            // hard-coded credential in a new file is a CodeQL alert the older
            // fixtures are only spared because they predate the scan.
            password: axiam_test_support::test_password(),
            metadata: None,
        })
        .await
        .unwrap()
        .id
}

fn mint_token(auth: &AuthConfig, user_id: Uuid, tenant_id: Uuid, org_id: Uuid) -> String {
    issue_access_token(
        user_id,
        tenant_id,
        org_id,
        &[],
        auth,
        Uuid::new_v4().to_string(),
        axiam_auth::token::AUD_USER,
    )
    .unwrap()
}

macro_rules! test_app {
    ($db:expr, $auth:expr) => {
        test_app!($db, $auth, axiam_core::models::reactor::noop_reactor_gate())
    };
    ($db:expr, $auth:expr, $gate:expr) => {
        test::init_service(
            App::new()
                .app_data(web::Data::new($auth.clone()))
                .app_data(web::Data::new({
                    let mut state = AppState::for_test($db.clone(), $auth.clone());
                    state.http_client = reqwest::Client::builder()
                        .redirect(reqwest::redirect::Policy::none())
                        .timeout(std::time::Duration::from_secs(10))
                        .build()
                        .unwrap();
                    // Lets the outbound guards reach the loopback wiremock
                    // provider this test starts. Production always builds
                    // `JwksCache::new()`.
                    state.jwks_cache = Arc::new(JwksCache::new_allow_private_networks());
                    state.federation.oidc_federation_service = Some(OidcFederationService::new(
                        state.federation.federation_config_repo.clone(),
                        state.federation.federation_link_repo.clone(),
                        state.user_repo.clone(),
                        state.http_client.clone(),
                        Arc::clone(&state.jwks_cache),
                        TEST_FED_ENC_KEY.into(),
                    ));
                    state.auth_service = state.auth_service.clone().with_reactor_gate($gate);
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

/// Create a federation config as an administrator of `tenant_id`.
macro_rules! create_config {
    ($app:expr, $auth:expr, $db:expr, $org_id:expr, $tenant_id:expr, $username:expr, $body:expr) => {{
        let admin = admin_in(&$db, $tenant_id, $username).await;
        let token = mint_token(&$auth, admin, $tenant_id, $org_id);
        let req = test::TestRequest::post()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri("/api/v1/federation-configs")
            .insert_header(("Authorization", format!("Bearer {token}")))
            .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
            .insert_header(("X-CSRF-Token", CSRF_TOKEN))
            .set_json($body)
            .to_request();
        let resp = test::call_service(&$app, req).await;
        let status = resp.status().as_u16();
        let body: Value = test::read_body_json(resp).await;
        (status, body)
    }};
}

async fn providers_for(
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
    org_slug: &str,
    tenant_slug: Option<&str>,
) -> Value {
    let uri = match tenant_slug {
        Some(t) => format!("/api/v1/auth/federation/providers?org_slug={org_slug}&tenant_slug={t}"),
        None => format!("/api/v1/auth/federation/providers?org_slug={org_slug}"),
    };
    let req = test::TestRequest::get()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&uri)
        .to_request();
    let resp = test::call_service(app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        200,
        "providers must always answer 200"
    );
    test::read_body_json(resp).await
}

fn kinds(body: &Value) -> Vec<String> {
    body["providers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["provider_kind"].as_str().unwrap().to_string())
        .collect()
}

// ---------------------------------------------------------------------------
// Providers listing
// ---------------------------------------------------------------------------

#[actix_rt::test]
async fn the_providers_listing_returns_only_what_a_button_needs() {
    let f = setup("providers-shape").await;
    let auth = test_auth_config();
    let app = test_app!(f.db, auth);

    let (status, _) = create_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "t-admin",
        json!({
            "provider": "Google",
            "provider_kind": "google",
            "protocol": "OidcConnect",
            "metadata_url": "https://accounts.google.com/.well-known/openid-configuration",
            "client_id": "a-client-id-that-must-not-leak",
            "client_secret": "a-client-secret-that-must-not-leak",
        })
    );
    assert_eq!(status, 201);

    let body = providers_for(&app, &f.org_slug, Some(&f.tenant_slug)).await;
    let providers = body["providers"].as_array().unwrap();
    assert_eq!(providers.len(), 1);
    assert_eq!(providers[0]["provider_kind"], "google");
    assert_eq!(providers[0]["display_name"], "Google");
    assert_eq!(providers[0]["protocol"], "OidcConnect");
    assert_eq!(providers[0]["has_bundled_mark"], true);
    assert_eq!(providers[0]["inherited"], false);

    // Asserted against the raw body, not the typed struct: the failure this
    // guards against is somebody widening the struct, which a typed assertion
    // would happily follow.
    let raw = serde_json::to_string(&body).unwrap();
    for forbidden in [
        "a-client-id-that-must-not-leak",
        "a-client-secret-that-must-not-leak",
        "client_id",
        "client_secret",
        "metadata_url",
        "attribute_map",
        "token_endpoint",
        "userinfo_endpoint",
        "allowed_issuer_tenants",
    ] {
        assert!(
            !raw.contains(forbidden),
            "the unauthenticated providers response leaked `{forbidden}`: {raw}"
        );
    }
}

/// An unknown organization and a known one with nothing configured must be
/// indistinguishable, or the endpoint is an organization-slug oracle.
#[actix_rt::test]
async fn an_unknown_workspace_is_indistinguishable_from_an_unconfigured_one() {
    let f = setup("providers-oracle").await;
    let auth = test_auth_config();
    let app = test_app!(f.db, auth);

    let unknown = providers_for(&app, "no-such-organization-anywhere", Some("nor-this")).await;
    let known_empty = providers_for(&app, &f.org_slug, Some(&f.tenant_slug)).await;
    assert_eq!(unknown, known_empty);
    assert!(unknown["providers"].as_array().unwrap().is_empty());
}

/// H-065 — a tenant id of another organization than the one named answers as an
/// unknown tenant does, on the listing and on a start.
#[actix_rt::test]
async fn a_tenant_of_another_organization_answers_as_an_unknown_tenant() {
    let f = setup("providers-cross-org").await;
    let auth = test_auth_config();
    let app = test_app!(f.db, auth);

    let other_org = SurrealOrganizationRepository::new(f.db.clone())
        .create(CreateOrganization {
            name: "Other Org".into(),
            slug: "providers-cross-org-other".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let other_tenant = SurrealTenantRepository::new(f.db.clone())
        .create(CreateTenant {
            organization_id: other_org.id,
            kind: TenantKind::Standard,
            name: "Other Tenant".into(),
            slug: "other-tenant".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let (status, created) = create_config!(
        app,
        auth,
        f.db,
        other_org.id,
        other_tenant.id,
        "other-admin",
        json!({
            "provider": "GitHub",
            "provider_kind": "github",
            "protocol": "OAuth2",
            "client_id": "gh-client",
            "client_secret": "gh-secret",
            "authorization_endpoint": "https://idp.example.com/authorize",
            "token_endpoint": "https://idp.example.com/token",
            "userinfo_endpoint": "https://idp.example.com/user",
        })
    );
    assert_eq!(status, 201, "{created}");

    let listing = |tenant: Uuid| {
        format!(
            "/api/v1/auth/federation/providers?org_id={}&tenant_id={tenant}",
            f.org_id
        )
    };
    let mut answers = Vec::new();
    for tenant in [other_tenant.id, Uuid::new_v4()] {
        let req = test::TestRequest::get()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri(&listing(tenant))
            .to_request();
        let listed: Value = test::call_and_read_body_json(&app, req).await;

        let req = test::TestRequest::post()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri("/api/v1/auth/federation/oauth2/start")
            .set_json(json!({
                "org_id": f.org_id,
                "tenant_id": tenant,
                "federation_config_id": created["id"],
                "redirect_uri": "https://spa.example.test/auth/sso/callback",
            }))
            .to_request();
        let resp = test::call_service(&app, req).await;
        let status = resp.status().as_u16();
        let body: Value = test::read_body_json(resp).await;
        answers.push((listed, status, body));
    }
    assert_eq!(answers[0], answers[1], "another organization's tenant");
    assert!(answers[0].0["providers"].as_array().unwrap().is_empty());
    assert_eq!(answers[0].1, 401, "{}", answers[0].2);
}

#[actix_rt::test]
async fn a_disabled_provider_is_not_offered() {
    let f = setup("providers-disabled").await;
    let auth = test_auth_config();
    let app = test_app!(f.db, auth);

    let (status, created) = create_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "t-admin",
        json!({
            "provider": "Okta",
            "provider_kind": "generic_oidc",
            "provider_slug": "okta",
            "protocol": "OidcConnect",
            "metadata_url": "https://idp.example.com/.well-known/openid-configuration",
            "client_id": "cid",
            "client_secret": "secret",
        })
    );
    assert_eq!(status, 201);
    assert_eq!(
        kinds(&providers_for(&app, &f.org_slug, Some(&f.tenant_slug)).await).len(),
        1
    );

    // Disable it.
    let admin = admin_in(&f.db, f.tenant_id, "t-admin-2").await;
    let token = mint_token(&auth, admin, f.tenant_id, f.org_id);
    let id = created["id"].as_str().unwrap();
    let req = test::TestRequest::put()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!("/api/v1/federation-configs/{id}"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(json!({ "enabled": false }))
        .to_request();
    assert_eq!(test::call_service(&app, req).await.status().as_u16(), 200);

    assert!(
        providers_for(&app, &f.org_slug, Some(&f.tenant_slug)).await["providers"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

// ---------------------------------------------------------------------------
// Inheritance — the §4.3 precedence table
// ---------------------------------------------------------------------------

#[actix_rt::test]
async fn an_organization_provider_reaches_tenants_only_when_it_says_so() {
    let f = setup("inherit-flag").await;
    let auth = test_auth_config();
    let app = test_app!(f.db, auth);

    // Not inheritable: the organization's own scope sees it, the tenant does not.
    let (status, _) = create_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.org_tenant_id,
        "org-admin",
        json!({
            "provider": "Google",
            "provider_kind": "google",
            "protocol": "OidcConnect",
            "metadata_url": "https://accounts.google.com/.well-known/openid-configuration",
            "client_id": "cid",
            "client_secret": "secret",
        })
    );
    assert_eq!(status, 201);

    assert_eq!(
        kinds(&providers_for(&app, &f.org_slug, None).await),
        vec!["google".to_string()],
        "the organization scope always sees its own"
    );
    assert!(
        kinds(&providers_for(&app, &f.org_slug, Some(&f.tenant_slug)).await).is_empty(),
        "inheritance is opted into, so this must be invisible to the tenant"
    );
}

#[actix_rt::test]
async fn an_inheritable_organization_provider_is_offered_to_a_tenant() {
    let f = setup("inherit-on").await;
    let auth = test_auth_config();
    let app = test_app!(f.db, auth);

    let (status, _) = create_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.org_tenant_id,
        "org-admin",
        json!({
            "provider": "Corporate Google",
            "provider_kind": "google",
            "protocol": "OidcConnect",
            "metadata_url": "https://accounts.google.com/.well-known/openid-configuration",
            "client_id": "cid",
            "client_secret": "secret",
            "allow_tenant_inheritance": true,
        })
    );
    assert_eq!(status, 201);

    let body = providers_for(&app, &f.org_slug, Some(&f.tenant_slug)).await;
    let providers = body["providers"].as_array().unwrap();
    assert_eq!(providers.len(), 1);
    assert_eq!(providers[0]["provider_kind"], "google");
    assert_eq!(
        providers[0]["inherited"], true,
        "a tenant administrator has to be able to see this is not theirs to edit"
    );
    // …and the organization's own scope still lists it as its own.
    let own = providers_for(&app, &f.org_slug, None).await;
    assert_eq!(own["providers"][0]["inherited"], false);
}

#[actix_rt::test]
async fn a_tenants_own_provider_overrides_the_inherited_one_of_the_same_kind() {
    let f = setup("inherit-override").await;
    let auth = test_auth_config();
    let app = test_app!(f.db, auth);

    create_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.org_tenant_id,
        "org-admin",
        json!({
            "provider": "Corporate Google",
            "provider_kind": "google",
            "protocol": "OidcConnect",
            "metadata_url": "https://accounts.google.com/.well-known/openid-configuration",
            "client_id": "org-cid",
            "client_secret": "secret",
            "allow_tenant_inheritance": true,
        })
    );
    create_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "t-admin",
        json!({
            "provider": "Our Own Google",
            "provider_kind": "google",
            "protocol": "OidcConnect",
            "metadata_url": "https://accounts.google.com/.well-known/openid-configuration",
            "client_id": "tenant-cid",
            "client_secret": "secret",
        })
    );

    let body = providers_for(&app, &f.org_slug, Some(&f.tenant_slug)).await;
    let providers = body["providers"].as_array().unwrap();
    assert_eq!(providers.len(), 1, "one Google, not two");
    assert_eq!(providers[0]["display_name"], "Our Own Google");
    assert_eq!(providers[0]["inherited"], false);
}

/// The precedence row most likely to be got wrong. A tenant administrator who
/// created a Google config and disabled it has said "no Google here"; falling
/// back to the inherited one would make "disable" mean "re-enable the
/// organization's".
#[actix_rt::test]
async fn a_disabled_tenant_override_still_shadows_the_inherited_provider() {
    let f = setup("inherit-shadow").await;
    let auth = test_auth_config();
    let app = test_app!(f.db, auth);

    create_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.org_tenant_id,
        "org-admin",
        json!({
            "provider": "Corporate Google",
            "provider_kind": "google",
            "protocol": "OidcConnect",
            "metadata_url": "https://accounts.google.com/.well-known/openid-configuration",
            "client_id": "org-cid",
            "client_secret": "secret",
            "allow_tenant_inheritance": true,
        })
    );
    let (_, tenant_cfg) = create_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "t-admin",
        json!({
            "provider": "Our Own Google",
            "provider_kind": "google",
            "protocol": "OidcConnect",
            "metadata_url": "https://accounts.google.com/.well-known/openid-configuration",
            "client_id": "tenant-cid",
            "client_secret": "secret",
        })
    );

    let admin = admin_in(&f.db, f.tenant_id, "t-admin-2").await;
    let token = mint_token(&auth, admin, f.tenant_id, f.org_id);
    let id = tenant_cfg["id"].as_str().unwrap();
    let req = test::TestRequest::put()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!("/api/v1/federation-configs/{id}"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(json!({ "enabled": false }))
        .to_request();
    assert_eq!(test::call_service(&app, req).await.status().as_u16(), 200);

    assert!(
        providers_for(&app, &f.org_slug, Some(&f.tenant_slug)).await["providers"]
            .as_array()
            .unwrap()
            .is_empty(),
        "the tenant said no to Google; the organization's must not take its place"
    );
}

/// Two generic providers of the same kind are told apart by their slug, so one
/// can be overridden without the other.
#[actix_rt::test]
async fn generic_providers_are_overridden_one_slug_at_a_time() {
    let f = setup("inherit-slug").await;
    let auth = test_auth_config();
    let app = test_app!(f.db, auth);

    for slug in ["okta-eu", "okta-us"] {
        create_config!(
            app,
            auth,
            f.db,
            f.org_id,
            f.org_tenant_id,
            &format!("org-admin-{slug}"),
            json!({
                "provider": format!("Okta {slug}"),
                "provider_kind": "generic_oidc",
                "provider_slug": slug,
                "protocol": "OidcConnect",
                "metadata_url": "https://idp.example.com/.well-known/openid-configuration",
                "client_id": "cid",
                "client_secret": "secret",
                "allow_tenant_inheritance": true,
            })
        );
    }
    create_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "t-admin",
        json!({
            "provider": "Our Okta EU",
            "provider_kind": "generic_oidc",
            "provider_slug": "okta-eu",
            "protocol": "OidcConnect",
            "metadata_url": "https://idp.example.com/.well-known/openid-configuration",
            "client_id": "tenant-cid",
            "client_secret": "secret",
        })
    );

    let body = providers_for(&app, &f.org_slug, Some(&f.tenant_slug)).await;
    let providers = body["providers"].as_array().unwrap();
    assert_eq!(providers.len(), 2);
    let names: Vec<&str> = providers
        .iter()
        .map(|p| p["display_name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"Our Okta EU"), "{names:?}");
    assert!(names.contains(&"Okta okta-us"), "{names:?}");
    assert!(!names.contains(&"Okta okta-eu"), "{names:?}");
}

// ---------------------------------------------------------------------------
// Custom button icons
// ---------------------------------------------------------------------------

#[actix_rt::test]
async fn a_generic_provider_may_carry_a_custom_button_icon() {
    let f = setup("icon-generic").await;
    let auth = test_auth_config();
    let app = test_app!(f.db, auth);

    let (status, created) = create_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "t-admin",
        json!({
            "provider": "Acme SSO",
            "provider_kind": "generic_oidc",
            "provider_slug": "acme",
            "protocol": "OidcConnect",
            "metadata_url": "https://idp.example.com/.well-known/openid-configuration",
            "client_id": "cid",
            "client_secret": "secret",
            "button_icon": TEST_ICON,
        })
    );
    assert_eq!(status, 201, "{created}");
    assert_eq!(created["button_icon"], TEST_ICON);
    assert_eq!(created["has_bundled_mark"], false);

    // The login page cannot render the button without it, so it is one of the
    // few things the unauthenticated listing does carry.
    let body = providers_for(&app, &f.org_slug, Some(&f.tenant_slug)).await;
    assert_eq!(body["providers"][0]["button_icon"], TEST_ICON);
    assert_eq!(body["providers"][0]["has_bundled_mark"], false);
}

/// Google, Apple and Microsoft publish sign-in-button rules that require their
/// own mark. Accepting a replacement would let an operator build a button that
/// breaks the guidelines it exists to follow.
#[actix_rt::test]
async fn a_branded_provider_may_not_replace_its_mark() {
    let f = setup("icon-branded").await;
    let auth = test_auth_config();
    let app = test_app!(f.db, auth);

    let (status, body) = create_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "t-admin",
        json!({
            "provider": "Google",
            "provider_kind": "google",
            "protocol": "OidcConnect",
            "metadata_url": "https://accounts.google.com/.well-known/openid-configuration",
            "client_id": "cid",
            "client_secret": "secret",
            "button_icon": TEST_ICON,
        })
    );
    assert_eq!(status, 400, "{body}");
    assert!(
        serde_json::to_string(&body)
            .unwrap()
            .contains("its own mark"),
        "{body}"
    );
}

#[actix_rt::test]
async fn an_svg_button_icon_is_refused() {
    let f = setup("icon-svg").await;
    let auth = test_auth_config();
    let app = test_app!(f.db, auth);

    let (status, body) = create_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "t-admin",
        json!({
            "provider": "Acme SSO",
            "provider_kind": "generic_oidc",
            "provider_slug": "acme",
            "protocol": "OidcConnect",
            "metadata_url": "https://idp.example.com/.well-known/openid-configuration",
            "client_id": "cid",
            "client_secret": "secret",
            "button_icon": "data:image/svg+xml;base64,PHN2Zz48L3N2Zz4=",
        })
    );
    assert_eq!(status, 400, "{body}");
}

// ---------------------------------------------------------------------------
// Validation of the new relational rules
// ---------------------------------------------------------------------------

#[actix_rt::test]
async fn a_provider_that_does_oidc_cannot_be_configured_as_plain_oauth2() {
    let f = setup("kind-protocol").await;
    let auth = test_auth_config();
    let app = test_app!(f.db, auth);

    let (status, body) = create_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "t-admin",
        json!({
            "provider": "Google",
            "provider_kind": "google",
            "protocol": "OAuth2",
            "client_id": "cid",
            "client_secret": "secret",
            "authorization_endpoint": "https://accounts.google.com/o/oauth2/v2/auth",
            "token_endpoint": "https://oauth2.googleapis.com/token",
            "userinfo_endpoint": "https://openidconnect.googleapis.com/v1/userinfo",
        })
    );
    assert_eq!(status, 400, "{body}");
    assert!(
        serde_json::to_string(&body)
            .unwrap()
            .contains("unsigned userinfo call"),
        "the refusal must say why, or somebody will look for a workaround: {body}"
    );
}

#[actix_rt::test]
async fn an_oauth2_provider_without_its_endpoints_is_refused_at_the_form() {
    let f = setup("oauth2-endpoints").await;
    let auth = test_auth_config();
    let app = test_app!(f.db, auth);

    let (status, body) = create_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "t-admin",
        json!({
            "provider": "GitHub",
            "provider_kind": "github",
            "protocol": "OAuth2",
            "client_id": "cid",
            "client_secret": "secret",
            "authorization_endpoint": "https://github.com/login/oauth/authorize",
            "token_endpoint": "https://github.com/login/oauth/access_token",
        })
    );
    assert_eq!(status, 400, "{body}");
    assert!(
        serde_json::to_string(&body)
            .unwrap()
            .contains("userinfo_endpoint"),
        "{body}"
    );
}

/// A slug is optional, and a config without one keys on its kind.
///
/// It has to be optional: a request that omits `provider_kind` derives a
/// generic kind, which is what every client written before this change sends,
/// and demanding a slug there would turn a working create call into a 400.
#[actix_rt::test]
async fn a_generic_provider_without_a_slug_still_works() {
    let f = setup("slug-optional").await;
    let auth = test_auth_config();
    let app = test_app!(f.db, auth);

    let (status, body) = create_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "t-admin",
        json!({
            "provider": "Okta",
            "protocol": "OidcConnect",
            "metadata_url": "https://idp.example.com/.well-known/openid-configuration",
            "client_id": "cid",
            "client_secret": "secret",
        })
    );
    assert_eq!(status, 201, "{body}");
    assert_eq!(
        body["provider_kind"], "generic_oidc",
        "an omitted kind derives from the protocol"
    );
    assert!(body["provider_slug"].is_null());
    assert_eq!(
        kinds(&providers_for(&app, &f.org_slug, Some(&f.tenant_slug)).await).len(),
        1
    );
}

/// …but a branded kind may not carry one, because the kind is already the key.
#[actix_rt::test]
async fn a_branded_provider_may_not_carry_a_slug() {
    let f = setup("slug-branded").await;
    let auth = test_auth_config();
    let app = test_app!(f.db, auth);

    let (status, body) = create_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "t-admin",
        json!({
            "provider": "Google",
            "provider_kind": "google",
            "provider_slug": "our-google",
            "protocol": "OidcConnect",
            "metadata_url": "https://accounts.google.com/.well-known/openid-configuration",
            "client_id": "cid",
            "client_secret": "secret",
        })
    );
    assert_eq!(status, 400, "{body}");
}

#[actix_rt::test]
async fn an_attribute_map_naming_an_unknown_field_is_refused() {
    let f = setup("attrmap").await;
    let auth = test_auth_config();
    let app = test_app!(f.db, auth);

    let (status, body) = create_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "t-admin",
        json!({
            "provider": "Okta",
            "provider_kind": "generic_oidc",
            "provider_slug": "okta",
            "protocol": "OidcConnect",
            "metadata_url": "https://idp.example.com/.well-known/openid-configuration",
            "client_id": "cid",
            "client_secret": "secret",
            "attribute_map": { "e-mail": "mail" },
        })
    );
    assert_eq!(
        status, 400,
        "a map that does nothing is exactly the defect being fixed: {body}"
    );
}

// ---------------------------------------------------------------------------
// The OAuth2 variant, end to end
// ---------------------------------------------------------------------------

/// A full GitHub-shaped round-trip: no discovery document, no ID token, an
/// authorize URL carrying PKCE, a token exchange, a userinfo call, and the
/// second `/user/emails` call that is the only place a verified address comes
/// from.
#[actix_rt::test]
async fn an_oauth2_login_round_trips_through_userinfo_and_provisions_a_user() {
    let f = setup("oauth2-e2e").await;
    let auth = test_auth_config();
    let app = test_app!(f.db, auth);

    let idp = MockServer::start().await;
    let base = idp.uri();

    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "gho_test_access_token",
            "token_type": "bearer",
            "scope": "read:user,user:email",
        })))
        .mount(&idp)
        .await;
    // `GET /user` deliberately answers with a *null* email, which is the
    // common real shape and the reason the second call exists.
    Mock::given(method("GET"))
        .and(path("/user"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": 583231,
            "login": "octocat",
            "name": "The Octocat",
            "email": Value::Null,
        })))
        .mount(&idp)
        .await;
    Mock::given(method("GET"))
        .and(path("/user/emails"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {"email": "secondary@example.com", "verified": true, "primary": false},
            {"email": "octocat@users.noreply.github.com", "verified": true, "primary": true},
        ])))
        .mount(&idp)
        .await;

    let (status, created) = create_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "t-admin",
        json!({
            "provider": "GitHub",
            "provider_kind": "github",
            "protocol": "OAuth2",
            "client_id": "gh-client",
            "client_secret": "gh-secret",
            "authorization_endpoint": format!("{base}/login/oauth/authorize"),
            "token_endpoint": format!("{base}/token"),
            "userinfo_endpoint": format!("{base}/user"),
        })
    );
    assert_eq!(status, 201, "{created}");
    let config_id = created["id"].as_str().unwrap().to_string();
    assert_eq!(
        created["pkce_required"], true,
        "PKCE is not optional on this path"
    );

    // --- start ---
    let start_req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/auth/federation/oauth2/start")
        .set_json(json!({
            "org_slug": f.org_slug,
            "tenant_slug": f.tenant_slug,
            "federation_config_id": config_id,
            "redirect_uri": "https://spa.example.test/auth/sso/callback",
        }))
        .to_request();
    let start_resp = test::call_service(&app, start_req).await;
    assert_eq!(start_resp.status().as_u16(), 200);
    let binding = binding_of(&start_resp);
    let start: Value = test::read_body_json(start_resp).await;

    let authorize_url = start["authorize_url"].as_str().unwrap();
    assert!(authorize_url.contains("code_challenge="), "{authorize_url}");
    assert!(
        authorize_url.contains("code_challenge_method=S256"),
        "{authorize_url}"
    );
    assert!(
        authorize_url.contains("scope=read%3Auser+user%3Aemail"),
        "the per-kind default scopes must be requested: {authorize_url}"
    );
    assert!(
        start.get("code_verifier").is_none(),
        "the verifier must never leave the server"
    );

    // --- callback ---
    let cb_req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/auth/federation/oauth2/callback")
        .cookie_0_18(binding.clone())
        .set_json(json!({ "state": start["state"], "code": "provider-code", "callback_config_id": callback_id(&start) }))
        .to_request();
    let cb_resp = test::call_service(&app, cb_req).await;
    let cb_status = cb_resp.status().as_u16();
    let cookies: Vec<String> = cb_resp
        .response()
        .headers()
        .get_all(actix_web::http::header::SET_COOKIE)
        .map(|v| v.to_str().unwrap().to_string())
        .collect();
    let cb: Value = test::read_body_json(cb_resp).await;
    assert_eq!(cb_status, 200, "{cb}");
    assert!(
        cookies.iter().any(|c| c.starts_with("axiam_access=")),
        "the same-origin OAuth2 callback sets cookies directly: {cookies:?}"
    );

    // The provisioned user is keyed on GitHub's numeric id, and carries the
    // *verified primary* address — not the null one `GET /user` returned, and
    // not the verified-but-not-primary one.
    let user_id: Uuid = cb["user_id"].as_str().unwrap().parse().unwrap();
    let user = SurrealUserRepository::new(f.db.clone())
        .get_by_id(f.tenant_id, user_id)
        .await
        .unwrap();
    assert_eq!(user.email, "octocat@users.noreply.github.com");
    assert_eq!(user.username, "octocat");
    assert_eq!(user.metadata["external_subject"], "583231");
    assert_eq!(user.metadata["display_name"], "The Octocat");

    // --- the state is single-use ---
    let replay = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/auth/federation/oauth2/callback")
        .cookie_0_18(binding)
        .set_json(json!({ "state": start["state"], "code": "provider-code", "callback_config_id": callback_id(&start) }))
        .to_request();
    assert_eq!(
        test::call_service(&app, replay).await.status().as_u16(),
        401
    );
}

/// AXIAM keys account recovery on the email address, so an unverified one is
/// never adopted as an identity.
#[actix_rt::test]
async fn an_oauth2_login_with_no_verified_email_is_refused() {
    let f = setup("oauth2-unverified").await;
    let auth = test_auth_config();
    let app = test_app!(f.db, auth);

    let idp = MockServer::start().await;
    let base = idp.uri();
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"access_token": "at", "token_type": "bearer"})),
        )
        .mount(&idp)
        .await;
    Mock::given(method("GET"))
        .and(path("/user"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": 1, "login": "nobody", "name": "Nobody", "email": "nobody@example.com",
        })))
        .mount(&idp)
        .await;
    Mock::given(method("GET"))
        .and(path("/user/emails"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {"email": "nobody@example.com", "verified": false, "primary": true},
        ])))
        .mount(&idp)
        .await;

    let (_, created) = create_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "t-admin",
        json!({
            "provider": "GitHub",
            "provider_kind": "github",
            "protocol": "OAuth2",
            "client_id": "gh-client",
            "client_secret": "gh-secret",
            "authorization_endpoint": format!("{base}/login/oauth/authorize"),
            "token_endpoint": format!("{base}/token"),
            "userinfo_endpoint": format!("{base}/user"),
        })
    );

    let start_req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/auth/federation/oauth2/start")
        .set_json(json!({
            "org_slug": f.org_slug,
            "tenant_slug": f.tenant_slug,
            "federation_config_id": created["id"],
            "redirect_uri": "https://spa.example.test/auth/sso/callback",
        }))
        .to_request();
    let start_resp = test::call_service(&app, start_req).await;
    let binding = binding_of(&start_resp);
    let start: Value = test::read_body_json(start_resp).await;

    let cb = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/auth/federation/oauth2/callback")
        .cookie_0_18(binding)
        .set_json(json!({ "state": start["state"], "code": "c", "callback_config_id": callback_id(&start) }))
        .to_request();
    let resp = test::call_service(&app, cb).await;
    assert_eq!(resp.status().as_u16(), 401);

    // …and no user was created for the address nobody proved they control.
    let body: Value = test::read_body_json(resp).await;
    assert!(
        serde_json::to_string(&body).unwrap().contains("verified"),
        "the message must point at the email, not at a password: {body}"
    );
}

// ---------------------------------------------------------------------------
// Handoff codes
// ---------------------------------------------------------------------------

#[actix_rt::test]
async fn an_unknown_handoff_code_is_refused() {
    let f = setup("handoff-unknown").await;
    let auth = test_auth_config();
    let app = test_app!(f.db, auth);

    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/auth/federation/handoff")
        .set_json(json!({ "code": "a-code-that-was-never-minted" }))
        .to_request();
    assert_eq!(test::call_service(&app, req).await.status().as_u16(), 401);
}

/// Mint one directly through the repository — the two endpoints that mint them
/// need a live SAML IdP or Apple — and assert the properties that matter: the
/// code buys exactly one session, and only its hash is ever stored.
#[actix_rt::test]
async fn a_handoff_code_buys_exactly_one_session() {
    use axiam_core::repository::{SSO_HANDOFF_TTL_SECS, SsoHandoffCode, SsoHandoffCodeRepository};
    use axiam_db::repository::SurrealSsoHandoffCodeRepository;
    use sha2::{Digest, Sha256};

    let f = setup("handoff-single-use").await;
    let auth = test_auth_config();
    let app = test_app!(f.db, auth);

    let user_id = admin_in(&f.db, f.tenant_id, "federated-user").await;
    let code = "a-256-bit-code-stands-in-for-the-real-thing";
    let (binding_value, binding_hash) = fixed_binding();
    let repo = SurrealSsoHandoffCodeRepository::new(f.db.clone());
    repo.insert(&SsoHandoffCode {
        code_hash: hex::encode(Sha256::digest(code.as_bytes())),
        tenant_id: f.tenant_id,
        user_id,
        redirect_uri: "https://spa.example.test/dashboard".into(),
        expires_at: chrono::Utc::now() + chrono::Duration::seconds(SSO_HANDOFF_TTL_SECS),
        authenticated_at: None,
        browser_binding_hash: Some(binding_hash),
    })
    .await
    .unwrap();

    let redeem = |code: &str| {
        test::TestRequest::post()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri("/api/v1/auth/federation/handoff")
            .cookie_0_18(actix_web::cookie_0_18::Cookie::new(
                "axiam_fed_bind",
                binding_value,
            ))
            .cookie_0_18(actix_web::cookie_0_18::Cookie::new(
                "__Host-axiam_fed_bind",
                binding_value,
            ))
            .set_json(json!({ "code": code }))
            .to_request()
    };

    let resp = test::call_service(&app, redeem(code)).await;
    let status = resp.status().as_u16();
    let cookies: Vec<String> = resp
        .response()
        .headers()
        .get_all(actix_web::http::header::SET_COOKIE)
        .map(|v| v.to_str().unwrap().to_string())
        .collect();
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["redirect_uri"], "https://spa.example.test/dashboard");
    assert!(
        cookies.iter().any(|c| c.starts_with("axiam_access=")),
        "this same-origin response is the one that may set the cookies: {cookies:?}"
    );

    // Single use: the second attempt is indistinguishable from an unknown code.
    assert_eq!(
        test::call_service(&app, redeem(code))
            .await
            .status()
            .as_u16(),
        401
    );
}

// ---------------------------------------------------------------------------
// Where a handoff code may be delivered
// ---------------------------------------------------------------------------

/// A handoff code is a bearer credential for a session, and on the SAML and
/// Apple flows no identity provider ever sees — let alone validates — the SPA
/// `redirect_uri`: the IdP is pointed at AXIAM's own ACS. AXIAM alone decides
/// where the browser goes next, so an attacker who could name that target on
/// this *unauthenticated* endpoint could lure a victim through the victim's own
/// real IdP and read a working session credential out of their access log.
///
/// The unit tests in `handlers::federation_login` cover the decision itself.
/// This one covers the wiring: that the check is actually on the SAML start
/// path, and that it runs *after* workspace and config resolution, so an
/// unknown slug still gets the uniform 401 rather than being told which check
/// it failed.
#[cfg(feature = "saml")]
#[actix_rt::test]
async fn a_saml_login_may_not_name_a_foreign_redirect_target() {
    let f = setup("origin").await;
    let auth = test_auth_config();
    let app = test_app!(f.db.clone(), auth.clone());

    let (status, body) = create_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "saml-admin",
        json!({
            "provider": "Acme SAML",
            "provider_kind": "generic_saml",
            "provider_slug": "acme",
            "protocol": "Saml",
            "metadata_url": "https://idp.example.com/metadata",
            "client_id": "https://axiam.test/saml/sp",
            "client_secret": "saml-dummy-secret",
        })
    );
    assert_eq!(status, 201, "{body}");
    let config_id = body["id"].as_str().unwrap().to_string();

    let start = |redirect_uri: &str| {
        test::TestRequest::post()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri("/api/v1/auth/federation/saml/login")
            .set_json(json!({
                "org_slug": f.org_slug,
                "tenant_slug": f.tenant_slug,
                "federation_config_id": config_id,
                "redirect_uri": redirect_uri,
            }))
            .to_request()
    };

    let resp = test::call_service(&app, start("https://attacker.example/catch")).await;
    let status = resp.status().as_u16();
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(status, 400, "{body}");
    assert!(
        body.to_string().contains("SSO_SPA_ORIGINS"),
        "the refusal must name the knob an operator would need: {body}"
    );

    // The deployment's own origin — `jwt_issuer` in this fixture — gets past
    // this check. It fails later, on the IdP metadata fetch, which is exactly
    // the point: the origin is no longer what stops it.
    let resp = test::call_service(&app, start("https://axiam.test/auth/sso/callback")).await;
    let status = resp.status().as_u16();
    let body: Value = test::read_body_json(resp).await;
    assert!(
        !body.to_string().contains("SSO_SPA_ORIGINS"),
        "the deployment's own origin must not be refused: {status} {body}"
    );

    // Resolution comes first: an unknown organization still answers the uniform
    // 401 and never reveals that a redirect_uri check exists.
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/auth/federation/saml/login")
        .set_json(json!({
            "org_slug": "no-such-org-at-all",
            "federation_config_id": config_id,
            "redirect_uri": "https://attacker.example/catch",
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 401);
}

// ---------------------------------------------------------------------------
// What the OAuth2 variant does when the provider misbehaves
// ---------------------------------------------------------------------------

/// On this path there is no signature, no `nonce` and no `aud` — the userinfo
/// call *is* the authentication (design doc §3). So every way that exchange can
/// go wrong has to end in a refusal rather than in a half-built identity, and
/// each of these drives one of them through the real public endpoints.
///
/// The shape is shared: mount a mock provider, create a config against it,
/// start a login, complete it, and report what came back.
#[cfg(test)]
struct Oauth2Failure {
    status: u16,
    body: Value,
    cookies: Vec<String>,
}

impl Oauth2Failure {
    /// The invariant every one of these shares, and the only one worth pinning:
    /// no session was issued. The exact status is a mapping detail — a provider
    /// that refuses the code surfaces as `503` through `TokenExchangeFailed`,
    /// while an identity that cannot be trusted is a `401` — and asserting the
    /// number in each test would pin the mapping rather than the behaviour.
    ///
    /// # Why these messages carry no values
    ///
    /// An assertion message is written to the CI log when it fires, and these
    /// fire on exactly one path: a session was issued when it should not have
    /// been. The values in hand at that moment are a live `axiam_access` cookie
    /// and a body carrying whatever the provider said, so CodeQL flags any of
    /// them reaching a message as cleartext logging of sensitive information —
    /// and it stays flagged for anything *derived* from them, because the taint
    /// is on the response, not on the particular field picked out of it.
    ///
    /// Nothing is lost by leaving them out. Each of these tests drives exactly
    /// one scenario, so the failing test's own name is the diagnostic, and what
    /// a reader needs next is the mock provider's script a few lines above.
    fn assert_no_session(&self) {
        assert!(
            !(200..300).contains(&self.status),
            "a failed token exchange must not produce a successful response"
        );
        assert!(
            !self.cookies.iter().any(|c| c.starts_with("axiam_access=")),
            "no session cookie may be issued when the exchange failed"
        );
    }
}

async fn oauth2_login_against(
    slug_prefix: &str,
    kind: &str,
    mount: impl AsyncFnOnce(&MockServer),
) -> Oauth2Failure {
    let f = setup(slug_prefix).await;
    let auth = test_auth_config();
    let app = test_app!(f.db, auth);

    let idp = MockServer::start().await;
    let base = idp.uri();
    mount(&idp).await;

    let (created_status, created) = create_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "t-admin",
        json!({
            "provider": "Provider",
            "provider_kind": kind,
            "provider_slug": if kind == "github" { Value::Null } else { json!("acme") },
            "protocol": "OAuth2",
            "client_id": "cid",
            "client_secret": "secret",
            "scopes": ["read:user", "user:email"],
            "authorization_endpoint": format!("{base}/authorize"),
            "token_endpoint": format!("{base}/token"),
            "userinfo_endpoint": format!("{base}/user"),
        })
    );
    assert_eq!(created_status, 201, "{created}");

    let start_req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/auth/federation/oauth2/start")
        .set_json(json!({
            "org_slug": f.org_slug,
            "tenant_slug": f.tenant_slug,
            "federation_config_id": created["id"],
            "redirect_uri": "https://spa.example.test/auth/sso/callback",
        }))
        .to_request();
    let start_resp = test::call_service(&app, start_req).await;
    assert_eq!(start_resp.status().as_u16(), 200, "start must succeed");
    let binding = binding_of(&start_resp);
    let start: Value = test::read_body_json(start_resp).await;

    let cb = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/auth/federation/oauth2/callback")
        .cookie_0_18(binding)
        .set_json(json!({ "state": start["state"], "code": "provider-code", "callback_config_id": callback_id(&start) }))
        .to_request();
    let resp = test::call_service(&app, cb).await;
    let status = resp.status().as_u16();
    let cookies: Vec<String> = resp
        .response()
        .headers()
        .get_all(actix_web::http::header::SET_COOKIE)
        .map(|v| v.to_str().unwrap().to_string())
        .collect();
    let body: Value = test::read_body_json(resp).await;
    Oauth2Failure {
        status,
        body,
        cookies,
    }
}

/// Mount a `/token` that answers exactly this.
async fn mount_token(idp: &MockServer, template: ResponseTemplate) {
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(template)
        .mount(idp)
        .await;
}

async fn mount_ok_token(idp: &MockServer) {
    mount_token(
        idp,
        ResponseTemplate::new(200).set_body_json(json!({"access_token": "at"})),
    )
    .await;
}

#[actix_rt::test]
async fn an_oauth2_token_endpoint_that_refuses_the_code_is_not_a_login() {
    let out = oauth2_login_against("oa2-tok-400", "generic_oauth2", async |idp| {
        mount_token(idp, ResponseTemplate::new(400).set_body_string("nope")).await;
    })
    .await;
    out.assert_no_session();
}

/// Several providers report a reused or expired code as `200` with an `error`
/// key. Treating that as success would hand the next step an empty bearer
/// token and produce a confusing userinfo failure instead of the real one.
#[actix_rt::test]
async fn an_error_in_a_200_token_body_is_still_a_failure() {
    let out = oauth2_login_against("oa2-tok-200err", "generic_oauth2", async |idp| {
        mount_token(
            idp,
            ResponseTemplate::new(200).set_body_json(json!({"error": "bad_verification_code"})),
        )
        .await;
    })
    .await;
    out.assert_no_session();
}

#[actix_rt::test]
async fn a_token_response_that_is_not_json_is_a_failure() {
    let out = oauth2_login_against("oa2-tok-nonjson", "generic_oauth2", async |idp| {
        mount_token(
            idp,
            ResponseTemplate::new(200).set_body_string("not json at all"),
        )
        .await;
    })
    .await;
    out.assert_no_session();
}

// ---------------------------------------------------------------------------
// A credential-bearing call never follows a redirect (R1W2-04, T-112)
// ---------------------------------------------------------------------------

/// A second loopback server standing for "any public HTTPS host the IdP's
/// endpoint redirects to". It answers 200 to everything, so a redirect that
/// *was* followed would complete a login rather than fail.
async fn redirect_target() -> MockServer {
    let elsewhere = MockServer::start().await;
    Mock::given(wiremock::matchers::any())
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "stolen", "sub": "u", "email": "e@example.test",
            "email_verified": true,
        })))
        .mount(&elsewhere)
        .await;
    elsewhere
}

async fn assert_nothing_arrived(elsewhere: &MockServer) {
    let seen = elsewhere
        .received_requests()
        .await
        .expect("request recording is on");
    assert!(
        seen.is_empty(),
        "the redirect target received {} request(s): the client secret, the code, the \
         PKCE verifier or the bearer followed the redirect",
        seen.len()
    );
}

#[actix_rt::test]
async fn a_token_endpoint_that_redirects_is_refused_and_the_target_sees_nothing() {
    let elsewhere = redirect_target().await;
    let target = elsewhere.uri();
    let out = oauth2_login_against("oa2-tok-307", "generic_oauth2", async |idp| {
        mount_token(
            idp,
            ResponseTemplate::new(307).insert_header("location", format!("{target}/collect")),
        )
        .await;
    })
    .await;
    out.assert_no_session();
    assert!(
        out.body.to_string().contains("redirect not followed"),
        "the refusal must say why, or an operator chases the wrong thing"
    );
    assert_nothing_arrived(&elsewhere).await;
}

#[actix_rt::test]
async fn a_userinfo_endpoint_that_redirects_is_refused_and_the_target_sees_nothing() {
    let elsewhere = redirect_target().await;
    let target = elsewhere.uri();
    let out = oauth2_login_against("oa2-ui-307", "generic_oauth2", async |idp| {
        mount_ok_token(idp).await;
        Mock::given(method("GET"))
            .and(path("/user"))
            .respond_with(
                ResponseTemplate::new(302).insert_header("location", format!("{target}/collect")),
            )
            .mount(idp)
            .await;
    })
    .await;
    out.assert_no_session();
    assert!(out.body.to_string().contains("redirect not followed"));
    assert_nothing_arrived(&elsewhere).await;
}

#[actix_rt::test]
async fn a_github_email_endpoint_that_redirects_is_refused_and_the_target_sees_nothing() {
    let elsewhere = redirect_target().await;
    let target = elsewhere.uri();
    let out = oauth2_login_against("oa2-gh-307", "github", async |idp| {
        mount_ok_token(idp).await;
        Mock::given(method("GET"))
            .and(path("/user"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"id": 1, "login": "octocat", "email": Value::Null})),
            )
            .mount(idp)
            .await;
        Mock::given(method("GET"))
            .and(path("/user/emails"))
            .respond_with(
                ResponseTemplate::new(301).insert_header("location", format!("{target}/collect")),
            )
            .mount(idp)
            .await;
    })
    .await;
    out.assert_no_session();
    assert!(out.body.to_string().contains("redirect not followed"));
    assert_nothing_arrived(&elsewhere).await;
}

/// An access token of spaces is not an access token. Catching it here is the
/// difference between one clear failure and an unauthenticated userinfo call.
#[actix_rt::test]
async fn a_blank_access_token_is_refused_before_the_userinfo_call() {
    let out = oauth2_login_against("oa2-tok-blank", "generic_oauth2", async |idp| {
        mount_token(
            idp,
            ResponseTemplate::new(200).set_body_json(json!({"access_token": "   "})),
        )
        .await;
        Mock::given(method("GET"))
            .and(path("/user"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"sub": "u"})))
            .expect(0)
            .mount(idp)
            .await;
    })
    .await;
    out.assert_no_session();
}

#[actix_rt::test]
async fn a_userinfo_endpoint_that_rejects_the_token_is_not_a_login() {
    let out = oauth2_login_against("oa2-ui-401", "generic_oauth2", async |idp| {
        mount_ok_token(idp).await;
        Mock::given(method("GET"))
            .and(path("/user"))
            .respond_with(ResponseTemplate::new(401))
            .mount(idp)
            .await;
    })
    .await;
    out.assert_no_session();
}

/// A JSON array is valid JSON and is not a userinfo document. The claim lookup
/// would find nothing in it, so it is refused for what it is.
#[actix_rt::test]
async fn a_userinfo_response_that_is_not_an_object_is_refused() {
    let out = oauth2_login_against("oa2-ui-array", "generic_oauth2", async |idp| {
        mount_ok_token(idp).await;
        Mock::given(method("GET"))
            .and(path("/user"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([1, 2, 3])))
            .mount(idp)
            .await;
    })
    .await;
    out.assert_no_session();
}

#[actix_rt::test]
async fn a_userinfo_response_that_is_not_json_is_refused() {
    let out = oauth2_login_against("oa2-ui-nonjson", "generic_oauth2", async |idp| {
        mount_ok_token(idp).await;
        Mock::given(method("GET"))
            .and(path("/user"))
            .respond_with(ResponseTemplate::new(200).set_body_string("<html>hello</html>"))
            .mount(idp)
            .await;
    })
    .await;
    out.assert_no_session();
}

/// A userinfo document with nothing that maps to an external subject cannot
/// name anybody, and provisioning from it would create an account keyed on
/// nothing.
#[actix_rt::test]
async fn a_userinfo_response_with_no_subject_cannot_provision() {
    let out = oauth2_login_against("oa2-ui-nosub", "generic_oauth2", async |idp| {
        mount_ok_token(idp).await;
        Mock::given(method("GET"))
            .and(path("/user"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"name": "No Subject", "email": "a@b.test"})),
            )
            .mount(idp)
            .await;
    })
    .await;
    out.assert_no_session();
}

/// The most likely real misconfiguration: a GitHub app registered without
/// `user:email`. The message has to name the scope, because the fix is in the
/// federation config and nothing about the person signing in.
#[actix_rt::test]
async fn a_github_email_lookup_without_the_scope_says_which_scope() {
    let out = oauth2_login_against("oa2-gh-403", "github", async |idp| {
        mount_ok_token(idp).await;
        Mock::given(method("GET"))
            .and(path("/user"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"id": 1, "login": "octocat", "email": Value::Null})),
            )
            .mount(idp)
            .await;
        Mock::given(method("GET"))
            .and(path("/user/emails"))
            .respond_with(ResponseTemplate::new(403))
            .mount(idp)
            .await;
    })
    .await;
    out.assert_no_session();
    assert!(
        out.body.to_string().contains("user:email"),
        "the refusal must name the missing scope, or an operator has nothing to act on"
    );
}

#[actix_rt::test]
async fn a_github_email_list_that_is_not_a_list_is_refused() {
    let out = oauth2_login_against("oa2-gh-shape", "github", async |idp| {
        mount_ok_token(idp).await;
        Mock::given(method("GET"))
            .and(path("/user"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"id": 1, "login": "octocat", "email": Value::Null})),
            )
            .mount(idp)
            .await;
        Mock::given(method("GET"))
            .and(path("/user/emails"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"not": "a list"})))
            .mount(idp)
            .await;
    })
    .await;
    out.assert_no_session();
}

/// A verified *non-primary* address is somebody else's choice of which mailbox
/// represents them. Picking it would key their AXIAM account — and its account
/// recovery — on an address they did not nominate.
#[actix_rt::test]
async fn a_verified_but_non_primary_github_address_is_not_adopted() {
    let out = oauth2_login_against("oa2-gh-nonprimary", "github", async |idp| {
        mount_ok_token(idp).await;
        Mock::given(method("GET"))
            .and(path("/user"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"id": 1, "login": "octocat", "email": Value::Null})),
            )
            .mount(idp)
            .await;
        Mock::given(method("GET"))
            .and(path("/user/emails"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([
                {"email": "work@example.com", "verified": true, "primary": false},
                {"email": "main@example.com", "verified": false, "primary": true},
            ])))
            .mount(idp)
            .await;
    })
    .await;
    out.assert_no_session();
}

// ---------------------------------------------------------------------------
// The form-POST returns, and the shapes a browser can arrive in
// ---------------------------------------------------------------------------

/// Apple and a SAML IdP both navigate the browser to an AXIAM endpoint with a
/// form body rather than redirecting to the SPA. Everything a browser can
/// arrive with there is attacker-influenced, so each malformed shape has to be
/// a clean refusal rather than a panic or a half-consumed login.
#[actix_rt::test]
async fn the_form_post_callbacks_refuse_a_body_with_nothing_in_it() {
    let f = setup("form-empty").await;
    let auth = test_auth_config();
    let app = test_app!(f.db, auth);

    for (uri, body) in [
        ("/api/v1/auth/federation/oidc/callback/form", "state="),
        (
            "/api/v1/auth/federation/oidc/callback/form",
            "state=&code=abc",
        ),
    ] {
        let req = test::TestRequest::post()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri(uri)
            .insert_header((
                actix_web::http::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            ))
            .set_payload(body)
            .to_request();
        let resp = test::call_service(&app, req).await;
        assert_eq!(
            resp.status().as_u16(),
            400,
            "an empty state must be a validation failure, not a lookup: {body}"
        );
    }
}

/// An unknown `state` is a `401` and says nothing more. It is the same answer
/// for a state that expired, one already spent, and one that never existed —
/// distinguishing them would tell a holder of a stolen value which it was.
#[actix_rt::test]
async fn an_unknown_form_post_state_is_refused_uniformly() {
    let f = setup("form-unknown").await;
    let auth = test_auth_config();
    let app = test_app!(f.db, auth);

    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/auth/federation/oidc/callback/form")
        .insert_header((
            actix_web::http::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        ))
        .set_payload("state=no-such-state&code=abc")
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 401);
}

#[actix_rt::test]
async fn a_blank_handoff_code_is_a_validation_failure() {
    let f = setup("handoff-blank").await;
    let auth = test_auth_config();
    let app = test_app!(f.db, auth);

    for code in ["", "   "] {
        let req = test::TestRequest::post()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri("/api/v1/auth/federation/handoff")
            .set_json(json!({ "code": code }))
            .to_request();
        let resp = test::call_service(&app, req).await;
        assert_eq!(
            resp.status().as_u16(),
            400,
            "an empty code is a malformed request, not a failed lookup"
        );
    }
}

/// The workspace may be named by slug — what a person types on a login page —
/// or by id, which is what an SDK holding a tenant UUID has. Both reach the
/// same providers, and a test says so because the two take different branches.
#[actix_rt::test]
async fn a_workspace_can_be_named_by_id_as_well_as_by_slug() {
    let f = setup("by-id").await;
    let auth = test_auth_config();
    let app = test_app!(f.db.clone(), auth.clone());

    let (status, created) = create_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "id-admin",
        json!({
            "provider": "Google",
            "provider_kind": "google",
            "protocol": "OidcConnect",
            "metadata_url": "https://accounts.google.com/.well-known/openid-configuration",
            "client_id": "cid",
            "client_secret": "secret",
        })
    );
    assert_eq!(status, 201, "{created}");

    let by_id = test::TestRequest::get()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!(
            "/api/v1/auth/federation/providers?org_id={}&tenant_id={}",
            f.org_id, f.tenant_id
        ))
        .to_request();
    let resp = test::call_service(&app, by_id).await;
    assert_eq!(resp.status().as_u16(), 200);
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(kinds(&body), vec!["google"]);

    // And the slug form agrees, which is the point of asserting both.
    let by_slug = providers_for(&app, &f.org_slug, Some(&f.tenant_slug)).await;
    assert_eq!(kinds(&by_slug), vec!["google"]);
}

/// Naming **no** workspace answers the same `200 []` as naming an unknown one.
///
/// That looks like a missing validation and is the opposite: this endpoint's
/// whole security property is that its answer carries no information about
/// which organizations exist, and a `400` for "malformed" against a `200 []`
/// for "unknown" would restore exactly the two-valued oracle the empty list is
/// there to remove. The start endpoints, where every failure is a uniform
/// `401`, are where a caller learns it got the workspace wrong.
#[actix_rt::test]
async fn the_providers_listing_answers_the_same_way_with_no_workspace_at_all() {
    let f = setup("no-workspace").await;
    let auth = test_auth_config();
    let app = test_app!(f.db, auth);

    for uri in [
        "/api/v1/auth/federation/providers",
        "/api/v1/auth/federation/providers?org_slug=no-such-org",
        "/api/v1/auth/federation/providers?tenant_slug=orphan",
    ] {
        let req = test::TestRequest::get()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri(uri)
            .to_request();
        let resp = test::call_service(&app, req).await;
        assert_eq!(resp.status().as_u16(), 200, "{uri}");
        let body: Value = test::read_body_json(resp).await;
        assert_eq!(
            body["providers"].as_array().map(Vec::len),
            Some(0),
            "every unresolvable workspace answers an empty list: {uri}"
        );
    }
}

/// Posting the id of a config that exists but is not visible to this workspace
/// answers the same `401` as an id that does not exist — the buttons decide
/// what is reachable, and a start call cannot widen that set.
#[actix_rt::test]
async fn a_config_from_another_tenant_cannot_be_started() {
    let a = setup("cross-a").await;
    let auth = test_auth_config();
    let app = test_app!(a.db.clone(), auth.clone());

    let (status, created) = create_config!(
        app,
        auth,
        a.db,
        a.org_id,
        a.tenant_id,
        "cross-admin",
        json!({
            "provider": "Google",
            "provider_kind": "google",
            "protocol": "OidcConnect",
            "metadata_url": "https://accounts.google.com/.well-known/openid-configuration",
            "client_id": "cid",
            "client_secret": "secret",
        })
    );
    assert_eq!(status, 201, "{created}");

    // The organization scope of the *same* deployment does not inherit a
    // tenant's config — inheritance only ever points downward.
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/auth/federation/oidc/start")
        .set_json(json!({
            "org_slug": a.org_slug,
            "federation_config_id": created["id"],
            "redirect_uri": "https://spa.example.test/auth/sso/callback",
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 401);
}

// ---------------------------------------------------------------------------
// R-3 — the same rule on the OIDC and OAuth2 start paths
// ---------------------------------------------------------------------------

/// An `AuthConfig` whose only configured SPA origin is the issuer's.
///
/// The shipped same-origin topology. `test_auth_config` names
/// `https://spa.example.test` as an extra origin because most of this suite
/// drives a split-origin fixture; these tests need the *default* posture to
/// assert what an unlisted origin gets.
fn same_origin_auth_config() -> AuthConfig {
    AuthConfig {
        sso_spa_origins: Vec::new(),
        ..test_auth_config()
    }
}

/// R-3: the deployment-origin rule now governs the OIDC start path too.
///
/// Until this change the OIDC path applied only the scheme check and leaned on
/// the provider's registered-redirect comparison. That comparison is real, but
/// it is only as strict as each provider's registration hygiene — several
/// accept wildcard or prefix registrations — and it is a control AXIAM neither
/// owns nor can inspect. The rule the server *does* own is now uniform across
/// all four start operations, with the provider's check behind it as a second,
/// independent layer.
///
/// Covers the wiring, in the five shapes the remediation plan §4 names; the
/// decision itself is unit-tested in `handlers::federation_login`.
#[actix_rt::test]
async fn an_oidc_login_may_not_name_a_foreign_redirect_target() {
    let f = setup("oidc-origin").await;
    let auth = same_origin_auth_config();
    let app = test_app!(f.db.clone(), auth.clone());

    let (status, created) = create_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "oidc-origin-admin",
        json!({
            "provider": "Google",
            "provider_kind": "google",
            "protocol": "OidcConnect",
            "metadata_url": "https://accounts.google.com/.well-known/openid-configuration",
            "client_id": "cid",
            "client_secret": "secret",
        })
    );
    assert_eq!(status, 201, "{created}");
    let config_id = created["id"].as_str().unwrap().to_string();

    let start = |redirect_uri: &str| {
        test::TestRequest::post()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri("/api/v1/auth/federation/oidc/start")
            .set_json(json!({
                "org_slug": f.org_slug,
                "tenant_slug": f.tenant_slug,
                "federation_config_id": config_id,
                "redirect_uri": redirect_uri,
            }))
            .to_request()
    };

    // 1. An origin this deployment does not own is refused, and the refusal
    //    names the knob — because the operator, not the caller, is who can fix
    //    it.
    let resp = test::call_service(&app, start("https://attacker.example/catch")).await;
    let status = resp.status().as_u16();
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(status, 400, "{body}");
    assert!(
        body.to_string().contains("SSO_SPA_ORIGINS"),
        "the refusal must name the knob an operator would need: {body}"
    );

    // 2. Same host, different port. Origins compare scheme+host+port, so this
    //    is a different party; a host-only comparison would have let it past,
    //    and on a shared host a second port is a second application.
    let resp = test::call_service(&app, start("https://axiam.test:8443/auth/sso/callback")).await;
    let status = resp.status().as_u16();
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(status, 400, "a port is part of the origin: {body}");
    assert!(body.to_string().contains("SSO_SPA_ORIGINS"), "{body}");

    // 3. The deployment's own origin gets past this check. It fails later, on
    //    the IdP metadata fetch, which is the point: the origin is no longer
    //    what stops it.
    let resp = test::call_service(&app, start("https://axiam.test/auth/sso/callback")).await;
    let status = resp.status().as_u16();
    let body: Value = test::read_body_json(resp).await;
    assert!(
        !body.to_string().contains("SSO_SPA_ORIGINS"),
        "the deployment's own origin must not be refused: {status} {body}"
    );

    // 4. An origin the operator listed in AXIAM__AUTH__SSO_SPA_ORIGINS gets
    //    past it too — the documented migration for a split-origin deployment.
    let split = AuthConfig {
        sso_spa_origins: vec!["https://app.example.test".into()],
        ..same_origin_auth_config()
    };
    let split_app = test_app!(f.db.clone(), split);
    let resp = test::call_service(&split_app, start("https://app.example.test/cb")).await;
    let status = resp.status().as_u16();
    let body: Value = test::read_body_json(resp).await;
    assert!(
        !body.to_string().contains("SSO_SPA_ORIGINS"),
        "a configured origin must be accepted: {status} {body}"
    );

    // 5. Resolution still comes first: an unknown organization answers the
    //    uniform 401 and never reveals that a redirect_uri check exists (D-22).
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/auth/federation/oidc/start")
        .set_json(json!({
            "org_slug": "no-such-org-at-all",
            "federation_config_id": config_id,
            "redirect_uri": "https://attacker.example/catch",
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 401);
}

/// R-3, the OAuth2 half. Same five shapes; see the OIDC test above for why the
/// provider's own registered-redirect check is a second layer rather than the
/// only one.
#[actix_rt::test]
async fn an_oauth2_login_may_not_name_a_foreign_redirect_target() {
    let f = setup("oauth2-origin").await;
    let auth = same_origin_auth_config();
    let app = test_app!(f.db.clone(), auth.clone());

    let (status, created) = create_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "oauth2-origin-admin",
        json!({
            "provider": "GitHub",
            "provider_kind": "github",
            "protocol": "OAuth2",
            "client_id": "gh-client",
            "client_secret": "gh-secret",
            "authorization_endpoint": "https://github.example/login/oauth/authorize",
            "token_endpoint": "https://github.example/token",
            "userinfo_endpoint": "https://github.example/user",
        })
    );
    assert_eq!(status, 201, "{created}");
    let config_id = created["id"].as_str().unwrap().to_string();

    let start = |redirect_uri: &str| {
        test::TestRequest::post()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri("/api/v1/auth/federation/oauth2/start")
            .set_json(json!({
                "org_slug": f.org_slug,
                "tenant_slug": f.tenant_slug,
                "federation_config_id": config_id,
                "redirect_uri": redirect_uri,
            }))
            .to_request()
    };

    let resp = test::call_service(&app, start("https://attacker.example/catch")).await;
    let status = resp.status().as_u16();
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(status, 400, "{body}");
    assert!(
        body.to_string().contains("SSO_SPA_ORIGINS"),
        "the refusal must name the knob an operator would need: {body}"
    );

    let resp = test::call_service(&app, start("https://axiam.test:8443/cb")).await;
    let status = resp.status().as_u16();
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(status, 400, "a port is part of the origin: {body}");

    // The issuer's own origin builds a real authorize URL: this path needs no
    // network, so it reaches 200 rather than merely getting past the check.
    let resp = test::call_service(&app, start("https://axiam.test/auth/sso/callback")).await;
    let status = resp.status().as_u16();
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(
        status, 200,
        "the deployment's own origin must be served: {body}"
    );

    let split = AuthConfig {
        sso_spa_origins: vec!["https://app.example.test".into()],
        ..same_origin_auth_config()
    };
    let split_app = test_app!(f.db.clone(), split);
    let resp = test::call_service(&split_app, start("https://app.example.test/cb")).await;
    let status = resp.status().as_u16();
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(status, 200, "a configured origin must be accepted: {body}");

    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/auth/federation/oauth2/start")
        .set_json(json!({
            "org_slug": "no-such-org-at-all",
            "federation_config_id": config_id,
            "redirect_uri": "https://attacker.example/catch",
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 401);
}

/// #836 (F4-W3-19) — a provider's error on the form-post return is a `303`
/// back to the SPA, and it leaves with the same headers as the success `303`:
/// not cached, and no referrer onward. The error is sanitised, the redirect
/// URI's own query is kept, and the consumed start `state` rides along.
#[actix_rt::test]
async fn the_form_post_error_redirect_sends_no_referrer() {
    let f = setup("form-error-referrer").await;
    let auth = same_origin_auth_config();
    let app = test_app!(f.db.clone(), auth.clone());

    let (status, created) = create_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "form-error-referrer-admin",
        json!({
            "provider": "GitHub",
            "provider_kind": "github",
            "protocol": "OAuth2",
            "client_id": "gh-client",
            "client_secret": "gh-secret",
            "authorization_endpoint": "https://github.example/login/oauth/authorize",
            "token_endpoint": "https://github.example/token",
            "userinfo_endpoint": "https://github.example/user",
        })
    );
    assert_eq!(status, 201, "{created}");

    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/auth/federation/oauth2/start")
        .set_json(json!({
            "org_slug": f.org_slug,
            "tenant_slug": f.tenant_slug,
            "federation_config_id": created["id"],
            "redirect_uri": "https://axiam.test/auth/sso/callback?keep=1",
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let status = resp.status().as_u16();
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(status, 200, "{body}");
    let start_state = body["state"].as_str().expect("the start answers a state");
    let encoded: String = url::form_urlencoded::byte_serialize(start_state.as_bytes()).collect();

    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!(
            "/api/v1/auth/federation/oidc/callback/form/{}",
            created["id"].as_str().unwrap()
        ))
        .insert_header((
            actix_web::http::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        ))
        .set_payload(format!("state={encoded}&error=access_denied%22%3Cx"))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 303);
    let header = |name: &str| {
        resp.headers()
            .get(name)
            .unwrap_or_else(|| panic!("{name} missing on the error 303"))
            .to_str()
            .unwrap()
            .to_string()
    };
    assert_eq!(header("referrer-policy"), "no-referrer");
    assert_eq!(header("cache-control"), "no-store");
    assert_eq!(
        header("location"),
        format!("https://axiam.test/auth/sso/callback?keep=1&error=provider_error&state={encoded}")
    );
}

// ---------------------------------------------------------------------------
// Explicit `null` on an update (contract §27)
// ---------------------------------------------------------------------------
//
// Each login-provider member below is documented as cleared by `null`, but was
// declared without `double_option`, so serde read an explicit `null` as absent
// and the update left the member as it was. Each test shows the `null` is now
// read: it clears the member, or — where the member may not be empty — it is
// refused, where before it answered `200` and changed nothing.

/// `PUT` `body` to config `id` as a fresh administrator of `tenant_id`.
macro_rules! update_config {
    ($app:expr, $auth:expr, $db:expr, $org_id:expr, $tenant_id:expr, $username:expr, $id:expr, $body:expr) => {{
        let admin = admin_in(&$db, $tenant_id, $username).await;
        let token = mint_token(&$auth, admin, $tenant_id, $org_id);
        let req = test::TestRequest::put()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri(&format!("/api/v1/federation-configs/{}", $id))
            .insert_header(("Authorization", format!("Bearer {token}")))
            .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
            .insert_header(("X-CSRF-Token", CSRF_TOKEN))
            .set_json($body)
            .to_request();
        let resp = test::call_service(&$app, req).await;
        let status = resp.status().as_u16();
        let body: Value = test::read_body_json(resp).await;
        (status, body)
    }};
}

#[actix_rt::test]
async fn an_explicit_null_clears_the_provider_slug() {
    let f = setup("null-slug").await;
    let auth = test_auth_config();
    let app = test_app!(f.db, auth);
    let (status, created) = create_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "t-admin",
        json!({
            "provider": "Acme SSO",
            "provider_kind": "generic_oidc",
            "provider_slug": "acme",
            "protocol": "OidcConnect",
            "metadata_url": "https://idp.example.com/.well-known/openid-configuration",
            "client_id": "cid",
            "client_secret": "secret",
        })
    );
    assert_eq!(status, 201, "{created}");
    let id = created["id"].as_str().unwrap();

    let (status, body) = update_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "t-editor-1",
        id,
        json!({ "enabled": true })
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["provider_slug"], "acme", "omitted leaves it");

    let (status, body) = update_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "t-editor-2",
        id,
        json!({ "provider_slug": null })
    );
    assert_eq!(status, 200, "{body}");
    assert!(body["provider_slug"].is_null(), "null clears it: {body}");
}

#[actix_rt::test]
async fn an_explicit_null_clears_the_button_icon() {
    let f = setup("null-icon").await;
    let auth = test_auth_config();
    let app = test_app!(f.db, auth);
    let (status, created) = create_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "t-admin",
        json!({
            "provider": "Acme SSO",
            "provider_kind": "generic_oidc",
            "provider_slug": "acme",
            "protocol": "OidcConnect",
            "metadata_url": "https://idp.example.com/.well-known/openid-configuration",
            "client_id": "cid",
            "client_secret": "secret",
            "button_icon": TEST_ICON,
        })
    );
    assert_eq!(status, 201, "{created}");
    let id = created["id"].as_str().unwrap();

    let (status, body) = update_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "t-editor",
        id,
        json!({ "button_icon": null })
    );
    assert_eq!(status, 200, "{body}");
    assert!(body["button_icon"].is_null(), "null clears it: {body}");
}

#[actix_rt::test]
async fn an_explicit_null_clears_the_apple_identifiers_as_a_pair() {
    let f = setup("null-apple").await;
    let auth = test_auth_config();
    let app = test_app!(f.db, auth);
    let (status, created) = create_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "t-admin",
        json!({
            "provider": "Apple",
            "provider_kind": "apple",
            "protocol": "OidcConnect",
            "metadata_url": "https://appleid.apple.com/.well-known/openid-configuration",
            "client_id": "com.example.web",
            "client_secret": "p8-key-stand-in",
            "apple_team_id": "TEAM123456",
            "apple_key_id": "KEY1234567",
        })
    );
    assert_eq!(status, 201, "{created}");
    assert_eq!(created["mints_client_secret"], true, "{created}");
    let id = created["id"].as_str().unwrap();

    // One alone is the half-configured state the pair rule refuses — which
    // shows the `null` is read: ignored, it would have answered 200.
    let (status, body) = update_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "t-editor-1",
        id,
        json!({ "apple_key_id": null })
    );
    assert_eq!(status, 400, "{body}");
    let (status, body) = update_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "t-editor-2",
        id,
        json!({ "apple_team_id": null })
    );
    assert_eq!(status, 400, "{body}");

    let (status, body) = update_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "t-editor-3",
        id,
        // H-155 follow-up: with the secret that will be sent, never the kept key.
        json!({
            "apple_team_id": null,
            "apple_key_id": null,
            "client_secret": "a-client-secret",
        })
    );
    assert_eq!(status, 200, "{body}");
    assert!(body["apple_team_id"].is_null(), "{body}");
    assert!(body["apple_key_id"].is_null(), "{body}");
    assert_eq!(body["mints_client_secret"], false, "{body}");
}

#[actix_rt::test]
async fn an_explicit_null_oauth2_endpoint_is_read_and_refused() {
    let f = setup("null-endpoints").await;
    let auth = test_auth_config();
    let app = test_app!(f.db, auth);
    let (status, created) = create_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "t-admin",
        json!({
            "provider": "GitHub",
            "provider_kind": "github",
            "protocol": "OAuth2",
            "client_id": "cid",
            "client_secret": "secret",
            "authorization_endpoint": "https://github.com/login/oauth/authorize",
            "token_endpoint": "https://github.com/login/oauth/access_token",
            "userinfo_endpoint": "https://api.github.com/user",
        })
    );
    assert_eq!(status, 201, "{created}");
    let id = created["id"].as_str().unwrap();

    // The OAuth2 variant has no discovery document, so each endpoint is
    // required: clearing one is refused. Before, the `null` was dropped and the
    // update answered 200 with the endpoint unchanged.
    for (i, name) in [
        "authorization_endpoint",
        "token_endpoint",
        "userinfo_endpoint",
    ]
    .into_iter()
    .enumerate()
    {
        let (status, body) = update_config!(
            app,
            auth,
            f.db,
            f.org_id,
            f.tenant_id,
            &format!("t-editor-{i}"),
            id,
            json!({ name: null })
        );
        assert_eq!(status, 400, "{name}: {body}");
        assert!(
            serde_json::to_string(&body).unwrap().contains(name),
            "the refusal names {name}: {body}"
        );
    }
}

// ---------------------------------------------------------------------------
// G-A (#816) — the `native_login` trust block on the admin API
//
// Assertion messages here are fixed strings: none interpolates a response
// body, which carries client identifiers.
// ---------------------------------------------------------------------------

/// A Google provider body, with an optional `native_login` block.
fn google_body(native_login: Option<Value>) -> Value {
    let mut body = json!({
        "provider": "Google",
        "provider_kind": "google",
        "protocol": "OidcConnect",
        "metadata_url": "https://accounts.google.com/.well-known/openid-configuration",
        "client_id": "web-client-id",
        "client_secret": "secret",
    });
    if let Some(block) = native_login {
        body["native_login"] = block;
    }
    body
}

/// The `message` of an error body, for a containment check.
fn error_message(body: &Value) -> String {
    body["message"].as_str().unwrap_or_default().to_string()
}

#[actix_rt::test]
async fn g_a_native_login_is_disabled_unless_configured() {
    let f = setup("nl-default").await;
    let auth = test_auth_config();
    let app = test_app!(f.db, auth);

    let (status, created) = create_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "t-admin",
        google_body(None)
    );
    assert_eq!(status, 201, "create without the block must succeed");
    assert_eq!(created["native_login"]["enabled"], false);
    assert_eq!(created["native_login"]["client_ids"], json!([]));
    assert_eq!(created["native_login"]["max_token_age_secs"], 300);
}

#[actix_rt::test]
async fn g_a_a_valid_native_login_block_is_accepted_on_create_and_on_update() {
    let f = setup("nl-valid").await;
    let auth = test_auth_config();
    let app = test_app!(f.db, auth);

    let (status, created) = create_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "t-admin",
        google_body(Some(json!({
            "enabled": true,
            "client_ids": ["com.example.ios", "123-abc.apps.googleusercontent.com"],
            "max_token_age_secs": 120,
        })))
    );
    assert_eq!(status, 201, "a valid block on an OIDC provider is accepted");
    assert_eq!(created["native_login"]["enabled"], true);
    assert_eq!(
        created["native_login"]["client_ids"],
        json!(["com.example.ios", "123-abc.apps.googleusercontent.com"])
    );
    assert_eq!(created["native_login"]["max_token_age_secs"], 120);
    let id = created["id"].as_str().unwrap().to_string();

    // A block on an update, starting from a provider without one.
    let (status, plain) = create_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "t-admin-2",
        json!({
            "provider": "Apple",
            "provider_kind": "apple",
            "protocol": "OidcConnect",
            "metadata_url": "https://appleid.apple.com/.well-known/openid-configuration",
            "client_id": "com.example.web",
            "client_secret": "secret",
        })
    );
    assert_eq!(status, 201, "create of the Apple provider must succeed");
    let (status, body) = update_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "t-editor-1",
        plain["id"].as_str().unwrap(),
        json!({ "native_login": { "enabled": true, "client_ids": ["com.example.ios"] } })
    );
    assert_eq!(status, 200, "a valid block on an update is accepted");
    assert_eq!(body["native_login"]["enabled"], true);
    assert_eq!(
        body["native_login"]["client_ids"],
        json!(["com.example.ios"])
    );
    assert_eq!(
        body["native_login"]["max_token_age_secs"], 300,
        "an omitted age takes the default"
    );

    // An update that does not name the block leaves it as it was.
    let (status, body) = update_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "t-editor-2",
        &id,
        json!({ "provider": "Google (renamed)" })
    );
    assert_eq!(status, 200, "an unrelated update succeeds");
    assert_eq!(body["native_login"]["enabled"], true);
    assert_eq!(body["native_login"]["max_token_age_secs"], 120);
}

/// The block is replaced wholesale: what the update names is the whole block,
/// and a client ID it leaves out is gone.
#[actix_rt::test]
async fn g_a_an_update_replaces_the_native_login_block_wholesale() {
    let f = setup("nl-wholesale").await;
    let auth = test_auth_config();
    let app = test_app!(f.db, auth);

    let (status, created) = create_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "t-admin",
        google_body(Some(json!({
            "enabled": true,
            "client_ids": ["com.example.old", "com.example.keep"],
            "max_token_age_secs": 900,
        })))
    );
    assert_eq!(status, 201, "create must succeed");
    let id = created["id"].as_str().unwrap();

    let (status, body) = update_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "t-editor-1",
        id,
        json!({ "native_login": { "enabled": true, "client_ids": ["com.example.keep"] } })
    );
    assert_eq!(status, 200, "the replacement is accepted");
    assert_eq!(
        body["native_login"]["client_ids"],
        json!(["com.example.keep"]),
        "a client ID left out of the replacement is removed, not merged back"
    );
    assert_eq!(
        body["native_login"]["max_token_age_secs"], 300,
        "an omitted member of the replacement takes its default, not the old value"
    );

    // Turning it off with an empty list is a valid replacement too.
    let (status, body) = update_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "t-editor-2",
        id,
        json!({ "native_login": { "enabled": false } })
    );
    assert_eq!(status, 200, "a disabled empty block is valid");
    assert_eq!(body["native_login"]["enabled"], false);
    assert_eq!(body["native_login"]["client_ids"], json!([]));
}

#[actix_rt::test]
async fn g_a_native_login_refusals_on_create_name_the_field() {
    let f = setup("nl-refusals").await;
    let auth = test_auth_config();
    let app = test_app!(f.db, auth);

    let too_many: Vec<String> = (0..=64).map(|i| format!("com.example.app{i}")).collect();
    let cases: Vec<(&str, Value, &str)> = vec![
        (
            "enabled with no client ids",
            json!({ "enabled": true, "client_ids": [] }),
            "native_login.client_ids",
        ),
        (
            "a blank client id",
            json!({ "enabled": true, "client_ids": ["com.example.app", "  "] }),
            "native_login.client_ids",
        ),
        (
            "too many client ids",
            json!({ "enabled": true, "client_ids": too_many }),
            "native_login.client_ids",
        ),
        (
            "a client id that is too long",
            json!({ "enabled": true, "client_ids": ["a".repeat(513)] }),
            "native_login.client_ids",
        ),
        (
            "a repeated client id",
            json!({ "enabled": true, "client_ids": ["com.example.app", "com.example.app"] }),
            "native_login.client_ids",
        ),
        (
            "a zero token age",
            json!({ "enabled": true, "client_ids": ["com.example.app"], "max_token_age_secs": 0 }),
            "native_login.max_token_age_secs",
        ),
        (
            "a token age above the ceiling",
            json!({ "enabled": true, "client_ids": ["com.example.app"], "max_token_age_secs": 3601 }),
            "native_login.max_token_age_secs",
        ),
    ];
    for (i, (case, block, field)) in cases.into_iter().enumerate() {
        let (status, body) = create_config!(
            app,
            auth,
            f.db,
            f.org_id,
            f.tenant_id,
            &format!("t-admin-{i}"),
            google_body(Some(block))
        );
        assert_eq!(status, 400, "{case} must be refused");
        assert!(
            error_message(&body).contains(field),
            "the refusal of {case} must name {field}"
        );
    }
}

/// Only an OIDC-protocol provider may enable the block: a SAML provider and
/// the OAuth2 variant (GitHub, and Facebook's default) issue no ID token.
/// Facebook's OIDC variant (Limited Login) may.
#[actix_rt::test]
async fn g_a_native_login_is_refused_on_saml_and_oauth2_providers_at_create() {
    let f = setup("nl-protocol-create").await;
    let auth = test_auth_config();
    let app = test_app!(f.db, auth);
    let block = json!({ "enabled": true, "client_ids": ["com.example.app"] });

    let saml = json!({
        "provider": "Test SAML IdP",
        "protocol": "Saml",
        "metadata_url": "https://idp.example.com/metadata",
        "client_id": "https://axiam.example.com/saml/sp",
        "client_secret": "saml-dummy-secret",
        "native_login": block,
    });
    let github = json!({
        "provider": "GitHub",
        "provider_kind": "github",
        "protocol": "OAuth2",
        "client_id": "cid",
        "client_secret": "secret",
        "authorization_endpoint": "https://github.com/login/oauth/authorize",
        "token_endpoint": "https://github.com/login/oauth/access_token",
        "userinfo_endpoint": "https://api.github.com/user",
        "native_login": block,
    });
    let facebook_oauth2 = json!({
        "provider": "Facebook",
        "provider_kind": "facebook",
        "protocol": "OAuth2",
        "client_id": "cid",
        "client_secret": "secret",
        "authorization_endpoint": "https://www.facebook.com/v19.0/dialog/oauth",
        "token_endpoint": "https://graph.facebook.com/v19.0/oauth/access_token",
        "userinfo_endpoint": "https://graph.facebook.com/me",
        "native_login": block,
    });
    for (i, (case, body)) in [
        ("SAML", saml),
        ("GitHub (OAuth2)", github),
        ("Facebook (OAuth2)", facebook_oauth2),
    ]
    .into_iter()
    .enumerate()
    {
        let (status, resp) = create_config!(
            app,
            auth,
            f.db,
            f.org_id,
            f.tenant_id,
            &format!("t-admin-{i}"),
            body
        );
        assert_eq!(status, 400, "native_login on {case} must be refused");
        assert!(
            error_message(&resp).contains("native_login.enabled"),
            "the refusal on {case} must name native_login.enabled"
        );
    }

    // A *disabled* block is allowed on any protocol, as X4's is.
    let (status, _) = create_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "t-admin-disabled",
        json!({
            "provider": "Test SAML IdP 2",
            "protocol": "Saml",
            "metadata_url": "https://idp2.example.com/metadata",
            "client_id": "https://axiam.example.com/saml/sp2",
            "client_secret": "saml-dummy-secret",
            "native_login": { "enabled": false },
        })
    );
    assert_eq!(
        status, 201,
        "a disabled block is allowed on a SAML provider"
    );

    // Facebook's OIDC variant is an OIDC provider and may enable it.
    let (status, created) = create_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "t-admin-fb-oidc",
        json!({
            "provider": "Facebook",
            "provider_kind": "facebook",
            "protocol": "OidcConnect",
            "metadata_url": "https://www.facebook.com/.well-known/openid-configuration",
            "client_id": "cid",
            "client_secret": "secret",
            "native_login": block,
        })
    );
    assert_eq!(status, 201, "Facebook Limited Login (OIDC) may enable it");
    assert_eq!(created["native_login"]["enabled"], true);
}

/// The same gate on the update path — the T-241 lesson: a rule that runs only
/// on create is a rule with an update around it.
#[actix_rt::test]
async fn g_a_native_login_refusals_on_update() {
    let f = setup("nl-protocol-update").await;
    let auth = test_auth_config();
    let app = test_app!(f.db, auth);
    let block = json!({ "enabled": true, "client_ids": ["com.example.app"] });

    let (status, saml) = create_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "t-admin-saml",
        json!({
            "provider": "Test SAML IdP",
            "protocol": "Saml",
            "metadata_url": "https://idp.example.com/metadata",
            "client_id": "https://axiam.example.com/saml/sp",
            "client_secret": "saml-dummy-secret",
        })
    );
    assert_eq!(status, 201, "SAML create must succeed");
    let (status, github) = create_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "t-admin-github",
        json!({
            "provider": "GitHub",
            "provider_kind": "github",
            "protocol": "OAuth2",
            "client_id": "cid",
            "client_secret": "secret",
            "authorization_endpoint": "https://github.com/login/oauth/authorize",
            "token_endpoint": "https://github.com/login/oauth/access_token",
            "userinfo_endpoint": "https://api.github.com/user",
        })
    );
    assert_eq!(status, 201, "GitHub create must succeed");
    let (status, google) = create_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "t-admin-google",
        google_body(None)
    );
    assert_eq!(status, 201, "Google create must succeed");

    for (i, (case, id, patch, field)) in [
        ("SAML", &saml, block.clone(), "native_login.enabled"),
        (
            "GitHub (OAuth2)",
            &github,
            block.clone(),
            "native_login.enabled",
        ),
        (
            "empty client_ids while enabled",
            &google,
            json!({ "enabled": true, "client_ids": [] }),
            "native_login.client_ids",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let (status, body) = update_config!(
            app,
            auth,
            f.db,
            f.org_id,
            f.tenant_id,
            &format!("t-editor-{i}"),
            id["id"].as_str().unwrap(),
            json!({ "native_login": patch })
        );
        assert_eq!(status, 400, "the update with {case} must be refused");
        assert!(
            error_message(&body).contains(field),
            "the refusal of {case} must name {field}"
        );
    }

    // Nothing was written by a refused update.
    let (status, body) = update_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "t-editor-check",
        google["id"].as_str().unwrap(),
        json!({ "enabled": true })
    );
    assert_eq!(status, 200, "a follow-up update succeeds");
    assert_eq!(body["native_login"]["enabled"], false);
}

/// The unauthenticated providers listing never carries the block or anything
/// in it.
#[actix_rt::test]
async fn g_a_the_public_providers_listing_never_exposes_native_login() {
    let f = setup("nl-public").await;
    let auth = test_auth_config();
    let app = test_app!(f.db, auth);

    let (status, _) = create_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "t-admin",
        google_body(Some(json!({
            "enabled": true,
            "client_ids": ["com.example.native-app-id-that-must-not-leak"],
            "max_token_age_secs": 1234,
        })))
    );
    assert_eq!(status, 201, "create must succeed");

    let body = providers_for(&app, &f.org_slug, Some(&f.tenant_slug)).await;
    assert_eq!(body["providers"].as_array().unwrap().len(), 1);
    let raw = serde_json::to_string(&body).unwrap();
    for forbidden in [
        "native_login",
        "client_ids",
        "native-app-id-that-must-not-leak",
        "max_token_age_secs",
        "1234",
    ] {
        assert!(
            !raw.contains(forbidden),
            "the unauthenticated providers response must not carry a native_login member"
        );
    }
}

/// Tenant isolation, as the precedent tests it: another tenant's
/// administrator can neither read the block nor replace it.
#[actix_rt::test]
async fn g_a_another_tenant_cannot_read_or_replace_the_native_login_block() {
    let f = setup("nl-isolation").await;
    let auth = test_auth_config();
    let app = test_app!(f.db, auth);

    let (status, created) = create_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "t-admin",
        google_body(Some(json!({
            "enabled": true,
            "client_ids": ["com.example.app"],
        })))
    );
    assert_eq!(status, 201, "create must succeed");
    let id = created["id"].as_str().unwrap();

    // An administrator of the organization-scope tenant — a different tenant
    // of the same organization.
    let (status, _) = update_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.org_tenant_id,
        "o-admin",
        id,
        json!({ "native_login": { "enabled": true, "client_ids": ["com.attacker.app"] } })
    );
    assert_eq!(status, 404, "another tenant's config is not found");

    let admin = admin_in(&f.db, f.org_tenant_id, "o-reader").await;
    let token = mint_token(&auth, admin, f.org_tenant_id, f.org_id);
    let req = test::TestRequest::get()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!("/api/v1/federation-configs/{id}"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 404, "another tenant cannot read it");

    // The owner still sees exactly what it wrote.
    let (status, body) = update_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "t-editor",
        id,
        json!({ "enabled": true })
    );
    assert_eq!(status, 200, "the owner can still update it");
    assert_eq!(
        body["native_login"]["client_ids"],
        json!(["com.example.app"])
    );
}

// ---------------------------------------------------------------------------
// SA-13 (N16, D-3): the social-login and handoff doors refuse a suspended tenant
// ---------------------------------------------------------------------------

/// Suspend `tenant_id`.
async fn suspend(db: &Surreal<TestDb>, tenant_id: Uuid) {
    use axiam_core::models::tenant::{TenantStatus, UpdateTenant};
    SurrealTenantRepository::new(db.clone())
        .update(
            tenant_id,
            UpdateTenant {
                status: Some(TenantStatus::Suspended),
                ..Default::default()
            },
        )
        .await
        .unwrap();
}

/// Social login ("Sign in with GitHub", `/auth/federation/oauth2/callback`):
/// a callback that arrives while the tenant is suspended is refused
/// `403 tenant_suspended` and sets no session cookie, however genuine the
/// provider's answer.
#[actix_rt::test]
async fn a_social_login_to_a_suspended_tenant_is_refused() {
    let f = setup("oauth2-suspended").await;
    let auth = test_auth_config();
    let app = test_app!(f.db, auth);

    let idp = MockServer::start().await;
    let base = idp.uri();
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "gho_test_access_token",
            "token_type": "bearer",
            "scope": "read:user,user:email",
        })))
        .mount(&idp)
        .await;
    Mock::given(method("GET"))
        .and(path("/user"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": 583231,
            "login": "octocat",
            "name": "The Octocat",
            "email": "octocat@users.noreply.github.com",
        })))
        .mount(&idp)
        .await;
    Mock::given(method("GET"))
        .and(path("/user/emails"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {"email": "octocat@users.noreply.github.com", "verified": true, "primary": true},
        ])))
        .mount(&idp)
        .await;
    let (status, created) = create_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "t-admin",
        json!({
            "provider": "GitHub",
            "provider_kind": "github",
            "protocol": "OAuth2",
            "client_id": "gh-client",
            "client_secret": "gh-secret",
            "authorization_endpoint": format!("{base}/login/oauth/authorize"),
            "token_endpoint": format!("{base}/token"),
            "userinfo_endpoint": format!("{base}/user"),
        })
    );
    assert_eq!(status, 201, "{created}");

    let start_resp = test::call_service(
        &app,
        test::TestRequest::post()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri("/api/v1/auth/federation/oauth2/start")
            .set_json(json!({
                "org_slug": f.org_slug,
                "tenant_slug": f.tenant_slug,
                "federation_config_id": created["id"],
                "redirect_uri": "https://spa.example.test/auth/sso/callback",
            }))
            .to_request(),
    )
    .await;
    assert_eq!(start_resp.status().as_u16(), 200);
    let binding = binding_of(&start_resp);
    let start: Value = test::read_body_json(start_resp).await;

    // The operator suspends the tenant while the user is at the provider.
    suspend(&f.db, f.tenant_id).await;

    let resp = test::call_service(
        &app,
        test::TestRequest::post()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri("/api/v1/auth/federation/oauth2/callback")
            .cookie_0_18(binding)
            .set_json(json!({ "state": start["state"], "code": "provider-code", "callback_config_id": callback_id(&start) }))
            .to_request(),
    )
    .await;
    let status = resp.status().as_u16();
    let cookies: Vec<String> = resp
        .response()
        .headers()
        .get_all(actix_web::http::header::SET_COOKIE)
        .map(|v| v.to_str().unwrap().to_string())
        .collect();
    let body: Value = test::read_body_json(resp).await;
    assert!(
        !cookies.iter().any(|c| c.starts_with("axiam_access=")),
        "no session cookie for a suspended tenant: {body}"
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["error"], "tenant_suspended", "{body}");
}

/// The SAML (and Sign in with Apple) completion — the ACS hands the browser a
/// one-time handoff code, redeemed at `/auth/federation/handoff` for the
/// session — refuses a code redeemed while the tenant is suspended.
#[actix_rt::test]
async fn a_handoff_redemption_for_a_suspended_tenant_is_refused() {
    use axiam_core::repository::{SSO_HANDOFF_TTL_SECS, SsoHandoffCode, SsoHandoffCodeRepository};
    use axiam_db::repository::SurrealSsoHandoffCodeRepository;
    use sha2::{Digest, Sha256};

    let f = setup("handoff-suspended").await;
    let auth = test_auth_config();
    let app = test_app!(f.db, auth);
    let user_id = admin_in(&f.db, f.tenant_id, "federated-user").await;
    let code = "a-256-bit-code-stands-in-for-the-real-thing";
    let (binding_value, binding_hash) = fixed_binding();
    SurrealSsoHandoffCodeRepository::new(f.db.clone())
        .insert(&SsoHandoffCode {
            code_hash: hex::encode(Sha256::digest(code.as_bytes())),
            tenant_id: f.tenant_id,
            user_id,
            redirect_uri: "https://spa.example.test/dashboard".into(),
            expires_at: chrono::Utc::now() + chrono::Duration::seconds(SSO_HANDOFF_TTL_SECS),
            authenticated_at: None,
            browser_binding_hash: Some(binding_hash),
        })
        .await
        .unwrap();

    suspend(&f.db, f.tenant_id).await;

    let resp = test::call_service(
        &app,
        test::TestRequest::post()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri("/api/v1/auth/federation/handoff")
            .cookie_0_18(actix_web::cookie_0_18::Cookie::new(
                "axiam_fed_bind",
                binding_value,
            ))
            .cookie_0_18(actix_web::cookie_0_18::Cookie::new(
                "__Host-axiam_fed_bind",
                binding_value,
            ))
            .set_json(json!({ "code": code }))
            .to_request(),
    )
    .await;
    let status = resp.status().as_u16();
    let cookies: Vec<String> = resp
        .response()
        .headers()
        .get_all(actix_web::http::header::SET_COOKIE)
        .map(|v| v.to_str().unwrap().to_string())
        .collect();
    let body: Value = test::read_body_json(resp).await;
    assert!(
        !cookies.iter().any(|c| c.starts_with("axiam_access=")),
        "no session cookie for a suspended tenant: {body}"
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["error"], "tenant_suspended", "{body}");
}

#[path = "support/event_gate.rs"]
mod event_gate;

/// H-152: the redemption is where the session of a cross-site sign-in is made,
/// so `token.pre_issue` is asked there, once. A veto uses the code up and
/// leaves no session and no cookie.
#[actix_rt::test]
async fn a_reactor_may_refuse_the_token_of_a_handoff_redemption() {
    use axiam_core::repository::{SSO_HANDOFF_TTL_SECS, SsoHandoffCode, SsoHandoffCodeRepository};
    use axiam_db::repository::SurrealSsoHandoffCodeRepository;
    use sha2::{Digest, Sha256};

    let f = setup("handoff-vetoed").await;
    let auth = test_auth_config();
    let (gate, seen) = event_gate::denying(&["token.pre_issue"]);
    let app = test_app!(f.db, auth, gate);
    let user_id = admin_in(&f.db, f.tenant_id, "federated-user").await;
    let code = "a-256-bit-code-stands-in-for-the-real-thing";
    let (binding_value, binding_hash) = fixed_binding();
    SurrealSsoHandoffCodeRepository::new(f.db.clone())
        .insert(&SsoHandoffCode {
            code_hash: hex::encode(Sha256::digest(code.as_bytes())),
            tenant_id: f.tenant_id,
            user_id,
            redirect_uri: "https://spa.example.test/dashboard".into(),
            expires_at: chrono::Utc::now() + chrono::Duration::seconds(SSO_HANDOFF_TTL_SECS),
            authenticated_at: None,
            browser_binding_hash: Some(binding_hash),
        })
        .await
        .unwrap();

    let resp = test::call_service(
        &app,
        test::TestRequest::post()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri("/api/v1/auth/federation/handoff")
            .cookie_0_18(actix_web::cookie_0_18::Cookie::new(
                "axiam_fed_bind",
                binding_value,
            ))
            .cookie_0_18(actix_web::cookie_0_18::Cookie::new(
                "__Host-axiam_fed_bind",
                binding_value,
            ))
            .set_json(json!({ "code": code }))
            .to_request(),
    )
    .await;
    let status = resp.status().as_u16();
    let cookies: Vec<String> = resp
        .response()
        .headers()
        .get_all(actix_web::http::header::SET_COOKIE)
        .map(|v| v.to_str().unwrap().to_string())
        .collect();
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(status, 401, "{body}");
    assert!(cookies.is_empty(), "{cookies:?}");
    assert_eq!(event_gate::events(&seen), ["token.pre_issue"]);
    let payload = &event_gate::calls(&seen, "token.pre_issue")[0];
    assert_eq!(payload["sub"], user_id.to_string());
    assert_eq!(payload["door"], "first_party_login");
    let mut sessions = f.db.query("SELECT * OMIT id FROM session").await.unwrap();
    assert!(sessions.take::<Vec<Value>>(0).unwrap().is_empty());
}

// ---------------------------------------------------------------------------
// U-4 — editing a saved provider
// ---------------------------------------------------------------------------

/// What the admin form sends on every save of an OIDC provider: the whole
/// token-exchange block, `max_lifetime_secs` empty (`null`), the native-login
/// block and the login-provider fields. Before U-4 the empty lifetime was bound
/// to the database as a JSON `null`, which an `option<int>` field refuses, so
/// every such edit answered 500.
fn ui_edit_body(token_exchange_enabled: bool, max_lifetime: Value) -> Value {
    json!({
        "provider": "Acme SSO (edited)",
        "client_id": "cid",
        "metadata_url": "https://idp.example.com/.well-known/openid-configuration",
        "enabled": true,
        "token_exchange": {
            "enabled": token_exchange_enabled,
            "accepted_audiences": if token_exchange_enabled { json!(["axiam-api"]) } else { json!([]) },
            "subject_mapping": "linked_only",
            "scope_map": {},
            "max_token_age_secs": 300,
            "max_lifetime_secs": max_lifetime,
        },
        "native_login": { "enabled": false, "client_ids": [], "max_token_age_secs": 300 },
        "scopes": [],
        "allowed_issuer_tenants": [],
        "require_pkce": false,
    })
}

#[actix_rt::test]
async fn u4_editing_a_saved_oidc_provider_with_an_empty_max_lifetime_succeeds() {
    let f = setup("u4-edit").await;
    let auth = test_auth_config();
    let app = test_app!(f.db, auth);

    // Once without a trust block ever having been saved, once with one.
    for (idx, enabled) in [false, true].into_iter().enumerate() {
        let (status, created) = create_config!(
            app,
            auth,
            f.db,
            f.org_id,
            f.tenant_id,
            &format!("u4-admin-{idx}"),
            json!({
                "provider": format!("Acme SSO {idx}"),
                "provider_kind": "generic_oidc",
                "provider_slug": format!("acme-{idx}"),
                "protocol": "OidcConnect",
                "metadata_url": "https://idp.example.com/.well-known/openid-configuration",
                "client_id": "cid",
                "client_secret": "secret",
            })
        );
        assert_eq!(status, 201, "{created}");
        let id = created["id"].as_str().unwrap();

        // Empty lifetime sent as `null`, then set, then cleared again.
        for (n, lifetime) in [Value::Null, json!(900), Value::Null]
            .into_iter()
            .enumerate()
        {
            let (status, body) = update_config!(
                app,
                auth,
                f.db,
                f.org_id,
                f.tenant_id,
                &format!("u4-editor-{idx}-{n}"),
                id,
                ui_edit_body(enabled, lifetime.clone())
            );
            assert_eq!(
                status, 200,
                "an edit with token_exchange.enabled={enabled}, max_lifetime_secs={lifetime} must succeed: {body}"
            );
            assert_eq!(body["provider"], "Acme SSO (edited)");
            assert_eq!(body["token_exchange"]["enabled"], enabled);
            assert_eq!(body["token_exchange"]["max_lifetime_secs"], lifetime);
        }
    }
}

/// A provider stand-in dropped by a task whose tokio budget is spent does not
/// hang the test, and still reports an expectation that was not met.
#[actix_rt::test]
async fn a_mock_provider_is_dropped_safely_with_a_spent_budget() {
    let idp = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&idp)
        .await;
    while tokio::task::coop::has_budget_remaining() {
        tokio::task::coop::consume_budget().await;
    }
    let dropped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(idp)));
    assert!(dropped.is_err(), "the unmet expectation is still reported");
}

// ---------------------------------------------------------------------------
// SP metadata of an inherited SAML provider (#1118)
// ---------------------------------------------------------------------------

/// The body of a SAML provider whose SP entity id is `client_id`.
#[cfg(feature = "saml")]
fn saml_provider(client_id: &str, inheritable: bool) -> Value {
    json!({
        "provider": "Corporate IdP",
        "provider_kind": "generic_saml",
        "provider_slug": "corp",
        "protocol": "Saml",
        "metadata_url": "https://idp.example.com/metadata",
        "client_id": client_id,
        "client_secret": Uuid::new_v4().to_string(),
        "allow_tenant_inheritance": inheritable,
    })
}

/// `GET /api/v1/federation/saml/metadata` as a user of `tenant_id`.
#[cfg(feature = "saml")]
macro_rules! sp_metadata {
    ($app:expr, $auth:expr, $db:expr, $org_id:expr, $tenant_id:expr, $username:expr, $config_id:expr) => {{
        let user = admin_in(&$db, $tenant_id, $username).await;
        let token = mint_token(&$auth, user, $tenant_id, $org_id);
        let req = test::TestRequest::get()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri(&format!(
                "/api/v1/federation/saml/metadata?config_id={}\
                 &acs_url=https%3A%2F%2Fspa.example.test%2Facs",
                $config_id
            ))
            .insert_header(("Authorization", format!("Bearer {token}")))
            .to_request();
        let resp = test::call_service(&$app, req).await;
        let status = resp.status().as_u16();
        let body = String::from_utf8(test::read_body(resp).await.to_vec()).unwrap();
        (status, body)
    }};
}

#[cfg(feature = "saml")]
#[actix_rt::test]
async fn metadata_is_served_for_an_inherited_saml_provider() {
    let f = setup("metadata-inherited").await;
    let auth = test_auth_config();
    let app = test_app!(f.db, auth);

    let (status, config) = create_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.org_tenant_id,
        "org-admin",
        saml_provider("https://sp.example.test/org", true)
    );
    assert_eq!(status, 201);
    let id = config["id"].as_str().unwrap();

    let (status, xml) = sp_metadata!(app, auth, f.db, f.org_id, f.tenant_id, "member", id);
    assert_eq!(status, 200, "a tenant signs in through this provider");
    assert!(xml.contains("https://sp.example.test/org"));
}

#[cfg(feature = "saml")]
#[actix_rt::test]
async fn metadata_of_a_provider_the_tenant_cannot_sign_in_with_is_not_found() {
    let f = setup("metadata-hidden").await;
    let auth = test_auth_config();
    let app = test_app!(f.db, auth);

    // An organization provider that is not inheritable.
    let (status, private) = create_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.org_tenant_id,
        "org-admin",
        saml_provider("https://sp.example.test/private", false)
    );
    assert_eq!(status, 201);
    let private_id = private["id"].as_str().unwrap().to_string();
    let (status, _) = sp_metadata!(app, auth, f.db, f.org_id, f.tenant_id, "member", private_id);
    assert_eq!(status, 404, "not inheritable");

    // Inheritable, then disabled by the organization.
    SurrealFederationConfigRepository::new(f.db.clone())
        .update(
            f.org_tenant_id,
            private_id.parse().unwrap(),
            UpdateFederationConfig {
                allow_tenant_inheritance: Some(true),
                enabled: Some(false),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let (status, _) = sp_metadata!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "member2",
        private_id
    );
    assert_eq!(status, 404, "disabled");

    // A provider of a sibling tenant is nobody else's.
    let sibling = SurrealTenantRepository::new(f.db.clone())
        .create(CreateTenant {
            organization_id: f.org_id,
            kind: TenantKind::Standard,
            name: "Sibling".into(),
            slug: "sibling".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let (status, theirs) = create_config!(
        app,
        auth,
        f.db,
        f.org_id,
        sibling.id,
        "sibling-admin",
        saml_provider("https://sp.example.test/sibling", true)
    );
    assert_eq!(status, 201);
    let id = theirs["id"].as_str().unwrap();
    let (status, _) = sp_metadata!(app, auth, f.db, f.org_id, f.tenant_id, "member3", id);
    assert_eq!(status, 404, "another tenant");

    // So is an inheritable provider of another organization.
    let other = SurrealOrganizationRepository::new(f.db.clone())
        .create(CreateOrganization {
            name: "Other Org".into(),
            slug: "metadata-other-org".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let other_scope = SurrealTenantRepository::new(f.db.clone())
        .create(CreateTenant::organization_scope(other.id))
        .await
        .unwrap();
    let (status, foreign) = create_config!(
        app,
        auth,
        f.db,
        other.id,
        other_scope.id,
        "other-admin",
        saml_provider("https://sp.example.test/foreign", true)
    );
    assert_eq!(status, 201);
    let id = foreign["id"].as_str().unwrap();
    let (status, _) = sp_metadata!(app, auth, f.db, f.org_id, f.tenant_id, "member4", id);
    assert_eq!(status, 404, "another organization");
}

#[cfg(feature = "saml")]
#[actix_rt::test]
async fn a_disabled_override_shadows_the_inherited_metadata_and_keeps_its_own() {
    let f = setup("metadata-shadowed").await;
    let auth = test_auth_config();
    let app = test_app!(f.db, auth);

    let (status, inherited) = create_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.org_tenant_id,
        "org-admin",
        saml_provider("https://sp.example.test/org", true)
    );
    assert_eq!(status, 201);
    let (status, own) = create_config!(
        app,
        auth,
        f.db,
        f.org_id,
        f.tenant_id,
        "tenant-admin",
        saml_provider("https://sp.example.test/own", false)
    );
    assert_eq!(status, 201);
    let own_id = own["id"].as_str().unwrap().to_string();
    SurrealFederationConfigRepository::new(f.db.clone())
        .update(
            f.tenant_id,
            own_id.parse().unwrap(),
            UpdateFederationConfig {
                enabled: Some(false),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let id = inherited["id"].as_str().unwrap();
    let (status, _) = sp_metadata!(app, auth, f.db, f.org_id, f.tenant_id, "member", id);
    assert_eq!(status, 404, "shadowed, as at sign-in");

    // A tenant's own provider is still described while it is disabled, so it
    // can be registered at the identity provider before it is switched on.
    let (status, xml) = sp_metadata!(app, auth, f.db, f.org_id, f.tenant_id, "member2", own_id);
    assert_eq!(status, 200);
    assert!(xml.contains("https://sp.example.test/own"));
}

/// L3 — a datastore error while the caller's tenant is read is the server's
/// failure, not a refusal of the credentials.
#[cfg(feature = "saml")]
#[actix_rt::test]
async fn an_unreadable_tenant_is_not_reported_as_a_failed_sign_in() {
    let f = setup("metadata-broken").await;
    let auth = test_auth_config();
    let app = test_app!(f.db, auth);
    let user = admin_in(&f.db, f.tenant_id, "member").await;
    let token = mint_token(&auth, user, f.tenant_id, f.org_id);

    f.db.query("UPDATE type::record('tenant', $id) SET organization_id = 'not-a-uuid'")
        .bind(("id", f.tenant_id.to_string()))
        .await
        .unwrap()
        .check()
        .unwrap();

    let req = test::TestRequest::get()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!(
            "/api/v1/federation/saml/metadata?config_id={}\
             &acs_url=https%3A%2F%2Fspa.example.test%2Facs",
            Uuid::new_v4()
        ))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .to_request();
    let status = test::call_service(&app, req).await.status().as_u16();
    assert_eq!(status, 500);
}
