//! U-2b — linking a federated identity to an existing account.
//!
//! Before U-2b a federation link was only ever created by JIT provisioning of
//! a NEW user, and the authenticated `POST /api/v1/federation/oidc/authorize`
//! and `/callback` pair, though labelled "account linking", ignored the caller
//! and provisioned a fresh user. These tests drive the three link flows end
//! to end against a wiremock OIDC provider:
//!
//! * the browser link (`/users/me/federation-links/start` + `/complete`, and
//!   the legacy pair, which now links to the caller);
//! * an administrator's invitation (`/users/{id}/federation-link-invitations`);
//! * the native ID-token link (`/users/me/federation-links/native`);
//!
//! plus listing, unlinking and the last-way-in refusal.
//!
//! The file deliberately uses only HTTP calls, the pre-existing repository
//! API and raw queries, so it compiles against the code before U-2b and its
//! failures there are the recorded "before" observation.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use actix_web::{App, test, web};
use axiam_api_rest::RateLimitConfig;
use axiam_api_rest::authz::{AllowAllAuthzChecker, AuthzChecker, DenyAllAuthzChecker};
use axiam_api_rest::register_api_v1_routes;
use axiam_api_rest::state::AppState;
use axiam_auth::config::AuthConfig;
use axiam_auth::token::issue_access_token;
use axiam_core::error::AxiamResult;
use axiam_core::models::directory::{
    DirectoryAuthError, DirectoryAuthenticator, DirectoryIdentity,
};
use axiam_core::models::federation::CreateFederationLink;
use axiam_core::models::mail::OutboundMailMessage;
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::{CreateUser, UpdateUser};
use axiam_core::repository::{
    FederationLinkRepository, MailPublisher, OrganizationRepository, TenantRepository,
    UserRepository,
};
use axiam_db::repository::{
    SurrealFederationLinkRepository, SurrealOrganizationRepository, SurrealTenantRepository,
    SurrealUserRepository,
};
use axiam_federation::jwks_cache::JwksCache;
use axiam_federation::oidc::OidcFederationService;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use rsa::PrivateKey;
use rsa::pkcs1::EncodeRsaPrivateKey;
use rsa::traits::PublicKeyParts;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;
use wiremock::matchers::{body_string_contains, method, path};
use wiremock::{Mock, ResponseTemplate};

#[path = "support/mock_idp.rs"]
mod mock_idp;
use mock_idp::MockServer;

type TestDb = surrealdb::engine::local::Db;

const TEST_PEER: &str = "127.0.0.1:12345";
const CSRF_TOKEN: &str = "test-csrf-token";
const PASSWORD: &str = "password12345"; // gitleaks:allow
/// Test-only AES-256-GCM key — not a secret. gitleaks:allow
const TEST_FED_ENC_KEY: [u8; 32] = [0x2a; 32];
const KID: &str = "mock-idp-kid";
const WEB_CLIENT_ID: &str = "mock-idp-client";
const APP_CLIENT_ID: &str = "com.example.app";
const SPA_CALLBACK: &str = "https://spa.example.com/auth/sso/callback";

// ---------------------------------------------------------------------------
// Mock provider
// ---------------------------------------------------------------------------

struct Idp {
    server: MockServer,
    key: EncodingKey,
}

impl Idp {
    async fn start() -> Self {
        let server = MockServer::start().await;
        let issuer = server.uri();
        let mut rng = rand::rng();
        let private_key = PrivateKey::new(&mut rng, 2048).expect("RSA key");
        let pem = private_key
            .to_pkcs1_pem(rsa::pkcs8::LineEnding::LF)
            .unwrap()
            .to_string();
        let jwk = json!({
            "kty": "RSA", "use": "sig", "alg": "RS256", "kid": KID,
            "n": URL_SAFE_NO_PAD.encode(private_key.n().to_be_bytes_trimmed_vartime()),
            "e": URL_SAFE_NO_PAD.encode(private_key.e().to_be_bytes_trimmed_vartime()),
        });
        Mock::given(method("GET"))
            .and(path("/jwks"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "keys": [jwk] })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/.well-known/openid-configuration"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "issuer": issuer,
                "authorization_endpoint": format!("{issuer}/authorize"),
                "token_endpoint": format!("{issuer}/token"),
                "jwks_uri": format!("{issuer}/jwks"),
            })))
            .mount(&server)
            .await;
        Self {
            server,
            key: EncodingKey::from_rsa_pem(pem.as_bytes()).unwrap(),
        }
    }

    fn issuer(&self) -> String {
        self.server.uri()
    }

    fn sign(&self, claims: &Value) -> String {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(KID.into());
        encode(&header, claims, &self.key).unwrap()
    }

    /// The provider answers `code` with an ID token for `sub`, bound to `nonce`.
    async fn answer_code(&self, code: &str, sub: &str, nonce: &str) {
        let now = now_secs();
        let id_token = self.sign(&json!({
            "sub": sub,
            "iss": self.issuer(),
            "aud": WEB_CLIENT_ID,
            "exp": now + 3600,
            "iat": now,
            "nonce": nonce,
            "email": format!("{sub}@idp.example"),
        }));
        Mock::given(method("POST"))
            .and(path("/token"))
            .and(body_string_contains(format!("code={code}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "access_token": "at", "id_token": id_token, "token_type": "Bearer",
                "expires_in": 3600,
            })))
            .mount(&self.server)
            .await;
    }

    /// A native ID token issued to the app.
    fn native_token(&self, sub: &str, raw_nonce: &str, overrides: Value) -> String {
        let now = now_secs();
        let mut claims = json!({
            "sub": sub,
            "iss": self.issuer(),
            "aud": APP_CLIENT_ID,
            "exp": now + 600,
            "iat": now,
            "nonce": hex::encode(Sha256::digest(raw_nonce.as_bytes())),
        });
        for (k, v) in overrides.as_object().unwrap() {
            claims[k] = v.clone();
        }
        self.sign(&claims)
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

// ---------------------------------------------------------------------------
// App
// ---------------------------------------------------------------------------

#[derive(Clone, Default)]
struct RecordingPublisher {
    sent: Arc<Mutex<Vec<OutboundMailMessage>>>,
}

impl MailPublisher for RecordingPublisher {
    async fn publish(&self, msg: OutboundMailMessage) -> AxiamResult<()> {
        self.sent.lock().unwrap().push(msg);
        Ok(())
    }
}

impl RecordingPublisher {
    /// Messages of a mail type, compared by its wire name so this file
    /// compiles against code that predates the type.
    fn of_type(&self, wire: &str) -> Vec<OutboundMailMessage> {
        self.sent
            .lock()
            .unwrap()
            .iter()
            .filter(|m| serde_json::to_value(&m.mail_type).unwrap() == json!(wire))
            .cloned()
            .collect()
    }
}

// Test-only Ed25519 keypair with no real-world value. nosemgrep
fn auth_config() -> AuthConfig {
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
        jwt_issuer: "axiam-test".into(),
        sso_spa_origins: vec!["https://spa.example.com".into()],
        federation_encryption_key: Some(TEST_FED_ENC_KEY),
        ..AuthConfig::default()
    }
}

struct World {
    db: Surreal<TestDb>,
    auth: AuthConfig,
    org_id: Uuid,
    tenant_id: Uuid,
    mail: RecordingPublisher,
}

async fn world() -> World {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    let org = SurrealOrganizationRepository::new(db.clone())
        .create(CreateOrganization {
            name: "Link Org".into(),
            slug: "link-org".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let tenant = SurrealTenantRepository::new(db.clone())
        .create(CreateTenant {
            organization_id: org.id,
            kind: TenantKind::Standard,
            name: "Link Tenant".into(),
            slug: "link-tenant".into(),
            metadata: None,
        })
        .await
        .unwrap();
    World {
        db,
        auth: auth_config(),
        org_id: org.id,
        tenant_id: tenant.id,
        mail: RecordingPublisher::default(),
    }
}

impl World {
    async fn user(&self, tenant_id: Uuid, name: &str, metadata: Option<Value>) -> Uuid {
        SurrealUserRepository::new(self.db.clone())
            .create(CreateUser {
                tenant_id,
                username: name.into(),
                email: format!("{name}@example.com"),
                password: PASSWORD.into(),
                metadata,
            })
            .await
            .unwrap()
            .id
    }

    async fn second_tenant(&self) -> Uuid {
        SurrealTenantRepository::new(self.db.clone())
            .create(CreateTenant {
                organization_id: self.org_id,
                kind: TenantKind::Standard,
                name: "Other Tenant".into(),
                slug: "other-tenant".into(),
                metadata: None,
            })
            .await
            .unwrap()
            .id
    }

    fn token(&self, user_id: Uuid, tenant_id: Uuid) -> String {
        issue_access_token(
            user_id,
            tenant_id,
            self.org_id,
            &[],
            &self.auth,
            Uuid::new_v4().to_string(),
            axiam_auth::token::AUD_USER,
        )
        .unwrap()
    }

    /// Rows matching `query`, counted client-side: `count() … GROUP ALL`
    /// over an empty match does not return on the in-memory engine.
    async fn count(&self, query: &str, user_id: Uuid) -> u64 {
        let mut res = self
            .db
            .query(query.to_owned())
            .bind(("user_id", user_id.to_string()))
            .await
            .unwrap();
        let rows: Vec<Value> = res.take(0).unwrap();
        rows.len() as u64
    }

    async fn links_of(&self, user_id: Uuid) -> u64 {
        self.count(
            "SELECT user_id FROM federation_link WHERE user_id = $user_id",
            user_id,
        )
        .await
    }

    async fn audit_actions(&self) -> Vec<String> {
        let mut res = self.db.query("SELECT action FROM audit_log").await.unwrap();
        let rows: Vec<Value> = res.take(0).unwrap();
        rows.iter()
            .filter_map(|r| r["action"].as_str().map(str::to_owned))
            .collect()
    }
}

macro_rules! app {
    ($w:expr) => {
        app!($w, Arc::new(AllowAllAuthzChecker) as Arc<dyn AuthzChecker>)
    };
    ($w:expr, $authz:expr) => {
        app!($w, $authz, |_state: &mut AppState<TestDb>| {})
    };
    ($w:expr, $authz:expr, $customize:expr) => {
        test::init_service(
            App::new()
                .app_data(web::Data::new($w.auth.clone()))
                .app_data(web::Data::new({
                    let mut state = AppState::for_test($w.db.clone(), $w.auth.clone());
                    state.http_client = reqwest::Client::builder()
                        .redirect(reqwest::redirect::Policy::none())
                        .build()
                        .unwrap();
                    state.jwks_cache = Arc::new(JwksCache::new_allow_private_networks());
                    state.federation.oidc_federation_service = Some(
                        OidcFederationService::new(
                            state.federation.federation_config_repo.clone(),
                            state.federation.federation_link_repo.clone(),
                            state.user_repo.clone(),
                            state.http_client.clone(),
                            Arc::clone(&state.jwks_cache),
                            TEST_FED_ENC_KEY,
                        )
                        .with_tenant_admission(Arc::new(state.tenant_repo.clone())),
                    );
                    state.mail.mail_outbound_publisher = Arc::new($w.mail.clone());
                    let customize = $customize;
                    customize(&mut state);
                    state
                }))
                .app_data(web::Data::new($authz))
                .configure(|cfg| {
                    register_api_v1_routes::<TestDb>(cfg, &RateLimitConfig::default())
                }),
        )
        .await
    };
}

/// One JSON request with the bearer token, the CSRF pair and extra cookies.
fn req(
    method_: &str,
    uri: &str,
    token: &str,
    cookies: &str,
    body: Option<Value>,
) -> actix_http::Request {
    let r = match method_ {
        "GET" => test::TestRequest::get(),
        "DELETE" => test::TestRequest::delete(),
        "PUT" => test::TestRequest::put(),
        _ => test::TestRequest::post(),
    }
    .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
    .uri(uri)
    .insert_header(("Authorization", format!("Bearer {token}")))
    .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}{cookies}")))
    .insert_header(("X-CSRF-Token", CSRF_TOKEN));
    match body {
        Some(b) => r.set_json(b).to_request(),
        None => r.to_request(),
    }
}

async fn call<S>(app: &S, r: actix_http::Request) -> (u16, Value, String)
where
    S: actix_web::dev::Service<
            actix_http::Request,
            Response = actix_web::dev::ServiceResponse,
            Error = actix_web::Error,
        >,
{
    let resp = test::call_service(app, r).await;
    let status = resp.status().as_u16();
    // `; name=value` for every cookie the response set, ready to append.
    let cookies: String = resp
        .headers()
        .get_all("set-cookie")
        .filter_map(|v| v.to_str().ok())
        .filter_map(|v| v.split(';').next())
        .map(|kv| format!("; {kv}"))
        .collect();
    let bytes = test::read_body(resp).await;
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, body, cookies)
}

/// Create an OIDC provider through the admin API; `native` lists the app's
/// client ID for native sign-in and linking.
async fn create_provider<S>(app: &S, w: &World, admin: &str, idp: &Idp, native: bool) -> String
where
    S: actix_web::dev::Service<
            actix_http::Request,
            Response = actix_web::dev::ServiceResponse,
            Error = actix_web::Error,
        >,
{
    let mut body = json!({
        "provider": "MockIdP",
        "protocol": "OidcConnect",
        "metadata_url": format!("{}/.well-known/openid-configuration", idp.issuer()),
        "client_id": WEB_CLIENT_ID,
        "client_secret": Uuid::new_v4().to_string(),
    });
    if native {
        body["native_login"] = json!({ "enabled": true, "client_ids": [APP_CLIENT_ID] });
    }
    let (status, created, _) = call(
        app,
        req("POST", "/api/v1/federation-configs", admin, "", Some(body)),
    )
    .await;
    assert_eq!(status, 201, "provider create: {created}");
    let _ = w;
    created["id"].as_str().unwrap().to_owned()
}

fn query_param(url: &str, name: &str) -> String {
    url::Url::parse(url)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
        .unwrap_or_else(|| panic!("{name} missing from {url}"))
}

/// Start a console browser link; returns `(status, body, cookies)`.
async fn start<S>(app: &S, token: &str, config_id: &str, extra: Value) -> (u16, Value, String)
where
    S: actix_web::dev::Service<
            actix_http::Request,
            Response = actix_web::dev::ServiceResponse,
            Error = actix_web::Error,
        >,
{
    let mut body = json!({
        "federation_config_id": config_id,
        "redirect_uri": SPA_CALLBACK,
        "current_password": PASSWORD,
    });
    for (k, v) in extra.as_object().unwrap() {
        body[k] = v.clone();
    }
    call(
        app,
        req(
            "POST",
            "/api/v1/users/me/federation-links/start",
            token,
            "",
            Some(body),
        ),
    )
    .await
}

/// Start and complete a console browser link for `sub` with `code`.
async fn link<S>(
    app: &S,
    idp: &Idp,
    token: &str,
    config_id: &str,
    code: &str,
    sub: &str,
) -> (u16, Value)
where
    S: actix_web::dev::Service<
            actix_http::Request,
            Response = actix_web::dev::ServiceResponse,
            Error = actix_web::Error,
        >,
{
    let (status, started, cookies) = start(app, token, config_id, json!({})).await;
    assert_eq!(status, 200, "start: {started}");
    let url = started["authorize_url"].as_str().unwrap();
    idp.answer_code(code, sub, &query_param(url, "nonce")).await;
    let (status, body, _) = call(
        app,
        req(
            "POST",
            "/api/v1/users/me/federation-links/complete",
            token,
            &cookies,
            Some(json!({ "state": started["state"], "code": code })),
        ),
    )
    .await;
    (status, body)
}

// ---------------------------------------------------------------------------
// The gap: the authenticated pair ignored the caller
// ---------------------------------------------------------------------------

/// Before U-2b this provisioned a NEW user and linked the identity to it
/// (`newly_provisioned: true`, a `user_id` that was not the caller's). It now
/// links the identity to the signed-in caller, after a step-up.
#[actix_rt::test]
async fn the_authenticated_oidc_pair_links_to_the_caller_not_a_new_user() {
    let w = world().await;
    let caller = w.user(w.tenant_id, "alice", None).await;
    let token = w.token(caller, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &token, &idp, false).await;

    let (status, body, _) = call(
        &app,
        req(
            "POST",
            "/api/v1/federation/oidc/authorize",
            &token,
            "",
            Some(json!({
                "config_id": config_id,
                "redirect_uri": SPA_CALLBACK,
                "state": "legacy-client-state-0001",
                "nonce": "ignored",
                "current_password": PASSWORD,
            })),
        ),
    )
    .await;
    assert_eq!(status, 200, "authorize: {body}");
    // Review L4: the server generates the state and returns it; the caller's
    // value is ignored.
    let server_state = body["state"].as_str().unwrap().to_owned();
    assert_ne!(server_state, "legacy-client-state-0001");
    let url = body["url"].as_str().unwrap();
    idp.answer_code("legacy-code", "legacy-sub", &query_param(url, "nonce"))
        .await;
    let (status, body, _) = call(
        &app,
        req(
            "POST",
            "/api/v1/federation/oidc/callback",
            &token,
            "",
            Some(json!({
                "config_id": config_id,
                "code": "legacy-code",
                "redirect_uri": SPA_CALLBACK,
                "state": server_state,
                "nonce": "ignored",
            })),
        ),
    )
    .await;
    assert_eq!(status, 200, "callback: {body}");
    assert_eq!(
        body["newly_provisioned"],
        json!(false),
        "no user is provisioned"
    );
    assert_eq!(
        body["user_id"],
        json!(caller.to_string()),
        "linked to the caller"
    );
    assert_eq!(w.links_of(caller).await, 1);
    let users: u64 = w
        .count(
            "SELECT count() AS total FROM user WHERE $user_id != NONE",
            caller,
        )
        .await;
    assert_eq!(users, 1, "no second account was created");
}

/// The legacy pair needs the step-up too.
#[actix_rt::test]
async fn the_authenticated_oidc_authorize_requires_the_current_password() {
    let w = world().await;
    let caller = w.user(w.tenant_id, "alice", None).await;
    let token = w.token(caller, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &token, &idp, false).await;
    let (status, body, _) = call(
        &app,
        req(
            "POST",
            "/api/v1/federation/oidc/authorize",
            &token,
            "",
            Some(json!({
                "config_id": config_id,
                "redirect_uri": SPA_CALLBACK,
                "state": "legacy-client-state-0002",
                "nonce": "n",
            })),
        ),
    )
    .await;
    assert_eq!(status, 400, "{body}");
}

// ---------------------------------------------------------------------------
// Browser link
// ---------------------------------------------------------------------------

#[actix_rt::test]
async fn a_browser_link_binds_the_identity_to_the_caller_audits_and_mails() {
    let w = world().await;
    let caller = w.user(w.tenant_id, "alice", None).await;
    let token = w.token(caller, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &token, &idp, false).await;

    let (status, body) = link(&app, &idp, &token, &config_id, "code-1", "sub-1").await;
    assert_eq!(status, 200, "complete: {body}");
    assert_eq!(body["already_linked"], json!(false));
    assert_eq!(body["link"]["federation_config_id"], json!(config_id));
    assert_eq!(body["link"]["provider_name"], json!("MockIdP"));
    assert_eq!(w.links_of(caller).await, 1);

    assert!(
        w.audit_actions()
            .await
            .iter()
            .any(|a| a == "federation.identity_linked")
    );
    let mails = w.mail.of_type("federation_linked");
    assert_eq!(mails.len(), 1);
    assert_eq!(mails[0].user_id, caller);
    assert_eq!(mails[0].template_context["provider_name"], json!("MockIdP"));

    // Listed on the caller's own page.
    let (status, list, _) = call(
        &app,
        req("GET", "/api/v1/users/me/federation-links", &token, "", None),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(list["links"].as_array().unwrap().len(), 1);
    assert_eq!(list["providers"][0]["linkable_in_browser"], json!(true));
}

#[actix_rt::test]
async fn starting_a_link_requires_the_current_password() {
    let w = world().await;
    let caller = w.user(w.tenant_id, "alice", None).await;
    let token = w.token(caller, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &token, &idp, false).await;

    let (missing, ..) = start(
        &app,
        &token,
        &config_id,
        json!({ "current_password": null }),
    )
    .await;
    assert_eq!(missing, 400);
    let (wrong, ..) = start(
        &app,
        &token,
        &config_id,
        json!({ "current_password": "nope" }),
    )
    .await;
    assert_eq!(wrong, 401);
}

/// The state is bound to the account that started the link: another signed-in
/// account cannot complete it, and the attempt burns it.
#[actix_rt::test]
async fn another_accounts_session_cannot_complete_the_link() {
    let w = world().await;
    let alice = w.user(w.tenant_id, "alice", None).await;
    let mallory = w.user(w.tenant_id, "mallory", None).await;
    let alice_token = w.token(alice, w.tenant_id);
    let mallory_token = w.token(mallory, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &alice_token, &idp, false).await;

    let (_, started, cookies) = start(&app, &alice_token, &config_id, json!({})).await;
    idp.answer_code(
        "code-x",
        "sub-x",
        &query_param(started["authorize_url"].as_str().unwrap(), "nonce"),
    )
    .await;
    let complete = |token: &str| {
        req(
            "POST",
            "/api/v1/users/me/federation-links/complete",
            token,
            &cookies,
            Some(json!({ "state": started["state"], "code": "code-x" })),
        )
    };
    let (status, ..) = call(&app, complete(&mallory_token)).await;
    assert_eq!(status, 401, "another account's session is refused");
    assert_eq!(w.links_of(mallory).await, 0);
    let (status, ..) = call(&app, complete(&alice_token)).await;
    assert_eq!(status, 401, "the refused attempt burned the state");
    assert_eq!(w.links_of(alice).await, 0);
    assert!(
        w.audit_actions()
            .await
            .iter()
            .any(|a| a == "federation.identity_link_refused")
    );
}

#[actix_rt::test]
async fn a_replayed_link_state_is_refused() {
    let w = world().await;
    let caller = w.user(w.tenant_id, "alice", None).await;
    let token = w.token(caller, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &token, &idp, false).await;

    let (_, started, cookies) = start(&app, &token, &config_id, json!({})).await;
    idp.answer_code(
        "code-r",
        "sub-r",
        &query_param(started["authorize_url"].as_str().unwrap(), "nonce"),
    )
    .await;
    let body = json!({ "state": started["state"], "code": "code-r" });
    let path_ = "/api/v1/users/me/federation-links/complete";
    let (first, ..) = call(
        &app,
        req("POST", path_, &token, &cookies, Some(body.clone())),
    )
    .await;
    assert_eq!(first, 200);
    let (second, ..) = call(&app, req("POST", path_, &token, &cookies, Some(body))).await;
    assert_eq!(second, 401);
}

/// A link's `state` and `code` cannot be spent as a sign-in.
#[actix_rt::test]
async fn a_link_state_cannot_complete_a_sign_in() {
    let w = world().await;
    let caller = w.user(w.tenant_id, "alice", None).await;
    let token = w.token(caller, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &token, &idp, false).await;

    let (_, started, cookies) = start(&app, &token, &config_id, json!({})).await;
    idp.answer_code(
        "code-s",
        "sub-s",
        &query_param(started["authorize_url"].as_str().unwrap(), "nonce"),
    )
    .await;
    let r = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/auth/federation/oidc/callback")
        .insert_header(("Cookie", cookies.trim_start_matches("; ").to_owned()))
        .set_json(json!({ "state": started["state"], "code": "code-s" }))
        .to_request();
    let (status, body, set) = call(&app, r).await;
    assert_eq!(status, 401, "{body}");
    assert!(!set.contains("axiam_access"), "no session was issued");
    let users = w
        .count(
            "SELECT count() AS total FROM user WHERE $user_id != NONE",
            caller,
        )
        .await;
    assert_eq!(users, 1, "nobody was provisioned");
}

#[actix_rt::test]
async fn an_identity_linked_to_another_account_is_a_409() {
    let w = world().await;
    let alice = w.user(w.tenant_id, "alice", None).await;
    let bob = w.user(w.tenant_id, "bob", None).await;
    let token = w.token(alice, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &token, &idp, false).await;
    SurrealFederationLinkRepository::new(w.db.clone())
        .create(CreateFederationLink {
            tenant_id: w.tenant_id,
            user_id: bob,
            federation_config_id: config_id.parse().unwrap(),
            external_subject: "bobs-sub".into(),
            external_email: None,
        })
        .await
        .unwrap();

    let (status, body) = link(&app, &idp, &token, &config_id, "code-b", "bobs-sub").await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(w.links_of(alice).await, 0);
    assert_eq!(w.links_of(bob).await, 1);
    assert!(w.mail.of_type("federation_linked").is_empty());
    assert!(
        w.audit_actions()
            .await
            .iter()
            .any(|a| a == "federation.identity_link_refused")
    );
}

#[actix_rt::test]
async fn linking_the_same_identity_again_is_idempotent() {
    let w = world().await;
    let caller = w.user(w.tenant_id, "alice", None).await;
    let token = w.token(caller, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &token, &idp, false).await;

    let (s1, b1) = link(&app, &idp, &token, &config_id, "code-i1", "sub-i").await;
    let (s2, b2) = link(&app, &idp, &token, &config_id, "code-i2", "sub-i").await;
    assert_eq!((s1, s2), (200, 200));
    assert_eq!(b2["already_linked"], json!(true));
    assert_eq!(b1["link"]["id"], b2["link"]["id"]);
    assert_eq!(w.links_of(caller).await, 1);
    assert_eq!(
        w.mail.of_type("federation_linked").len(),
        1,
        "one mail, for the one link"
    );
}

// ---------------------------------------------------------------------------
// Unlink
// ---------------------------------------------------------------------------

/// The last-way-in rule, and the step-up in front of every unlink (review
/// L3). A federated-only account (no password of its own) cannot pass the
/// step-up at all: it is told to set a password first, and once it has, it
/// unlinks with that password.
#[actix_rt::test]
async fn unlinking_the_last_way_in_is_refused_and_otherwise_allowed() {
    let w = world().await;
    // A JIT-provisioned federated account that never set its own password.
    let jit = w.user(w.tenant_id, "jit", None).await;
    SurrealUserRepository::new(w.db.clone())
        .mark_federation_provisioned(w.tenant_id, jit)
        .await
        .unwrap();
    let token = w.token(jit, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &token, &idp, false).await;
    let repo = SurrealFederationLinkRepository::new(w.db.clone());
    let only = repo
        .create(CreateFederationLink {
            tenant_id: w.tenant_id,
            user_id: jit,
            federation_config_id: config_id.parse().unwrap(),
            external_subject: "jit-sub-1".into(),
            external_email: None,
        })
        .await
        .unwrap();
    let uri = format!("/api/v1/users/me/federation-links/{}", only.id);
    let with_password = Some(json!({ "current_password": PASSWORD }));
    let (status, body, _) =
        call(&app, req("DELETE", &uri, &token, "", with_password.clone())).await;
    assert_eq!(status, 409, "the only way in: {body}");
    assert_eq!(w.links_of(jit).await, 1);

    repo.create(CreateFederationLink {
        tenant_id: w.tenant_id,
        user_id: jit,
        federation_config_id: config_id.parse().unwrap(),
        external_subject: "jit-sub-2".into(),
        external_email: None,
    })
    .await
    .unwrap();
    let (status, body, _) =
        call(&app, req("DELETE", &uri, &token, "", with_password.clone())).await;
    assert_eq!(
        status, 403,
        "no password of its own: the step-up cannot be passed: {body}"
    );
    assert_eq!(w.links_of(jit).await, 2);

    // Once the account sets a password (here written as a reset would), it
    // passes the step-up with it.
    SurrealUserRepository::new(w.db.clone())
        .update(
            w.tenant_id,
            jit,
            UpdateUser {
                password_hash: Some(axiam_auth::password::hash_password(PASSWORD, None).unwrap()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let (status, body, _) = call(&app, req("DELETE", &uri, &token, "", with_password)).await;
    assert_eq!(status, 204, "another link remains: {body}");
    assert_eq!(w.links_of(jit).await, 1);
    assert!(
        w.audit_actions()
            .await
            .iter()
            .any(|a| a == "federation.identity_unlinked")
    );
}

/// An account with its own password may remove its only link, with that
/// password.
#[actix_rt::test]
async fn a_password_account_may_remove_its_only_link() {
    let w = world().await;
    let alice = w.user(w.tenant_id, "alice", None).await;
    let token = w.token(alice, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &token, &idp, false).await;
    // Written directly, as in the test above: the browser flow is covered by
    // the link tests, and this one is about the unlink rule alone.
    let only = SurrealFederationLinkRepository::new(w.db.clone())
        .create(CreateFederationLink {
            tenant_id: w.tenant_id,
            user_id: alice,
            federation_config_id: config_id.parse().unwrap(),
            external_subject: "sub-u".into(),
            external_email: None,
        })
        .await
        .unwrap();
    let uri = format!("/api/v1/users/me/federation-links/{}", only.id);
    let (status, ..) = call(
        &app,
        req(
            "DELETE",
            &uri,
            &token,
            "",
            Some(json!({ "current_password": PASSWORD })),
        ),
    )
    .await;
    assert_eq!(status, 204);
    assert_eq!(w.links_of(alice).await, 0);
}

/// Tenant isolation: another tenant's user neither sees nor removes a link,
/// and cannot be invited from this tenant.
#[actix_rt::test]
async fn links_and_invitations_are_tenant_isolated() {
    let w = world().await;
    let alice = w.user(w.tenant_id, "alice", None).await;
    let other_tenant = w.second_tenant().await;
    let eve = w.user(other_tenant, "eve", None).await;
    let alice_token = w.token(alice, w.tenant_id);
    let eve_token = w.token(eve, other_tenant);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &alice_token, &idp, false).await;
    let (_, linked) = link(&app, &idp, &alice_token, &config_id, "code-t", "sub-t").await;
    let link_id = linked["link"]["id"].as_str().unwrap();

    let (_, list, _) = call(
        &app,
        req(
            "GET",
            "/api/v1/users/me/federation-links",
            &eve_token,
            "",
            None,
        ),
    )
    .await;
    assert!(list["links"].as_array().unwrap().is_empty());
    assert!(
        list["providers"].as_array().unwrap().is_empty(),
        "a tenant-owned provider is not offered to another tenant"
    );
    let (status, ..) = call(
        &app,
        req(
            "DELETE",
            &format!("/api/v1/users/me/federation-links/{link_id}"),
            &eve_token,
            "",
            None,
        ),
    )
    .await;
    assert_eq!(status, 404);
    assert_eq!(w.links_of(alice).await, 1);

    // An administrator of the first tenant cannot invite the other tenant's user.
    let (status, ..) = call(
        &app,
        req(
            "POST",
            &format!("/api/v1/users/{eve}/federation-link-invitations"),
            &alice_token,
            "",
            Some(json!({ "federation_config_id": config_id })),
        ),
    )
    .await;
    assert_eq!(status, 404);
    // Nor start a link through a provider the caller's tenant does not have:
    // the same 404 as a provider that does not exist.
    let (status, ..) = start(&app, &eve_token, &config_id, json!({})).await;
    assert_eq!(status, 404);
    let (status, ..) = start(&app, &eve_token, &Uuid::new_v4().to_string(), json!({})).await;
    assert_eq!(status, 404);
}

// ---------------------------------------------------------------------------
// Administrator invitation
// ---------------------------------------------------------------------------

/// The invitation token carried by the mailed `action_url` (its fragment).
fn invitation_token(mail: &OutboundMailMessage) -> String {
    let url = mail.template_context["action_url"].as_str().unwrap();
    url.split("#invitation=").nth(1).unwrap().to_owned()
}

#[actix_rt::test]
async fn an_invitation_is_mailed_audited_single_use_and_leads_into_the_link_flow() {
    let w = world().await;
    let admin = w.user(w.tenant_id, "admin", None).await;
    let alice = w.user(w.tenant_id, "alice", None).await;
    let admin_token = w.token(admin, w.tenant_id);
    let alice_token = w.token(alice, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &admin_token, &idp, false).await;

    let (status, body, _) = call(
        &app,
        req(
            "POST",
            &format!("/api/v1/users/{alice}/federation-link-invitations"),
            &admin_token,
            "",
            Some(json!({ "federation_config_id": config_id })),
        ),
    )
    .await;
    assert_eq!(status, 201, "{body}");
    assert!(body.get("token").is_none(), "the secret is never returned");
    let mails = w.mail.of_type("federation_link_invitation");
    assert_eq!(mails.len(), 1);
    assert_eq!(mails[0].user_id, alice);
    assert!(
        mails[0].template_context["action_url"]
            .as_str()
            .unwrap()
            .contains(&format!("/link-provider?provider={config_id}#invitation="))
    );
    assert!(
        w.audit_actions()
            .await
            .iter()
            .any(|a| a == "federation.link_invitation_sent")
    );
    let secret = invitation_token(&mails[0]);

    // Another account cannot use it.
    let (status, ..) = start(
        &app,
        &admin_token,
        &config_id,
        json!({ "invitation_token": secret }),
    )
    .await;
    assert_eq!(status, 400, "the invitation is the invited user's only");

    // The invited user starts the flow with it, once.
    let (status, ..) = start(
        &app,
        &alice_token,
        &config_id,
        json!({ "invitation_token": secret }),
    )
    .await;
    assert_eq!(status, 200);
    let (status, ..) = start(
        &app,
        &alice_token,
        &config_id,
        json!({ "invitation_token": secret }),
    )
    .await;
    assert_eq!(status, 400, "single use");
    assert!(
        w.audit_actions()
            .await
            .iter()
            .any(|a| a == "federation.link_invitation_accepted")
    );
}

#[actix_rt::test]
async fn an_expired_invitation_is_refused() {
    let w = world().await;
    let admin = w.user(w.tenant_id, "admin", None).await;
    let alice = w.user(w.tenant_id, "alice", None).await;
    let admin_token = w.token(admin, w.tenant_id);
    let alice_token = w.token(alice, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &admin_token, &idp, false).await;
    let (status, ..) = call(
        &app,
        req(
            "POST",
            &format!("/api/v1/users/{alice}/federation-link-invitations"),
            &admin_token,
            "",
            Some(json!({ "federation_config_id": config_id })),
        ),
    )
    .await;
    assert_eq!(status, 201);
    let secret = invitation_token(&w.mail.of_type("federation_link_invitation")[0]);
    w.db.query("UPDATE federation_link_invitation SET expires_at = time::now() - 1s")
        .await
        .unwrap();
    let (status, ..) = start(
        &app,
        &alice_token,
        &config_id,
        json!({ "invitation_token": secret }),
    )
    .await;
    assert_eq!(status, 400);
}

#[actix_rt::test]
async fn inviting_needs_users_update() {
    let w = world().await;
    let admin = w.user(w.tenant_id, "admin", None).await;
    let alice = w.user(w.tenant_id, "alice", None).await;
    let admin_token = w.token(admin, w.tenant_id);
    let deny = app!(w, Arc::new(DenyAllAuthzChecker) as Arc<dyn AuthzChecker>);
    let (status, ..) = call(
        &deny,
        req(
            "POST",
            &format!("/api/v1/users/{alice}/federation-link-invitations"),
            &admin_token,
            "",
            Some(json!({ "federation_config_id": Uuid::new_v4() })),
        ),
    )
    .await;
    assert_eq!(status, 403);
    assert!(w.mail.of_type("federation_link_invitation").is_empty());
}

// ---------------------------------------------------------------------------
// Native ID-token link
// ---------------------------------------------------------------------------

async fn native<S>(
    app: &S,
    token: &str,
    config_id: &str,
    id_token: &str,
    nonce: &str,
    password: Option<&str>,
) -> (u16, Value)
where
    S: actix_web::dev::Service<
            actix_http::Request,
            Response = actix_web::dev::ServiceResponse,
            Error = actix_web::Error,
        >,
{
    let (status, body, _) = call(
        app,
        req(
            "POST",
            "/api/v1/users/me/federation-links/native",
            token,
            "",
            Some(json!({
                "provider": config_id,
                "id_token": id_token,
                "nonce": nonce,
                "current_password": password,
            })),
        ),
    )
    .await;
    (status, body)
}

#[actix_rt::test]
async fn a_native_id_token_links_once_and_is_then_spent() {
    let w = world().await;
    let caller = w.user(w.tenant_id, "alice", None).await;
    let token = w.token(caller, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &token, &idp, true).await;

    let id_token = idp.native_token("native-sub", "raw-nonce-1", json!({}));
    let (status, _) = native(&app, &token, &config_id, &id_token, "raw-nonce-1", None).await;
    assert_eq!(status, 400, "step-up required");
    let (status, body) = native(
        &app,
        &token,
        &config_id,
        &id_token,
        "raw-nonce-1",
        Some(PASSWORD),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["already_linked"], json!(false));
    assert_eq!(w.links_of(caller).await, 1);
    assert_eq!(w.mail.of_type("federation_linked").len(), 1);

    let (status, _) = native(
        &app,
        &token,
        &config_id,
        &id_token,
        "raw-nonce-1",
        Some(PASSWORD),
    )
    .await;
    assert_eq!(status, 400, "a replayed ID token is refused");
}

#[actix_rt::test]
async fn a_native_id_token_with_the_wrong_audience_expired_or_unlisted_is_refused() {
    let w = world().await;
    let caller = w.user(w.tenant_id, "alice", None).await;
    let token = w.token(caller, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &token, &idp, true).await;
    let now = now_secs();

    for (case, overrides) in [
        ("wrong audience", json!({ "aud": "someone-elses-app" })),
        ("expired", json!({ "exp": now - 3600, "iat": now - 3700 })),
        (
            "unlisted client id",
            json!({ "aud": WEB_CLIENT_ID, "azp": "unlisted-app" }),
        ),
    ] {
        let nonce = format!("nonce-{case}");
        let id_token = idp.native_token("native-sub", &nonce, overrides);
        let (status, body) =
            native(&app, &token, &config_id, &id_token, &nonce, Some(PASSWORD)).await;
        assert_eq!(status, 400, "{case}: {body}");
    }
    // A wrong nonce, too.
    let id_token = idp.native_token("native-sub", "the-real-nonce", json!({}));
    let (status, _) = native(
        &app,
        &token,
        &config_id,
        &id_token,
        "another-nonce",
        Some(PASSWORD),
    )
    .await;
    assert_eq!(status, 400, "wrong nonce");
    assert_eq!(w.links_of(caller).await, 0);
}

/// A provider that does not list app client IDs accepts no native link.
#[actix_rt::test]
async fn a_provider_without_native_trust_accepts_no_native_link() {
    let w = world().await;
    let caller = w.user(w.tenant_id, "alice", None).await;
    let token = w.token(caller, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &token, &idp, false).await;
    let id_token = idp.native_token("native-sub", "n1", json!({ "aud": WEB_CLIENT_ID }));
    let (status, _) = native(&app, &token, &config_id, &id_token, "n1", Some(PASSWORD)).await;
    assert_eq!(status, 400);
    assert_eq!(w.links_of(caller).await, 0);
}

// ===========================================================================
// U-bundle review follow-ups (2026-12-19)
// ===========================================================================

/// The password the stub directory accepts for the directory account.
const DIRECTORY_PASSWORD: &str = "directory-secret-42"; // gitleaks:allow
/// The directory entry the directory account is bound to.
const ENTRY: &str = "6f9619ff-8b86-d011-b42d-00c04fc964ff";

/// A directory that accepts exactly [`DIRECTORY_PASSWORD`], as [`ENTRY`].
struct OnePasswordDirectory;

impl DirectoryAuthenticator for OnePasswordDirectory {
    fn authenticate<'a>(
        &'a self,
        _tenant_id: Uuid,
        _login_name: &'a str,
        password: &'a str,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<DirectoryIdentity, DirectoryAuthError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            if password != DIRECTORY_PASSWORD {
                return Err(DirectoryAuthError::InvalidCredentials);
            }
            Ok(DirectoryIdentity {
                external_id: ENTRY.into(),
                dn: "uid=dora,ou=people,dc=example,dc=com".into(),
                username: Some("dora".into()),
                email: Some("dora@example.com".into()),
                display_name: None,
            })
        })
    }
}

/// An app whose auth service binds directory accounts to [`OnePasswordDirectory`].
macro_rules! directory_app {
    ($w:expr) => {
        app!(
            $w,
            Arc::new(AllowAllAuthzChecker) as Arc<dyn AuthzChecker>,
            |state: &mut AppState<TestDb>| {
                state.auth_service = state
                    .auth_service
                    .clone()
                    .with_directory_authenticator(Arc::new(OnePasswordDirectory));
            }
        )
    };
}

impl World {
    /// A directory account without any second factor: its local hash is the
    /// one it had before it was bound (`PASSWORD`), which must not count.
    async fn directory_user(&self, name: &str) -> Uuid {
        let id = self.user(self.tenant_id, name, None).await;
        SurrealUserRepository::new(self.db.clone())
            .mark_directory_account(self.tenant_id, id, ENTRY)
            .await
            .unwrap();
        id
    }

    /// Audit rows of `action`, newest last, with their metadata.
    async fn audit_rows(&self, action: &str) -> Vec<Value> {
        let mut res = self
            .db
            .query("SELECT action, metadata, outcome FROM audit_log WHERE action = $action")
            .bind(("action", action.to_owned()))
            .await
            .unwrap();
        res.take(0).unwrap()
    }

    async fn user_id_by_email(&self, email: &str) -> Uuid {
        let mut res = self
            .db
            .query("SELECT VALUE meta::id(id) FROM user WHERE email = $email")
            .bind(("email", email.to_owned()))
            .await
            .unwrap();
        let ids: Vec<String> = res.take(0).unwrap();
        ids.first()
            .unwrap_or_else(|| panic!("no user {email}"))
            .parse()
            .unwrap()
    }
}

/// A first-time federated sign-in through the public flow, which provisions a
/// federated-only account for `sub`. Returns that account's id.
async fn jit_sign_in<S>(app: &S, w: &World, idp: &Idp, config_id: &str, sub: &str) -> Uuid
where
    S: actix_web::dev::Service<
            actix_http::Request,
            Response = actix_web::dev::ServiceResponse,
            Error = actix_web::Error,
        >,
{
    let r = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/auth/federation/oidc/start")
        .set_json(json!({
            "org_id": w.org_id,
            "tenant_id": w.tenant_id,
            "federation_config_id": config_id,
            "redirect_uri": SPA_CALLBACK,
        }))
        .to_request();
    let (status, started, cookies) = call(app, r).await;
    assert_eq!(status, 200, "sign-in start: {started}");
    let code = format!("jit-code-{sub}");
    idp.answer_code(
        &code,
        sub,
        &query_param(started["authorize_url"].as_str().unwrap(), "nonce"),
    )
    .await;
    let r = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/auth/federation/oidc/callback")
        .insert_header(("Cookie", cookies.trim_start_matches("; ").to_owned()))
        .set_json(json!({ "state": started["state"], "code": code }))
        .to_request();
    let (status, body, _) = call(app, r).await;
    assert_eq!(status, 200, "sign-in callback: {body}");
    w.user_id_by_email(&format!("{sub}@idp.example")).await
}

// --- H1: the legacy pair takes a console sign-in only -----------------------

/// A token AXIAM minted for an OAuth2 client names the user, and the legacy
/// pair used to accept it: a relying party holding one of its users' tokens
/// could link an identity of its choosing to that user.
#[actix_rt::test]
async fn a_token_minted_for_an_oauth2_client_cannot_use_the_legacy_pair() {
    let w = world().await;
    let caller = w.user(w.tenant_id, "alice", None).await;
    let console = w.token(caller, w.tenant_id);
    let client_token = axiam_auth::token::issue_access_token_for_client(
        caller,
        w.tenant_id,
        w.org_id,
        &[],
        &w.auth,
        Uuid::new_v4().to_string(),
        axiam_auth::token::AUD_USER,
        None,
        None,
        Some("some-relying-party"),
        None,
        &[],
    )
    .unwrap();
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &console, &idp, false).await;

    let (status, body, _) = call(
        &app,
        req(
            "POST",
            "/api/v1/federation/oidc/authorize",
            &client_token,
            "",
            Some(json!({
                "config_id": config_id,
                "redirect_uri": SPA_CALLBACK,
                "state": "s",
                "nonce": "n",
                "current_password": PASSWORD,
            })),
        ),
    )
    .await;
    assert_eq!(status, 403, "authorize with a client's token: {body}");
    let (status, body, _) = call(
        &app,
        req(
            "POST",
            "/api/v1/federation/oidc/callback",
            &client_token,
            "",
            Some(json!({
                "config_id": config_id,
                "code": "c",
                "redirect_uri": SPA_CALLBACK,
                "state": "s",
                "nonce": "n",
            })),
        ),
    )
    .await;
    assert_eq!(status, 403, "callback with a client's token: {body}");
    assert_eq!(w.links_of(caller).await, 0);
}

/// A directory account without a second factor used to be exempt from the
/// step-up on every link path. It now proves its password by a directory bind:
/// a missing or wrong one is refused, the directory's is accepted.
#[actix_rt::test]
async fn a_directory_account_links_only_after_a_directory_bind() {
    let w = world().await;
    let dora = w.directory_user("dora").await;
    let token = w.token(dora, w.tenant_id);
    let idp = Idp::start().await;
    let app = directory_app!(w);
    let config_id = create_provider(&app, &w, &token, &idp, true).await;

    // Browser start.
    let (missing, ..) = start(
        &app,
        &token,
        &config_id,
        json!({ "current_password": null }),
    )
    .await;
    assert_eq!(missing, 400, "no password");
    let (stale, ..) = start(
        &app,
        &token,
        &config_id,
        json!({ "current_password": PASSWORD }),
    )
    .await;
    assert_eq!(
        stale, 401,
        "the local hash of a directory account does not count"
    );
    let (wrong, ..) = start(
        &app,
        &token,
        &config_id,
        json!({ "current_password": "nope" }),
    )
    .await;
    assert_eq!(wrong, 401, "a password the directory refuses");
    let (right, body, _) = start(
        &app,
        &token,
        &config_id,
        json!({ "current_password": DIRECTORY_PASSWORD }),
    )
    .await;
    assert_eq!(right, 200, "the directory's password: {body}");

    // Native link.
    let id_token = idp.native_token("dora-native", "dn-1", json!({}));
    let (status, body) = native(&app, &token, &config_id, &id_token, "dn-1", Some("nope")).await;
    assert_eq!(status, 401, "native, wrong directory password: {body}");
    assert_eq!(w.links_of(dora).await, 0);

    // Legacy authorize.
    let legacy = |password: &str| {
        req(
            "POST",
            "/api/v1/federation/oidc/authorize",
            &token,
            "",
            Some(json!({
                "config_id": config_id,
                "redirect_uri": SPA_CALLBACK,
                "state": "s",
                "nonce": "n",
                "current_password": password,
            })),
        )
    };
    let (status, body, _) = call(&app, legacy("nope")).await;
    assert_eq!(status, 401, "legacy, wrong directory password: {body}");
    let (status, body, _) = call(&app, legacy(DIRECTORY_PASSWORD)).await;
    assert_eq!(status, 200, "legacy, the directory's password: {body}");
}

/// An account with no password of its own (provisioned by a federated
/// sign-in, never set one) cannot pass the link step-up: it is refused with a
/// `403` that says to set a password first, never let through.
#[actix_rt::test]
async fn an_account_without_a_password_of_its_own_cannot_link() {
    let w = world().await;
    let admin = w.user(w.tenant_id, "admin", None).await;
    let admin_token = w.token(admin, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &admin_token, &idp, false).await;
    let fed = jit_sign_in(&app, &w, &idp, &config_id, "fed-only").await;
    let token = w.token(fed, w.tenant_id);

    let (status, body, _) = start(
        &app,
        &token,
        &config_id,
        json!({ "current_password": "anything" }),
    )
    .await;
    assert_eq!(status, 403, "{body}");
    assert!(
        body["message"]
            .as_str()
            .unwrap_or_default()
            .contains("password"),
        "says what to do: {body}"
    );
}

// --- M2: the provider is asked to show the account; the result names it ----

#[actix_rt::test]
async fn a_link_asks_the_provider_to_authenticate_again_and_names_the_linked_account() {
    let w = world().await;
    let caller = w.user(w.tenant_id, "alice", None).await;
    let token = w.token(caller, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &token, &idp, false).await;

    let (status, started, cookies) = start(&app, &token, &config_id, json!({})).await;
    assert_eq!(status, 200);
    let url = started["authorize_url"].as_str().unwrap();
    assert_eq!(query_param(url, "max_age"), "0", "{url}");
    assert_eq!(query_param(url, "prompt"), "login", "{url}");

    idp.answer_code("code-m", "sub-m", &query_param(url, "nonce"))
        .await;
    let (status, body, _) = call(
        &app,
        req(
            "POST",
            "/api/v1/users/me/federation-links/complete",
            &token,
            &cookies,
            Some(json!({ "state": started["state"], "code": "code-m" })),
        ),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["link"]["external_account"], json!("sub-m@idp.example"));

    let mails = w.mail.of_type("federation_linked");
    assert_eq!(mails.len(), 1);
    assert_eq!(
        mails[0].template_context["external_account"],
        json!("sub-m@idp.example")
    );
    let rows = w.audit_rows("federation.identity_linked").await;
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0]["metadata"]["external_account"],
        json!("sub-m@idp.example")
    );
}

// --- L3: unlink -----------------------------------------------------------

#[actix_rt::test]
async fn unlinking_needs_the_step_up_and_mails_the_owner() {
    let w = world().await;
    let alice = w.user(w.tenant_id, "alice", None).await;
    let token = w.token(alice, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &token, &idp, false).await;
    let (_, linked) = link(&app, &idp, &token, &config_id, "code-u1", "sub-u1").await;
    let uri = format!(
        "/api/v1/users/me/federation-links/{}",
        linked["link"]["id"].as_str().unwrap()
    );

    let (status, body, _) = call(&app, req("DELETE", &uri, &token, "", None)).await;
    assert_eq!(status, 400, "no password: {body}");
    let (status, body, _) = call(
        &app,
        req(
            "DELETE",
            &uri,
            &token,
            "",
            Some(json!({ "current_password": "nope" })),
        ),
    )
    .await;
    assert_eq!(status, 401, "wrong password: {body}");
    assert_eq!(w.links_of(alice).await, 1);
    assert!(w.mail.of_type("federation_unlinked").is_empty());

    let (status, body, _) = call(
        &app,
        req(
            "DELETE",
            &uri,
            &token,
            "",
            Some(json!({ "current_password": PASSWORD })),
        ),
    )
    .await;
    assert_eq!(status, 204, "{body}");
    assert_eq!(w.links_of(alice).await, 0);
    let mails = w.mail.of_type("federation_unlinked");
    assert_eq!(mails.len(), 1, "the owner is told");
    assert_eq!(mails[0].user_id, alice);
    assert_eq!(mails[0].template_context["provider_name"], json!("MockIdP"));
}

/// "Federated-only" used to be read from `metadata.provisioned_by`, which the
/// account's owner can rewrite. Rewriting it no longer releases the last link.
#[actix_rt::test]
async fn editing_ones_own_metadata_does_not_release_the_last_link() {
    let w = world().await;
    let admin = w.user(w.tenant_id, "admin", None).await;
    let admin_token = w.token(admin, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &admin_token, &idp, false).await;
    let fed = jit_sign_in(&app, &w, &idp, &config_id, "fed-meta").await;
    let token = w.token(fed, w.tenant_id);

    let (status, body, _) = call(
        &app,
        req(
            "PUT",
            &format!("/api/v1/users/{fed}"),
            &token,
            "",
            Some(json!({ "metadata": { "note": "mine" } })),
        ),
    )
    .await;
    assert_eq!(status, 200, "own metadata update: {body}");

    let (_, list, _) = call(
        &app,
        req("GET", "/api/v1/users/me/federation-links", &token, "", None),
    )
    .await;
    let link_id = list["links"][0]["id"].as_str().unwrap().to_owned();
    let (status, body, _) = call(
        &app,
        req(
            "DELETE",
            &format!("/api/v1/users/me/federation-links/{link_id}"),
            &token,
            "",
            Some(json!({ "current_password": "anything" })),
        ),
    )
    .await;
    assert_eq!(status, 409, "still the only way in: {body}");
    assert_eq!(w.links_of(fed).await, 1);
}

/// H-137 — nor does writing the old marker into one's own metadata make an
/// account federated-only: the metadata is not read at all.
#[actix_rt::test]
async fn a_marker_in_ones_own_metadata_counts_for_nothing() {
    let w = world().await;
    let local = w
        .user(
            w.tenant_id,
            "local",
            Some(json!({ "provisioned_by": "oidc_federation" })),
        )
        .await;
    let token = w.token(local, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &token, &idp, false).await;
    let link = SurrealFederationLinkRepository::new(w.db.clone())
        .create(CreateFederationLink {
            tenant_id: w.tenant_id,
            user_id: local,
            federation_config_id: config_id.parse().unwrap(),
            external_subject: "local-sub".into(),
            external_email: None,
        })
        .await
        .unwrap();
    let (status, body, _) = call(
        &app,
        req(
            "DELETE",
            &format!("/api/v1/users/me/federation-links/{}", link.id),
            &token,
            "",
            Some(json!({ "current_password": PASSWORD })),
        ),
    )
    .await;
    assert_eq!(status, 204, "the password is a way in: {body}");
}

/// An administrator's unlink keeps no last-way-in rule, and says so in its
/// audit row.
#[actix_rt::test]
async fn an_administrators_unlink_is_audited_and_says_the_last_way_in_rule_was_not_applied() {
    let w = world().await;
    let admin = w.user(w.tenant_id, "admin", None).await;
    let alice = w.user(w.tenant_id, "alice", None).await;
    let admin_token = w.token(admin, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &admin_token, &idp, false).await;
    let only = SurrealFederationLinkRepository::new(w.db.clone())
        .create(CreateFederationLink {
            tenant_id: w.tenant_id,
            user_id: alice,
            federation_config_id: config_id.parse().unwrap(),
            external_subject: "sub-admin-unlink".into(),
            external_email: None,
        })
        .await
        .unwrap();
    let (status, body, _) = call(
        &app,
        req(
            "DELETE",
            &format!("/api/v1/federation-links/{}", only.id),
            &admin_token,
            "",
            None,
        ),
    )
    .await;
    assert_eq!(status, 204, "{body}");
    let rows = w.audit_rows("federation.identity_unlinked").await;
    assert_eq!(rows.len(), 1, "audited");
    assert_eq!(rows[0]["metadata"]["by_administrator"], json!(true));
    assert_eq!(
        rows[0]["metadata"]["last_way_in_rule"],
        json!("not_applied")
    );
    assert_eq!(rows[0]["metadata"]["user_id"], json!(alice.to_string()));
}

// --- L4: the legacy authorize ----------------------------------------------

#[actix_rt::test]
async fn the_legacy_authorize_refuses_a_foreign_redirect_and_makes_its_own_state() {
    let w = world().await;
    let caller = w.user(w.tenant_id, "alice", None).await;
    let token = w.token(caller, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &token, &idp, false).await;
    let authorize = |redirect: &str| {
        req(
            "POST",
            "/api/v1/federation/oidc/authorize",
            &token,
            "",
            Some(json!({
                "config_id": config_id,
                "redirect_uri": redirect,
                "state": "caller-chosen-state",
                "nonce": "n",
                "current_password": PASSWORD,
            })),
        )
    };
    let (status, body, _) = call(&app, authorize("https://rp.example.com/cb")).await;
    assert_eq!(status, 400, "a redirect off this deployment: {body}");

    let (status, body, _) = call(&app, authorize(SPA_CALLBACK)).await;
    assert_eq!(status, 200, "{body}");
    let server_state = body["state"].as_str().expect("state returned").to_owned();
    assert_ne!(server_state, "caller-chosen-state");
    let url = body["url"].as_str().unwrap();
    assert_eq!(query_param(url, "state"), server_state);
    idp.answer_code("code-l4", "sub-l4", &query_param(url, "nonce"))
        .await;
    let callback = |state: &str| {
        req(
            "POST",
            "/api/v1/federation/oidc/callback",
            &token,
            "",
            Some(json!({
                "config_id": config_id,
                "code": "code-l4",
                "redirect_uri": SPA_CALLBACK,
                "state": state,
                "nonce": "n",
            })),
        )
    };
    let (status, ..) = call(&app, callback("caller-chosen-state")).await;
    assert_eq!(status, 401, "the caller's own value names no attempt");
    let (status, body, _) = call(&app, callback(&server_state)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["user_id"], json!(caller.to_string()));
    assert_eq!(body["external_account"], json!("sub-l4@idp.example"));
}

// --- L7 / L8: invitations --------------------------------------------------

async fn invite<S>(app: &S, admin_token: &str, user: Uuid, config_id: &str) -> (u16, Value)
where
    S: actix_web::dev::Service<
            actix_http::Request,
            Response = actix_web::dev::ServiceResponse,
            Error = actix_web::Error,
        >,
{
    let (status, body, _) = call(
        app,
        req(
            "POST",
            &format!("/api/v1/users/{user}/federation-link-invitations"),
            admin_token,
            "",
            Some(json!({ "federation_config_id": config_id })),
        ),
    )
    .await;
    (status, body)
}

/// A start that fails after the invitation was checked must not spend it.
#[actix_rt::test]
async fn a_start_that_fails_does_not_spend_the_invitation() {
    let w = world().await;
    let admin = w.user(w.tenant_id, "admin", None).await;
    let alice = w.user(w.tenant_id, "alice", None).await;
    let admin_token = w.token(admin, w.tenant_id);
    let alice_token = w.token(alice, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &admin_token, &idp, false).await;
    let (status, _) = invite(&app, &admin_token, alice, &config_id).await;
    assert_eq!(status, 201);
    let secret = invitation_token(&w.mail.of_type("federation_link_invitation")[0]);

    let set_enabled = |enabled: bool| {
        req(
            "PUT",
            &format!("/api/v1/federation-configs/{config_id}"),
            &admin_token,
            "",
            Some(json!({ "enabled": enabled })),
        )
    };
    let (status, ..) = call(&app, set_enabled(false)).await;
    assert_eq!(status, 200);
    let (status, ..) = start(
        &app,
        &alice_token,
        &config_id,
        json!({ "invitation_token": secret }),
    )
    .await;
    assert_eq!(status, 400, "the provider is disabled");

    let (status, ..) = call(&app, set_enabled(true)).await;
    assert_eq!(status, 200);
    let (status, body, _) = start(
        &app,
        &alice_token,
        &config_id,
        json!({ "invitation_token": secret }),
    )
    .await;
    assert_eq!(
        status, 200,
        "the invitation survived the failed start: {body}"
    );
}

#[actix_rt::test]
async fn a_new_invitation_revokes_the_earlier_unused_one() {
    let w = world().await;
    let admin = w.user(w.tenant_id, "admin", None).await;
    let alice = w.user(w.tenant_id, "alice", None).await;
    let admin_token = w.token(admin, w.tenant_id);
    let alice_token = w.token(alice, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &admin_token, &idp, false).await;
    for _ in 0..2 {
        let (status, body) = invite(&app, &admin_token, alice, &config_id).await;
        assert_eq!(status, 201, "{body}");
    }
    let mails = w.mail.of_type("federation_link_invitation");
    let (first, second) = (invitation_token(&mails[0]), invitation_token(&mails[1]));
    let (status, ..) = start(
        &app,
        &alice_token,
        &config_id,
        json!({ "invitation_token": first }),
    )
    .await;
    assert_eq!(status, 400, "the earlier invitation was revoked");
    let (status, ..) = start(
        &app,
        &alice_token,
        &config_id,
        json!({ "invitation_token": second }),
    )
    .await;
    assert_eq!(status, 200, "the newest one works");
}

#[actix_rt::test]
async fn invitations_to_one_user_are_capped_per_day() {
    let w = world().await;
    let admin = w.user(w.tenant_id, "admin", None).await;
    let alice = w.user(w.tenant_id, "alice", None).await;
    let bob = w.user(w.tenant_id, "bob", None).await;
    let admin_token = w.token(admin, w.tenant_id);
    let idp = Idp::start().await;
    let app = app!(w);
    let config_id = create_provider(&app, &w, &admin_token, &idp, false).await;
    for n in 0..5 {
        let (status, body) = invite(&app, &admin_token, alice, &config_id).await;
        assert_eq!(status, 201, "invitation {n}: {body}");
    }
    let (status, body) = invite(&app, &admin_token, alice, &config_id).await;
    assert_eq!(status, 429, "the sixth to one user in a day: {body}");
    assert_eq!(w.mail.of_type("federation_link_invitation").len(), 5);
    let (status, _) = invite(&app, &admin_token, bob, &config_id).await;
    assert_eq!(status, 201, "the cap is per invited user");
}

// --- L5: the signed-in SAML ACS links to the caller ------------------------

#[cfg(feature = "saml")]
mod saml_link {
    use super::*;
    use axiam_core::repository::{FederationLoginState, FederationLoginStateRepository};
    use base64::engine::general_purpose::STANDARD;

    const FIXTURES_DIR: &str = "../axiam-federation/tests/fixtures/saml";
    /// The `@InResponseTo` baked into `scd_valid_response.xml`.
    const FIXTURE_REQUEST_ID: &str = "_axiam-req-1";
    /// The `<Audience>` baked into the same fixture.
    const FIXTURE_SP_ENTITY_ID: &str = "https://sp.example.com";
    /// The ACS URL the fixture's signed `@Recipient` names.
    const FIXTURE_ACS_URL: &str = "https://sp.example.com/api/v1/federation/saml/acs";
    /// The fixture's `NameID`.
    const FIXTURE_NAME_ID: &str = "user@example.com";

    fn fixture(name: &str) -> String {
        let p = std::path::Path::new(FIXTURES_DIR).join(name);
        std::fs::read_to_string(&p)
            .unwrap_or_else(|e| panic!("failed to load SAML fixture {}: {e}", p.display()))
    }

    async fn saml_config(w: &World) -> Uuid {
        saml_config_in(w, w.tenant_id, true, false).await
    }

    async fn saml_config_in(w: &World, tenant_id: Uuid, enabled: bool, inheritable: bool) -> Uuid {
        let config_id = Uuid::new_v4();
        w.db.query(
            "CREATE type::record('federation_config', $id) SET \
             tenant_id = $tenant_id, provider = 'test-saml-idp', protocol = 'Saml', \
             metadata_url = 'https://idp.example.com/metadata', client_id = $client_id, \
             client_secret = '', attribute_map = {}, enabled = $enabled, \
             allow_tenant_inheritance = $inheritable, \
             allowed_algorithms = ['RS256'], idp_signing_cert_pem = $cert, \
             created_at = time::now(), updated_at = time::now()",
        )
        .bind(("id", config_id.to_string()))
        .bind(("tenant_id", tenant_id.to_string()))
        .bind(("enabled", enabled))
        .bind(("inheritable", inheritable))
        .bind(("client_id", FIXTURE_SP_ENTITY_ID.to_string()))
        .bind(("cert", fixture("signing_cert.pem")))
        .await
        .unwrap()
        .check()
        .unwrap();
        config_id
    }

    fn metadata_fetcher() -> axiam_federation::saml_metadata::MetadataFetcher {
        Arc::new(|_url: String| {
            Box::pin(async {
                Ok(r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.com/metadata"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://sso.idp.example.com/saml"/></md:IDPSSODescriptor></md:EntityDescriptor>"#.to_owned())
            })
        })
    }

    /// The row the signed-in `authn-request` writes for `user` when it issues
    /// the request the fixture answers.
    async fn issued_for(w: &World, user: Uuid, config_id: Uuid) {
        axiam_db::repository::SurrealFederationLoginStateRepository::new(w.db.clone())
            .insert(&FederationLoginState {
                state: format!("saml-link:{FIXTURE_REQUEST_ID}"),
                nonce: String::new(),
                tenant_id: w.tenant_id,
                federation_config_id: config_id,
                redirect_uri: String::new(),
                expires_at: chrono::Utc::now() + chrono::Duration::minutes(10),
                request_id: FIXTURE_REQUEST_ID.into(),
                code_verifier: None,
                idp_redirect_uri: Some(FIXTURE_ACS_URL.into()),
                browser_binding_hash: None,
                reauthenticate_after: None,
                link_user_id: Some(user),
            })
            .await
            .unwrap();
    }

    fn acs(token: &str, config_id: Uuid) -> actix_http::Request {
        req(
            "POST",
            "/api/v1/federation/saml/acs",
            token,
            "",
            Some(json!({
                "config_id": config_id,
                "saml_response": STANDARD.encode(fixture("scd_valid_response.xml")),
                "acs_url": FIXTURE_ACS_URL,
            })),
        )
    }

    fn authn(token: &str, config_id: Uuid) -> actix_http::Request {
        req(
            "POST",
            "/api/v1/federation/saml/authn-request",
            token,
            "",
            Some(json!({
                "config_id": config_id,
                "acs_url": FIXTURE_ACS_URL,
                "current_password": PASSWORD,
            })),
        )
    }

    async fn users(w: &World) -> u64 {
        w.count("SELECT id FROM user WHERE $user_id != NONE", Uuid::nil())
            .await
    }

    /// Before the review this provisioned (or linked) whoever the assertion
    /// named, for any signed-in caller, with no request issued to them.
    #[actix_rt::test]
    async fn an_assertion_answering_no_request_issued_to_the_caller_links_nothing() {
        let w = world().await;
        let alice = w.user(w.tenant_id, "alice", None).await;
        let token = w.token(alice, w.tenant_id);
        let config_id = saml_config(&w).await;
        let app = app!(w);
        let before = users(&w).await;
        let (status, body, _) = call(&app, acs(&token, config_id)).await;
        assert_eq!(status, 401, "{body}");
        assert_eq!(users(&w).await, before, "nobody provisioned");
        assert_eq!(w.links_of(alice).await, 0);
    }

    #[actix_rt::test]
    async fn the_asserted_identity_is_linked_to_the_caller_once() {
        let w = world().await;
        let alice = w.user(w.tenant_id, "alice", None).await;
        let token = w.token(alice, w.tenant_id);
        let config_id = saml_config(&w).await;
        issued_for(&w, alice, config_id).await;
        let app = app!(w);
        let before = users(&w).await;
        let (status, body, _) = call(&app, acs(&token, config_id)).await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["user_id"], json!(alice.to_string()));
        assert_eq!(body["newly_provisioned"], json!(false));
        assert_eq!(body["external_account"], json!(FIXTURE_NAME_ID));
        assert_eq!(w.links_of(alice).await, 1);
        assert_eq!(users(&w).await, before, "nobody provisioned");
        assert_eq!(w.mail.of_type("federation_linked").len(), 1);

        let (status, ..) = call(&app, acs(&token, config_id)).await;
        assert_eq!(status, 401, "the request id is spent");
    }

    #[actix_rt::test]
    async fn a_request_issued_to_another_account_is_refused_and_spent() {
        let w = world().await;
        let alice = w.user(w.tenant_id, "alice", None).await;
        let mallory = w.user(w.tenant_id, "mallory", None).await;
        let config_id = saml_config(&w).await;
        issued_for(&w, alice, config_id).await;
        let app = app!(w);
        let (status, body, _) = call(&app, acs(&w.token(mallory, w.tenant_id), config_id)).await;
        assert_eq!(status, 401, "{body}");
        let (status, ..) = call(&app, acs(&w.token(alice, w.tenant_id), config_id)).await;
        assert_eq!(status, 401, "burned by the refused attempt");
        assert_eq!(w.links_of(alice).await + w.links_of(mallory).await, 0);
    }

    #[actix_rt::test]
    async fn an_identity_linked_to_another_account_is_a_409() {
        let w = world().await;
        let alice = w.user(w.tenant_id, "alice", None).await;
        let bob = w.user(w.tenant_id, "bob", None).await;
        let config_id = saml_config(&w).await;
        SurrealFederationLinkRepository::new(w.db.clone())
            .create(CreateFederationLink {
                tenant_id: w.tenant_id,
                user_id: bob,
                federation_config_id: config_id,
                external_subject: FIXTURE_NAME_ID.into(),
                external_email: None,
            })
            .await
            .unwrap();
        issued_for(&w, alice, config_id).await;
        let app = app!(w);
        let (status, body, _) = call(&app, acs(&w.token(alice, w.tenant_id), config_id)).await;
        assert_eq!(status, 409, "{body}");
        assert_eq!(w.links_of(alice).await, 0);
    }

    #[actix_rt::test]
    async fn a_token_minted_for_an_oauth2_client_is_refused() {
        let w = world().await;
        let alice = w.user(w.tenant_id, "alice", None).await;
        let config_id = saml_config(&w).await;
        issued_for(&w, alice, config_id).await;
        let client_token = axiam_auth::token::issue_access_token_for_client(
            alice,
            w.tenant_id,
            w.org_id,
            &[],
            &w.auth,
            Uuid::new_v4().to_string(),
            axiam_auth::token::AUD_USER,
            None,
            None,
            Some("some-relying-party"),
            None,
            &[],
        )
        .unwrap();
        let app = app!(w);
        let (status, body, _) = call(&app, acs(&client_token, config_id)).await;
        assert_eq!(status, 403, "{body}");
        let (status, body, _) = call(
            &app,
            req(
                "POST",
                "/api/v1/federation/saml/authn-request",
                &client_token,
                "",
                Some(json!({
                    "config_id": config_id,
                    "acs_url": FIXTURE_ACS_URL,
                    "current_password": PASSWORD,
                })),
            ),
        )
        .await;
        assert_eq!(status, 403, "{body}");
    }

    /// The signed-in AuthnRequest needs the step-up, and records the request
    /// id for the caller (single use, consumed by the ACS above).
    #[actix_rt::test]
    async fn the_authn_request_needs_the_step_up_and_is_recorded_for_the_caller() {
        let w = world().await;
        let alice = w.user(w.tenant_id, "alice", None).await;
        let token = w.token(alice, w.tenant_id);
        let config_id = saml_config(&w).await;
        let fetcher = metadata_fetcher();
        let app = app!(
            w,
            Arc::new(AllowAllAuthzChecker) as Arc<dyn AuthzChecker>,
            move |state: &mut AppState<TestDb>| {
                state.federation.saml_federation_service = state
                    .federation
                    .saml_federation_service
                    .clone()
                    .with_metadata_fetcher(fetcher.clone());
            }
        );
        let authn = |password: Option<&str>| {
            req(
                "POST",
                "/api/v1/federation/saml/authn-request",
                &token,
                "",
                Some(json!({
                    "config_id": config_id,
                    "acs_url": FIXTURE_ACS_URL,
                    "current_password": password,
                })),
            )
        };
        let (status, body, _) = call(&app, authn(None)).await;
        assert_eq!(status, 400, "no step-up: {body}");
        let (status, body, _) = call(&app, authn(Some("nope"))).await;
        assert_eq!(status, 401, "wrong password: {body}");
        let (status, body, _) = call(&app, authn(Some(PASSWORD))).await;
        assert_eq!(status, 200, "{body}");
        let rows = w
            .count(
                "SELECT state FROM federation_login_state WHERE link_user_id = $user_id \
                 AND string::starts_with(state, 'saml-link:')",
                alice,
            )
            .await;
        assert_eq!(rows, 1, "the request is recorded for the caller");
    }

    /// The tenant that holds what `org_id` shares with its tenants.
    async fn organization_tenant(w: &World, org_id: Uuid) -> Uuid {
        let tenants = SurrealTenantRepository::new(w.db.clone());
        if let Ok(tenant) = tenants.get_organization_tenant(org_id).await {
            return tenant.id;
        }
        tenants
            .create(CreateTenant {
                organization_id: org_id,
                kind: TenantKind::Organization,
                name: "Organization".into(),
                slug: "organization".into(),
                metadata: None,
            })
            .await
            .unwrap()
            .id
    }

    /// H-138: a provider the tenant inherits is linked like its own: the
    /// request is built, and the assertion that answers it binds to the
    /// account that started it, in that account's tenant.
    #[actix_rt::test]
    async fn h138_an_inherited_provider_is_linked_to_the_caller() {
        let w = world().await;
        let alice = w.user(w.tenant_id, "alice", None).await;
        let bob = w.user(w.tenant_id, "bob", None).await;
        let token = w.token(alice, w.tenant_id);
        let org_tenant = organization_tenant(&w, w.org_id).await;
        let config_id = saml_config_in(&w, org_tenant, true, true).await;
        let fetcher = metadata_fetcher();
        let app = app!(
            w,
            Arc::new(AllowAllAuthzChecker) as Arc<dyn AuthzChecker>,
            move |state: &mut AppState<TestDb>| {
                state.federation.saml_federation_service = state
                    .federation
                    .saml_federation_service
                    .clone()
                    .with_metadata_fetcher(fetcher.clone());
            }
        );
        let started = call(&app, authn(&token, config_id)).await;

        // The assertion alone, so that both halves show on the unfixed code.
        issued_for(&w, alice, config_id).await;
        let (status, body, _) = call(&app, acs(&w.token(bob, w.tenant_id), config_id)).await;
        assert_eq!(status, 401, "another account's request: {body}");
        assert_eq!((w.links_of(alice).await, w.links_of(bob).await), (0, 0));
        issued_for(&w, alice, config_id).await;
        let linked = call(&app, acs(&token, config_id)).await;
        assert_eq!(
            (started.0, linked.0),
            (200, 200),
            "start: {}; assertion: {}",
            started.1,
            linked.1
        );
        assert_eq!(linked.1["user_id"], json!(alice.to_string()));
        assert_eq!(w.links_of(alice).await, 1);
        let in_tenant = w
            .count(
                &format!(
                    "SELECT id FROM federation_link WHERE user_id = $user_id \
                     AND tenant_id = '{}'",
                    w.tenant_id
                ),
                alice,
            )
            .await;
        assert_eq!(in_tenant, 1, "the link lives in the account's tenant");
    }

    /// H-138: what the sign-in page would not offer stays a `404` that does
    /// not tell why, on both halves.
    #[actix_rt::test]
    async fn h138_a_provider_the_tenant_does_not_inherit_is_a_uniform_404() {
        let w = world().await;
        let alice = w.user(w.tenant_id, "alice", None).await;
        let token = w.token(alice, w.tenant_id);
        let org_tenant = organization_tenant(&w, w.org_id).await;
        let foreign_org = SurrealOrganizationRepository::new(w.db.clone())
            .create(CreateOrganization {
                name: "Foreign".into(),
                slug: "foreign".into(),
                metadata: None,
            })
            .await
            .unwrap()
            .id;
        let foreign_tenant = organization_tenant(&w, foreign_org).await;
        let sibling = w.second_tenant().await;
        let unavailable = [
            (
                "disabled",
                saml_config_in(&w, org_tenant, false, true).await,
            ),
            (
                "not shared",
                saml_config_in(&w, org_tenant, true, false).await,
            ),
            (
                "foreign",
                saml_config_in(&w, foreign_tenant, true, true).await,
            ),
            ("sibling's", saml_config_in(&w, sibling, true, true).await),
            ("unknown", Uuid::new_v4()),
        ];
        let app = app!(w);
        for (case, config_id) in unavailable {
            issued_for(&w, alice, config_id).await;
            for (half, request) in [
                ("start", authn(&token, config_id)),
                ("assertion", acs(&token, config_id)),
            ] {
                let (status, body, _) = call(&app, request).await;
                assert_eq!(status, 404, "{case}, {half}: {body}");
                assert_eq!(
                    body.to_string().replace(&config_id.to_string(), "ID"),
                    json!({
                        "error": "not_found",
                        "message": "Entity not found: federation_config with id ID",
                    })
                    .to_string(),
                    "{case}, {half}"
                );
            }
        }
        assert_eq!(w.links_of(alice).await, 0);
    }
}
