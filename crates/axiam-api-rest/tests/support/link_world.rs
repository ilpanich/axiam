//! The world of the account-linking tests: an organization with a tenant, a
//! mock OpenID Connect and OAuth2 provider, an app over the in-memory
//! database, and the requests of the browser flows.
//!
//! The names the `app!` macros use are re-exported, so a test file needs
//! `#[macro_use] mod link_world; use link_world::*;`.

#![allow(dead_code, unused_imports, unused_macros)]

pub use std::net::SocketAddr;
pub use std::sync::{Arc, Mutex};
pub use std::time::{SystemTime, UNIX_EPOCH};

pub use actix_web::{App, test, web};
pub use axiam_api_rest::RateLimitConfig;
pub use axiam_api_rest::authz::{AllowAllAuthzChecker, AuthzChecker, DenyAllAuthzChecker};
pub use axiam_api_rest::register_api_v1_routes;
pub use axiam_api_rest::state::AppState;
pub use axiam_auth::config::AuthConfig;
pub use axiam_auth::token::issue_access_token;
pub use axiam_core::error::AxiamResult;
pub use axiam_core::models::directory::{
    DirectoryAuthError, DirectoryAuthenticator, DirectoryIdentity,
};
pub use axiam_core::models::federation::CreateFederationLink;
pub use axiam_core::models::mail::OutboundMailMessage;
pub use axiam_core::models::organization::CreateOrganization;
pub use axiam_core::models::tenant::{CreateTenant, TenantKind};
pub use axiam_core::models::user::{CreateUser, UpdateUser};
pub use axiam_core::repository::{
    FederationLinkRepository, MailPublisher, OrganizationRepository, TenantRepository,
    UserRepository,
};
pub use axiam_db::repository::{
    SurrealFederationLinkRepository, SurrealOrganizationRepository, SurrealTenantRepository,
    SurrealUserRepository,
};
pub use axiam_federation::jwks_cache::JwksCache;
pub use axiam_federation::oidc::OidcFederationService;
pub use base64::Engine;
pub use base64::engine::general_purpose::URL_SAFE_NO_PAD;
pub use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
pub use rsa::PrivateKey;
pub use rsa::pkcs1::EncodeRsaPrivateKey;
pub use rsa::traits::PublicKeyParts;
pub use serde_json::{Value, json};
pub use sha2::{Digest, Sha256};
pub use surrealdb::Surreal;
pub use surrealdb::engine::local::Mem;
pub use uuid::Uuid;
pub use wiremock::matchers::{body_string_contains, header, method, path};
pub use wiremock::{Mock, ResponseTemplate};

use axiam_test_support::MockServer;

pub type TestDb = surrealdb::engine::local::Db;

pub const TEST_PEER: &str = "127.0.0.1:12345";
pub const CSRF_TOKEN: &str = "test-csrf-token";
/// The password the fixture accounts are created with.
pub fn fixture_password() -> &'static str {
    static VALUE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    VALUE.get_or_init(axiam_test_support::test_password)
}

/// The password an account without one sets by reset mail.
pub fn first_password() -> &'static str {
    static VALUE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    VALUE.get_or_init(axiam_test_support::other_password)
}
/// Test-only AES-256-GCM key — not a secret. gitleaks:allow
pub fn fed_enc_key() -> [u8; 32] {
    static KEY: std::sync::OnceLock<[u8; 32]> = std::sync::OnceLock::new();
    *KEY.get_or_init(rand::random)
}
pub const KID: &str = "mock-idp-kid";
pub const WEB_CLIENT_ID: &str = "mock-idp-client";
pub const APP_CLIENT_ID: &str = "com.example.app";
pub const SPA_CALLBACK: &str = "https://spa.example.com/auth/sso/callback";

// ---------------------------------------------------------------------------
// Mock provider
// ---------------------------------------------------------------------------

pub struct Idp {
    pub server: MockServer,
    pub key: EncodingKey,
}

impl Idp {
    pub async fn start() -> Self {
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

    pub fn issuer(&self) -> String {
        self.server.uri()
    }

    pub fn sign(&self, claims: &Value) -> String {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(KID.into());
        encode(&header, claims, &self.key).unwrap()
    }

    /// The provider answers `code` with an ID token for `sub`, bound to `nonce`.
    pub async fn answer_code(&self, code: &str, sub: &str, nonce: &str) {
        self.answer_code_with(code, sub, nonce, json!({})).await;
    }

    /// [`Self::answer_code`] with further or other claims.
    pub async fn answer_code_with(&self, code: &str, sub: &str, nonce: &str, extra: Value) {
        let now = now_secs();
        let mut claims = json!({
            "sub": sub,
            "iss": self.issuer(),
            "aud": WEB_CLIENT_ID,
            "exp": now + 3600,
            "iat": now,
            "nonce": nonce,
            "email": format!("{sub}@idp.example"),
        });
        for (k, v) in extra.as_object().unwrap() {
            claims[k] = v.clone();
        }
        let id_token = self.sign(&claims);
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

    /// The plain OAuth2 side answers `code` with the account `sub`.
    pub async fn answer_oauth2_code(&self, code: &str, sub: &str) {
        let access_token = format!("at-{sub}");
        Mock::given(method("POST"))
            .and(path("/oauth/token"))
            .and(body_string_contains(format!("code={code}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "access_token": access_token, "token_type": "Bearer",
            })))
            .mount(&self.server)
            .await;
        Mock::given(method("GET"))
            .and(path("/userinfo"))
            .and(header("Authorization", format!("Bearer {access_token}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "sub": sub,
                "email": format!("{sub}@idp.example"),
                "email_verified": true,
            })))
            .mount(&self.server)
            .await;
    }

    /// A native ID token issued to the app.
    pub fn native_token(&self, sub: &str, raw_nonce: &str, overrides: Value) -> String {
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

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

// ---------------------------------------------------------------------------
// App
// ---------------------------------------------------------------------------

#[derive(Clone, Default)]
pub struct RecordingPublisher {
    pub sent: Arc<Mutex<Vec<OutboundMailMessage>>>,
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
    pub fn of_type(&self, wire: &str) -> Vec<OutboundMailMessage> {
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
pub fn auth_config() -> AuthConfig {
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
        federation_encryption_key: Some(fed_enc_key()),
        ..AuthConfig::default()
    }
}

pub struct World {
    pub db: Surreal<TestDb>,
    pub auth: AuthConfig,
    pub org_id: Uuid,
    pub tenant_id: Uuid,
    pub mail: RecordingPublisher,
}

pub async fn world() -> World {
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
    pub async fn user(&self, tenant_id: Uuid, name: &str, metadata: Option<Value>) -> Uuid {
        SurrealUserRepository::new(self.db.clone())
            .create(CreateUser {
                tenant_id,
                username: name.into(),
                email: format!("{name}@example.com"),
                password: fixture_password().into(),
                metadata,
            })
            .await
            .unwrap()
            .id
    }

    pub async fn second_tenant(&self) -> Uuid {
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

    pub fn token(&self, user_id: Uuid, tenant_id: Uuid) -> String {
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
    pub async fn count(&self, query: &str, user_id: Uuid) -> u64 {
        let mut res = self
            .db
            .query(query.to_owned())
            .bind(("user_id", user_id.to_string()))
            .await
            .unwrap();
        let rows: Vec<Value> = res.take(0).unwrap();
        rows.len() as u64
    }

    pub async fn links_of(&self, user_id: Uuid) -> u64 {
        self.count(
            "SELECT user_id FROM federation_link WHERE user_id = $user_id",
            user_id,
        )
        .await
    }

    pub async fn audit_actions(&self) -> Vec<String> {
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
                            fed_enc_key().into(),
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
pub fn req(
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

pub async fn call<S>(app: &S, r: actix_http::Request) -> (u16, Value, String)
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
pub async fn create_provider<S>(app: &S, w: &World, admin: &str, idp: &Idp, native: bool) -> String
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

/// Create a plain OAuth2 provider named `name` through the admin API.
pub async fn create_oauth2_provider<S>(app: &S, admin: &str, idp: &Idp, name: &str) -> String
where
    S: actix_web::dev::Service<
            actix_http::Request,
            Response = actix_web::dev::ServiceResponse,
            Error = actix_web::Error,
        >,
{
    let base = idp.issuer();
    let body = json!({
        "provider": name,
        "provider_kind": "generic_oauth2",
        "provider_slug": name.to_lowercase(),
        "protocol": "OAuth2",
        "scopes": ["profile", "email"],
        "client_id": WEB_CLIENT_ID,
        "client_secret": Uuid::new_v4().to_string(),
        "authorization_endpoint": format!("{base}/oauth/authorize"),
        "token_endpoint": format!("{base}/oauth/token"),
        "userinfo_endpoint": format!("{base}/userinfo"),
    });
    let (status, created, _) = call(
        app,
        req("POST", "/api/v1/federation-configs", admin, "", Some(body)),
    )
    .await;
    assert_eq!(status, 201, "provider create: {created}");
    created["id"].as_str().unwrap().to_owned()
}

/// Create Sign in with Apple, which posts its answer to this server.
pub async fn create_apple<S>(app: &S, admin: &str, idp: &Idp) -> String
where
    S: actix_web::dev::Service<
            actix_http::Request,
            Response = actix_web::dev::ServiceResponse,
            Error = actix_web::Error,
        >,
{
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let body = json!({
        "provider": "Apple",
        "provider_kind": "apple",
        "protocol": "OidcConnect",
        "metadata_url": format!("{}/.well-known/openid-configuration", idp.issuer()),
        "client_id": WEB_CLIENT_ID,
        "client_secret": key.serialize_pem(),
        "apple_team_id": "TEAM123456",
        "apple_key_id": "KEY1234567",
    });
    let r = req("POST", "/api/v1/federation-configs", admin, "", Some(body));
    let (status, created, _) = call(app, r).await;
    assert_eq!(status, 201, "{created}");
    created["id"].as_str().unwrap().to_owned()
}

pub fn query_param(url: &str, name: &str) -> String {
    url::Url::parse(url)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
        .unwrap_or_else(|| panic!("{name} missing from {url}"))
}

/// The provider id at the end of the callback URL a started flow sent to the
/// provider, which the callback page passes back (T-65). `null` for the shared
/// URL.
pub fn callback_id(started: &Value) -> Value {
    let url = started["authorize_url"]
        .as_str()
        .or(started["url"].as_str())
        .unwrap();
    let sent = query_param(url, "redirect_uri");
    json!(
        sent.rsplit('/')
            .next()
            .and_then(|id| id.parse::<Uuid>().ok())
    )
}

/// Start a console browser link; returns `(status, body, cookies)`.
pub async fn start<S>(app: &S, token: &str, config_id: &str, extra: Value) -> (u16, Value, String)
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
        "current_password": fixture_password(),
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
pub async fn link<S>(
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
            Some(json!({ "state": started["state"], "code": code, "callback_config_id": callback_id(&started) })),
        ),
    )
    .await;
    (status, body)
}

/// The password the stub directory accepts for the directory account.
pub fn directory_password() -> &'static str {
    static VALUE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    VALUE.get_or_init(axiam_test_support::other_password)
}
/// The directory entry the directory account is bound to.
pub const ENTRY: &str = "6f9619ff-8b86-d011-b42d-00c04fc964ff";

/// A directory that accepts exactly [`directory_password()`], as [`ENTRY`].
pub struct OnePasswordDirectory;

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
            if password != directory_password() {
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
    /// one it had before it was bound (`fixture_password()`), which must not count.
    pub async fn directory_user(&self, name: &str) -> Uuid {
        let id = self.user(self.tenant_id, name, None).await;
        SurrealUserRepository::new(self.db.clone())
            .mark_directory_account(self.tenant_id, id, ENTRY)
            .await
            .unwrap();
        id
    }

    /// Audit rows of `action`, newest last, with their metadata.
    pub async fn audit_rows(&self, action: &str) -> Vec<Value> {
        let mut res = self
            .db
            .query("SELECT action, metadata, outcome FROM audit_log WHERE action = $action")
            .bind(("action", action.to_owned()))
            .await
            .unwrap();
        res.take(0).unwrap()
    }

    pub async fn user_id_by_email(&self, email: &str) -> Uuid {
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
pub async fn jit_sign_in<S>(app: &S, w: &World, idp: &Idp, config_id: &str, sub: &str) -> Uuid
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
        .set_json(json!({ "state": started["state"], "code": code, "callback_config_id": callback_id(&started) }))
        .to_request();
    let (status, body, _) = call(app, r).await;
    assert_eq!(status, 200, "sign-in callback: {body}");
    w.user_id_by_email(&format!("{sub}@idp.example")).await
}

impl World {
    /// An account a provider created, without a password of its own and
    /// without a link.
    pub async fn federated_user(&self, name: &str) -> Uuid {
        let id = self.user(self.tenant_id, name, None).await;
        SurrealUserRepository::new(self.db.clone())
            .mark_federation_provisioned(self.tenant_id, id)
            .await
            .unwrap();
        id
    }

    /// Link `sub` at the provider to the account, as a sign-in would have.
    pub async fn add_link(&self, user_id: Uuid, config_id: &str, sub: &str) -> Uuid {
        SurrealFederationLinkRepository::new(self.db.clone())
            .create(CreateFederationLink {
                tenant_id: self.tenant_id,
                user_id,
                federation_config_id: config_id.parse().unwrap(),
                external_subject: sub.into(),
                external_email: None,
            })
            .await
            .unwrap()
            .id
    }

    /// The person followed AXIAM's own verification mail.
    pub async fn verify_email(&self, user_id: Uuid) {
        SurrealUserRepository::new(self.db.clone())
            .update(
                self.tenant_id,
                user_id,
                UpdateUser {
                    email_verified_at: Some(Some(chrono::Utc::now())),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
    }

    /// The account's password is set by "Forgot password", end to end.
    pub async fn reset_password<S>(&self, app: &S, email: &str, password: &str)
    where
        S: actix_web::dev::Service<
                actix_http::Request,
                Response = actix_web::dev::ServiceResponse,
                Error = actix_web::Error,
            >,
    {
        let body = json!({ "tenant_id": self.tenant_id, "email": email });
        let (status, ..) = call(app, req("POST", "/api/v1/auth/reset", "", "", Some(body))).await;
        assert_eq!(status, 200);
        // The mail follows the answer.
        for _ in 0..500 {
            if !self.mail.of_type("password_reset").is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let mails = self.mail.of_type("password_reset");
        let body = json!({
            "tenant_id": self.tenant_id,
            "token": mails.last().expect("a reset mail").template_context["token"],
            "new_password": password,
        });
        let r = req("POST", "/api/v1/auth/reset/confirm", "", "", Some(body));
        let (status, body, _) = call(app, r).await;
        assert_eq!(status, 200, "{body}");
    }
}
