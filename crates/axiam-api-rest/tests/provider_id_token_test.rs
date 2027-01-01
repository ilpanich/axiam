//! G-A (W2.3) — native sign-in with a provider ID token, end to end through
//! the real token endpoint.
//!
//! What only exists once the grant is mounted: that an ID token a federation
//! provider issued to a *native app* — signed by the provider's key, served
//! from its JWKS — buys the client's ordinary sign-in token set, that the
//! token set behaves as every other sign-in's does (UserInfo, refresh
//! rotation, client binding, DPoP), and that every refusal is the one answer
//! the design promises. The verification rules themselves are proved one by
//! one in `axiam-federation`'s `native_login` tests; the gate, scope and
//! consent decisions in `axiam-oauth2`'s `provider_id_token` tests. This file
//! is about the seam.
//!
//! # The stub IdP
//!
//! Ed25519, served over loopback by wiremock — the harness X4's
//! `external_token_exchange_test.rs` uses, with the SSRF guard's
//! `allow_private_networks` seam so discovery and the JWKS fetch can reach it.

use std::net::SocketAddr;
use std::sync::Arc;

use actix_web::{App, test, web};
use axiam_api_rest::authz::{AllowAllAuthzChecker, AuthzChecker};
use axiam_api_rest::state::AppState;
use axiam_api_rest::{
    RateLimitConfig, RouteOptions, SessionValidator, register_api_v1_routes_with,
};
use axiam_auth::config::AuthConfig;
use axiam_core::models::audit::AuditLogEntry;
use axiam_core::models::federation::{
    CreateFederationConfig, FederationProtocol, NativeLoginTrust, ProviderKind,
};
use axiam_core::models::oauth2_client::{
    AuthnRequestParamsMode, ClientAuthMethod, ClientProfile, CreateOAuth2Client, ManagedBy,
};
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::reactor::{DynReactorGate, ReactorOutcome, SharedReactorGate};
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::repository::{
    AuditLogFilter, AuditLogRepository, FederationConfigRepository, OAuth2ClientRepository,
    OrganizationRepository, Pagination, TenantRepository,
};
use axiam_db::repository::{
    SurrealFederationConfigRepository, SurrealOAuth2ClientRepository,
    SurrealOrganizationRepository, SurrealSessionRepository, SurrealTenantRepository,
};
use axiam_federation::jwks_cache::JwksCache;
use axiam_federation::oidc::OidcFederationService;
use axiam_oauth2::provider_id_token::{
    NATIVE_LOGIN_AUDIT_ACTION, PROVIDER_ID_TOKEN_GRANT_TYPE, PUBLIC_REFUSAL_DESCRIPTION,
};
use axiam_test_support::MockServer;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde_json::{Value, json};
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;
use wiremock::matchers::{method, path};
use wiremock::{Mock, ResponseTemplate};

type TestDb = surrealdb::engine::local::Db;

const TEST_PEER: &str = "127.0.0.1:34611";
/// Test-only AES-256-GCM key (32 bytes of 0x2b) — not a secret. gitleaks:allow
const TEST_FED_ENC_KEY: [u8; 32] = [0x2b; 32];
const ISSUER: &str = "https://id.test.example";
const KID: &str = "idp-key-1";
/// The native app's client ID at the provider — the only audience listed.
const IOS: &str = "com.example.ios";
/// The provider's web client ID: configured, but not listed for native use.
const WEB: &str = "web-client";
const SLUG: &str = "acme";
const OFF_SLUG: &str = "acme-browser-only";

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

fn test_auth_config(tenant_issuer_paths: bool) -> AuthConfig {
    let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("ed25519");
    AuthConfig {
        jwt_private_key_pem: kp.serialize_pem(),
        jwt_public_key_pem: kp.public_key_pem(),
        access_token_lifetime_secs: 900,
        jwt_issuer: "axiam-test".into(),
        oauth2_issuer_url: ISSUER.into(),
        sso_spa_origins: Vec::new(),
        federation_encryption_key: Some(TEST_FED_ENC_KEY),
        tenant_issuer_paths,
        ..AuthConfig::default()
    }
}

// ---------------------------------------------------------------------------
// The stub IdP and its keys
// ---------------------------------------------------------------------------

/// An Ed25519 keypair, as an encoding key and its public JWK.
struct Ed25519Key {
    encoding: EncodingKey,
    jwk: Value,
}

impl Ed25519Key {
    fn generate(kid: Option<&str>) -> Self {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("ed25519");
        let encoding = EncodingKey::from_ed_pem(kp.serialize_pem().as_bytes()).expect("key");
        let raw = kp.public_key_raw();
        let x = URL_SAFE_NO_PAD.encode(&raw[raw.len() - 32..]);
        let mut jwk = json!({ "kty": "OKP", "crv": "Ed25519", "x": x });
        if let Some(kid) = kid {
            jwk["kid"] = json!(kid);
            jwk["use"] = json!("sig");
        }
        Self { encoding, jwk }
    }
}

// ---------------------------------------------------------------------------
// Fixture
// ---------------------------------------------------------------------------

struct Fixture {
    db: Surreal<TestDb>,
    tenant_id: Uuid,
    provider_id: Uuid,
    issuer: String,
    key: Ed25519Key,
    /// Held so that the provider serves for as long as the fixture lives.
    _idp: MockServer,
}

async fn setup() -> Fixture {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();

    let key = Ed25519Key::generate(Some(KID));
    let idp = MockServer::start().await;
    let issuer = idp.uri();
    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/authorize"),
            "token_endpoint": format!("{issuer}/token"),
            "jwks_uri": format!("{issuer}/jwks"),
        })))
        .mount(&idp)
        .await;
    Mock::given(method("GET"))
        .and(path("/jwks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "keys": [key.jwk] })))
        .mount(&idp)
        .await;

    let org = SurrealOrganizationRepository::new(db.clone())
        .create(CreateOrganization {
            name: "G-A Org".into(),
            slug: format!("org-{}", Uuid::new_v4().simple()),
            metadata: None,
        })
        .await
        .unwrap();
    let tenant = SurrealTenantRepository::new(db.clone())
        .create(CreateTenant {
            organization_id: org.id,
            kind: TenantKind::Standard,
            name: "G-A Tenant".into(),
            slug: "tenant-ga".into(),
            metadata: None,
        })
        .await
        .unwrap();

    let provider = |slug: &str, native_enabled: bool| CreateFederationConfig {
        id: None,
        encrypted_client_secret: None,
        tenant_id: tenant.id,
        provider: format!("Acme ({slug})"),
        protocol: FederationProtocol::OidcConnect,
        metadata_url: Some(format!("{issuer}/.well-known/openid-configuration")),
        client_id: WEB.into(),
        client_secret: "web-secret".into(),
        attribute_map: None,
        idp_signing_cert_pem: None,
        allowed_algorithms: Some(vec!["EdDSA".into()]),
        native_login: Some(NativeLoginTrust {
            enabled: native_enabled,
            client_ids: vec![IOS.into()],
            max_token_age_secs: 300,
        }),
        token_exchange: None,
        provider_kind: Some(ProviderKind::GenericOidc),
        provider_slug: Some(slug.into()),
        allow_tenant_inheritance: None,
        scopes: None,
        authorization_endpoint: None,
        token_endpoint: None,
        userinfo_endpoint: None,
        allowed_issuer_tenants: None,
        apple_team_id: None,
        apple_key_id: None,
        require_pkce: None,
        button_icon: None,
        allow_sha1_signatures: None,
        manages_accounts: None,
        idp_metadata_signing_cert_pem: None,
        idp_entity_id: None,
        extra_acs_urls: None,
    };
    let configs = SurrealFederationConfigRepository::new(db.clone());
    let enabled = configs.create(provider(SLUG, true)).await.unwrap();
    configs.create(provider(OFF_SLUG, false)).await.unwrap();

    Fixture {
        db,
        tenant_id: tenant.id,
        provider_id: enabled.id,
        issuer,
        key,
        _idp: idp,
    }
}

/// Register an OAuth2 client; `tweak` adjusts the registration first.
async fn client(
    f: &Fixture,
    name: &str,
    method: ClientAuthMethod,
    grant_types: &[&str],
    tweak: impl FnOnce(&mut CreateOAuth2Client),
) -> (String, String) {
    let mut c = CreateOAuth2Client {
        tenant_id: f.tenant_id,
        name: name.into(),
        redirect_uris: vec!["com.example.ios:/callback".into()],
        grant_types: grant_types.iter().map(|g| (*g).to_owned()).collect(),
        scopes: vec!["openid".into(), "profile".into(), "email".into()],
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
        managed_by: ManagedBy::Admin,
        registered_with_initial_access_token: false,
        ciba: Default::default(),
        default_idp: None,
        id_token_signed_response_alg: None,
    };
    tweak(&mut c);
    let (row, secret) = SurrealOAuth2ClientRepository::new(f.db.clone())
        .create(c)
        .await
        .unwrap();
    (row.client_id, secret)
}

/// A public native client holding the grant and `refresh_token`.
async fn native_client(f: &Fixture, name: &str) -> String {
    client(
        f,
        name,
        ClientAuthMethod::None,
        &[PROVIDER_ID_TOKEN_GRANT_TYPE, "refresh_token"],
        |_| {},
    )
    .await
    .0
}

/// Build the app as production composes it: the OIDC federation service
/// installed, a session validator registered (so UserInfo checks `sid`), the
/// grant's bucket at `$login` per minute.
macro_rules! test_app {
    ($f:expr) => {
        test_app!($f, 19, false)
    };
    ($f:expr, $login:expr, $paths:expr) => {
        test_app!(@build $f, $login, $paths, None)
    };
    // F4-W2-01: with a reactor gate installed as the composition root
    // installs it — on `AuthService` and on the token service.
    (@gate $f:expr, $gate:expr) => {
        test_app!(@build $f, 19, false, Some($gate))
    };
    (@build $f:expr, $login:expr, $paths:expr, $gate:expr) => {{
        let auth = test_auth_config($paths);
        let jwks_cache = Arc::new(JwksCache::new_allow_private_networks());
        let mut state = AppState::for_test($f.db.clone(), auth.clone());
        state.http_client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .unwrap();
        state.jwks_cache = Arc::clone(&jwks_cache);
        state.federation.oidc_federation_service = Some(OidcFederationService::new(
            state.federation.federation_config_repo.clone(),
            state.federation.federation_link_repo.clone(),
            state.user_repo.clone(),
            state.http_client.clone(),
            Arc::clone(&state.jwks_cache),
            TEST_FED_ENC_KEY.into(),
        ));
        // X4 on as well, as production composes it, so the exchange's own
        // refusal of an ID token is what the invariant test below sees.
        assert!(state.enable_external_token_exchange());
        // Below the counter's cold-entry threshold (20), so a test's budget
        // does not depend on where in the wall-clock minute it runs.
        state.rate_limit_cfg.login_per_min = $login;
        let gate: Option<SharedReactorGate> = $gate;
        if let Some(gate) = gate {
            state.auth_service = state.auth_service.clone().with_reactor_gate(gate.clone());
            state.oauth2.token_service = state
                .oauth2
                .token_service
                .clone()
                .with_reactor_gate(gate.clone());
            state.events.reactor_gate = gate;
        }
        let sessions = Arc::new(SurrealSessionRepository::new($f.db.clone()));
        test::init_service(
            App::new()
                .app_data(web::Data::new(auth.clone()))
                .app_data(web::Data::new(state))
                .app_data(web::Data::new(sessions as Arc<dyn SessionValidator>))
                .app_data(web::Data::new(
                    Arc::new(AllowAllAuthzChecker) as Arc<dyn AuthzChecker>
                ))
                .configure(|cfg| {
                    register_api_v1_routes_with::<TestDb>(
                        cfg,
                        &RateLimitConfig::default(),
                        RouteOptions {
                            tenant_issuer_paths: $paths,
                            ..RouteOptions::default()
                        },
                    )
                }),
        )
        .await
    }};
}

/// POST a form to `$uri`; returns `(status, json)`.
macro_rules! post {
    ($app:expr, $uri:expr, $body:expr, [$($header:expr),* $(,)?]) => {{
        let req = test::TestRequest::post()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri(&$uri)
            .insert_header(("content-type", "application/x-www-form-urlencoded"))
            $(.insert_header($header))*
            .set_payload($body.to_string())
            .to_request();
        let resp = test::call_service(&$app, req).await;
        let status = resp.status().as_u16();
        let body = test::read_body(resp).await;
        (status, serde_json::from_slice::<Value>(&body).unwrap_or(Value::Null))
    }};
}

macro_rules! token_endpoint {
    ($app:expr, $f:expr, $body:expr) => {
        post!($app, format!("/oauth2/token?tenant_id={}", $f.tenant_id), $body, [])
    };
    ($app:expr, $f:expr, $body:expr, [$($header:expr),*]) => {
        post!(
            $app,
            format!("/oauth2/token?tenant_id={}", $f.tenant_id),
            $body,
            [$($header),*]
        )
    };
}

fn enc(s: &str) -> String {
    s.replace('%', "%25")
        .replace(':', "%3A")
        .replace('/', "%2F")
        .replace(' ', "%20")
        .replace('+', "%2B")
        .replace('=', "%3D")
        .replace('&', "%26")
}

/// The lower-case SHA-256 hex the app hands the provider's SDK (D-N16).
fn sha256_hex(raw: &str) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(raw.as_bytes()))
}

/// A provider ID token for the native app, bound to the raw `nonce` the way
/// D-N16 requires — its `nonce` claim is the SHA-256 hex of it; `patch`
/// overrides claims (`null` removes one).
fn id_token(f: &Fixture, nonce: &str, sub: &str, patch: Value) -> String {
    let mut claims = json!({
        "iss": f.issuer,
        "aud": IOS,
        "sub": sub,
        "iat": now(),
        "exp": now() + 600,
        "nonce": sha256_hex(nonce),
        "email": format!("{sub}@example.com"),
        "email_verified": true,
        "name": "Ada Lovelace",
    });
    for (k, v) in patch.as_object().unwrap() {
        if v.is_null() {
            claims.as_object_mut().unwrap().remove(k);
        } else {
            claims[k] = v.clone();
        }
    }
    let mut header = Header::new(Algorithm::EdDSA);
    header.kid = Some(KID.into());
    encode(&header, &claims, &f.key.encoding).expect("sign")
}

/// The grant's form body.
fn grant_body(client_id: &str, provider: &str, token: &str, nonce: &str, scope: &str) -> String {
    let mut body = format!(
        "grant_type={}&client_id={}&provider={}&id_token={token}&nonce={}",
        enc(PROVIDER_ID_TOKEN_GRANT_TYPE),
        enc(client_id),
        enc(provider),
        enc(nonce),
    );
    if !scope.is_empty() {
        body.push_str(&format!("&scope={}", enc(scope)));
    }
    body
}

fn claims_of(token: &str) -> Value {
    let payload = token.split('.').nth(1).expect("three parts");
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).expect("b64")).expect("json")
}

async fn native_login_rows(f: &Fixture) -> Vec<AuditLogEntry> {
    audit_rows(f, NATIVE_LOGIN_AUDIT_ACTION).await
}

async fn audit_rows(f: &Fixture, action: &str) -> Vec<AuditLogEntry> {
    let mut rows = axiam_db::SurrealAuditLogRepository::new(f.db.clone())
        .list(
            f.tenant_id,
            AuditLogFilter {
                action: Some(action.into()),
                ..Default::default()
            },
            Pagination::default(),
        )
        .await
        .unwrap()
        .items;
    rows.sort_by_key(|r| r.timestamp);
    rows
}

fn reason_codes(rows: &[AuditLogEntry]) -> Vec<String> {
    rows.iter()
        .map(|r| r.metadata["reason_code"].as_str().unwrap().to_owned())
        .collect()
}

fn assert_generic_invalid_grant(status: u16, body: &Value, case: &str) {
    assert_eq!(status, 400, "{case}: {body}");
    assert_eq!(body["error"], "invalid_grant", "{case}: {body}");
    assert_eq!(
        body["error_description"], PUBLIC_REFUSAL_DESCRIPTION,
        "{case}: the description must not say which check failed"
    );
}

// ===========================================================================
// The happy path
// ===========================================================================

/// A public client signs in: the token set is the code flow's — an access
/// token naming the client and a live session, a refresh token, and an AXIAM
/// ID token carrying the request's nonce. UserInfo admits the access token;
/// the refresh token rotates and stays bound to its client.
#[actix_web::test]
async fn a_public_client_signs_in_with_a_provider_id_token() {
    let f = setup().await;
    let app = test_app!(f);
    let app_client = native_client(&f, "ios-app").await;
    let other_client = native_client(&f, "another-app").await;

    let nonce = "n-0S6_WzA2Mj-ios";
    let token = id_token(&f, nonce, "ada", json!({}));
    let (status, body) = token_endpoint!(
        app,
        f,
        grant_body(&app_client, SLUG, &token, nonce, "openid profile")
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["token_type"], "Bearer");
    assert_eq!(body["scope"], "openid profile");
    assert_eq!(body["expires_in"], 900);

    let access = claims_of(body["access_token"].as_str().unwrap());
    assert_eq!(access["client_id"], app_client.as_str());
    assert_eq!(access["aud"], "axiam:user");
    assert_eq!(access["tenant_id"], f.tenant_id.to_string());
    let user_id = access["sub"].as_str().unwrap().to_owned();
    let sid = access["sid"].as_str().expect("the token names its session");
    assert_ne!(sid, access["jti"].as_str().unwrap());
    assert!(access.get("cnf").is_none());

    let id = claims_of(body["id_token"].as_str().expect("openid was granted"));
    assert_eq!(id["nonce"], nonce, "the app's own nonce comes back");
    assert_eq!(id["aud"], app_client.as_str());
    assert_eq!(id["sub"], user_id.as_str());
    assert_eq!(id["iss"], ISSUER);
    assert_eq!(id["sid"], sid);

    // UserInfo admits it: the session it names is live.
    let req = test::TestRequest::get()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/oauth2/userinfo")
        .insert_header((
            "Authorization",
            format!("Bearer {}", body["access_token"].as_str().unwrap()),
        ))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);
    let info: Value = test::read_body_json(resp).await;
    assert_eq!(info["sub"], user_id.as_str());

    // The refresh token rotates under the ordinary refresh grant…
    let refresh = body["refresh_token"].as_str().expect("refresh_token held");
    let (status, rotated) = token_endpoint!(
        app,
        f,
        format!(
            "grant_type=refresh_token&client_id={}&refresh_token={}",
            enc(&app_client),
            enc(refresh)
        )
    );
    assert_eq!(status, 200, "{rotated}");
    let next = rotated["refresh_token"].as_str().unwrap();
    assert_ne!(next, refresh, "rotation issues a new refresh token");
    assert_eq!(
        claims_of(rotated["access_token"].as_str().unwrap())["sid"],
        sid,
        "the rotated grant keeps the session"
    );
    let refreshed_id = claims_of(rotated["id_token"].as_str().unwrap());
    assert_eq!(refreshed_id["sub"], user_id.as_str());

    // …is single-use…
    let (status, replayed) = token_endpoint!(
        app,
        f,
        format!(
            "grant_type=refresh_token&client_id={}&refresh_token={}",
            enc(&app_client),
            enc(refresh)
        )
    );
    assert_eq!(
        (status, replayed["error"].as_str()),
        (400, Some("invalid_grant"))
    );

    // …and bound to the client it was issued to.
    let (status, stolen) = token_endpoint!(
        app,
        f,
        format!(
            "grant_type=refresh_token&client_id={}&refresh_token={}",
            enc(&other_client),
            enc(next)
        )
    );
    assert_eq!(
        (status, stolen["error"].as_str()),
        (400, Some("invalid_grant"))
    );
}

/// Without `openid` there is no ID token, and a client that does not hold
/// `refresh_token` gets no refresh token — the code flow's rules.
#[actix_web::test]
async fn the_token_set_follows_the_registration_and_the_request() {
    let f = setup().await;
    let app = test_app!(f);
    let (bare, _) = client(
        &f,
        "no-refresh",
        ClientAuthMethod::None,
        &[PROVIDER_ID_TOKEN_GRANT_TYPE],
        |_| {},
    )
    .await;

    let token = id_token(&f, "nonce-a", "grace", json!({}));
    let (status, body) = token_endpoint!(
        app,
        f,
        grant_body(&bare, SLUG, &token, "nonce-a", "profile")
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["scope"], "profile");
    assert!(body.get("id_token").is_none(), "no openid, no ID token");
    assert!(
        body.get("refresh_token").is_none(),
        "no refresh_token grant"
    );

    // A scope outside the registration is refused by name, before the token
    // is spent: the same token then signs in.
    let token = id_token(&f, "nonce-b", "grace", json!({}));
    let (status, body) = token_endpoint!(
        app,
        f,
        grant_body(&bare, SLUG, &token, "nonce-b", "openid admin")
    );
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_scope"))
    );
    let (status, body) =
        token_endpoint!(app, f, grant_body(&bare, SLUG, &token, "nonce-b", "openid"));
    assert_eq!(status, 200, "{body}");
}

/// D-N16 (Apple's documented pattern, and the only one accepted): the
/// provider signs the SHA-256 hex of the raw nonce, and the app presents the
/// raw one — which is what comes back.
#[actix_web::test]
async fn the_hashed_nonce_pattern_signs_in_and_returns_the_raw_nonce() {
    let f = setup().await;
    let app = test_app!(f);
    let app_client = native_client(&f, "apple-style").await;

    let raw = "raw-nonce-from-the-app";
    let token = id_token(&f, raw, "tim", json!({}));
    assert_eq!(claims_of(&token)["nonce"], sha256_hex(raw));
    let (status, body) =
        token_endpoint!(app, f, grant_body(&app_client, SLUG, &token, raw, "openid"));
    assert_eq!(status, 200, "{body}");
    assert_eq!(claims_of(body["id_token"].as_str().unwrap())["nonce"], raw);
}

/// F4-W2-02: the nonce a token carries is never the value to present. A
/// token whose claim equals the request's nonce (the old raw form) is
/// refused; a leaked token presented with its own claim copied into `nonce`
/// is refused — and neither attempt spends the token, so the app holding the
/// raw nonce still signs in with it.
#[actix_web::test]
async fn a_raw_or_copied_nonce_is_refused_and_does_not_spend_the_token() {
    let f = setup().await;
    let app = test_app!(f);
    let app_client = native_client(&f, "ios-app").await;

    // The raw form.
    let raw = "raw-form-nonce";
    let token = id_token(&f, raw, "ada", json!({ "nonce": raw }));
    let (status, body) =
        token_endpoint!(app, f, grant_body(&app_client, SLUG, &token, raw, "openid"));
    assert_generic_invalid_grant(status, &body, "raw form");

    // The copied claim.
    let raw = "the-apps-own-nonce";
    let token = id_token(&f, raw, "ada", json!({}));
    let copied = claims_of(&token)["nonce"].as_str().unwrap().to_owned();
    let (status, body) = token_endpoint!(
        app,
        f,
        grant_body(&app_client, SLUG, &token, &copied, "openid")
    );
    assert_generic_invalid_grant(status, &body, "copied claim");

    let (status, body) =
        token_endpoint!(app, f, grant_body(&app_client, SLUG, &token, raw, "openid"));
    assert_eq!(status, 200, "the token was not spent: {body}");
    assert_eq!(
        reason_codes(&native_login_rows(&f).await),
        ["nonce_mismatch", "nonce_mismatch", "accepted"]
    );
}

/// The first sign-in provisions the user; the next one, with another token
/// for the same provider subject, resolves the same user. Both are audited,
/// and the record says which one created the account.
#[actix_web::test]
async fn the_first_sign_in_provisions_and_the_next_resolves_the_same_user() {
    let f = setup().await;
    let app = test_app!(f);
    let app_client = native_client(&f, "ios-app").await;

    let mut users = Vec::new();
    for nonce in ["first-nonce", "second-nonce"] {
        let token = id_token(&f, nonce, "linus", json!({}));
        let (status, body) = token_endpoint!(
            app,
            f,
            grant_body(&app_client, SLUG, &token, nonce, "openid")
        );
        assert_eq!(status, 200, "{body}");
        users.push(claims_of(body["access_token"].as_str().unwrap())["sub"].clone());
    }
    assert_eq!(users[0], users[1], "one provider subject is one AXIAM user");

    let rows = native_login_rows(&f).await;
    assert_eq!(rows.len(), 2);
    let provisioned: Vec<bool> = rows
        .iter()
        .map(|r| r.metadata["newly_provisioned"].as_bool().unwrap())
        .collect();
    assert_eq!(provisioned, [true, false]);
    for row in &rows {
        assert_eq!(
            row.outcome,
            axiam_core::models::audit::AuditOutcome::Success
        );
        assert_eq!(row.actor_id.to_string(), users[0].as_str().unwrap());
        assert_eq!(row.resource_id, Some(f.provider_id));
        let meta = &row.metadata;
        assert_eq!(meta["client_id"], app_client.as_str());
        assert_eq!(meta["provider"], f.provider_id.to_string());
        assert_eq!(meta["reason_code"], "accepted");
    }
}

/// The record names the sign-in — client, provider, outcome — and never the
/// token or the nonce, on success or on refusal.
#[actix_web::test]
async fn the_audit_record_never_carries_the_token_or_the_nonce() {
    let f = setup().await;
    let app = test_app!(f);
    let app_client = native_client(&f, "ios-app").await;

    let nonce = "a-very-distinctive-nonce-value";
    let token = id_token(&f, nonce, "ken", json!({}));
    let (status, _) = token_endpoint!(
        app,
        f,
        grant_body(&app_client, SLUG, &token, nonce, "openid")
    );
    assert_eq!(status, 200);
    // And a refusal (the same token, replayed).
    let (status, _) = token_endpoint!(
        app,
        f,
        grant_body(&app_client, SLUG, &token, nonce, "openid")
    );
    assert_eq!(status, 400);

    let rows = native_login_rows(&f).await;
    assert_eq!(reason_codes(&rows), ["accepted", "replayed"]);
    let signature = token.rsplit('.').next().unwrap();
    for row in &rows {
        let text = serde_json::to_string(row).unwrap();
        assert!(!text.contains(&token), "the token reached the audit log");
        assert!(
            !text.contains(signature),
            "part of the token reached the audit log"
        );
        assert!(!text.contains(nonce), "the nonce reached the audit log");
        assert_eq!(row.ip_address.as_deref(), Some("127.0.0.1"));
    }
}

// ===========================================================================
// Step 1 — the gate
// ===========================================================================

/// A client whose registration does not list the grant is
/// `unauthorized_client`, and the token it carried is not spent: the same
/// token then signs in through a client that holds the grant.
#[actix_web::test]
async fn a_client_not_registered_for_the_grant_is_unauthorized_client() {
    let f = setup().await;
    let app = test_app!(f);
    let (web_app, _) = client(
        &f,
        "web-app",
        ClientAuthMethod::None,
        &["authorization_code", "refresh_token"],
        |_| {},
    )
    .await;
    let app_client = native_client(&f, "ios-app").await;

    let token = id_token(&f, "nonce-1", "ada", json!({}));
    let (status, body) = token_endpoint!(
        app,
        f,
        grant_body(&web_app, SLUG, &token, "nonce-1", "openid")
    );
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("unauthorized_client"))
    );
    assert!(
        native_login_rows(&f).await.is_empty(),
        "nothing reached the grant"
    );

    let (status, body) = token_endpoint!(
        app,
        f,
        grant_body(&app_client, SLUG, &token, "nonce-1", "openid")
    );
    assert_eq!(
        status, 200,
        "the refused request did not spend the token: {body}"
    );
}

/// A confidential client authenticates as at every other grant; a wrong or
/// missing secret is `invalid_client`, recorded as a client-authentication
/// failure naming this grant.
#[actix_web::test]
async fn a_confidential_client_authenticates_by_its_registered_method() {
    let f = setup().await;
    let app = test_app!(f);
    let (confidential, secret) = client(
        &f,
        "backend-for-frontend",
        ClientAuthMethod::ClientSecretPost,
        &[PROVIDER_ID_TOKEN_GRANT_TYPE],
        |_| {},
    )
    .await;

    let token = id_token(&f, "nonce-c", "ada", json!({}));
    let base = grant_body(&confidential, SLUG, &token, "nonce-c", "openid");
    for body in [format!("{base}&client_secret=wrong"), base.clone()] {
        let (status, refused) = token_endpoint!(app, f, body);
        assert_eq!(
            (status, refused["error"].as_str()),
            (401, Some("invalid_client"))
        );
    }
    // The failure audit is written off the response path (§22.3 residual 1).
    let mut failures = Vec::new();
    for _ in 0..100 {
        failures = audit_rows(&f, "oauth2.client_auth_failed").await;
        if failures.len() == 2 {
            break;
        }
        actix_web::rt::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(failures.len(), 2);
    for row in &failures {
        assert_eq!(row.metadata["grant_type"], PROVIDER_ID_TOKEN_GRANT_TYPE);
        assert_eq!(row.metadata["client_id"], confidential.as_str());
    }
    assert!(
        native_login_rows(&f).await.is_empty(),
        "nothing reached the grant"
    );

    let (status, body) = token_endpoint!(app, f, format!("{base}&client_secret={secret}"));
    assert_eq!(status, 200, "the refusals did not spend the token: {body}");
}

/// The three grant parameters are required by name, before anything is read.
#[actix_web::test]
async fn a_missing_parameter_is_invalid_request() {
    let f = setup().await;
    let app = test_app!(f);
    let app_client = native_client(&f, "ios-app").await;
    let token = id_token(&f, "nonce", "ada", json!({}));
    for (name, body) in [
        (
            "provider",
            format!(
                "grant_type={}&client_id={}&id_token={token}&nonce=nonce",
                enc(PROVIDER_ID_TOKEN_GRANT_TYPE),
                enc(&app_client)
            ),
        ),
        (
            "id_token",
            format!(
                "grant_type={}&client_id={}&provider={SLUG}&nonce=nonce",
                enc(PROVIDER_ID_TOKEN_GRANT_TYPE),
                enc(&app_client)
            ),
        ),
        (
            "nonce",
            format!(
                "grant_type={}&client_id={}&provider={SLUG}&id_token={token}",
                enc(PROVIDER_ID_TOKEN_GRANT_TYPE),
                enc(&app_client)
            ),
        ),
    ] {
        let (status, body) = token_endpoint!(app, f, body);
        assert_eq!(
            (status, body["error"].as_str()),
            (400, Some("invalid_request")),
            "{name}"
        );
        assert!(
            body["error_description"].as_str().unwrap().contains(name),
            "{name}: {body}"
        );
    }
    // F4-R12-06: past step 1, so audited like every other refusal — by
    // reason code, never with the token or the nonce.
    let rows = native_login_rows(&f).await;
    assert_eq!(
        reason_codes(&rows),
        ["invalid_request", "invalid_request", "invalid_request"]
    );
    let rendered =
        serde_json::to_string(&rows.iter().map(|r| &r.metadata).collect::<Vec<_>>()).unwrap();
    assert!(
        !rendered.contains(&token),
        "the token never reaches the audit log"
    );
}

// ===========================================================================
// Steps 2–7 — one answer for every refusal
// ===========================================================================

/// A provider that is not enabled for native sign-in, one that does not
/// exist, a token issued to the web client, a token bound to another nonce,
/// and a token presented twice: one `invalid_grant`, one description. The
/// audit record keeps the distinction.
#[actix_web::test]
async fn every_refusal_past_the_provider_is_one_generic_invalid_grant() {
    let f = setup().await;
    let app = test_app!(f);
    let app_client = native_client(&f, "ios-app").await;

    let good = |nonce: &str| id_token(&f, nonce, "ada", json!({}));

    let (status, body) = token_endpoint!(
        app,
        f,
        grant_body(&app_client, OFF_SLUG, &good("n1"), "n1", "openid")
    );
    assert_generic_invalid_grant(status, &body, "native sign-in off");

    let (status, body) = token_endpoint!(
        app,
        f,
        grant_body(&app_client, "no-such-provider", &good("n2"), "n2", "openid")
    );
    assert_generic_invalid_grant(status, &body, "unknown provider");

    let web_token = id_token(&f, "n3", "ada", json!({ "aud": WEB }));
    let (status, body) = token_endpoint!(
        app,
        f,
        grant_body(&app_client, SLUG, &web_token, "n3", "openid")
    );
    assert_generic_invalid_grant(status, &body, "issued to the web client");

    let (status, body) = token_endpoint!(
        app,
        f,
        grant_body(&app_client, SLUG, &good("n4"), "another-nonce", "openid")
    );
    assert_generic_invalid_grant(status, &body, "nonce mismatch");

    let once = good("n5");
    let (status, body) =
        token_endpoint!(app, f, grant_body(&app_client, SLUG, &once, "n5", "openid"));
    assert_eq!(status, 200, "{body}");
    let (status, body) =
        token_endpoint!(app, f, grant_body(&app_client, SLUG, &once, "n5", "openid"));
    assert_generic_invalid_grant(status, &body, "replayed");

    let rows = native_login_rows(&f).await;
    assert_eq!(
        reason_codes(&rows),
        [
            "provider_not_found",
            "provider_not_found",
            "wrong_audience",
            "nonce_mismatch",
            "accepted",
            "replayed",
        ]
    );
    let refused = &rows[0];
    assert_eq!(
        refused.outcome,
        axiam_core::models::audit::AuditOutcome::Failure
    );
    assert_eq!(refused.actor_id, Uuid::nil());
    assert_eq!(refused.resource_id, None);
    assert_eq!(
        refused.metadata["provider"], OFF_SLUG,
        "until a provider resolves, the record names what the request asked for"
    );
}

/// X4's invariant from the other side: the token exchange keeps refusing an
/// ID token, so this grant is the only way one becomes a sign-in.
#[actix_web::test]
async fn the_token_exchange_still_refuses_the_same_id_token() {
    let f = setup().await;
    let app = test_app!(f);
    let (exchanger, secret) = client(
        &f,
        "exchanger",
        ClientAuthMethod::ClientSecretPost,
        &[axiam_oauth2::token_exchange::TOKEN_EXCHANGE_GRANT_TYPE],
        |_| {},
    )
    .await;
    let token = id_token(&f, "nonce-x4", "ada", json!({}));
    let exchange = |token_type: &str| {
        format!(
            "grant_type={}&client_id={}&client_secret={secret}&subject_token={token}\
             &subject_token_type={}",
            enc(axiam_oauth2::token_exchange::TOKEN_EXCHANGE_GRANT_TYPE),
            enc(&exchanger),
            enc(token_type),
        )
    };
    let (status, body) = token_endpoint!(
        app,
        f,
        exchange(axiam_oauth2::token_exchange::TOKEN_TYPE_ID_TOKEN)
    );
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_request"))
    );
    assert!(
        body["error_description"]
            .as_str()
            .unwrap()
            .starts_with("an ID token asserts a login"),
        "{body}"
    );
    let (status, body) = token_endpoint!(
        app,
        f,
        exchange(axiam_oauth2::token_exchange::TOKEN_TYPE_JWT)
    );
    assert_ne!(
        status, 200,
        "an ID token labelled jwt is still refused: {body}"
    );
}

// ===========================================================================
// The `login.post_auth` gate (F4-W2-01, #828)
// ===========================================================================

/// A reactor gate with one fixed answer that records what it was asked — the
/// SEC-095 tests' double: what is under test is the call site.
struct FixedGate {
    outcome: ReactorOutcome,
    seen: Arc<std::sync::Mutex<Vec<(&'static str, Value)>>>,
}

impl DynReactorGate for FixedGate {
    fn intercept_dyn<'a>(
        &'a self,
        _tenant_id: Uuid,
        event: &'static str,
        payload: Value,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ReactorOutcome> + Send + 'a>> {
        self.seen.lock().unwrap().push((event, payload));
        // The event under test; `user.pre_create`, asked first about a new
        // account (PC-1), passes.
        Box::pin(std::future::ready(if event == "login.post_auth" {
            self.outcome.clone()
        } else {
            ReactorOutcome::Allow
        }))
    }

    fn can_dispatch_dyn(&self) -> bool {
        true
    }
}

type GateLog = Arc<std::sync::Mutex<Vec<(&'static str, Value)>>>;

fn gate(outcome: ReactorOutcome) -> (SharedReactorGate, GateLog) {
    let seen: GateLog = Arc::default();
    (
        Arc::new(FixedGate {
            outcome,
            seen: Arc::clone(&seen),
        }),
        seen,
    )
}

fn login_post_auth_calls(seen: &GateLog) -> Vec<Value> {
    seen.lock()
        .unwrap()
        .iter()
        .filter(|(event, _)| *event == "login.post_auth")
        .map(|(_, payload)| payload.clone())
        .collect()
}

async fn session_rows(f: &Fixture) -> usize {
    let mut r = f.db.query("SELECT * FROM session").await.unwrap();
    let rows: Vec<Value> = r.take(0).unwrap();
    rows.len()
}

/// CONTRACT §22: `login.post_auth` covers every interactive sign-in. A
/// reactor that vetoes it — the embargoed-region example — refuses the native
/// grant as it refuses the password, SAML, OIDC and passkey sign-ins: the
/// generic `invalid_grant`, no token, no session, and an audit row saying why.
/// A `require_mfa` the grant cannot honour is refused the same way.
#[actix_web::test]
async fn a_login_post_auth_veto_refuses_the_native_grant() {
    for (case, outcome) in [
        (
            "deny",
            ReactorOutcome::Deny {
                reason: "login from an embargoed region".into(),
            },
        ),
        ("require_mfa", ReactorOutcome::RequireMfa),
    ] {
        let f = setup().await;
        let (gate, seen) = gate(outcome);
        let app = test_app!(@gate f, gate);
        let app_client = native_client(&f, "ios-app").await;

        let nonce = "nonce-vetoed";
        let token = id_token(&f, nonce, "ada", json!({}));
        let (status, body) = token_endpoint!(
            app,
            f,
            grant_body(&app_client, SLUG, &token, nonce, "openid")
        );
        assert_generic_invalid_grant(status, &body, case);
        assert!(body.get("access_token").is_none(), "{case}");
        assert!(body.get("refresh_token").is_none(), "{case}");
        assert_eq!(session_rows(&f).await, 0, "{case}: no session was created");

        let calls = login_post_auth_calls(&seen);
        assert_eq!(calls.len(), 1, "{case}: the gate was asked once");
        assert_eq!(calls[0]["tenant_id"], f.tenant_id.to_string(), "{case}");
        assert!(calls[0]["user_id"].is_string(), "{case}");
        assert_eq!(calls[0]["ip_address"], "127.0.0.1", "{case}");
        assert!(
            seen.lock()
                .unwrap()
                .iter()
                .all(|(event, _)| *event != "token.pre_issue"),
            "{case}: nothing was about to be issued"
        );

        let rows = native_login_rows(&f).await;
        assert_eq!(reason_codes(&rows), ["reactor_denied"], "{case}");
        assert_eq!(
            rows[0].outcome,
            axiam_core::models::audit::AuditOutcome::Failure
        );
    }
}

#[path = "support/event_gate.rs"]
mod event_gate;

async fn rows_of(f: &Fixture, table: &str) -> Vec<Value> {
    let mut r =
        f.db.query(format!(
            "SELECT meta::id(id) AS id, username, email, metadata FROM {table} \
             WHERE tenant_id = $tenant"
        ))
        .bind(("tenant", f.tenant_id.to_string()))
        .await
        .unwrap();
    r.take(0).unwrap()
}

/// A nonce of its own for each sign-in, never a literal.
fn fresh_nonce() -> String {
    Uuid::new_v4().simple().to_string()
}

/// PC-1: both events are asked about the account a first native sign-in would
/// create, before anything is written. Every refusal is the generic one, with
/// its audit row, and leaves no account or link.
#[actix_web::test]
async fn pc1_a_refused_first_native_sign_in_leaves_no_account_behind() {
    const BOTH: &[&str] = &["user.pre_create", "login.post_auth"];
    for (event, asked) in [("user.pre_create", &BOTH[..1]), ("login.post_auth", BOTH)] {
        for refusing in [event_gate::denying, event_gate::requiring_mfa] {
            let f = setup().await;
            let users_before = rows_of(&f, "user").await.len();
            let (gate, seen) = refusing(&[event]);
            let app = test_app!(@gate f, gate);
            let app_client = native_client(&f, "ios-app").await;
            let nonce = fresh_nonce();
            let token = id_token(&f, &nonce, "ada", json!({}));
            let (status, body) = token_endpoint!(
                app,
                f,
                grant_body(&app_client, SLUG, &token, &nonce, "openid")
            );
            assert_eq!(rows_of(&f, "user").await.len(), users_before, "{event}");
            assert!(rows_of(&f, "federation_link").await.is_empty(), "{event}");
            assert_generic_invalid_grant(status, &body, event);
            assert_eq!(session_rows(&f).await, 0, "{event}");
            assert_eq!(event_gate::events(&seen), asked, "{event}");
            assert_eq!(
                reason_codes(&native_login_rows(&f).await),
                ["reactor_denied"],
                "{event}"
            );
        }
    }
}

/// PC-1: the mutation of `user.pre_create` shapes the account, and the next
/// native sign-in, which creates nothing, does not ask that event again.
#[actix_web::test]
async fn pc1_a_mutation_shapes_the_account_a_first_native_sign_in_creates() {
    let f = setup().await;
    let (gate, seen) = event_gate::patching(
        "user.pre_create",
        &[("username", "renamed"), ("metadata.department", "sales")],
    );
    let app = test_app!(@gate f, gate);
    let app_client = native_client(&f, "ios-app").await;
    for asked in [1, 1] {
        let nonce = &fresh_nonce();
        let token = id_token(&f, nonce, "ada", json!({}));
        let (status, body) = token_endpoint!(
            app,
            f,
            grant_body(&app_client, SLUG, &token, nonce, "openid")
        );
        assert_eq!(status, 200, "{body}");
        assert_eq!(event_gate::calls(&seen, "user.pre_create").len(), asked);
        let sub = claims_of(body["access_token"].as_str().unwrap())["sub"].clone();
        let users = rows_of(&f, "user").await;
        let account = users.iter().find(|u| u["id"] == sub).unwrap();
        assert_eq!(account["username"], "renamed");
        assert_eq!(account["metadata"]["department"], "sales");
        let calls = event_gate::calls(&seen, "login.post_auth");
        let last = calls.last().unwrap();
        assert_eq!(last["user_id"], sub);
        assert_eq!(last["username"], "renamed");
    }
    assert_eq!(event_gate::calls(&seen, "login.post_auth").len(), 2);
}

/// The rule of every sign-in (S1 gate A): an account shut out while its session
/// was being created holds no session and no token.
#[actix_web::test]
async fn an_account_disabled_during_the_sign_in_gets_no_session() {
    for status in ["Inactive", "Locked", "Deleted"] {
        let f = setup().await;
        let app = test_app!(f);
        let app_client = native_client(&f, "ios-app").await;
        // The disable and its revocation land just before the session's row:
        // the revocation has nothing to remove yet.
        f.db.query(format!(
            "DEFINE EVENT disabled ON TABLE session WHEN $event = 'CREATE' \
             THEN (UPDATE type::record('user', $after.user_id) SET status = '{status}')"
        ))
        .await
        .unwrap()
        .check()
        .unwrap();

        let nonce = &fresh_nonce();
        let token = id_token(&f, nonce, "ada", json!({}));
        let (http, body) = token_endpoint!(
            app,
            f,
            grant_body(&app_client, SLUG, &token, nonce, "openid")
        );
        assert_generic_invalid_grant(http, &body, status);
        assert_refused_without_a_token(http, &body, status);
        assert_eq!(session_rows(&f).await, 0, "{status}");
        let mut refresh =
            f.db.query("SELECT VALUE meta::id(id) FROM oauth2_refresh_token")
                .await
                .unwrap();
        assert!(refresh.take::<Vec<String>>(0).unwrap().is_empty());
    }
}

/// S2-R1 — an account with a password of its own, which also signs in here:
/// the sign-in clears its failed attempts, and never a lockout, not even one
/// that starts while the session is being created.
#[actix_web::test]
async fn a_native_sign_in_clears_the_failures_of_an_account_with_a_password() {
    use axiam_core::repository::UserRepository;
    let f = setup().await;
    let app = test_app!(f);
    let app_client = native_client(&f, "ios-app").await;
    let users = axiam_db::SurrealUserRepository::new(f.db.clone());
    let sign_in = async || {
        let nonce = &fresh_nonce();
        let token = id_token(&f, nonce, "ada", json!({}));
        let (status, body): (u16, Value) = token_endpoint!(
            app,
            f,
            grant_body(&app_client, SLUG, &token, nonce, "openid")
        );
        (status, body)
    };
    let (status, body) = sign_in().await;
    assert_eq!(status, 200, "{body}");
    let user_id = users
        .list(f.tenant_id, Pagination::default())
        .await
        .unwrap()
        .items[0]
        .id;
    let failed = |hash: Option<&str>| axiam_core::models::user::UpdateUser {
        password_hash: hash.map(Into::into),
        failed_login_attempts: Some(4),
        ..Default::default()
    };
    users
        .update(f.tenant_id, user_id, failed(Some("$argon2id$set-later")))
        .await
        .unwrap();

    let (status, body) = sign_in().await;
    assert_eq!(status, 200, "{body}");
    let row = users.get_by_id(f.tenant_id, user_id).await.unwrap();
    assert_eq!(row.failed_login_attempts, 0);

    users
        .update(f.tenant_id, user_id, failed(None))
        .await
        .unwrap();
    f.db.query(
        "DEFINE EVENT locked_out ON TABLE session WHEN $event = 'CREATE' \
         THEN (UPDATE type::record('user', $after.user_id) SET \
             failed_login_attempts = 5, locked_until = time::now() + 1h)",
    )
    .await
    .unwrap()
    .check()
    .unwrap();
    let sessions = session_rows(&f).await;
    let (status, body) = sign_in().await;
    assert_generic_invalid_grant(status, &body, "locked out meanwhile");
    assert_eq!(session_rows(&f).await, sessions);
    let row = users.get_by_id(f.tenant_id, user_id).await.unwrap();
    assert_eq!(row.failed_login_attempts, 5);
    assert!(row.locked_until.is_some());
}

/// An allowing gate is consulted with the user the token signed in, and the
/// sign-in proceeds exactly as without one.
#[actix_web::test]
async fn an_allowing_login_post_auth_gate_passes_the_native_grant() {
    let f = setup().await;
    let (gate, seen) = gate(ReactorOutcome::Allow);
    let app = test_app!(@gate f, gate);
    let app_client = native_client(&f, "ios-app").await;

    let nonce = "nonce-allowed";
    let token = id_token(&f, nonce, "grace", json!({}));
    let (status, body) = token_endpoint!(
        app,
        f,
        grant_body(&app_client, SLUG, &token, nonce, "openid")
    );
    assert_eq!(status, 200, "{body}");
    let user_id = claims_of(body["access_token"].as_str().unwrap())["sub"].clone();

    let calls = login_post_auth_calls(&seen);
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0]["user_id"], user_id);
    assert_eq!(session_rows(&f).await, 1);
    assert_eq!(reason_codes(&native_login_rows(&f).await), ["accepted"]);
}

// ===========================================================================
// Step 8 — consent and binding
// ===========================================================================

/// D-N6: a client an administrator did not register needs the user's
/// consent to act as them, and this grant cannot ask — `consent_required`.
/// A sensitive scope the tenant has switched off is `invalid_scope`, as at
/// `/authorize`.
#[actix_web::test]
async fn a_scope_that_needs_a_ceremony_is_consent_required() {
    let f = setup().await;
    let app = test_app!(f);
    let (external, _) = client(
        &f,
        "self-registered",
        ClientAuthMethod::None,
        &[PROVIDER_ID_TOKEN_GRANT_TYPE],
        |c| c.managed_by = ManagedBy::Dcr,
    )
    .await;
    let token = id_token(&f, "nonce-d", "ada", json!({}));
    let (status, body) =
        token_endpoint!(app, f, grant_body(&external, SLUG, &token, "nonce-d", ""));
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("consent_required")),
        "{body}"
    );
    assert!(body.get("access_token").is_none());

    let (sensitive, _) = client(
        &f,
        "wants-a-phone-number",
        ClientAuthMethod::None,
        &[PROVIDER_ID_TOKEN_GRANT_TYPE],
        |c| c.scopes.push("phone".into()),
    )
    .await;
    let token = id_token(&f, "nonce-e", "ada", json!({}));
    let (status, body) = token_endpoint!(
        app,
        f,
        grant_body(&sensitive, SLUG, &token, "nonce-e", "openid phone")
    );
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_scope")),
        "{body}"
    );

    assert_eq!(
        reason_codes(&native_login_rows(&f).await),
        ["consent_required", "invalid_scope"]
    );
}

/// A client registered for DPoP-bound tokens gets one — `cnf.jkt` and
/// `token_type: DPoP` — and a request without a proof is refused before the
/// provider token is looked at, so it is not spent.
#[actix_web::test]
async fn a_dpop_bound_client_gets_a_dpop_bound_token() {
    let f = setup().await;
    let app = test_app!(f);
    let (bound, _) = client(
        &f,
        "dpop-app",
        ClientAuthMethod::None,
        &[PROVIDER_ID_TOKEN_GRANT_TYPE, "refresh_token"],
        |c| c.dpop_bound_access_tokens = true,
    )
    .await;
    let token = id_token(&f, "nonce-p", "ada", json!({}));
    let body = grant_body(&bound, SLUG, &token, "nonce-p", "openid");

    let (status, refused) = token_endpoint!(app, f, body.clone());
    assert_eq!(
        (status, refused["error"].as_str()),
        (401, Some("invalid_client"))
    );
    assert!(native_login_rows(&f).await.is_empty());

    let key = Ed25519Key::generate(None);
    let parsed: jsonwebtoken::jwk::Jwk = serde_json::from_value(key.jwk.clone()).unwrap();
    let jkt = axiam_oauth2::jose::jwk_thumbprint(&parsed).unwrap();
    let header: Header = serde_json::from_value(json!({
        "typ": axiam_oauth2::dpop::DPOP_TYP,
        "alg": "EdDSA",
        "jwk": key.jwk,
    }))
    .unwrap();
    let proof = encode(
        &header,
        &json!({
            "jti": Uuid::new_v4().to_string(),
            "htm": "POST",
            "htu": format!("{ISSUER}/oauth2/token"),
            "iat": now(),
        }),
        &key.encoding,
    )
    .unwrap();

    let (status, issued) = token_endpoint!(app, f, body, [("DPoP", proof)]);
    assert_eq!(status, 200, "{issued}");
    assert_eq!(issued["token_type"], "DPoP");
    let access = claims_of(issued["access_token"].as_str().unwrap());
    assert_eq!(access["cnf"]["jkt"], jkt.as_str());
}

// ===========================================================================
// The limiter
// ===========================================================================

/// The grant has its own bucket, `oauth2_provider_id_token`, at the login
/// preset per address — one allowance whichever mount the request uses.
#[actix_web::test]
async fn the_grant_has_its_own_login_bucket_shared_by_both_mounts() {
    let f = setup().await;
    let app = test_app!(f, 2, true);
    let app_client = native_client(&f, "ios-app").await;

    // Two refusals spend the address's budget as two sign-ins would…
    for nonce in ["l1", "l2"] {
        let token = id_token(&f, nonce, "ada", json!({ "aud": WEB }));
        let (status, body) = token_endpoint!(
            app,
            f,
            grant_body(&app_client, SLUG, &token, nonce, "openid")
        );
        assert_generic_invalid_grant(status, &body, nonce);
    }
    // …and the third is refused on the per-tenant mount too, before the token
    // is looked at.
    let token = id_token(&f, "l3", "ada", json!({}));
    let (status, body) = post!(
        app,
        format!("/t/{}/oauth2/token", f.tenant_id),
        grant_body(&app_client, SLUG, &token, "l3", "openid"),
        []
    );
    assert_eq!(
        (status, body["error"].as_str()),
        (429, Some("rate_limit_exceeded")),
        "{body}"
    );
    assert_eq!(native_login_rows(&f).await.len(), 2);

    // The other grants at the endpoint are untouched by it.
    let (status, body) = token_endpoint!(
        app,
        f,
        format!(
            "grant_type=refresh_token&client_id={}&refresh_token=unknown",
            enc(&app_client)
        )
    );
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_grant"))
    );
}

/// F4-W2-07: the bucket is per tenant as well as per address, so one tenant's
/// mobile traffic behind a carrier NAT does not spend another tenant's
/// allowance from the same address.
#[actix_web::test]
async fn the_grant_bucket_is_per_tenant() {
    let f = setup().await;
    let app = test_app!(f, 1, false);
    let app_client = native_client(&f, "ios-app").await;

    let token = id_token(&f, "b1", "ada", json!({ "aud": WEB }));
    let (status, body) = token_endpoint!(
        app,
        f,
        grant_body(&app_client, SLUG, &token, "b1", "openid")
    );
    assert_generic_invalid_grant(status, &body, "the one allowed attempt");
    let (status, body) = token_endpoint!(
        app,
        f,
        grant_body(&app_client, SLUG, &token, "b1", "openid")
    );
    assert_eq!(
        (status, body["error"].as_str()),
        (429, Some("rate_limit_exceeded")),
        "{body}"
    );

    // Another tenant, the same address: its own bucket.
    let other = SurrealTenantRepository::new(f.db.clone())
        .create(CreateTenant {
            organization_id: SurrealTenantRepository::new(f.db.clone())
                .get_by_id(f.tenant_id)
                .await
                .unwrap()
                .organization_id,
            kind: TenantKind::Standard,
            name: "Other".into(),
            slug: "tenant-other".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let (other_client, _) = client(
        &f,
        "other-app",
        ClientAuthMethod::None,
        &[PROVIDER_ID_TOKEN_GRANT_TYPE],
        |c| c.tenant_id = other.id,
    )
    .await;
    let (status, body) = post!(
        app,
        format!("/oauth2/token?tenant_id={}", other.id),
        grant_body(&other_client, SLUG, &token, "b1", "openid"),
        []
    );
    assert_generic_invalid_grant(status, &body, "the other tenant is not limited");
}

/// F4-W2-07: a request whose address cannot be determined is refused, not
/// pooled with every other such request into one shared bucket. The route's
/// own limiter already refuses a request with no peer before any handler
/// runs; the grant's refusal (`invalid_request`) is the backstop should that
/// ever change. Either way nothing is spent.
#[actix_web::test]
async fn a_request_without_an_address_is_refused() {
    let f = setup().await;
    let app = test_app!(f);
    let app_client = native_client(&f, "ios-app").await;
    let token = id_token(&f, "na", "ada", json!({}));

    let req = test::TestRequest::post()
        .uri(&format!("/oauth2/token?tenant_id={}", f.tenant_id))
        .insert_header(("content-type", "application/x-www-form-urlencoded"))
        .set_payload(grant_body(&app_client, SLUG, &token, "na", "openid"))
        .to_request();
    match actix_web::dev::Service::call(&app, req).await {
        Err(_) => {}
        Ok(resp) => {
            assert_eq!(resp.status().as_u16(), 400);
            let body: Value = test::read_body_json(resp).await;
            assert_eq!(body["error"], "invalid_request", "{body}");
        }
    }
    assert!(native_login_rows(&f).await.is_empty());

    // Nothing was spent: with an address, the same token signs in.
    let (status, body) = token_endpoint!(
        app,
        f,
        grant_body(&app_client, SLUG, &token, "na", "openid")
    );
    assert_eq!(status, 200, "{body}");
}

/// F4-W2-09: an over-long nonce is `invalid_request`, answered before the
/// token is looked at, so the token is not spent.
#[actix_web::test]
async fn an_over_long_nonce_is_invalid_request_and_spends_nothing() {
    let f = setup().await;
    let app = test_app!(f);
    let app_client = native_client(&f, "ios-app").await;
    let token = id_token(&f, "short", "ada", json!({}));

    let long = "n".repeat(513);
    let (status, body) = token_endpoint!(
        app,
        f,
        grant_body(&app_client, SLUG, &token, &long, "openid")
    );
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_request")),
        "{body}"
    );
    let (status, body) = token_endpoint!(
        app,
        f,
        grant_body(&app_client, SLUG, &token, "short", "openid")
    );
    assert_eq!(status, 200, "{body}");
}

/// F4-W2-05 (D-N14): the tenant's sensitive-scope switch is decided before
/// the token is verified, so a request for `phone` while it is off spends
/// nothing: the same token then signs in without it.
#[actix_web::test]
async fn a_switched_off_sensitive_scope_does_not_spend_the_token() {
    let f = setup().await;
    let app = test_app!(f);
    let (sensitive, _) = client(
        &f,
        "wants-a-phone-number",
        ClientAuthMethod::None,
        &[PROVIDER_ID_TOKEN_GRANT_TYPE],
        |c| c.scopes.push("phone".into()),
    )
    .await;
    let token = id_token(&f, "sw", "ada", json!({}));
    let (status, body) = token_endpoint!(
        app,
        f,
        grant_body(&sensitive, SLUG, &token, "sw", "openid phone")
    );
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_scope")),
        "{body}"
    );
    let (status, body) =
        token_endpoint!(app, f, grant_body(&sensitive, SLUG, &token, "sw", "openid"));
    assert_eq!(status, 200, "the token was not spent: {body}");
    assert_eq!(
        reason_codes(&native_login_rows(&f).await),
        ["invalid_scope", "accepted"]
    );
}

/// F4-W2-10: a first sign-in whose mapped email another account already
/// holds is the one generic `invalid_grant`, not a `server_error` that would
/// say the address has an account. The audit record says why.
#[actix_web::test]
async fn a_provisioning_collision_is_one_generic_invalid_grant() {
    let f = setup().await;
    let app = test_app!(f);
    let app_client = native_client(&f, "ios-app").await;

    let token = id_token(&f, "c1", "ada", json!({ "email": "taken@example.com" }));
    let (status, body) = token_endpoint!(
        app,
        f,
        grant_body(&app_client, SLUG, &token, "c1", "openid")
    );
    assert_eq!(status, 200, "{body}");

    let token = id_token(
        &f,
        "c2",
        "someone-else",
        json!({ "email": "taken@example.com" }),
    );
    let (status, body) = token_endpoint!(
        app,
        f,
        grant_body(&app_client, SLUG, &token, "c2", "openid")
    );
    assert_generic_invalid_grant(status, &body, "provisioning collision");
    assert_eq!(
        reason_codes(&native_login_rows(&f).await),
        ["accepted", "provisioning_conflict"]
    );
}

/// #877 audit, pinned: the native grant admits the tenant when it
/// authenticates the client (`live_tenant`), before the provider ID token is
/// verified or spent — so a suspended tenant's native sign-in writes no user,
/// no federation link and no session. This passed before #877; it is kept so
/// the order cannot drift to "provision first" the way the browser callbacks
/// had.
#[actix_web::test]
async fn a_native_sign_in_to_a_suspended_tenant_provisions_nothing() {
    use axiam_core::models::tenant::{TenantStatus, UpdateTenant};

    let f = setup().await;
    let app = test_app!(f);
    let app_client = native_client(&f, "ios-app").await;
    let count = |table: &'static str| {
        let db = f.db.clone();
        let tenant = f.tenant_id.to_string();
        async move {
            let mut r = db
                .query(format!(
                    "SELECT count() AS total FROM {table} WHERE tenant_id = $tenant GROUP ALL"
                ))
                .bind(("tenant", tenant))
                .await
                .unwrap();
            let rows: Vec<axiam_db::CountRow> = r.take(0).unwrap();
            rows.first().map_or(0, |row| row.total)
        }
    };
    let users_before = count("user").await;

    SurrealTenantRepository::new(f.db.clone())
        .update(
            f.tenant_id,
            UpdateTenant {
                status: Some(TenantStatus::Suspended),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let token = id_token(&f, "s1", "suspended-native-user", json!({}));
    let (status, body) = token_endpoint!(
        app,
        f,
        grant_body(&app_client, SLUG, &token, "s1", "openid")
    );
    assert_ne!(status, 200, "{body}");
    assert_eq!(body["error"], "tenant_suspended", "{body}");
    assert_eq!(
        count("user").await,
        users_before,
        "no user may be provisioned"
    );
    assert_eq!(
        count("federation_link").await,
        0,
        "no federation link may be written"
    );
    assert_eq!(session_rows(&f).await, 0, "no session may be written");
}

// ===========================================================================
// D-N39 (#839, F4-R12-01) — ending the native session ends its refresh token
// ===========================================================================

/// One `refresh_token` grant for a public client; `(status, json)`.
macro_rules! refresh {
    ($app:expr, $f:expr, $client:expr, $token:expr) => {
        token_endpoint!(
            $app,
            $f,
            format!(
                "grant_type=refresh_token&client_id={}&refresh_token={}",
                enc($client),
                enc($token)
            )
        )
    };
}

/// A native sign-in with `openid`; the token response.
async fn native_sign_in(
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
    f: &Fixture,
    client_id: &str,
    nonce: &str,
) -> Value {
    let token = id_token(f, nonce, "ada", json!({}));
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!("/oauth2/token?tenant_id={}", f.tenant_id))
        .insert_header(("content-type", "application/x-www-form-urlencoded"))
        .set_payload(grant_body(client_id, SLUG, &token, nonce, "openid"))
        .to_request();
    let resp = test::call_service(app, req).await;
    assert_eq!(resp.status().as_u16(), 200);
    test::read_body_json(resp).await
}

/// RP-initiated logout with the native ID token as `id_token_hint`.
async fn end_session_with(
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
    f: &Fixture,
    id_token: &str,
) -> u16 {
    let req = test::TestRequest::get()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!(
            "/oauth2/end_session?tenant_id={}&id_token_hint={id_token}",
            f.tenant_id
        ))
        .to_request();
    test::call_service(app, req).await.status().as_u16()
}

fn assert_refused_without_a_token(status: u16, body: &Value, case: &str) {
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_grant")),
        "{case}: {body}"
    );
    assert!(
        body.get("access_token").is_none(),
        "{case}: no access token is minted: {body}"
    );
}

/// **F4-R12-01, probe 2.** The app signs the user out with RP-initiated
/// logout: the session is gone, and its refresh token — which used to keep
/// rotating and minting access tokens naming the dead session — is refused
/// with `invalid_grant` and mints nothing. Presenting it again is a stale
/// credential, not a replay: no `oauth2.refresh_token_replayed` row, and the
/// user's other device keeps its grant.
#[actix_web::test]
async fn rp_logout_of_a_native_session_revokes_its_refresh_token() {
    let f = setup().await;
    let app = test_app!(f);
    let app_client = native_client(&f, "ios-app").await;

    let signed_in = native_sign_in(&app, &f, &app_client, "logout-1").await;
    let other_device = native_sign_in(&app, &f, &app_client, "logout-2").await;
    let refresh = signed_in["refresh_token"].as_str().unwrap();
    let id_token = signed_in["id_token"].as_str().unwrap();

    assert_eq!(end_session_with(&app, &f, id_token).await, 302);
    assert_eq!(session_rows(&f).await, 1, "only the other device's session");

    for case in ["after logout", "presented again"] {
        let (status, body) = refresh!(app, f, &app_client, refresh);
        assert_refused_without_a_token(status, &body, case);
    }
    assert!(
        audit_rows(&f, axiam_oauth2::token::REFRESH_REPLAY_AUDIT_ACTION)
            .await
            .is_empty(),
        "a token revoked at logout is a stale credential, not a replay"
    );

    let (status, body) = refresh!(
        app,
        f,
        &app_client,
        other_device["refresh_token"].as_str().unwrap()
    );
    assert_eq!(status, 200, "another session keeps its grant: {body}");
}

/// The same through `POST /api/v1/auth/logout`, which takes the session from
/// the bearer token's `sid` — a native access token logs out its own session,
/// and now its refresh token with it.
#[actix_web::test]
async fn api_logout_with_a_native_access_token_revokes_its_refresh_token() {
    let f = setup().await;
    let app = test_app!(f);
    let app_client = native_client(&f, "ios-app").await;

    let signed_in = native_sign_in(&app, &f, &app_client, "api-logout").await;
    let access = signed_in["access_token"].as_str().unwrap();
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/auth/logout")
        .insert_header(("Authorization", format!("Bearer {access}")))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 204);

    let (status, body) = refresh!(
        app,
        f,
        &app_client,
        signed_in["refresh_token"].as_str().unwrap()
    );
    assert_refused_without_a_token(status, &body, "after /auth/logout");
}

/// The native client is recorded as a participant of the session its grant
/// created, so RP-initiated logout fans a back-channel logout token out to
/// it when it registered a `backchannel_logout_uri` — naming that session.
#[actix_web::test]
async fn back_channel_logout_reaches_a_native_client_that_registered_for_it() {
    // A loopback `http` RP: the delivery guard refuses it unless this test
    // seam is on (R101W2-04). Nothing but test code calls it.
    axiam_api_rest::backchannel_logout::admit_private_networks_for_tests();
    let rp = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/backchannel"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&rp)
        .await;

    let f = setup().await;
    let app = test_app!(f);
    let backchannel = format!("{}/backchannel", rp.uri());
    let (app_client, _) = client(
        &f,
        "ios-app-with-backchannel",
        ClientAuthMethod::None,
        &[PROVIDER_ID_TOKEN_GRANT_TYPE, "refresh_token"],
        |c| c.backchannel_logout_uri = Some(backchannel),
    )
    .await;

    let signed_in = native_sign_in(&app, &f, &app_client, "bcl").await;
    let id_token = signed_in["id_token"].as_str().unwrap();
    let sid = claims_of(id_token)["sid"].as_str().unwrap().to_owned();

    use axiam_core::repository::SessionClientRepository as _;
    let participants = axiam_db::repository::SurrealSessionClientRepository::new(f.db.clone())
        .list_for_session(f.tenant_id, sid.parse().unwrap())
        .await
        .unwrap();
    assert_eq!(
        participants
            .iter()
            .map(|p| p.client_id.as_str())
            .collect::<Vec<_>>(),
        [app_client.as_str()],
        "the native client participates in the session its grant created"
    );

    assert_eq!(end_session_with(&app, &f, id_token).await, 302);

    // Delivery is detached and best-effort (§2.6), so it is polled.
    let mut delivered = None;
    for _ in 0..60 {
        let requests = rp.received_requests().await.unwrap_or_default();
        if let Some(req) = requests.first() {
            delivered = Some(String::from_utf8(req.body.clone()).unwrap());
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let body = delivered.expect("the native client must receive a back-channel logout");
    // A JWT is base64url and dots: nothing in it is form-escaped.
    let logout_token = body
        .split('&')
        .find_map(|p| p.strip_prefix("logout_token="))
        .expect("the POST carries a logout_token");
    let claims = claims_of(logout_token);
    assert_eq!(claims["aud"], app_client.as_str());
    assert_eq!(claims["sid"], sid.as_str());
}

// ===========================================================================
// TA-19 (F-07) — a native sign-in to a client that registered itself
// ===========================================================================

/// With the user's consent on record the sign-in and its refreshes work; once
/// it is withdrawn the refresh token stops. A withdrawal that lands while the
/// refresh token is written leaves neither a token nor a session.
#[actix_web::test]
async fn f07_a_native_grant_lasts_as_long_as_the_consent() {
    let f = setup().await;
    let tenants = axiam_db::repository::SurrealTenantRepository::new(f.db.clone());
    let org_id = axiam_core::repository::TenantRepository::get_by_id(&tenants, f.tenant_id)
        .await
        .unwrap()
        .organization_id;
    axiam_core::repository::SettingsRepository::set_org_settings(
        &axiam_db::repository::SurrealSettingsRepository::new(f.db.clone()),
        org_id,
        axiam_core::models::settings::SetOrgSettings {
            dcr_allowed_scopes: vec!["openid".into()],
            ..axiam_core::models::settings::system_defaults()
        },
    )
    .await
    .unwrap();
    let app = test_app!(f);
    // The first sign-in, to an administrator's client, creates the account.
    let known = native_client(&f, "ios-app").await;
    let first = native_sign_in(&app, &f, &known, "nonce-first").await;
    let user_id: Uuid = claims_of(first["access_token"].as_str().unwrap())["sub"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let (external, _) = client(
        &f,
        "self-registered",
        ClientAuthMethod::None,
        &[PROVIDER_ID_TOKEN_GRANT_TYPE, "refresh_token"],
        |c| c.managed_by = ManagedBy::Dcr,
    )
    .await;
    let consents = axiam_db::SurrealConsentRepository::new(f.db.clone());
    let consent_type = axiam_oauth2::external_consent::consent_type(&external);
    let consent = || {
        axiam_core::repository::ConsentRepository::create(
            &consents,
            axiam_core::models::gdpr::CreateConsent {
                tenant_id: f.tenant_id,
                user_id,
                consent_type: consent_type.clone(),
                version: axiam_oauth2::external_consent::version(&["openid".into()], None),
                ip_address: None,
                user_agent: None,
            },
        )
    };
    consent().await.unwrap();

    let signed_in = native_sign_in(&app, &f, &external, "nonce-external").await;
    let refresh = signed_in["refresh_token"].as_str().unwrap();
    let (status, body) = refresh!(app, f, &external, refresh);
    assert_eq!(status, 200, "{body}");
    let refresh = body["refresh_token"].as_str().unwrap().to_owned();

    axiam_core::repository::ConsentRepository::withdraw(
        &consents,
        f.tenant_id,
        user_id,
        &consent_type,
    )
    .await
    .unwrap();
    let (status, body) = refresh!(app, f, &external, &refresh);
    assert_refused_without_a_token(status, &body, "withdrawn");

    consent().await.unwrap();
    let sessions = session_rows(&f).await;
    f.db.query(
        "DEFINE EVENT withdrawn ON TABLE oauth2_refresh_token \
         WHEN $event = 'CREATE' THEN (DELETE consent)",
    )
    .await
    .unwrap()
    .check()
    .unwrap();
    let nonce = &fresh_nonce();
    let token = id_token(&f, nonce, "ada", json!({}));
    let (status, body) =
        token_endpoint!(app, f, grant_body(&external, SLUG, &token, nonce, "openid"));
    assert_refused_without_a_token(status, &body, "withdrawn meanwhile");
    assert_eq!(session_rows(&f).await, sessions, "no session is left");
    let mut live =
        f.db.query("SELECT VALUE client_id FROM oauth2_refresh_token WHERE revoked = false")
            .await
            .unwrap();
    assert_eq!(
        live.take::<Vec<String>>(0).unwrap(),
        [known],
        "only the other client's"
    );
}

// ===========================================================================
// TA-61 (R-05) — the new session ends while its refresh token is written
// ===========================================================================

/// A revocation of all the user's sessions lands between the new session and
/// its refresh token, so its pass over the tokens found nothing: the event ends
/// the session in the transaction that writes the token.
#[actix_web::test]
async fn ta61_a_native_session_ending_with_the_refresh_token_write_leaves_no_token() {
    let f = setup().await;
    let app = test_app!(f);
    let app_client = native_client(&f, "ios-app").await;
    f.db.query(
        "DEFINE EVENT ta61_race ON TABLE oauth2_refresh_token WHEN $event = 'CREATE' THEN { \
             DELETE session WHERE user_id = $after.user_id; }",
    )
    .await
    .unwrap()
    .check()
    .unwrap();

    let nonce = &fresh_nonce();
    let token = id_token(&f, nonce, "ada", json!({}));
    let (status, body) = token_endpoint!(
        app,
        f,
        grant_body(&app_client, SLUG, &token, nonce, "openid")
    );
    assert_refused_without_a_token(status, &body, "session ended meanwhile");
    assert_eq!(session_rows(&f).await, 0);
    let mut revoked =
        f.db.query("SELECT VALUE revoked FROM oauth2_refresh_token")
            .await
            .unwrap();
    assert_eq!(
        revoked.take::<Vec<bool>>(0).unwrap(),
        [true],
        "the token was written, then revoked"
    );
}
