//! SEC-095 — `login.post_auth` fires on federated sign-in, not only on the
//! password path.
//!
//! ## What was wrong
//!
//! The reactor gate was consulted in exactly one place: `AuthService::login`.
//! Both public SSO handlers — `POST /api/v1/auth/federation/oidc/callback` and
//! `POST /api/v1/auth/federation/saml/acs` — call
//! `AuthService::create_session_and_tokens` directly, so a federated login
//! issued a full session plus access and refresh tokens without the gate ever
//! being asked.
//!
//! Nothing scoped the event to password authentication. The registry entry
//! (`axiam_core::models::reactor::events`) reads "After credentials verify,
//! before session issuance: veto or require step-up MFA", and
//! `sdks/CONTRACT.md` §22.5 repeats that table with no carve-out. R2.5's own
//! worked example for the feature is an *embargoed-region login veto* — a
//! control that, before this fix, was bypassed by clicking "Sign in with
//! Okta".
//!
//! It was latent rather than exploitable at the time it was found only because
//! `UnavailableReactorTransport` meant no reactor reply could be produced at
//! all. That was a reason to close it before the transport merged, not a
//! reason to leave it — and R2.4 has since merged the lapin transport, which
//! makes these assertions the thing standing between a registered veto and
//! "Sign in with Okta".
//!
//! ## What this file asserts
//!
//! For **both** federated paths, driven over HTTP through the mounted routes:
//!
//! * a gate that denies `login.post_auth` refuses the sign-in, sets no session
//!   cookies, and writes no session row; and
//! * a gate that allows leaves the sign-in exactly as it was — while still
//!   being consulted, with the payload the password path sends.
//!
//! The OIDC path runs against a wiremock mock IdP (harness lifted from
//! `federation_first_time_sso_test.rs`); the SAML path runs against the
//! pre-signed `scd_valid_response.xml` fixture (harness lifted from
//! `axiam-server/tests/req5_saml_e2e.rs`).
//!
//! Every test is named after the thing it stops.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use actix_web::{App, test, web};
use axiam_api_rest::RateLimitConfig;
use axiam_api_rest::authz::{AllowAllAuthzChecker, AuthzChecker};
use axiam_api_rest::register_api_v1_routes;
use axiam_api_rest::state::AppState;
use axiam_auth::config::AuthConfig;
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::reactor::{DynReactorGate, ReactorOutcome, SharedReactorGate};
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::repository::{OrganizationRepository, TenantRepository};
use axiam_db::repository::{SurrealOrganizationRepository, SurrealTenantRepository};
use axiam_federation::jwks_cache::JwksCache;
use axiam_federation::oidc::OidcFederationService;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use rsa::PrivateKey;
use rsa::pkcs1::EncodeRsaPrivateKey;
use rsa::traits::PublicKeyParts;
use serde_json::json;
use std::time::{SystemTime, UNIX_EPOCH};
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;
use wiremock::matchers::{method, path};
use wiremock::{Mock, ResponseTemplate};

#[cfg(feature = "saml")]
#[path = "support/returning_user.rs"]
mod returning_user;

#[path = "support/mock_idp.rs"]
mod mock_idp;
use mock_idp::MockServer;

type TestDb = surrealdb::engine::local::Db;

const TEST_PEER: &str = "127.0.0.1:12345";
/// Test-only AES-256-GCM key (32 bytes of 0x2a) — not a secret. gitleaks:allow
const TEST_FED_ENC_KEY: [u8; 32] = [0x2a; 32];

// ---------------------------------------------------------------------------
// The mock gate
// ---------------------------------------------------------------------------
//
// A mock rather than the real `DispatchingReactorGate`, for the same reason
// `axiam-auth/tests/reactor_login_gate_test.rs` uses one: the four outcomes a
// chain can compose are exactly the four a mock produces, and the mapping from
// a reactor-level event to one of them is tested where it lives, in
// `axiam_amqp::reactor::gate`. What is under test here is the CALL SITE — that
// there is one on each federated path at all.

#[path = "support/event_gate.rs"]
mod event_gate;
use event_gate::GateLog;

struct FixedGate {
    outcome: ReactorOutcome,
    seen: GateLog,
}

impl DynReactorGate for FixedGate {
    fn intercept_dyn<'a>(
        &'a self,
        _tenant_id: Uuid,
        event: &'static str,
        payload: serde_json::Value,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ReactorOutcome> + Send + 'a>> {
        self.seen.lock().unwrap().push((event, payload));
        // The event under test; `user.pre_create`, asked first about a new
        // account (PC-1), passes.
        let outcome = if event == "login.post_auth" {
            self.outcome.clone()
        } else {
            ReactorOutcome::Allow
        };
        Box::pin(std::future::ready(outcome))
    }

    // SEC-101: a scripted test double stands in for a working
    // transport, so registrations are acceptable under it.
    fn can_dispatch_dyn(&self) -> bool {
        true
    }
}

fn gate(outcome: ReactorOutcome) -> (SharedReactorGate, GateLog) {
    let seen: GateLog = Arc::new(Mutex::new(Vec::new()));
    (
        Arc::new(FixedGate {
            outcome,
            seen: seen.clone(),
        }),
        seen,
    )
}

fn embargo_veto() -> ReactorOutcome {
    ReactorOutcome::Deny {
        reason: "login from an embargoed region".into(),
    }
}

/// Every `login.post_auth` call the gate saw, and nothing else.
fn login_calls(seen: &GateLog) -> Vec<serde_json::Value> {
    seen.lock()
        .unwrap()
        .iter()
        .filter(|(event, _)| *event == "login.post_auth")
        .map(|(_, payload)| payload.clone())
        .collect()
}

async fn session_count(db: &Surreal<TestDb>) -> usize {
    let mut r = db.query("SELECT * FROM session").await.expect("query");
    let rows: Vec<serde_json::Value> = r.take(0).expect("take");
    rows.len()
}

// ---------------------------------------------------------------------------
// Mock-IdP helpers (mirrors federation_first_time_sso_test.rs)
// ---------------------------------------------------------------------------

struct TestKeys {
    private_key_pem: String,
    jwk_json: serde_json::Value,
}

impl TestKeys {
    fn generate(kid: &str) -> Self {
        let mut rng = rand::rng();
        let private_key = PrivateKey::new(&mut rng, 2048).expect("generate RSA key");
        let private_key_pem = private_key
            .to_pkcs1_pem(rsa::pkcs8::LineEnding::LF)
            .expect("RSA private key to PEM")
            .to_string();
        let n = URL_SAFE_NO_PAD.encode(private_key.n().to_be_bytes_trimmed_vartime());
        let e = URL_SAFE_NO_PAD.encode(private_key.e().to_be_bytes_trimmed_vartime());
        Self {
            private_key_pem,
            jwk_json: json!({
                "kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid, "n": n, "e": e
            }),
        }
    }

    fn encoding_key(&self) -> EncodingKey {
        EncodingKey::from_rsa_pem(self.private_key_pem.as_bytes()).expect("encoding key")
    }

    fn jwks_json(&self) -> serde_json::Value {
        json!({ "keys": [self.jwk_json] })
    }
}

fn sign_jwt(claims: &serde_json::Value, key: &EncodingKey, kid: &str) -> String {
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(kid.to_string());
    encode(&header, claims, key).expect("sign JWT")
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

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
        // R-3: since the deployment-origin rule applies to all four federated
        // start paths (not only the cross-site two), a fixture whose SPA is on
        // a different origin than the issuer has to name it — exactly what a
        // real split-origin deployment does. Naming it here also keeps this
        // suite honest about the migration the change asks of operators.
        sso_spa_origins: vec!["https://spa.example.com".into()],
        federation_encryption_key: Some(TEST_FED_ENC_KEY),
        ..AuthConfig::default()
    }
}

async fn setup_db() -> (Surreal<TestDb>, Uuid, Uuid) {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();

    let org = SurrealOrganizationRepository::new(db.clone())
        .create(CreateOrganization {
            name: "SEC095 Org".into(),
            slug: "sec095-org".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let tenant = SurrealTenantRepository::new(db.clone())
        .create(CreateTenant {
            organization_id: org.id,
            kind: TenantKind::Standard,
            name: "SEC095 Tenant".into(),
            slug: "sec095-tenant".into(),
            metadata: None,
        })
        .await
        .unwrap();
    (db, org.id, tenant.id)
}

/// Build the `AppState` a production server builds, with the reactor gate
/// installed on `AuthService` exactly as `axiam-server`'s composition root
/// does.
fn state_with_gate(
    db: &Surreal<TestDb>,
    auth: &AuthConfig,
    gate: SharedReactorGate,
    jwks_cache: Arc<JwksCache>,
) -> AppState<TestDb> {
    let mut state = AppState::for_test(db.clone(), auth.clone());
    state.http_client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .unwrap();
    state.jwks_cache = jwks_cache;
    // #877: the tenant admission is attached as the composition root attaches it.
    state.federation.oidc_federation_service = Some(
        OidcFederationService::new(
            state.federation.federation_config_repo.clone(),
            state.federation.federation_link_repo.clone(),
            state.user_repo.clone(),
            state.http_client.clone(),
            Arc::clone(&state.jwks_cache),
            TEST_FED_ENC_KEY.into(),
        )
        .with_tenant_admission(Arc::new(state.tenant_repo.clone())),
    );
    state.auth_service = state.auth_service.clone().with_reactor_gate(gate.clone());
    state.oauth2.token_service = state
        .oauth2
        .token_service
        .clone()
        .with_reactor_gate(gate.clone());
    state.events.reactor_gate = gate;
    state
}

macro_rules! app_for {
    ($auth:expr, $state:expr) => {
        test::init_service(
            App::new()
                .app_data(web::Data::new($auth.clone()))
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

// ---------------------------------------------------------------------------
// OIDC callback
// ---------------------------------------------------------------------------

struct OidcOutcome {
    status: u16,
    has_access_cookie: bool,
    sessions: usize,
    payloads: Vec<serde_json::Value>,
}

/// Drive a complete public OIDC SSO round trip — config, `/oidc/start`, mock
/// IdP token exchange, `/oidc/callback` — with `outcome` as the gate's verdict.
async fn run_oidc_sso(outcome: ReactorOutcome) -> OidcOutcome {
    run_oidc_sso_for(outcome, None).await
}

/// [`run_oidc_sso`], with the IdP's subject already linked to an AXIAM account
/// in `linked_status` when it is `Some` (F4 P23W1-04) — the returning user,
/// rather than the first-time one JIT provisioning creates.
async fn run_oidc_sso_for(
    outcome: ReactorOutcome,
    linked_status: Option<axiam_core::models::user::UserStatus>,
) -> OidcOutcome {
    run_oidc_sso_with(outcome, linked_status, false).await
}

/// [`run_oidc_sso_for`], optionally in an organisation that enforces MFA
/// (SB-09, N4).
async fn run_oidc_sso_with(
    outcome: ReactorOutcome,
    linked_status: Option<axiam_core::models::user::UserStatus>,
    enforce_mfa: bool,
) -> OidcOutcome {
    let (db, org_id, tenant_id) = setup_db().await;
    if enforce_mfa {
        use axiam_core::repository::SettingsRepository;
        let mut defaults = axiam_core::models::settings::system_defaults();
        defaults.mfa_enforced = true;
        axiam_db::repository::SurrealSettingsRepository::new(db.clone())
            .set_org_settings(org_id, defaults)
            .await
            .expect("enforce MFA for the organisation");
    }
    let auth = test_auth_config();

    let idp = MockServer::start().await;
    let issuer = idp.uri();
    let keys = TestKeys::generate("mock-idp-kid");
    let client_id = "mock-idp-client";

    Mock::given(method("GET"))
        .and(path("/jwks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(keys.jwks_json()))
        .mount(&idp)
        .await;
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

    let (g, seen) = gate(outcome);
    let state = state_with_gate(
        &db,
        &auth,
        g,
        Arc::new(JwksCache::new_allow_private_networks()),
    );
    // Seed the federation config directly — the authenticated admin API is not
    // what this test is about, and going through it would need a bearer token
    // plus CSRF headers that add nothing to the property under test.
    let config_id = Uuid::new_v4();
    db.query(
        "CREATE type::record('federation_config', $id) SET \
         tenant_id = $tenant_id, provider = 'MockIdP', protocol = 'OidcConnect', \
         metadata_url = $metadata_url, client_id = $client_id, \
         client_secret = 'mock-idp-secret', \
         attribute_map = {}, enabled = true, allowed_algorithms = ['RS256'], \
         created_at = time::now(), updated_at = time::now()",
    )
    .bind(("id", config_id.to_string()))
    .bind(("tenant_id", tenant_id.to_string()))
    .bind((
        "metadata_url",
        format!("{issuer}/.well-known/openid-configuration"),
    ))
    .bind(("client_id", client_id.to_string()))
    .await
    .expect("insert federation_config")
    .check()
    .expect("check insert");

    if let Some(status) = linked_status {
        use axiam_core::models::federation::CreateFederationLink;
        use axiam_core::models::user::{CreateUser, UpdateUser};
        use axiam_core::repository::{FederationLinkRepository, UserRepository};
        let users = axiam_db::repository::SurrealUserRepository::new(db.clone());
        let user = users
            .create(CreateUser {
                tenant_id,
                username: "sec095-returning".into(),
                email: "sec095-user@example.com".into(),
                password: Uuid::new_v4().to_string(),
                metadata: None,
            })
            .await
            .expect("create the linked user");
        users
            .update(
                tenant_id,
                user.id,
                UpdateUser {
                    status: Some(status),
                    ..Default::default()
                },
            )
            .await
            .expect("set the linked user's status");
        axiam_db::repository::SurrealFederationLinkRepository::new(db.clone())
            .create(CreateFederationLink {
                tenant_id,
                user_id: user.id,
                federation_config_id: config_id,
                external_subject: "sec095-subject-001".into(),
                external_email: Some("sec095-user@example.com".into()),
            })
            .await
            .expect("link the IdP subject to the user");
    }

    let app = app_for!(auth, state);

    let start_req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/auth/federation/oidc/start")
        .set_json(json!({
            "org_id": org_id,
            "tenant_id": tenant_id,
            "federation_config_id": config_id,
            "redirect_uri": "https://spa.example.com/callback",
        }))
        .to_request();
    let start_resp = test::call_service(&app, start_req).await;
    assert_eq!(
        start_resp.status().as_u16(),
        200,
        "fixture precondition: oidc/start must succeed"
    );
    // #837 — carried to the callback, as a browser would.
    let binding = start_resp
        .response()
        .cookies_0_18()
        .find(|c| c.name() == "axiam_fed_bind" || c.name() == "__Host-axiam_fed_bind")
        .map(|c| c.into_owned())
        .expect("oidc/start sets the browser-binding cookie");
    let start_body: serde_json::Value = test::read_body_json(start_resp).await;
    let oidc_state = start_body["state"].as_str().unwrap().to_string();
    let authorize_url = start_body["authorize_url"].as_str().unwrap();
    let nonce = url::Url::parse(authorize_url)
        .expect("valid authorize_url")
        .query_pairs()
        .find(|(k, _)| k == "nonce")
        .map(|(_, v)| v.into_owned())
        .expect("authorize_url carries the nonce");

    let now = now_secs();
    let id_token = sign_jwt(
        &json!({
            "sub": "sec095-subject-001",
            "iss": issuer,
            "aud": client_id,
            "exp": now + 3600,
            "iat": now,
            "nonce": nonce,
            "email": "sec095-user@example.com",
        }),
        &keys.encoding_key(),
        "mock-idp-kid",
    );
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "mock-idp-access-token",
            "id_token": id_token,
            "token_type": "Bearer",
            "expires_in": 3600,
        })))
        .mount(&idp)
        .await;

    let callback_req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/auth/federation/oidc/callback")
        .cookie_0_18(binding)
        .set_json(json!({ "state": oidc_state, "code": "mock-authorization-code" }))
        .to_request();
    let resp = test::call_service(&app, callback_req).await;

    let outcome = OidcOutcome {
        status: resp.status().as_u16(),
        has_access_cookie: resp
            .response()
            .cookies_0_18()
            .any(|c| c.name() == "axiam_access"),
        sessions: session_count(&db).await,
        payloads: login_calls(&seen),
    };
    // `MockServer`'s drop blocks this thread on a tokio lock. Dropped by a task
    // that has used up its cooperative budget, the lock answers "pending" and
    // waits for a runtime that this very thread is blocking. Yielding first
    // starts a fresh budget.
    tokio::task::yield_now().await;
    outcome
}

#[actix_rt::test]
async fn a_reactor_veto_refuses_an_oidc_sso_sign_in() {
    let out = run_oidc_sso(embargo_veto()).await;

    assert_ne!(
        out.status, 200,
        "a vetoed federated login must not succeed (SEC-095)"
    );
    assert!(
        !out.has_access_cookie,
        "a vetoed federated login must not set an access cookie"
    );
    assert_eq!(
        out.sessions, 0,
        "a veto must refuse BEFORE create_session_and_tokens — a veto that arrives \
         after it is refusing a session that already exists"
    );
    assert_eq!(
        out.payloads.len(),
        1,
        "the OIDC callback must consult login.post_auth exactly once"
    );
}

#[actix_rt::test]
async fn an_allowing_reactor_leaves_an_oidc_sso_sign_in_unchanged() {
    let out = run_oidc_sso(ReactorOutcome::Allow).await;

    assert_eq!(out.status, 200, "an allow must not disturb the sign-in");
    assert!(
        out.has_access_cookie,
        "an allowed federated login still sets its cookies"
    );
    assert_eq!(
        out.sessions, 1,
        "an allowed federated login creates one session"
    );

    // The payload contract is the password path's, not a second one invented
    // here: the reactor is told who is signing in and from where — which is
    // what an embargoed-region veto runs on — and never a token or session id.
    assert_eq!(out.payloads.len(), 1);
    let payload = &out.payloads[0];
    for key in [
        "user_id",
        "username",
        "tenant_id",
        "org_id",
        "ip_address",
        "user_agent",
        "mfa_enabled",
    ] {
        assert!(
            payload.get(key).is_some(),
            "login.post_auth payload must carry `{key}` on the federated path too, \
             exactly as on the password path: {payload}"
        );
    }
    assert_eq!(
        payload["ip_address"], "127.0.0.1",
        "the federated payload must carry the real client address — the SSO handlers \
         previously did not look at the request at all: {payload}"
    );
}

/// **SB-09 (N4, D-5).** The federated carve-out stays: a sign-in that really
/// came from the identity provider is not held at MFA setup, because the
/// provider performed the second factor. Only the *local* password sign-in of a
/// linked account is held (see `axiam-scim`'s `federated_account_local_mfa_test`).
#[actix_rt::test]
async fn an_oidc_sso_sign_in_of_a_linked_account_skips_the_mfa_setup_token() {
    let out = run_oidc_sso_with(
        ReactorOutcome::Allow,
        Some(axiam_core::models::user::UserStatus::Active),
        true,
    )
    .await;

    assert_eq!(
        out.status, 200,
        "a federated sign-in is not held at MFA setup, even when the org enforces MFA"
    );
    assert!(out.has_access_cookie, "the federated session is issued");
    assert_eq!(out.sessions, 1);
}

/// **F4 P23W1-04.** A suspended account is not signed back in by its identity
/// provider. Locking or deactivating a user in AXIAM — by hand, or through
/// SCIM `active: false` — leaves the upstream account untouched, and the
/// federated callback loaded the linked user and issued a full session without
/// ever reading its status: "Sign in with Okta" undid the suspension. The
/// rule is the one `/oauth2/authorize` and the OAuth2 grants apply
/// (`account_may_act`), and T-160 applies to token exchange.
#[actix_rt::test]
async fn p23w1_04_a_suspended_account_is_not_signed_back_in_by_its_identity_provider() {
    use axiam_core::models::user::UserStatus;
    for status in [
        UserStatus::Locked,
        UserStatus::Inactive,
        UserStatus::Deleted,
        UserStatus::Anonymized,
    ] {
        let out = run_oidc_sso_for(ReactorOutcome::Allow, Some(status.clone())).await;
        assert_ne!(out.status, 200, "{status:?}");
        assert!(!out.has_access_cookie, "{status:?}");
        assert_eq!(out.sessions, 0, "{status:?}: no session may be written");
    }
    // The returning user whose account is merely pending — every federated
    // account is, for life — signs in exactly as before.
    for status in [UserStatus::Active, UserStatus::PendingVerification] {
        let out = run_oidc_sso_for(ReactorOutcome::Allow, Some(status.clone())).await;
        assert_eq!(out.status, 200, "{status:?}");
        assert_eq!(out.sessions, 1, "{status:?}");
    }
}

/// A federated sign-in has no `MfaRequired` / `MfaSetupRequired` branch, so a
/// reactor's step-up demand cannot be honoured. It must be REFUSED, not
/// dropped: silently ignoring it would hand out a single-factor session to an
/// operator who configured a second factor and would never learn otherwise.
#[actix_rt::test]
async fn a_require_mfa_a_federated_path_cannot_honour_refuses_rather_than_proceeds() {
    let out = run_oidc_sso(ReactorOutcome::RequireMfa).await;

    assert_ne!(out.status, 200, "an unhonourable require_mfa must refuse");
    assert!(!out.has_access_cookie);
    assert_eq!(out.sessions, 0);
}

// ---------------------------------------------------------------------------
// SAML ACS
// ---------------------------------------------------------------------------

#[cfg(feature = "saml")]
mod saml {
    use super::*;
    use axiam_core::repository::{
        FederationLoginState, FederationLoginStateRepository, UserRepository as _,
    };
    use base64::engine::general_purpose::STANDARD;

    use super::returning_user::ReturningUser;

    /// The `NameID` baked into `scd_valid_response.xml`.
    const FIXTURE_NAME_ID: &str = "user@example.com";
    const FIXTURES_DIR: &str = "../axiam-federation/tests/fixtures/saml";
    /// The `@InResponseTo` baked into `scd_valid_response.xml`.
    const FIXTURE_REQUEST_ID: &str = "_axiam-req-1";
    /// The `<Audience>` baked into the same fixture.
    const FIXTURE_SP_ENTITY_ID: &str = "https://sp.example.com";
    /// #837 — a well-formed browser-binding value (43 base64url characters).
    const BINDING: &str = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_AbCdE";

    fn fixture(name: &str) -> String {
        let p = std::path::Path::new(FIXTURES_DIR).join(name);
        std::fs::read_to_string(&p)
            .unwrap_or_else(|e| panic!("failed to load SAML fixture {}: {e}", p.display()))
    }

    struct SamlOutcome {
        status: u16,
        body: serde_json::Value,
        has_access_cookie: bool,
        sessions: usize,
        payloads: Vec<serde_json::Value>,
        events: Vec<&'static str>,
        usernames: Vec<(Uuid, String)>,
        /// Users and federation links in the tenant after the ACS answered.
        users: u64,
        federation_links: u64,
    }

    async fn run_saml_acs(outcome: ReactorOutcome) -> SamlOutcome {
        run_saml_acs_with(outcome, "scd_valid_response.xml", false).await
    }

    async fn count_in_tenant(db: &Surreal<TestDb>, query: &str, tenant_id: Uuid) -> u64 {
        let mut result = db
            .query(query)
            .bind(("tenant", tenant_id.to_string()))
            .await
            .unwrap()
            .check()
            .unwrap();
        let rows: Vec<axiam_db::CountRow> = result.take(0).unwrap();
        rows.first().map_or(0, |r| r.total)
    }

    /// [`run_saml_acs`] with `fixture_name` as the posted response, and the
    /// tenant suspended after the sign-in started when `suspended` (#877).
    async fn run_saml_acs_with(
        outcome: ReactorOutcome,
        fixture_name: &str,
        suspended: bool,
    ) -> SamlOutcome {
        run_saml_acs_gated(gate(outcome), fixture_name, suspended, None).await
    }

    async fn run_saml_acs_gated(
        (g, seen): (SharedReactorGate, GateLog),
        fixture_name: &str,
        suspended: bool,
        returning: Option<&ReturningUser>,
    ) -> SamlOutcome {
        run_saml_acs_beside(None, (g, seen), fixture_name, suspended, returning).await
    }

    /// [`run_saml_acs_gated`], beside a local account holding `local`'s
    /// username and address.
    async fn run_saml_acs_beside(
        local: Option<(&str, &str)>,
        (g, seen): (SharedReactorGate, GateLog),
        fixture_name: &str,
        suspended: bool,
        returning: Option<&ReturningUser>,
    ) -> SamlOutcome {
        let (db, _org_id, tenant_id) = setup_db().await;
        let auth = test_auth_config();
        if let Some((username, email)) = local {
            axiam_db::repository::SurrealUserRepository::new(db.clone())
                .create(axiam_core::models::user::CreateUser {
                    tenant_id,
                    username: username.into(),
                    email: email.into(),
                    password: axiam_test_support::test_password(),
                    metadata: None,
                })
                .await
                .unwrap();
        }

        let config_id = Uuid::new_v4();
        db.query(
            "CREATE type::record('federation_config', $id) SET \
             tenant_id = $tenant_id, provider = 'test-saml-idp', protocol = 'Saml', \
             metadata_url = 'https://idp.example.com/metadata', client_id = $client_id, \
             client_secret = '', attribute_map = {}, enabled = true, \
             allowed_algorithms = ['RS256'], idp_signing_cert_pem = $cert, \
             created_at = time::now(), updated_at = time::now()",
        )
        .bind(("id", config_id.to_string()))
        .bind(("tenant_id", tenant_id.to_string()))
        .bind(("client_id", FIXTURE_SP_ENTITY_ID.to_string()))
        .bind(("cert", fixture("signing_cert.pem")))
        .await
        .expect("insert federation_config")
        .check()
        .expect("check insert");

        let state = state_with_gate(
            &db,
            &auth,
            g,
            Arc::new(JwksCache::new_allow_private_networks()),
        );

        // The relay state the ACS handler consumes, carrying the AuthnRequest
        // id the fixture's signed `@InResponseTo` names.
        let relay_state = "sec095-relay-state";
        state
            .federation
            .federation_login_state_repo
            .insert(&FederationLoginState {
                state: relay_state.into(),
                nonce: String::new(),
                tenant_id,
                federation_config_id: config_id,
                redirect_uri: "https://spa.example.com/callback".into(),
                expires_at: chrono::Utc::now() + chrono::Duration::minutes(10),
                request_id: FIXTURE_REQUEST_ID.into(),
                code_verifier: None,
                idp_redirect_uri: None,
                // #837 — the row a start in this browser would have written.
                browser_binding_hash: Some(hex::encode(<sha2::Sha256 as sha2::Digest>::digest(
                    BINDING.as_bytes(),
                ))),
                reauthenticate_after: None,
                link_user_id: None,
                purpose: None,
                step_up_link_id: None,
                lineage_id: None,
            })
            .await
            .expect("seed federation_login_state");

        if suspended {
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

        if let Some(user) = returning {
            user.link(&db, tenant_id, config_id, FIXTURE_NAME_ID).await;
        }
        let app = app_for!(auth, state);
        let req = test::TestRequest::post()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .cookie_0_18(actix_web::cookie_0_18::Cookie::new(
                "axiam_fed_bind",
                BINDING,
            ))
            .cookie_0_18(actix_web::cookie_0_18::Cookie::new(
                "__Host-axiam_fed_bind",
                BINDING,
            ))
            .uri("/api/v1/auth/federation/saml/acs")
            .set_json(json!({
                "relay_state": relay_state,
                "saml_response_b64": STANDARD.encode(fixture(fixture_name)),
            }))
            .to_request();
        let resp = test::call_service(&app, req).await;
        if let Some(user) = returning {
            user.observe(&db).await;
        }
        let status = resp.status().as_u16();
        let has_access_cookie = resp
            .response()
            .cookies_0_18()
            .any(|c| c.name() == "axiam_access");
        let body =
            serde_json::from_slice(&test::read_body(resp).await).unwrap_or(serde_json::Value::Null);

        SamlOutcome {
            status,
            body,
            has_access_cookie,
            sessions: session_count(&db).await,
            payloads: login_calls(&seen),
            events: event_gate::events(&seen),
            usernames: axiam_db::repository::SurrealUserRepository::new(db.clone())
                .list(
                    tenant_id,
                    axiam_core::repository::Pagination {
                        offset: 0,
                        limit: 100,
                        search: None,
                    },
                )
                .await
                .unwrap()
                .items
                .into_iter()
                .map(|u| (u.id, u.username))
                .collect(),
            users: count_in_tenant(
                &db,
                "SELECT count() AS total FROM user WHERE tenant_id = $tenant GROUP ALL",
                tenant_id,
            )
            .await,
            federation_links: count_in_tenant(
                &db,
                "SELECT count() AS total FROM federation_link \
                 WHERE tenant_id = $tenant GROUP ALL",
                tenant_id,
            )
            .await,
        }
    }

    /// The SP ACS URL every `scd_*` fixture's signed `@Recipient` (and its
    /// `Response/@Destination`) names.
    const FIXTURE_ACS_URL: &str = "https://sp.example.com/api/v1/federation/saml/acs";

    /// Post `fixture_name` to the public form ACS (`/saml/acs/form`) — the
    /// endpoint a real IdP posts to — after seeding the login-state row a
    /// sign-in started with `FIXTURE_ACS_URL` writes. The status.
    async fn run_saml_acs_form(fixture_name: &str) -> u16 {
        run_saml_acs_form_gated(fixture_name, gate(ReactorOutcome::Allow), None)
            .await
            .0
    }

    /// [`run_saml_acs_form`] under a gate: the status, and the accounts and
    /// links the tenant holds afterwards.
    async fn run_saml_acs_form_gated(
        fixture_name: &str,
        (g, _seen): (SharedReactorGate, GateLog),
        returning: Option<&ReturningUser>,
    ) -> (u16, u64, u64) {
        let (db, _org_id, tenant_id) = setup_db().await;
        let auth = test_auth_config();

        let config_id = Uuid::new_v4();
        db.query(
            "CREATE type::record('federation_config', $id) SET \
             tenant_id = $tenant_id, provider = 'test-saml-idp', protocol = 'Saml', \
             metadata_url = 'https://idp.example.com/metadata', client_id = $client_id, \
             client_secret = '', attribute_map = {}, enabled = true, \
             allowed_algorithms = ['RS256'], idp_signing_cert_pem = $cert, \
             created_at = time::now(), updated_at = time::now()",
        )
        .bind(("id", config_id.to_string()))
        .bind(("tenant_id", tenant_id.to_string()))
        .bind(("client_id", FIXTURE_SP_ENTITY_ID.to_string()))
        .bind(("cert", fixture("signing_cert.pem")))
        .await
        .expect("insert federation_config")
        .check()
        .expect("check insert");

        let state = state_with_gate(
            &db,
            &auth,
            g,
            Arc::new(JwksCache::new_allow_private_networks()),
        );
        let relay_state = "qr1-4-relay-state";
        state
            .federation
            .federation_login_state_repo
            .insert(&FederationLoginState {
                state: relay_state.into(),
                nonce: String::new(),
                tenant_id,
                federation_config_id: config_id,
                redirect_uri: "https://spa.example.com/callback".into(),
                expires_at: chrono::Utc::now() + chrono::Duration::minutes(10),
                request_id: FIXTURE_REQUEST_ID.into(),
                code_verifier: None,
                // The ACS URL the sign-in was started with: what the form ACS
                // compares `@Destination` and the signed `@Recipient` to.
                idp_redirect_uri: Some(FIXTURE_ACS_URL.into()),
                browser_binding_hash: Some(hex::encode(<sha2::Sha256 as sha2::Digest>::digest(
                    BINDING.as_bytes(),
                ))),
                reauthenticate_after: None,
                link_user_id: None,
                purpose: None,
                step_up_link_id: None,
                lineage_id: None,
            })
            .await
            .expect("seed federation_login_state");

        if let Some(user) = returning {
            user.link(&db, tenant_id, config_id, FIXTURE_NAME_ID).await;
        }
        let app = app_for!(auth, state);
        let form = format!(
            "SAMLResponse={}&RelayState={relay_state}",
            urlencoding_component(&STANDARD.encode(fixture(fixture_name)))
        );
        let req = test::TestRequest::post()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .cookie_0_18(actix_web::cookie_0_18::Cookie::new(
                "axiam_fed_bind",
                BINDING,
            ))
            .cookie_0_18(actix_web::cookie_0_18::Cookie::new(
                "__Host-axiam_fed_bind",
                BINDING,
            ))
            .uri("/api/v1/auth/federation/saml/acs/form")
            .insert_header(("content-type", "application/x-www-form-urlencoded"))
            .set_payload(form)
            .to_request();
        let status = test::call_service(&app, req).await.status().as_u16();
        if let Some(user) = returning {
            user.observe(&db).await;
        }
        let rows = async |table: &str| {
            count_in_tenant(
                &db,
                &format!(
                    "SELECT count() AS total FROM {table} WHERE tenant_id = $tenant GROUP ALL"
                ),
                tenant_id,
            )
            .await
        };
        (status, rows("user").await, rows("federation_link").await)
    }

    /// PC-1: `user.pre_create`, then `login.post_auth`, are asked about the
    /// account a first assertion would create, on both ACS endpoints, before
    /// anything is written; a mutation shapes it.
    #[actix_rt::test]
    async fn pc1_a_first_assertion_is_judged_before_the_account_exists() {
        const BOTH: &[&str] = &["user.pre_create", "login.post_auth"];
        const RESPONSE: &str = "scd_valid_response.xml";
        for (event, asked) in [("user.pre_create", &BOTH[..1]), ("login.post_auth", BOTH)] {
            for gate in [event_gate::denying, event_gate::requiring_mfa] {
                let out = run_saml_acs_gated(gate(&[event]), RESPONSE, false, None).await;
                assert_eq!((out.users, out.federation_links), (0, 0), "{event}");
                assert_eq!(out.status, 401, "{event}: {}", out.body);
                assert_eq!(out.events, asked, "{event}");
                assert_eq!(out.sessions, 0, "{event}");
                assert_eq!(
                    run_saml_acs_form_gated(RESPONSE, gate(&[event]), None).await,
                    (401, 0, 0),
                    "{event}, form ACS"
                );
            }
        }

        let gate = event_gate::patching("user.pre_create", &[("username", "renamed")]);
        let out = run_saml_acs_gated(gate, RESPONSE, false, None).await;
        assert_eq!(out.status, 200, "{}", out.body);
        assert_eq!(
            out.events,
            ["user.pre_create", "login.post_auth", "token.pre_issue"]
        );
        assert_eq!(out.usernames.len(), 1);
        assert_eq!(out.usernames[0].1, "renamed");
        assert_eq!(out.payloads[0]["username"], "renamed");
        assert_eq!(out.payloads[0]["user_id"], out.usernames[0].0.to_string());
    }

    /// H-152: the token of a SAML sign-in is asked about when it is made. A veto
    /// there leaves no session; the account and the link of a first sign-in
    /// stay, because they were allowed.
    #[actix_rt::test]
    async fn a_veto_on_the_token_of_a_saml_sign_in_leaves_no_session() {
        let gate = event_gate::denying(&["token.pre_issue"]);
        let out = run_saml_acs_gated(gate, "scd_valid_response.xml", false, None).await;
        assert_eq!(out.status, 401, "{}", out.body);
        assert!(!out.has_access_cookie);
        assert_eq!(out.sessions, 0);
        assert_eq!((out.users, out.federation_links), (1, 1));
        assert_eq!(
            out.events,
            ["user.pre_create", "login.post_auth", "token.pre_issue"]
        );
    }

    /// A returning user whose account is locked out is refused at both ACS
    /// endpoints as an account locked by an administrator is: no session, no
    /// reactor asked, nothing written to the account. A served lockout stops
    /// nobody.
    #[actix_rt::test]
    async fn a_locked_out_account_is_not_signed_in_through_a_saml_provider() {
        const RESPONSE: &str = "scd_valid_response.xml";
        let allow = || gate(ReactorOutcome::Allow);

        let locked_out = ReturningUser::locked_for(3600);
        let out = run_saml_acs_gated(allow(), RESPONSE, false, Some(&locked_out)).await;
        assert_eq!(out.status, 401, "{}", out.body);
        assert!(!out.has_access_cookie);
        assert_eq!(out.sessions, 0);
        assert!(out.events.is_empty(), "{:?}", out.events);
        locked_out.assert_refused_untouched("saml acs");

        let by_admin = ReturningUser::locked_by_an_administrator();
        let reference = run_saml_acs_gated(allow(), RESPONSE, false, Some(&by_admin)).await;
        assert_eq!((out.status, out.body), (reference.status, reference.body));

        let locked_out = ReturningUser::locked_for(3600);
        let (status, ..) = run_saml_acs_form_gated(RESPONSE, allow(), Some(&locked_out)).await;
        assert_eq!(status, 401, "form ACS");
        locked_out.assert_refused_untouched("saml form acs");

        let served = ReturningUser::locked_for(-60);
        let out = run_saml_acs_gated(allow(), RESPONSE, false, Some(&served)).await;
        assert_eq!(out.status, 200, "{}", out.body);
    }

    /// S2 review A-O4 — the address of a first SAML sign-in already has an
    /// account: the `409` an OIDC provider's first sign-in gets, with the same
    /// message, and nothing written. The local account is not joined.
    #[actix_rt::test]
    async fn a_first_saml_sign_in_for_an_existing_local_address_is_a_409() {
        let out = run_saml_acs_beside(
            Some(("somebody", FIXTURE_NAME_ID)),
            gate(ReactorOutcome::Allow),
            "scd_valid_response.xml",
            false,
            None,
        )
        .await;
        assert_eq!(out.status, 409, "{}", out.body);
        assert_eq!(out.body["error"], "conflict");
        assert_eq!(
            out.body["message"],
            axiam_federation::error::UNLINKED_ACCOUNT_MESSAGE
        );
        assert!(!out.has_access_cookie);
        assert_eq!((out.users, out.federation_links, out.sessions), (1, 0, 0));
    }

    /// Percent-encode the base64 alphabet's `+`, `/` and `=` for a form body.
    fn urlencoding_component(value: &str) -> String {
        value
            .replace('%', "%25")
            .replace('+', "%2B")
            .replace('/', "%2F")
            .replace('=', "%3D")
    }

    /// QR1-4 (SA-11, N21): the public form ACS compares the signed
    /// `@Recipient` to the ACS URL stored with the sign-in. An assertion with a
    /// valid audience whose `@Recipient` names another SP is refused there; a
    /// conformant one signs in (303). This fails if the handler passes `None`
    /// as the expected destination again.
    #[actix_rt::test]
    async fn the_form_acs_refuses_an_assertion_for_another_recipient() {
        assert_eq!(
            run_saml_acs_form("scd_valid_response.xml").await,
            303,
            "precondition: a conformant assertion signs in through the form ACS"
        );
        let status = run_saml_acs_form("scd_wrong_recipient_response.xml").await;
        assert!(
            status == 400 || status == 401,
            "an assertion whose Recipient names another SP must be refused, got {status}"
        );
    }

    #[actix_rt::test]
    async fn an_allowing_reactor_leaves_a_saml_acs_sign_in_unchanged() {
        let out = run_saml_acs(ReactorOutcome::Allow).await;

        assert_eq!(
            out.status, 200,
            "fixture precondition + property: an allowed SAML ACS sign-in succeeds"
        );
        assert!(out.has_access_cookie);
        assert_eq!(out.sessions, 1);
        // What the #877 tests below count is what a sign-in writes.
        assert_eq!((out.users, out.federation_links), (1, 1));
        assert_eq!(
            out.payloads.len(),
            1,
            "SAML ACS must consult login.post_auth exactly once"
        );
        assert_eq!(out.payloads[0]["ip_address"], "127.0.0.1");
    }

    #[actix_rt::test]
    async fn a_reactor_veto_refuses_a_saml_acs_sign_in() {
        let out = run_saml_acs(embargo_veto()).await;

        assert_ne!(
            out.status, 200,
            "a vetoed SAML sign-in must not succeed (SEC-095)"
        );
        assert!(!out.has_access_cookie);
        assert_eq!(
            out.sessions, 0,
            "a veto must refuse BEFORE create_session_and_tokens"
        );
        assert_eq!(out.payloads.len(), 1);
    }

    /// #877: a SAML ACS whose (genuinely signed) assertion arrives while the
    /// tenant is suspended is refused `403 tenant_suspended` before anything
    /// is written — no user, no federation link — and without asking the
    /// `login.post_auth` reactor. Before the fix the user and the link were
    /// provisioned and the reactor asked; only the session step refused.
    #[actix_rt::test]
    async fn a_saml_acs_sign_in_to_a_suspended_tenant_provisions_nothing() {
        let out = run_saml_acs_with(ReactorOutcome::Allow, "scd_valid_response.xml", true).await;
        let body = &out.body;

        assert!(!out.has_access_cookie, "{body}");
        assert_eq!(out.status, 403, "{body}");
        assert_eq!(body["error"], "tenant_suspended", "{body}");
        assert_eq!(out.sessions, 0);
        assert_eq!(
            out.users, 0,
            "no user may be provisioned in a suspended tenant"
        );
        assert_eq!(
            out.federation_links, 0,
            "no federation link may be written in a suspended tenant"
        );
        assert!(
            out.payloads.is_empty(),
            "the post-auth reactor must not be asked about a refused sign-in"
        );
    }

    /// SR1-8, kept closed by #877: the admission runs only once the assertion
    /// has verified. A tampered assertion answers a suspended tenant exactly as
    /// it answers an active one.
    #[actix_rt::test]
    async fn an_unverified_saml_assertion_answers_alike_for_a_suspended_and_an_active_tenant() {
        let active = run_saml_acs_with(ReactorOutcome::Allow, "tampered_response.xml", false).await;
        let suspended =
            run_saml_acs_with(ReactorOutcome::Allow, "tampered_response.xml", true).await;

        assert_ne!(active.status, 200, "{}", active.body);
        assert_ne!(
            suspended.body["error"], "tenant_suspended",
            "{}",
            suspended.body
        );
        assert_eq!(
            (suspended.status, &suspended.body),
            (active.status, &active.body),
            "a tampered assertion must get the same answer whatever the tenant's status"
        );
        for out in [&active, &suspended] {
            assert!(!out.has_access_cookie);
            assert_eq!((out.users, out.federation_links), (0, 0));
            assert!(out.payloads.is_empty());
        }
    }
}
