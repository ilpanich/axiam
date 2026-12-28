//! **W4 — the honour lane** (`claude_dev/basic-op-gap-plan.md` §4.2/§4.3/§4.4,
//! tests T1.*, T2.*, T3.* and the request halves of matrix rows M1–M4).
//!
//! W1 parsed `prompt`, `max_age`, `acr_values`, `claims.id_token.acr` and
//! `id_token_hint` and acted on none of them. W2 recorded, on every session,
//! the evidence needed to answer them. W3 built the browser login hop, so that
//! "authenticate the user again" became something the authorization endpoint
//! could do. This file is where the three become one feature — **for a client
//! registered `authn_request_params: honour`, and for nobody else**.
//!
//! Two properties are asserted throughout, and they are the wave:
//!
//! 1. A relying party that asks for a security property either gets it or is
//!    told it cannot have it. Never a token that quietly does not have it.
//! 2. A client on the `ignore` lane — which is every client registered today —
//!    is answered exactly as it was before any of this existed. Every negative
//!    test here carries that twin.

use std::net::SocketAddr;
use std::sync::Arc;

use actix_web::{App, test, web};
use axiam_api_rest::RateLimitConfig;
use axiam_api_rest::authz::{AllowAllAuthzChecker, AuthzChecker};
use axiam_api_rest::register_api_v1_routes;
use axiam_api_rest::state::AppState;
use axiam_auth::config::AuthConfig;
use axiam_auth::token::{AUD_USER, issue_access_token};
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::session::{Amr, CreateSession};
use axiam_core::models::settings::system_defaults;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::{CreateUser, UpdateUser, UserStatus};
use axiam_core::repository::{
    OrganizationRepository, SessionRepository, SettingsRepository, TenantRepository, UserRepository,
};
use axiam_db::repository::{
    SurrealOrganizationRepository, SurrealSessionRepository, SurrealSettingsRepository,
    SurrealTenantRepository, SurrealUserRepository,
};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;

type TestDb = surrealdb::engine::local::Db;

const TEST_PEER: &str = "127.0.0.1:12345";
const CSRF_TOKEN: &str = "test-csrf-token";
const REDIRECT_URI: &str = "https://rp.example.com/callback";
/// Test-only placeholder — not a real credential. gitleaks:allow
const PASSWORD: &str = "HonourLanePassw0rdStrong";
const ACR_1FA: &str = "urn:axiam:acr:1fa";
const ACR_MFA: &str = "urn:axiam:acr:mfa";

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
        refresh_token_lifetime_secs: 2_592_000,
        jwt_issuer: "axiam-test".into(),
        oauth2_issuer_url: "https://iam.example.com".into(),
        ..AuthConfig::default()
    }
}

async fn setup_db() -> (Surreal<TestDb>, Uuid, Uuid, Uuid) {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();

    let org = SurrealOrganizationRepository::new(db.clone())
        .create(CreateOrganization {
            name: "Honour Org".into(),
            slug: "honour-org".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let tenant = SurrealTenantRepository::new(db.clone())
        .create(CreateTenant {
            organization_id: org.id,
            kind: TenantKind::Standard,
            name: "Honour Tenant".into(),
            slug: "honour-tenant".into(),
            metadata: None,
        })
        .await
        .unwrap();
    SurrealSettingsRepository::new(db.clone())
        .set_org_settings(org.id, system_defaults())
        .await
        .unwrap();

    let user_repo = SurrealUserRepository::new(db.clone());
    let user = user_repo
        .create(CreateUser {
            tenant_id: tenant.id,
            username: "alice".into(),
            email: "alice@example.com".into(),
            password: PASSWORD.into(),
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

    (db, org.id, tenant.id, user.id)
}

/// The shipped limits with the browser-endpoint preset (`end_session_per_min`,
/// which sizes the `oauth2_authorize` bucket) lifted out of reach. The preset
/// gives a peer first seen partway through a minute its whole budget (the
/// counter's cold-entry seed is not applied to the browser-endpoint buckets),
/// so the lift is not for timing; it is because 30 a minute is a count a test
/// driving many authorizations from one peer can meet across a run (#532). The
/// limit is pinned by
/// `oauth2_tenant_path_sso_test::p23w3_09_authorize_is_rate_limited_on_both_mounts`.
///
/// `par_per_min` is lifted for a sharper version of the same reason. PAR is a
/// machine bucket, so a client first seen partway through a minute is charged
/// the cold-entry seed (up to 90% of its 120); the D-N28 tests push 16 requests
/// for one client, so a first push in the last ~2 s of a wall-clock minute left
/// fewer than 16 and the run failed with `429` about one time in 25, with
/// nothing about PAR under test. The handler reads its limit from
/// `AppState::rate_limit_cfg`, which `test_app!` sets from here.
fn permissive_rate_limits() -> RateLimitConfig {
    RateLimitConfig {
        end_session_per_min: 100_000,
        par_per_min: 100_000,
        ..RateLimitConfig::default()
    }
}

macro_rules! test_app {
    ($db:expr, $auth:expr) => {{
        test::init_service(
            App::new()
                .app_data(web::Data::new($auth.clone()))
                .app_data(web::Data::new({
                    let mut state = AppState::for_test($db.clone(), $auth.clone());
                    state.rate_limit_cfg = permissive_rate_limits();
                    state
                }))
                .app_data(web::Data::new(
                    Arc::new(AllowAllAuthzChecker) as Arc<dyn AuthzChecker>
                ))
                .configure(|cfg| register_api_v1_routes::<TestDb>(cfg, &permissive_rate_limits())),
        )
        .await
    }};
}

trait TestApp:
    actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >
{
}

impl<S> TestApp for S where
    S: actix_web::dev::Service<
            actix_http::Request,
            Response = actix_web::dev::ServiceResponse,
            Error = actix_web::Error,
        >
{
}

fn admin_jwt(auth: &AuthConfig, user_id: Uuid, tenant_id: Uuid, org_id: Uuid) -> String {
    issue_access_token(
        user_id,
        tenant_id,
        org_id,
        &[],
        auth,
        Uuid::new_v4().to_string(),
        AUD_USER,
    )
    .unwrap()
}

/// Register a client, returning `(client_id, client_secret)`.
async fn create_client(
    app: &impl TestApp,
    token: &str,
    body: serde_json::Value,
) -> (String, String) {
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/oauth2-clients")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(body)
        .to_request();
    let resp = test::call_service(app, req).await;
    assert_eq!(resp.status().as_u16(), 201, "client registration");
    let body: serde_json::Value = test::read_body_json(resp).await;
    (
        body["client_id"].as_str().unwrap().to_owned(),
        body["client_secret"].as_str().unwrap().to_owned(),
    )
}

/// The registration shape this file is about: a client that asked for the
/// parameters to mean something, and can be reached by a browser.
fn honour_client() -> serde_json::Value {
    serde_json::json!({
        "name": "Honour Lane Client",
        "redirect_uris": [REDIRECT_URI],
        "grant_types": ["authorization_code", "refresh_token"],
        "scopes": ["openid", "profile"],
        "authn_request_params": "honour",
        "browser_sso": true,
    })
}

/// The registration shape every client in every deployment actually has.
fn ignore_client() -> serde_json::Value {
    serde_json::json!({
        "name": "Ignore Lane Client",
        "redirect_uris": [REDIRECT_URI],
        "grant_types": ["authorization_code", "refresh_token"],
        "scopes": ["openid", "profile"],
        "browser_sso": true,
    })
}

/// Create a session row with an authentication event of our choosing, and mint
/// an access token that arrives *as* that session.
///
/// `jti` = session id is the D-15 convention the authorize handler reads, and
/// it is what lets these tests control `authenticated_at` and `amr` — the two
/// inputs every decision in this wave is made from — without sleeping or
/// enrolling a second factor.
async fn session_token(
    db: &Surreal<TestDb>,
    auth: &AuthConfig,
    org_id: Uuid,
    tenant_id: Uuid,
    user_id: Uuid,
    age: chrono::Duration,
    amr: Vec<Amr>,
) -> (Uuid, String) {
    let session = SurrealSessionRepository::new(db.clone())
        .create(CreateSession {
            tenant_id,
            user_id,
            token_hash: Uuid::new_v4().to_string(),
            ip_address: None,
            user_agent: None,
            expires_at: chrono::Utc::now() + chrono::Duration::hours(1),
            authenticated_at: chrono::Utc::now() - age,
            amr,
            browser_token_hash: None,
            lineage_id: None,
        })
        .await
        .expect("session");
    let token = issue_access_token(
        user_id,
        tenant_id,
        org_id,
        &[],
        auth,
        session.id.to_string(),
        AUD_USER,
    )
    .unwrap();
    (session.id, token)
}

/// `GET /oauth2/authorize` with a bearer token.
async fn authorize(
    app: &impl TestApp,
    token: &str,
    extra: &str,
) -> actix_web::dev::ServiceResponse {
    let req = test::TestRequest::get()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!("/oauth2/authorize?{extra}"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .to_request();
    test::call_service(app, req).await
}

/// `GET /oauth2/authorize` with no credentials but the cookies given.
async fn anonymous_authorize(
    app: &impl TestApp,
    query: &str,
    cookies: Option<&str>,
) -> actix_web::dev::ServiceResponse {
    let mut req = test::TestRequest::get()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!("/oauth2/authorize?{query}"));
    if let Some(cookies) = cookies {
        req = req.insert_header(("Cookie", cookies.to_owned()));
    }
    test::call_service(app, req.to_request()).await
}

fn base_query(client_id: &str) -> String {
    format!(
        "response_type=code&client_id={client_id}&redirect_uri={REDIRECT_URI}\
         &scope=openid&state=w4-state"
    )
}

fn location(resp: &actix_web::dev::ServiceResponse) -> String {
    resp.headers()
        .get("Location")
        .expect("a Location header")
        .to_str()
        .unwrap()
        .to_owned()
}

fn query_param(url: &str, name: &str) -> Option<String> {
    url::Url::parse(url)
        .ok()?
        .query_pairs()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
}

/// Exchange a code for tokens.
async fn token_exchange(
    app: &impl TestApp,
    tenant_id: Uuid,
    client_id: &str,
    client_secret: &str,
    code: &str,
) -> serde_json::Value {
    let form = format!(
        "grant_type=authorization_code&code={code}&redirect_uri={REDIRECT_URI}\
         &client_id={client_id}&client_secret={client_secret}"
    );
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!("/oauth2/token?tenant_id={tenant_id}"))
        .insert_header(("Content-Type", "application/x-www-form-urlencoded"))
        .set_payload(form)
        .to_request();
    let resp = test::call_service(app, req).await;
    assert_eq!(resp.status().as_u16(), 200, "token exchange must succeed");
    test::read_body_json(resp).await
}

/// Authorize and exchange in one step, returning the decoded ID-token claims.
async fn id_token_claims(
    app: &impl TestApp,
    tenant_id: Uuid,
    token: &str,
    client_id: &str,
    client_secret: &str,
    extra: &str,
) -> serde_json::Value {
    let resp = authorize(app, token, &format!("{}{extra}", base_query(client_id))).await;
    assert_eq!(resp.status().as_u16(), 302, "authorize must redirect");
    let loc = location(&resp);
    let code = query_param(&loc, "code").unwrap_or_else(|| panic!("a code in {loc}"));
    let tokens = token_exchange(app, tenant_id, client_id, client_secret, &code).await;
    claims_of(tokens["id_token"].as_str().expect("an ID token"))
}

/// The return leg of a login hop as the browser makes it: the query of the
/// `return_to` it was given, and the cookie that binds the record to it.
struct ReturnLeg {
    query: String,
    cookie: Option<String>,
}

/// The return leg `resp`, a redirect to the sign-in page, prepared.
fn return_leg_of(resp: &actix_web::dev::ServiceResponse) -> ReturnLeg {
    let loc = location(resp);
    assert!(loc.starts_with("/login?return_to="), "a login hop: {loc}");
    let return_to =
        query_param(&format!("https://spa.example.test{loc}"), "return_to").expect("a return_to");
    ReturnLeg {
        query: return_to.split_once('?').expect("a query").1.to_owned(),
        cookie: resp
            .response()
            .cookies_0_18()
            .find(|c| c.name().starts_with("axiam_login_hop_"))
            .map(|c| format!("{}={}", c.name(), c.value())),
    }
}

/// `GET` the return leg in the session `token` belongs to.
async fn come_back(
    app: &impl TestApp,
    token: &str,
    leg: &ReturnLeg,
) -> actix_web::dev::ServiceResponse {
    let mut req = test::TestRequest::get()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!("/oauth2/authorize?{}", leg.query))
        .insert_header(("Authorization", format!("Bearer {token}")));
    if let Some(cookie) = &leg.cookie {
        req = req.insert_header(("Cookie", cookie.clone()));
    }
    test::call_service(app, req.to_request()).await
}

/// The code an authorization response carries.
fn code_of(resp: &actix_web::dev::ServiceResponse) -> String {
    let loc = location(resp);
    assert!(loc.starts_with(REDIRECT_URI), "{loc}");
    query_param(&loc, "code").unwrap_or_else(|| panic!("a code in {loc}"))
}

/// `login_required` at the relying party, and no code beside it.
fn assert_login_required(resp: &actix_web::dev::ServiceResponse, case: &str) {
    let loc = location(resp);
    assert!(loc.starts_with(REDIRECT_URI), "{case}: {loc}");
    assert_eq!(
        query_param(&loc, "error").as_deref(),
        Some("login_required"),
        "{case}: {loc}"
    );
    assert!(query_param(&loc, "code").is_none(), "{case}: {loc}");
}

/// Decode a JWT's claims without verifying — the signature has its own suite.
fn claims_of(jwt: &str) -> serde_json::Value {
    let payload = jwt.split('.').nth(1).expect("a JWT has three parts");
    let bytes = URL_SAFE_NO_PAD.decode(payload).expect("base64url payload");
    serde_json::from_slice(&bytes).expect("the payload is JSON")
}

fn error_of(resp: &actix_web::dev::ServiceResponse) -> String {
    let loc = location(resp);
    query_param(&loc, "error").unwrap_or_else(|| panic!("an error in {loc}"))
}

// ---------------------------------------------------------------------------
// T1.* — prompt
// ---------------------------------------------------------------------------

/// **T1.1 and T1.7.** `prompt=none` with no session is answered
/// `login_required`, **redirected to the relying party**, carrying `state` and
/// `iss` and no code.
///
/// T1.7 — "an iframe-shaped request" — is the same request without a cookie,
/// which is what a cross-site iframe produces: `axiam_op_session` is `Lax`, so
/// a sub-frame navigation never carries it and the OP sees exactly this.
#[actix_rt::test]
async fn t1_1_and_t1_7_prompt_none_without_a_session_is_login_required_at_the_relying_party() {
    let (db, org_id, tenant_id, user_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);
    let jwt = admin_jwt(&auth, user_id, tenant_id, org_id);
    let (client_id, _) = create_client(&app, &jwt, honour_client()).await;

    let resp = anonymous_authorize(
        &app,
        &format!(
            "{}&tenant_id={tenant_id}&prompt=none",
            base_query(&client_id)
        ),
        None,
    )
    .await;

    assert_eq!(resp.status().as_u16(), 302);
    let loc = location(&resp);
    assert!(
        loc.starts_with(REDIRECT_URI),
        "the refusal goes to the relying party, not to a sign-in page: {loc}"
    );
    assert_eq!(
        query_param(&loc, "error").as_deref(),
        Some("login_required")
    );
    assert_eq!(query_param(&loc, "state").as_deref(), Some("w4-state"));
    assert!(
        query_param(&loc, "iss").is_some(),
        "RFC 9207 — the error response names its issuer too: {loc}"
    );
    assert!(query_param(&loc, "code").is_none(), "no code: {loc}");
}

/// **T1.1's I4 twin.** The same request against the client every deployment
/// actually holds takes W3's path, unchanged: `prompt=none` is dropped and the
/// browser is sent to sign in.
#[actix_rt::test]
async fn t1_1_i4_twin_an_ignore_lane_client_still_gets_the_login_hop() {
    let (db, org_id, tenant_id, user_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);
    let jwt = admin_jwt(&auth, user_id, tenant_id, org_id);
    let (client_id, _) = create_client(&app, &jwt, ignore_client()).await;

    let resp = anonymous_authorize(
        &app,
        &format!(
            "{}&tenant_id={tenant_id}&prompt=none",
            base_query(&client_id)
        ),
        None,
    )
    .await;

    assert_eq!(resp.status().as_u16(), 302);
    let loc = location(&resp);
    assert!(
        loc.starts_with("/login?return_to="),
        "an ignore-lane client's prompt=none is dropped, exactly as in W3: {loc}"
    );
}

/// **T1.2.** `prompt=none` with a session that satisfies the request is a code
/// and no interaction — and the ID token carries the evidence that says so.
#[actix_rt::test]
async fn t1_2_prompt_none_with_a_session_yields_a_code() {
    let (db, org_id, tenant_id, user_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);
    let jwt = admin_jwt(&auth, user_id, tenant_id, org_id);
    let (client_id, secret) = create_client(&app, &jwt, honour_client()).await;
    let (_, token) = session_token(
        &db,
        &auth,
        org_id,
        tenant_id,
        user_id,
        chrono::Duration::seconds(30),
        vec![Amr::Pwd],
    )
    .await;

    let claims =
        id_token_claims(&app, tenant_id, &token, &client_id, &secret, "&prompt=none").await;
    assert!(claims["auth_time"].is_i64(), "{claims}");
    assert_eq!(claims["acr"], serde_json::json!(ACR_1FA));
    assert_eq!(claims["amr"], serde_json::json!(["pwd"]));
}

/// **T1.3.** A `prompt` on the query string beside a `request_uri` is refused:
/// a browser may not top up somebody's pushed request with a parameter that
/// changes what it means.
#[actix_rt::test]
async fn t1_3_an_inline_parameter_beside_a_request_uri_is_invalid_request() {
    let (db, org_id, tenant_id, user_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);
    let jwt = admin_jwt(&auth, user_id, tenant_id, org_id);
    let (client_id, secret) = create_client(&app, &jwt, honour_client()).await;
    let (_, token) = session_token(
        &db,
        &auth,
        org_id,
        tenant_id,
        user_id,
        chrono::Duration::seconds(30),
        vec![Amr::Pwd],
    )
    .await;

    // Push a request the honest way.
    let form = format!(
        "response_type=code&client_id={client_id}&client_secret={secret}\
         &redirect_uri={REDIRECT_URI}&scope=openid&state=w4-state"
    );
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!("/oauth2/par?tenant_id={tenant_id}"))
        .insert_header(("Content-Type", "application/x-www-form-urlencoded"))
        .set_payload(form)
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 201, "PAR must accept the push");
    let pushed: serde_json::Value = test::read_body_json(resp).await;
    let request_uri = pushed["request_uri"].as_str().unwrap().to_owned();
    let encoded: String = url::form_urlencoded::byte_serialize(request_uri.as_bytes()).collect();

    let resp = authorize(
        &app,
        &token,
        &format!("client_id={client_id}&request_uri={encoded}&prompt=none"),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 302);
    assert_eq!(error_of(&resp), "invalid_request");
}

/// **T1.4.** `prompt=none login` is contradictory (OIDC Core §3.1.2.1) and is
/// refused on the honour lane…
#[actix_rt::test]
async fn t1_4_prompt_none_combined_with_another_value_is_invalid_request() {
    let (db, org_id, tenant_id, user_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);
    let jwt = admin_jwt(&auth, user_id, tenant_id, org_id);
    let (client_id, _) = create_client(&app, &jwt, honour_client()).await;
    let (_, token) = session_token(
        &db,
        &auth,
        org_id,
        tenant_id,
        user_id,
        chrono::Duration::seconds(30),
        vec![Amr::Pwd],
    )
    .await;

    let resp = authorize(
        &app,
        &token,
        &format!("{}&prompt=none%20login", base_query(&client_id)),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 302);
    assert_eq!(error_of(&resp), "invalid_request");
}

/// …**and its I4 twin**: the same contradiction from a client registered today
/// is dropped, and the code is issued exactly as it always was.
#[actix_rt::test]
async fn t1_4_i4_twin_a_contradictory_prompt_is_still_dropped_on_the_ignore_lane() {
    let (db, org_id, tenant_id, user_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);
    let jwt = admin_jwt(&auth, user_id, tenant_id, org_id);
    let (client_id, _) = create_client(&app, &jwt, ignore_client()).await;
    let (_, token) = session_token(
        &db,
        &auth,
        org_id,
        tenant_id,
        user_id,
        chrono::Duration::seconds(30),
        vec![Amr::Pwd],
    )
    .await;

    let resp = authorize(
        &app,
        &token,
        &format!("{}&prompt=none%20login", base_query(&client_id)),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 302);
    let loc = location(&resp);
    assert!(query_param(&loc, "code").is_some(), "{loc}");
}

/// **T1.5.** `prompt=login` sends the browser to the sign-in page in `reauth`
/// mode, and the token issued after the return leg carries a strictly later
/// `auth_time` than one issued before it (mirrors `OIDCCPromptLogin`).
#[actix_rt::test]
async fn t1_5_prompt_login_reauthenticates_and_moves_auth_time_forward() {
    let (db, org_id, tenant_id, user_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);
    let jwt = admin_jwt(&auth, user_id, tenant_id, org_id);
    let (client_id, secret) = create_client(&app, &jwt, honour_client()).await;

    // An hour-old session, and the token it earns without `prompt=login`.
    let (_, token) = session_token(
        &db,
        &auth,
        org_id,
        tenant_id,
        user_id,
        chrono::Duration::hours(1),
        vec![Amr::Pwd],
    )
    .await;
    let before = id_token_claims(&app, tenant_id, &token, &client_id, &secret, "").await;
    let before_auth_time = before["auth_time"].as_i64().expect("auth_time");

    // The same session, asked to sign in again.
    let resp = authorize(
        &app,
        &token,
        &format!("{}&prompt=login", base_query(&client_id)),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 302);
    let loc = location(&resp);
    assert!(
        loc.starts_with("/login?return_to="),
        "prompt=login must send the browser to the sign-in page: {loc}"
    );
    assert!(loc.contains("&reauth=1"), "…in reauth mode: {loc}");
    assert!(
        !loc.contains("&acr="),
        "…demanding no particular factor: {loc}"
    );
    assert!(
        resp.headers()
            .get("Cache-Control")
            .unwrap()
            .to_str()
            .unwrap()
            == "no-store",
        "the redirect carries the whole authorization request"
    );
    let leg = return_leg_of(&resp);

    // The sign-in the page performs, and the return leg it navigates to.
    let (_, fresh) = session_token(
        &db,
        &auth,
        org_id,
        tenant_id,
        user_id,
        chrono::Duration::zero(),
        vec![Amr::Pwd],
    )
    .await;
    let code = code_of(&come_back(&app, &fresh, &leg).await);
    let tokens = token_exchange(&app, tenant_id, &client_id, &secret, &code).await;
    let after = claims_of(tokens["id_token"].as_str().expect("an ID token"));
    assert!(
        after["auth_time"].as_i64().expect("auth_time") > before_auth_time,
        "the reauthentication must move auth_time forward: {before} → {after}"
    );
}

/// **H-009 — what a forged return-leg marker buys: nothing.** `axiam_login_hop`
/// is in a URL, so a caller can attach one to a `prompt=login` request that
/// never went through the sign-in page. Without the record of a first leg it
/// proves no sign-in, and the answer is `login_required`. It used to be a code
/// with a truthful, hour-old `auth_time`.
#[actix_rt::test]
async fn a_forged_return_leg_marker_cannot_make_an_old_session_look_reauthenticated() {
    assert_forged_marker_is_refused("&prompt=login").await;
}

/// An hour-old session, `demand` and a forged marker: `login_required`.
async fn assert_forged_marker_is_refused(demand: &str) {
    let (db, org_id, tenant_id, user_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);
    let jwt = admin_jwt(&auth, user_id, tenant_id, org_id);
    let (client_id, _) = create_client(&app, &jwt, honour_client()).await;
    let (_, token) = session_token(
        &db,
        &auth,
        org_id,
        tenant_id,
        user_id,
        chrono::Duration::hours(1),
        vec![Amr::Pwd],
    )
    .await;

    for marker in ["1", "", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"] {
        let resp = authorize(
            &app,
            &token,
            &format!(
                "{}{demand}&axiam_login_hop={marker}",
                base_query(&client_id)
            ),
        )
        .await;
        assert_login_required(&resp, &format!("{demand}, marker {marker:?}"));
    }
}

/// **T23.1.3 — and what it cannot buy.** `max_age` is a requirement on the
/// session, re-measured on every leg, so a forged marker on a request whose
/// session is too old for it turns a reauthentication into a terminal
/// `login_required` — never into a code minted from the old session.
#[actix_rt::test]
async fn a_forged_return_leg_marker_cannot_satisfy_max_age_with_an_old_session() {
    let (db, org_id, tenant_id, user_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);
    let jwt = admin_jwt(&auth, user_id, tenant_id, org_id);
    let (client_id, _) = create_client(&app, &jwt, honour_client()).await;
    let (_, token) = session_token(
        &db,
        &auth,
        org_id,
        tenant_id,
        user_id,
        chrono::Duration::hours(1),
        vec![Amr::Pwd],
    )
    .await;

    let resp = authorize(
        &app,
        &token,
        &format!("{}&max_age=60&axiam_login_hop=1", base_query(&client_id)),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 302);
    let loc = location(&resp);
    assert!(loc.starts_with(REDIRECT_URI), "{loc}");
    assert_eq!(
        query_param(&loc, "error").as_deref(),
        Some("login_required"),
        "{loc}"
    );
    assert!(query_param(&loc, "code").is_none(), "{loc}");
}

/// A `prompt=login` request that has already been through the sign-in page is
/// answered rather than sent there again. Without this the deployment loops.
/// That holds for a marker with no record behind it too: `login_required`, and
/// not a second hop, however fresh the session is.
#[actix_rt::test]
async fn the_return_leg_of_a_prompt_login_hop_does_not_hop_again() {
    let (db, org_id, tenant_id, user_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);
    let jwt = admin_jwt(&auth, user_id, tenant_id, org_id);
    let (client_id, _) = create_client(&app, &jwt, honour_client()).await;
    let fresh = || async {
        session_token(
            &db,
            &auth,
            org_id,
            tenant_id,
            user_id,
            chrono::Duration::zero(),
            vec![Amr::Pwd],
        )
        .await
        .1
    };
    let query = format!("{}&prompt=login", base_query(&client_id));

    let leg = return_leg_of(&authorize(&app, &fresh().await, &query).await);
    let back = come_back(&app, &fresh().await, &leg).await;
    assert!(
        !code_of(&back).is_empty(),
        "the interaction has happened; a second one would be the loop"
    );

    let forged = authorize(&app, &fresh().await, &format!("{query}&axiam_login_hop=1")).await;
    assert_login_required(&forged, "a marker with no record");
}

/// The W4 seam. `prompt=consent` has no consent screen to render until W7, and
/// the two available answers were *ignore it* — the silent downgrade this lane
/// exists to prevent — or refuse. It is treated as `login`: an interaction
/// happens, the end user performs it, and nothing is asserted about consent.
/// See `axiam_oauth2::honour::evaluate` for the argument.
#[actix_rt::test]
async fn prompt_consent_interacts_rather_than_being_silently_dropped() {
    let (db, org_id, tenant_id, user_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);
    let jwt = admin_jwt(&auth, user_id, tenant_id, org_id);
    let (client_id, _) = create_client(&app, &jwt, honour_client()).await;
    let (_, token) = session_token(
        &db,
        &auth,
        org_id,
        tenant_id,
        user_id,
        chrono::Duration::zero(),
        vec![Amr::Pwd],
    )
    .await;

    let resp = authorize(
        &app,
        &token,
        &format!("{}&prompt=consent", base_query(&client_id)),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 302);
    assert!(
        location(&resp).starts_with("/login?return_to="),
        "prompt=consent must not be dropped"
    );
}

// ---------------------------------------------------------------------------
// T2.* — max_age and auth_time
// ---------------------------------------------------------------------------

/// **T2.1 (rewritten by D-14).** `max_age=0` is handled as `prompt=login`
/// (OIDC Core §3.1.2.1, errata set 2): the outbound leg always sends the
/// browser to sign in in `reauth` mode, and the return leg — whose session the
/// hop just created — yields a code whose ID token carries the **new**
/// `auth_time`. Before D-14 the return leg answered `login_required`
/// (`elapsed >= max_age`, `0 >= 0`), so a relying party sending `max_age=0`
/// could never sign in.
#[actix_rt::test]
async fn t2_1_max_age_zero_reauthenticates_and_the_return_leg_yields_a_fresh_code() {
    let (db, org_id, tenant_id, user_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);
    let jwt = admin_jwt(&auth, user_id, tenant_id, org_id);
    let (client_id, secret) = create_client(&app, &jwt, honour_client()).await;
    let (_, token) = session_token(
        &db,
        &auth,
        org_id,
        tenant_id,
        user_id,
        chrono::Duration::seconds(1),
        vec![Amr::Pwd],
    )
    .await;

    // Outbound: even a one-second-old session is sent to sign in again.
    let resp = authorize(
        &app,
        &token,
        &format!("{}&max_age=0", base_query(&client_id)),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 302);
    let loc = location(&resp);
    assert!(loc.starts_with("/login?return_to="), "{loc}");
    assert!(loc.contains("&reauth=1"), "{loc}");
    assert!(
        !loc.contains("&acr="),
        "…demanding no particular factor, as prompt=login does: {loc}"
    );
    assert!(!loc.contains("code="), "{loc}");
    let leg = return_leg_of(&resp);

    // Return leg, after the sign-in the page performed: a code, and an ID
    // token whose auth_time is the new authentication.
    let (_, fresh) = session_token(
        &db,
        &auth,
        org_id,
        tenant_id,
        user_id,
        chrono::Duration::zero(),
        vec![Amr::Pwd],
    )
    .await;
    let code = code_of(&come_back(&app, &fresh, &leg).await);
    let tokens = token_exchange(&app, tenant_id, &client_id, &secret, &code).await;
    let claims = claims_of(tokens["id_token"].as_str().expect("an ID token"));
    let auth_time = claims["auth_time"].as_i64().expect("auth_time");
    let now = chrono::Utc::now().timestamp();
    assert!(
        (now - 10..=now + 1).contains(&auth_time),
        "auth_time must be the new authentication, not the one-second-old one's \
         predecessor: {auth_time} vs {now}"
    );
}

/// **D-14, H-009 — a forged return-leg marker on `max_age=0`** is refused
/// exactly as on `prompt=login`
/// (`a_forged_return_leg_marker_cannot_make_an_old_session_look_reauthenticated`).
#[actix_rt::test]
async fn d14_a_forged_marker_on_max_age_zero_cannot_make_an_old_session_look_reauthenticated() {
    assert_forged_marker_is_refused("&max_age=0").await;
}

/// **D-14 — `prompt=none` with `max_age=0`** can never be satisfied without
/// the interaction `prompt=none` forbids, so it is answered `login_required`
/// at the relying party's `redirect_uri` — never a code, never a hop, and
/// however fresh the session. (`invalid_request` is not used: `max_age` is not
/// a `prompt` value, so only `prompt=none` beside another *prompt* is a
/// contradiction at parse time.)
#[actix_rt::test]
async fn d14_prompt_none_with_max_age_zero_is_login_required() {
    let (db, org_id, tenant_id, user_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);
    let jwt = admin_jwt(&auth, user_id, tenant_id, org_id);
    let (client_id, _) = create_client(&app, &jwt, honour_client()).await;
    let (_, token) = session_token(
        &db,
        &auth,
        org_id,
        tenant_id,
        user_id,
        chrono::Duration::zero(),
        vec![Amr::Pwd],
    )
    .await;

    let resp = authorize(
        &app,
        &token,
        &format!("{}&prompt=none&max_age=0", base_query(&client_id)),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 302);
    let loc = location(&resp);
    assert!(loc.starts_with(REDIRECT_URI), "{loc}");
    assert_eq!(error_of(&resp), "login_required");
    assert!(query_param(&loc, "code").is_none(), "{loc}");
}

/// **T2.1's I4 twin.** `max_age=0` from a client registered today is dropped
/// and the code is issued, exactly as it has always been.
#[actix_rt::test]
async fn t2_1_i4_twin_max_age_zero_is_dropped_on_the_ignore_lane() {
    let (db, org_id, tenant_id, user_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);
    let jwt = admin_jwt(&auth, user_id, tenant_id, org_id);
    let (client_id, secret) = create_client(&app, &jwt, ignore_client()).await;
    let (_, token) = session_token(
        &db,
        &auth,
        org_id,
        tenant_id,
        user_id,
        chrono::Duration::hours(9),
        vec![Amr::Pwd],
    )
    .await;

    let claims = id_token_claims(&app, tenant_id, &token, &client_id, &secret, "&max_age=0").await;
    for absent in ["auth_time", "acr", "amr"] {
        assert!(
            claims.get(absent).is_none(),
            "an ignore-lane client must receive no {absent}: {claims}"
        );
    }
}

/// **T2.2.** A session older than `max_age` reauthenticates; the token issued
/// after the return leg carries a fresh `auth_time`.
#[actix_rt::test]
async fn t2_2_an_expired_max_age_reauthenticates_and_the_second_token_is_fresh() {
    let (db, org_id, tenant_id, user_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);
    let jwt = admin_jwt(&auth, user_id, tenant_id, org_id);
    let (client_id, secret) = create_client(&app, &jwt, honour_client()).await;

    let (_, stale) = session_token(
        &db,
        &auth,
        org_id,
        tenant_id,
        user_id,
        chrono::Duration::seconds(120),
        vec![Amr::Pwd],
    )
    .await;
    let resp = authorize(
        &app,
        &stale,
        &format!("{}&max_age=60", base_query(&client_id)),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 302);
    assert!(location(&resp).starts_with("/login?return_to="));

    let (_, fresh) = session_token(
        &db,
        &auth,
        org_id,
        tenant_id,
        user_id,
        chrono::Duration::zero(),
        vec![Amr::Pwd],
    )
    .await;
    let claims = id_token_claims(
        &app,
        tenant_id,
        &fresh,
        &client_id,
        &secret,
        "&max_age=60&axiam_login_hop=1",
    )
    .await;
    let auth_time = claims["auth_time"].as_i64().expect("auth_time");
    let now = chrono::Utc::now().timestamp();
    assert!(
        (now - auth_time) < 300,
        "the reauthenticated token's auth_time must be recent: {claims}"
    );
}

/// **T2.3.** A `max_age` the session already satisfies asks for nothing, and
/// two requests with different (satisfied) bounds report the same `auth_time`
/// and the same `sub` — mirrors `OIDCCMaxAge10000`.
#[actix_rt::test]
async fn t2_3_a_satisfied_max_age_does_not_reauthenticate() {
    let (db, org_id, tenant_id, user_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);
    let jwt = admin_jwt(&auth, user_id, tenant_id, org_id);
    let (client_id, secret) = create_client(&app, &jwt, honour_client()).await;
    let (_, token) = session_token(
        &db,
        &auth,
        org_id,
        tenant_id,
        user_id,
        chrono::Duration::seconds(60),
        vec![Amr::Pwd],
    )
    .await;

    let first = id_token_claims(
        &app,
        tenant_id,
        &token,
        &client_id,
        &secret,
        "&max_age=15000",
    )
    .await;
    let second = id_token_claims(
        &app,
        tenant_id,
        &token,
        &client_id,
        &secret,
        "&max_age=10000",
    )
    .await;

    assert_eq!(first["auth_time"], second["auth_time"]);
    assert_eq!(first["sub"], second["sub"]);
    assert!(first["auth_time"].is_i64(), "{first}");
}

/// **T2.4.** A refreshed ID token's `auth_time` equals the original's
/// (OIDC Core §12.2; `OIDCCRefreshToken` compares them).
#[actix_rt::test]
async fn t2_4_a_refreshed_id_token_carries_the_original_auth_time() {
    let (db, org_id, tenant_id, user_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);
    let jwt = admin_jwt(&auth, user_id, tenant_id, org_id);
    let (client_id, secret) = create_client(&app, &jwt, honour_client()).await;
    let (_, token) = session_token(
        &db,
        &auth,
        org_id,
        tenant_id,
        user_id,
        chrono::Duration::minutes(20),
        vec![Amr::Pwd, Amr::Otp, Amr::Mfa],
    )
    .await;

    let resp = authorize(&app, &token, &base_query(&client_id)).await;
    let loc = location(&resp);
    let code = query_param(&loc, "code").expect("a code");
    let tokens = token_exchange(&app, tenant_id, &client_id, &secret, &code).await;
    let original = claims_of(tokens["id_token"].as_str().unwrap());
    let refresh_token = tokens["refresh_token"].as_str().expect("a refresh token");

    let form = format!(
        "grant_type=refresh_token&refresh_token={refresh_token}\
         &client_id={client_id}&client_secret={secret}"
    );
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!("/oauth2/token?tenant_id={tenant_id}"))
        .insert_header(("Content-Type", "application/x-www-form-urlencoded"))
        .set_payload(form)
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200, "refresh must succeed");
    let refreshed: serde_json::Value = test::read_body_json(resp).await;
    let reissued = claims_of(refreshed["id_token"].as_str().expect("an ID token"));

    assert_eq!(
        reissued["auth_time"], original["auth_time"],
        "a refresh is not an authentication event: {original} → {reissued}"
    );
    assert_eq!(reissued["amr"], original["amr"]);
    assert_eq!(reissued["sub"], original["sub"]);
}

/// **X7.2 / spec §4.3 — the token endpoint reads the code's snapshot, not the
/// live session.**
///
/// The evidence is copied onto the authorization code at issuance precisely
/// because the session behind it may change (or be replaced by refresh
/// rotation) before the code is redeemed. This moves the live session's
/// `authenticated_at` to now and upgrades its `amr` to multi-factor *between
/// issuance and redemption*; the ID token must still describe the
/// authentication that actually authorised the code — three hours old,
/// password only, `1fa`. A token endpoint that re-read the session would turn
/// a later, stronger login into a claim about an earlier, weaker one.
#[actix_rt::test]
async fn x7_2_the_id_token_carries_the_codes_snapshot_not_the_live_session() {
    let (db, org_id, tenant_id, user_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);
    let jwt = admin_jwt(&auth, user_id, tenant_id, org_id);
    let (client_id, secret) = create_client(&app, &jwt, honour_client()).await;
    let (session_id, token) = session_token(
        &db,
        &auth,
        org_id,
        tenant_id,
        user_id,
        chrono::Duration::hours(3),
        vec![Amr::Pwd],
    )
    .await;
    let snapshotted_at = SurrealSessionRepository::new(db.clone())
        .get_by_id(tenant_id, session_id)
        .await
        .expect("the session")
        .authenticated_at;

    let resp = authorize(&app, &token, &base_query(&client_id)).await;
    assert_eq!(resp.status().as_u16(), 302, "authorize must redirect");
    let code = query_param(&location(&resp), "code").expect("a code");

    // The live session moves on: a fresh, multi-factor authentication lands on
    // the same row after the code was minted.
    db.query(
        "UPDATE type::record('session', $id) \
         SET authenticated_at = $now, amr = ['pwd', 'otp', 'mfa']",
    )
    .bind(("id", session_id.to_string()))
    .bind(("now", chrono::Utc::now()))
    .await
    .expect("update")
    .check()
    .expect("the live session is rewritten");

    let tokens = token_exchange(&app, tenant_id, &client_id, &secret, &code).await;
    let claims = claims_of(tokens["id_token"].as_str().expect("an ID token"));

    assert_eq!(
        claims["auth_time"],
        serde_json::json!(snapshotted_at.timestamp()),
        "auth_time is the authentication the code was issued under: {claims}"
    );
    assert_eq!(claims["amr"], serde_json::json!(["pwd"]), "{claims}");
    assert_eq!(
        claims["acr"],
        serde_json::json!(ACR_1FA),
        "the class is the snapshot's, not the live session's: {claims}"
    );
}

/// `grant_type=refresh_token`, returning the response body.
async fn refresh_exchange(
    app: &impl TestApp,
    tenant_id: Uuid,
    client_id: &str,
    client_secret: &str,
    refresh_token: &str,
) -> serde_json::Value {
    let form = format!(
        "grant_type=refresh_token&refresh_token={refresh_token}\
         &client_id={client_id}&client_secret={client_secret}"
    );
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!("/oauth2/token?tenant_id={tenant_id}"))
        .insert_header(("Content-Type", "application/x-www-form-urlencoded"))
        .set_payload(form)
        .to_request();
    let resp = test::call_service(app, req).await;
    assert_eq!(resp.status().as_u16(), 200, "refresh must succeed");
    test::read_body_json(resp).await
}

/// **D-9 (T23.1.2, F-1) — the refreshed ID token keeps the original evidence
/// after the browser session it came from has rotated away.**
///
/// `AuthService::refresh` *deletes* the session row it rotates, and the
/// OAuth2 refresh token names that row's id. Before D-9 the refresh grant read
/// its evidence from that row, so after the first browser-session rotation (the
/// admin SPA does one every fifteen minutes) a honour-lane client's refreshed
/// ID token lost `auth_time`, `acr` and `amr` — OIDC Core §12.2 wants the
/// original. This consumes the row exactly as that rotation does, then
/// refreshes twice: the evidence must still be the original's, and the
/// snapshot must have been copied onto each successor row.
#[actix_rt::test]
async fn d9_a_refreshed_id_token_keeps_the_original_evidence_after_the_session_rotated_away() {
    use axiam_core::repository::RefreshTokenRepository;
    use axiam_db::repository::SurrealRefreshTokenRepository;

    let (db, org_id, tenant_id, user_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);
    let jwt = admin_jwt(&auth, user_id, tenant_id, org_id);
    let (client_id, secret) = create_client(&app, &jwt, honour_client()).await;
    let (session_id, token) = session_token(
        &db,
        &auth,
        org_id,
        tenant_id,
        user_id,
        chrono::Duration::minutes(20),
        vec![Amr::Pwd, Amr::Otp, Amr::Mfa],
    )
    .await;

    let resp = authorize(&app, &token, &base_query(&client_id)).await;
    let code = query_param(&location(&resp), "code").expect("a code");
    let tokens = token_exchange(&app, tenant_id, &client_id, &secret, &code).await;
    let original = claims_of(tokens["id_token"].as_str().unwrap());
    assert!(original["auth_time"].is_i64(), "{original}");
    let first_refresh = tokens["refresh_token"].as_str().expect("a refresh token");

    // What `AuthService::refresh` does to the browser's session row.
    assert!(
        SurrealSessionRepository::new(db.clone())
            .consume(tenant_id, session_id)
            .await
            .unwrap(),
        "the session row existed and is now gone"
    );

    let refresh_repo = SurrealRefreshTokenRepository::new(db.clone());
    let mut presented = first_refresh.to_owned();
    for hop in 1..=2 {
        let refreshed = refresh_exchange(&app, tenant_id, &client_id, &secret, &presented).await;
        let reissued = claims_of(refreshed["id_token"].as_str().expect("an ID token"));
        assert_eq!(
            reissued["auth_time"], original["auth_time"],
            "hop {hop}: auth_time must equal the original: {original} → {reissued}"
        );
        assert_eq!(reissued["acr"], original["acr"], "hop {hop}");
        assert_eq!(reissued["amr"], original["amr"], "hop {hop}");

        presented = refreshed["refresh_token"]
            .as_str()
            .expect("a rotated refresh token")
            .to_owned();
        let successor = refresh_repo
            .get_by_token_hash(
                tenant_id,
                &axiam_auth::token::hash_refresh_token(&presented),
            )
            .await
            .expect("the successor row");
        assert_eq!(
            successor.auth_time.map(|t| t.timestamp()),
            original["auth_time"].as_i64(),
            "hop {hop}: the snapshot is copied onto the successor verbatim"
        );
        assert_eq!(
            successor.amr,
            vec![Amr::Pwd, Amr::Otp, Amr::Mfa],
            "hop {hop}"
        );
    }
}

/// **D-9's I4 twin.** An ignore-lane client's refreshed ID token has the same
/// claim set it always had — also after the session rotated away — although
/// its refresh token now carries the snapshot.
#[actix_rt::test]
async fn d9_i4_twin_an_ignore_lane_refresh_after_rotation_is_byte_identical_in_claim_set() {
    use axiam_core::repository::RefreshTokenRepository;
    use axiam_db::repository::SurrealRefreshTokenRepository;

    let (db, org_id, tenant_id, user_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);
    let jwt = admin_jwt(&auth, user_id, tenant_id, org_id);
    let (client_id, secret) = create_client(&app, &jwt, ignore_client()).await;
    let (session_id, token) = session_token(
        &db,
        &auth,
        org_id,
        tenant_id,
        user_id,
        chrono::Duration::minutes(20),
        vec![Amr::Pwd, Amr::Mfa],
    )
    .await;

    let resp = authorize(&app, &token, &base_query(&client_id)).await;
    let code = query_param(&location(&resp), "code").expect("a code");
    let tokens = token_exchange(&app, tenant_id, &client_id, &secret, &code).await;
    let refresh_token = tokens["refresh_token"].as_str().expect("a refresh token");
    let before = claims_of(tokens["id_token"].as_str().unwrap());

    // The snapshot is on the grant (the gate is at emission, not at storage)…
    let stored = SurrealRefreshTokenRepository::new(db.clone())
        .get_by_token_hash(
            tenant_id,
            &axiam_auth::token::hash_refresh_token(refresh_token),
        )
        .await
        .expect("the refresh row");
    assert!(stored.auth_time.is_some(), "the evidence was recorded");

    SurrealSessionRepository::new(db.clone())
        .consume(tenant_id, session_id)
        .await
        .unwrap();

    // …and still nothing reaches the client.
    let refreshed = refresh_exchange(&app, tenant_id, &client_id, &secret, refresh_token).await;
    let after = claims_of(refreshed["id_token"].as_str().unwrap());
    let keys = |c: &serde_json::Value| -> Vec<String> {
        let mut k: Vec<String> = c.as_object().unwrap().keys().cloned().collect();
        k.sort();
        k
    };
    assert_eq!(keys(&after), keys(&before), "{before} vs {after}");
    for absent in ["auth_time", "acr", "amr"] {
        assert!(after.get(absent).is_none(), "{absent} in {after}");
    }
}

/// **T2.4's I4 twin.** A refreshed ID token for a client registered today
/// carries none of the three claims, exactly as before.
#[actix_rt::test]
async fn t2_4_i4_twin_a_refreshed_ignore_lane_token_carries_no_evidence() {
    let (db, org_id, tenant_id, user_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);
    let jwt = admin_jwt(&auth, user_id, tenant_id, org_id);
    let (client_id, secret) = create_client(&app, &jwt, ignore_client()).await;
    let (_, token) = session_token(
        &db,
        &auth,
        org_id,
        tenant_id,
        user_id,
        chrono::Duration::minutes(20),
        vec![Amr::Pwd, Amr::Mfa],
    )
    .await;

    let resp = authorize(&app, &token, &base_query(&client_id)).await;
    let code = query_param(&location(&resp), "code").expect("a code");
    let tokens = token_exchange(&app, tenant_id, &client_id, &secret, &code).await;
    let refresh_token = tokens["refresh_token"].as_str().expect("a refresh token");

    let form = format!(
        "grant_type=refresh_token&refresh_token={refresh_token}\
         &client_id={client_id}&client_secret={secret}"
    );
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!("/oauth2/token?tenant_id={tenant_id}"))
        .insert_header(("Content-Type", "application/x-www-form-urlencoded"))
        .set_payload(form)
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);
    let refreshed: serde_json::Value = test::read_body_json(resp).await;
    let claims = claims_of(refreshed["id_token"].as_str().unwrap());
    for absent in ["auth_time", "acr", "amr"] {
        assert!(claims.get(absent).is_none(), "{absent} in {claims}");
    }
}

/// **T2.7.** A malformed value is `invalid_request` on the honour lane…
#[actix_rt::test]
async fn t2_7_a_malformed_value_is_invalid_request_on_the_honour_lane() {
    let (db, org_id, tenant_id, user_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);
    let jwt = admin_jwt(&auth, user_id, tenant_id, org_id);
    let (client_id, _) = create_client(&app, &jwt, honour_client()).await;
    let (_, token) = session_token(
        &db,
        &auth,
        org_id,
        tenant_id,
        user_id,
        chrono::Duration::seconds(30),
        vec![Amr::Pwd],
    )
    .await;

    for bad in ["max_age=-1", "max_age=abc", "prompt=teleport"] {
        let resp = authorize(&app, &token, &format!("{}&{bad}", base_query(&client_id))).await;
        assert_eq!(resp.status().as_u16(), 302, "{bad}");
        assert_eq!(error_of(&resp), "invalid_request", "{bad}");
    }
}

/// …**and its I4 twin**: dropped, with a code issued, for a client registered
/// today. `max_age=tomorrow` has always produced a code and still does.
#[actix_rt::test]
async fn t2_7_i4_twin_a_malformed_value_is_still_dropped_on_the_ignore_lane() {
    let (db, org_id, tenant_id, user_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);
    let jwt = admin_jwt(&auth, user_id, tenant_id, org_id);
    let (client_id, _) = create_client(&app, &jwt, ignore_client()).await;
    let (_, token) = session_token(
        &db,
        &auth,
        org_id,
        tenant_id,
        user_id,
        chrono::Duration::seconds(30),
        vec![Amr::Pwd],
    )
    .await;

    for bad in ["max_age=-1", "max_age=abc", "prompt=teleport"] {
        let resp = authorize(&app, &token, &format!("{}&{bad}", base_query(&client_id))).await;
        assert_eq!(resp.status().as_u16(), 302, "{bad}");
        let loc = location(&resp);
        assert!(query_param(&loc, "code").is_some(), "{bad}: {loc}");
    }
}

// ---------------------------------------------------------------------------
// T3.* — acr
// ---------------------------------------------------------------------------

/// **T3.1 and T3.3.** The classic ACR-deception bug, as a test.
///
/// A relying party asks for multi-factor authentication over a password-only
/// session. It is offered a step-up, naming the factor; when the step-up does
/// not happen, the token it receives says `1fa` — what the session actually
/// proved — and never the `mfa` it asked for.
#[actix_rt::test]
async fn t3_1_and_t3_3_an_acr_request_is_never_echoed_into_the_claim() {
    let (db, org_id, tenant_id, user_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);
    let jwt = admin_jwt(&auth, user_id, tenant_id, org_id);
    let (client_id, secret) = create_client(&app, &jwt, honour_client()).await;
    let (_, token) = session_token(
        &db,
        &auth,
        org_id,
        tenant_id,
        user_id,
        chrono::Duration::seconds(30),
        vec![Amr::Pwd],
    )
    .await;

    // The step-up, naming the one factor the sign-in page must demand.
    let resp = authorize(
        &app,
        &token,
        &format!("{}&acr_values={ACR_MFA}", base_query(&client_id)),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 302);
    let loc = location(&resp);
    assert!(loc.starts_with("/login?return_to="), "{loc}");
    assert!(loc.ends_with("&acr=urn%3Aaxiam%3Aacr%3Amfa"), "{loc}");

    // Declined (or unavailable): the token tells the truth.
    let claims = id_token_claims(
        &app,
        tenant_id,
        &token,
        &client_id,
        &secret,
        &format!("&acr_values={ACR_MFA}&axiam_login_hop=1"),
    )
    .await;
    assert_eq!(
        claims["acr"],
        serde_json::json!(ACR_1FA),
        "the request must never decide the claim: {claims}"
    );
    assert_eq!(claims["amr"], serde_json::json!(["pwd"]));
}

/// **T3.2.** An *essential* ACR the end user cannot reach is refused with
/// `unmet_authentication_requirements`, and never with a token.
#[actix_rt::test]
async fn t3_2_an_unmet_essential_acr_is_refused_rather_than_downgraded() {
    let (db, org_id, tenant_id, user_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);
    let jwt = admin_jwt(&auth, user_id, tenant_id, org_id);
    let (client_id, _) = create_client(&app, &jwt, honour_client()).await;
    let (_, token) = session_token(
        &db,
        &auth,
        org_id,
        tenant_id,
        user_id,
        chrono::Duration::seconds(30),
        vec![Amr::Pwd],
    )
    .await;

    let claims_param: String = url::form_urlencoded::byte_serialize(
        br#"{"id_token":{"acr":{"essential":true,"values":["urn:axiam:acr:mfa"]}}}"#,
    )
    .collect();

    // First leg: a step-up is offered.
    let resp = authorize(
        &app,
        &token,
        &format!("{}&claims={claims_param}", base_query(&client_id)),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 302);
    assert!(location(&resp).starts_with("/login?return_to="));

    // Return leg: the user has no second factor, so the answer is a refusal.
    let resp = authorize(
        &app,
        &token,
        &format!(
            "{}&claims={claims_param}&axiam_login_hop=1",
            base_query(&client_id)
        ),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 302);
    let loc = location(&resp);
    assert!(loc.starts_with(REDIRECT_URI), "{loc}");
    assert_eq!(
        query_param(&loc, "error").as_deref(),
        Some("unmet_authentication_requirements")
    );
    assert!(query_param(&loc, "code").is_none(), "never a token: {loc}");
}

/// **T3.4.** Most-preferred *satisfied* value, in the relying party's order —
/// not the highest class achieved. An MFA session asked for `[1fa, mfa]`
/// reports `1fa`, because that is the class the relying party asked about
/// first and the session satisfies it.
#[actix_rt::test]
async fn t3_4_the_reported_class_is_the_most_preferred_one_that_is_satisfied() {
    let (db, org_id, tenant_id, user_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);
    let jwt = admin_jwt(&auth, user_id, tenant_id, org_id);
    let (client_id, secret) = create_client(&app, &jwt, honour_client()).await;
    let (_, token) = session_token(
        &db,
        &auth,
        org_id,
        tenant_id,
        user_id,
        chrono::Duration::seconds(30),
        vec![Amr::Pwd, Amr::Otp, Amr::Mfa],
    )
    .await;

    let claims = id_token_claims(
        &app,
        tenant_id,
        &token,
        &client_id,
        &secret,
        &format!("&acr_values={ACR_1FA}%20{ACR_MFA}"),
    )
    .await;
    assert_eq!(claims["acr"], serde_json::json!(ACR_1FA), "{claims}");

    // The other order selects the other satisfied value.
    let claims = id_token_claims(
        &app,
        tenant_id,
        &token,
        &client_id,
        &secret,
        &format!("&acr_values={ACR_MFA}%20{ACR_1FA}"),
    )
    .await;
    assert_eq!(claims["acr"], serde_json::json!(ACR_MFA), "{claims}");
}

/// **T3.5 / M3's I4 twin.** `acr_values` on a client registered today is
/// ignored, and its ID token carries no `acr` at all.
#[actix_rt::test]
async fn t3_5_acr_values_on_an_ignore_lane_client_produces_no_claim() {
    let (db, org_id, tenant_id, user_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);
    let jwt = admin_jwt(&auth, user_id, tenant_id, org_id);
    let (client_id, secret) = create_client(&app, &jwt, ignore_client()).await;
    let (_, token) = session_token(
        &db,
        &auth,
        org_id,
        tenant_id,
        user_id,
        chrono::Duration::seconds(30),
        vec![Amr::Pwd],
    )
    .await;

    let claims = id_token_claims(
        &app,
        tenant_id,
        &token,
        &client_id,
        &secret,
        &format!("&acr_values={ACR_MFA}"),
    )
    .await;
    for absent in ["auth_time", "acr", "amr"] {
        assert!(claims.get(absent).is_none(), "{absent} in {claims}");
    }
}

/// **D-12 (T23.1.4) — the honour lane's half.** An *essential*
/// `claims.id_token.auth_time` is honoured, not refused: OIDC Core §2 makes the
/// claim REQUIRED in the ID token then, and the honour lane emits it for every
/// session. The `fapi2` lane refuses the same request
/// (`fapi::tests::a_fapi2_client_is_refused_an_essential_auth_time_and_only_that`)
/// because it could never satisfy it; this is the proof that the refusal did
/// not leak onto a client that opted in, and that the claim really is there.
#[actix_rt::test]
async fn d12_an_essential_auth_time_is_honoured_on_the_honour_lane() {
    let (db, org_id, tenant_id, user_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);
    let jwt = admin_jwt(&auth, user_id, tenant_id, org_id);
    let (client_id, secret) = create_client(&app, &jwt, honour_client()).await;
    let (_, token) = session_token(
        &db,
        &auth,
        org_id,
        tenant_id,
        user_id,
        chrono::Duration::seconds(30),
        vec![Amr::Pwd],
    )
    .await;

    let claims_param: String =
        url::form_urlencoded::byte_serialize(br#"{"id_token":{"auth_time":{"essential":true}}}"#)
            .collect();
    let claims = id_token_claims(
        &app,
        tenant_id,
        &token,
        &client_id,
        &secret,
        &format!("&claims={claims_param}"),
    )
    .await;

    let auth_time = claims["auth_time"]
        .as_i64()
        .expect("an essential auth_time request must be answered with the claim");
    let now = chrono::Utc::now().timestamp();
    assert!(
        (now - 120..=now - 10).contains(&auth_time),
        "auth_time must be the session's authentication instant (about 30 s ago)"
    );
}

/// **D-12's invariant-1 twin.** The same essential `auth_time` request from a
/// `standard`/`ignore` client — every client registered today — is still
/// served a code and an ID token with no `auth_time`, exactly as before the
/// `fapi2` gate learned the member.
#[actix_rt::test]
async fn d12_i1_twin_an_essential_auth_time_is_still_ignored_on_the_ignore_lane() {
    let (db, org_id, tenant_id, user_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);
    let jwt = admin_jwt(&auth, user_id, tenant_id, org_id);
    let (client_id, secret) = create_client(&app, &jwt, ignore_client()).await;
    let (_, token) = session_token(
        &db,
        &auth,
        org_id,
        tenant_id,
        user_id,
        chrono::Duration::seconds(30),
        vec![Amr::Pwd],
    )
    .await;

    let claims_param: String =
        url::form_urlencoded::byte_serialize(br#"{"id_token":{"auth_time":{"essential":true}}}"#)
            .collect();
    let claims = id_token_claims(
        &app,
        tenant_id,
        &token,
        &client_id,
        &secret,
        &format!("&claims={claims_param}"),
    )
    .await;
    for absent in ["auth_time", "acr", "amr"] {
        assert!(claims.get(absent).is_none(), "{absent} in {claims}");
    }
}

/// A satisfied ACR request asks for no interaction at all, and reports the
/// class that satisfied it.
#[actix_rt::test]
async fn a_satisfied_acr_request_proceeds_straight_to_a_code() {
    let (db, org_id, tenant_id, user_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);
    let jwt = admin_jwt(&auth, user_id, tenant_id, org_id);
    let (client_id, secret) = create_client(&app, &jwt, honour_client()).await;
    let (_, token) = session_token(
        &db,
        &auth,
        org_id,
        tenant_id,
        user_id,
        chrono::Duration::seconds(30),
        vec![Amr::Hwk, Amr::User],
    )
    .await;

    let claims = id_token_claims(
        &app,
        tenant_id,
        &token,
        &client_id,
        &secret,
        &format!("&acr_values={ACR_MFA}"),
    )
    .await;
    assert_eq!(claims["acr"], serde_json::json!(ACR_MFA), "{claims}");
    assert_eq!(claims["amr"], serde_json::json!(["hwk", "user"]));
}

// ---------------------------------------------------------------------------
// id_token_hint (M4's request half, and its I4 twin)
// ---------------------------------------------------------------------------

/// An `id_token_hint` naming this end user and this client asks for nothing;
/// one naming somebody else sends the browser to sign in again.
#[actix_rt::test]
async fn an_id_token_hint_is_honoured_and_a_mismatched_one_reauthenticates() {
    let (db, org_id, tenant_id, user_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);
    let jwt = admin_jwt(&auth, user_id, tenant_id, org_id);
    let (client_id, secret) = create_client(&app, &jwt, honour_client()).await;
    let (_, token) = session_token(
        &db,
        &auth,
        org_id,
        tenant_id,
        user_id,
        chrono::Duration::seconds(30),
        vec![Amr::Pwd],
    )
    .await;

    // A genuine ID token for this user and this client, obtained the ordinary
    // way, is a hint that matches.
    let resp = authorize(&app, &token, &base_query(&client_id)).await;
    let code = query_param(&location(&resp), "code").expect("a code");
    let tokens = token_exchange(&app, tenant_id, &client_id, &secret, &code).await;
    let hint = tokens["id_token"].as_str().expect("an ID token").to_owned();

    let resp = authorize(
        &app,
        &token,
        &format!("{}&id_token_hint={hint}", base_query(&client_id)),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 302);
    let loc = location(&resp);
    assert!(query_param(&loc, "code").is_some(), "{loc}");

    // A hint that does not verify names somebody else, and is never dropped.
    let resp = authorize(
        &app,
        &token,
        &format!("{}&id_token_hint=not.a.jwt", base_query(&client_id)),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 302);
    assert!(
        location(&resp).starts_with("/login?return_to="),
        "an unverifiable hint must not be treated as an absent one"
    );

    // …and under `prompt=none`, where nothing can be asked of the end user, it
    // is a refusal rather than a code.
    let resp = authorize(
        &app,
        &token,
        &format!(
            "{}&prompt=none&id_token_hint=not.a.jwt",
            base_query(&client_id)
        ),
    )
    .await;
    assert_eq!(error_of(&resp), "login_required");
}

/// **M4's I4 twin.** The same unverifiable hint against a client registered
/// today is dropped, and the code is issued.
#[actix_rt::test]
async fn m4_i4_twin_an_id_token_hint_is_ignored_on_the_ignore_lane() {
    let (db, org_id, tenant_id, user_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);
    let jwt = admin_jwt(&auth, user_id, tenant_id, org_id);
    let (client_id, _) = create_client(&app, &jwt, ignore_client()).await;
    let (_, token) = session_token(
        &db,
        &auth,
        org_id,
        tenant_id,
        user_id,
        chrono::Duration::seconds(30),
        vec![Amr::Pwd],
    )
    .await;

    let resp = authorize(
        &app,
        &token,
        &format!("{}&id_token_hint=not.a.jwt", base_query(&client_id)),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 302);
    let loc = location(&resp);
    assert!(query_param(&loc, "code").is_some(), "{loc}");
}

/// **P23W1-11 (#520) — `claims.id_token.sub` with a value, over HTTP (OIDC
/// Core §5.5.1).** Naming the signed-in user is a code; naming somebody else
/// sends the browser to sign in (the request is satisfiable by authenticating
/// as the named user), is `login_required` when that sign-in still produced
/// somebody else, and is `login_required` straight away under `prompt=none` —
/// never a code, and so never an ID token, for a different user.
#[actix_rt::test]
async fn p23w1_11_claims_id_token_sub_is_honoured_on_the_honour_lane() {
    let (db, org_id, tenant_id, user_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);
    let jwt = admin_jwt(&auth, user_id, tenant_id, org_id);
    let (client_id, secret) = create_client(&app, &jwt, honour_client()).await;
    let (_, token) = session_token(
        &db,
        &auth,
        org_id,
        tenant_id,
        user_id,
        chrono::Duration::seconds(30),
        vec![Amr::Pwd],
    )
    .await;
    let claims_for = |sub: Uuid| -> String {
        url::form_urlencoded::byte_serialize(
            format!(r#"{{"id_token":{{"sub":{{"value":"{sub}"}}}}}}"#).as_bytes(),
        )
        .collect()
    };

    let own = id_token_claims(
        &app,
        tenant_id,
        &token,
        &client_id,
        &secret,
        &format!("&claims={}", claims_for(user_id)),
    )
    .await;
    assert_eq!(own["sub"], serde_json::json!(user_id.to_string()), "{own}");

    let somebody_else = claims_for(Uuid::new_v4());
    let resp = authorize(
        &app,
        &token,
        &format!("{}&claims={somebody_else}", base_query(&client_id)),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 302);
    let loc = location(&resp);
    assert!(
        loc.starts_with("/login?return_to=") && loc.contains("&reauth=1"),
        "a sub naming somebody else must send the browser to sign in, not mint a code: {loc}"
    );

    for extra in ["&axiam_login_hop=1", "&prompt=none"] {
        let resp = authorize(
            &app,
            &token,
            &format!("{}&claims={somebody_else}{extra}", base_query(&client_id)),
        )
        .await;
        assert_eq!(error_of(&resp), "login_required", "{extra}");
    }
}

/// **P23W1-11's invariant-1 twin.** The same mismatched `sub` from a client on
/// the `ignore` lane — every client registered today — is dropped as it always
/// was, and the code is issued.
#[actix_rt::test]
async fn p23w1_11_i1_twin_claims_id_token_sub_is_ignored_on_the_ignore_lane() {
    let (db, org_id, tenant_id, user_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);
    let jwt = admin_jwt(&auth, user_id, tenant_id, org_id);
    let (client_id, _) = create_client(&app, &jwt, ignore_client()).await;
    let (_, token) = session_token(
        &db,
        &auth,
        org_id,
        tenant_id,
        user_id,
        chrono::Duration::seconds(30),
        vec![Amr::Pwd],
    )
    .await;
    let somebody_else: String = url::form_urlencoded::byte_serialize(
        format!(
            r#"{{"id_token":{{"sub":{{"value":"{}"}}}}}}"#,
            Uuid::new_v4()
        )
        .as_bytes(),
    )
    .collect();

    let resp = authorize(
        &app,
        &token,
        &format!("{}&claims={somebody_else}", base_query(&client_id)),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 302);
    let loc = location(&resp);
    assert!(query_param(&loc, "code").is_some(), "{loc}");
}

// ---------------------------------------------------------------------------
// T23.1.4 — id_token_hint and prompt=select_account, over HTTP
// ---------------------------------------------------------------------------

/// Sign an ID-token-shaped claim set with `key` — the deployment's own, or a
/// stranger's — so a hint can be wrong in exactly one way at a time.
/// `exp_offset` is relative to now and may be negative.
fn signed_hint(key: &jsonwebtoken::EncodingKey, sub: Uuid, aud: &str, exp_offset: i64) -> String {
    let now = chrono::Utc::now().timestamp();
    let claims = serde_json::json!({
        "iss": "axiam-test",
        "sub": sub.to_string(),
        "aud": aud,
        "exp": now + exp_offset,
        "iat": now - 3600,
    });
    jsonwebtoken::encode(
        &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::EdDSA),
        &claims,
        key,
    )
    .expect("sign the hint")
}

fn deployment_key(auth: &AuthConfig) -> jsonwebtoken::EncodingKey {
    jsonwebtoken::EncodingKey::from_ed_pem(auth.jwt_private_key_pem.as_bytes())
        .expect("the test deployment's signing key")
}

fn foreign_key() -> jsonwebtoken::EncodingKey {
    let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("generate Ed25519");
    jsonwebtoken::EncodingKey::from_ed_pem(kp.serialize_pem().as_bytes()).expect("encoding key")
}

/// **T23.1.4 — `id_token_hint`, one wrong thing at a time (OIDC Core
/// §3.1.2.1).** Only a hint signed by this deployment, naming *this* end user
/// and *this* client, asks for nothing. Every other hint — somebody else's
/// subject, another client's audience, a stranger's signature, an access token
/// in place of an ID token — is a mismatch: the browser is sent to sign in
/// again, and under `prompt=none`, where it cannot be, the answer is
/// `login_required`. None of them is dropped, which would serve the code the
/// hint said was meant for somebody else.
///
/// The other half is OIDC Core's own allowance: an ID token that has *expired*
/// is still a valid hint (it is a statement about who, not about when), so an
/// expired-but-signed hint naming this user and this client proceeds to a code.
#[actix_rt::test]
async fn t23_1_4_an_id_token_hint_must_be_signed_here_and_name_this_user_and_client() {
    let (db, org_id, tenant_id, user_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);
    let jwt = admin_jwt(&auth, user_id, tenant_id, org_id);
    let (client_id, _) = create_client(&app, &jwt, honour_client()).await;
    let (_, token) = session_token(
        &db,
        &auth,
        org_id,
        tenant_id,
        user_id,
        chrono::Duration::seconds(30),
        vec![Amr::Pwd],
    )
    .await;
    let own = deployment_key(&auth);

    let wrong: [(&str, String); 5] = [
        (
            "another subject",
            signed_hint(&own, Uuid::new_v4(), &client_id, 600),
        ),
        (
            "another client",
            signed_hint(&own, user_id, "oa_some_other_client", 600),
        ),
        (
            "a stranger's signature",
            signed_hint(&foreign_key(), user_id, &client_id, 600),
        ),
        // Right shape of claim set is not enough; the wrong *kind* of token
        // carries this user's subject under another audience.
        ("an access token", token.clone()),
        ("garbage", "not.a.jwt".to_owned()),
    ];
    for (what, hint) in &wrong {
        let resp = authorize(
            &app,
            &token,
            &format!("{}&id_token_hint={hint}", base_query(&client_id)),
        )
        .await;
        assert_eq!(resp.status().as_u16(), 302, "{what}");
        let loc = location(&resp);
        assert!(
            loc.starts_with("/login?return_to=") && loc.contains("&reauth=1"),
            "{what}: a wrong hint must send the browser to sign in again, not be dropped"
        );
        assert!(!loc.contains("code="), "{what}: no code may be issued");

        let resp = authorize(
            &app,
            &token,
            &format!(
                "{}&prompt=none&id_token_hint={hint}",
                base_query(&client_id)
            ),
        )
        .await;
        assert_eq!(
            error_of(&resp),
            "login_required",
            "{what} under prompt=none"
        );
    }

    // The right subject and client, signed here, expired an hour ago: accepted.
    let expired = signed_hint(&own, user_id, &client_id, -3600);
    for extra in ["", "&prompt=none"] {
        let resp = authorize(
            &app,
            &token,
            &format!("{}{extra}&id_token_hint={expired}", base_query(&client_id)),
        )
        .await;
        assert_eq!(resp.status().as_u16(), 302);
        let loc = location(&resp);
        assert!(
            query_param(&loc, "code").is_some(),
            "an expired but signed hint naming this user and client must be accepted \
             (OIDC Core allows it): {extra:?}"
        );
    }
}

/// **T23.1.4 — `prompt=select_account` (OIDC Core §3.1.2.1).** Handled as
/// `login` for the first leg (a single-account SPA's sign-in page *is* its
/// account chooser), so the browser is sent to sign in in `reauth` mode. It
/// is what turns a hint mismatch that survives the sign-in into
/// `account_selection_required` — the user did sign in, just not as the account
/// the relying party named — where the same state without `select_account` is
/// `login_required`.
#[actix_rt::test]
async fn t23_1_4_prompt_select_account_signs_in_again_and_names_a_surviving_mismatch() {
    let (db, org_id, tenant_id, user_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);
    let jwt = admin_jwt(&auth, user_id, tenant_id, org_id);
    let (client_id, _) = create_client(&app, &jwt, honour_client()).await;
    let (_, token) = session_token(
        &db,
        &auth,
        org_id,
        tenant_id,
        user_id,
        chrono::Duration::seconds(30),
        vec![Amr::Pwd],
    )
    .await;

    let resp = authorize(
        &app,
        &token,
        &format!("{}&prompt=select_account", base_query(&client_id)),
    )
    .await;
    assert_eq!(resp.status().as_u16(), 302);
    let loc = location(&resp);
    assert!(
        loc.starts_with("/login?return_to=") && loc.contains("&reauth=1"),
        "select_account must interact, in reauth mode: {loc}"
    );

    let somebody_else = signed_hint(&deployment_key(&auth), Uuid::new_v4(), &client_id, 600);
    let resp = authorize(
        &app,
        &token,
        &format!(
            "{}&prompt=select_account&id_token_hint={somebody_else}&axiam_login_hop=1",
            base_query(&client_id)
        ),
    )
    .await;
    assert_eq!(error_of(&resp), "account_selection_required");

    let resp = authorize(
        &app,
        &token,
        &format!(
            "{}&id_token_hint={somebody_else}&axiam_login_hop=1",
            base_query(&client_id)
        ),
    )
    .await;
    assert_eq!(error_of(&resp), "login_required");
}

/// **T23.1.4 — the ignore lane, for the `claims` carrier of an essential ACR.**
/// `t3_5` covers `acr_values`; this is the same twin for the form that can be
/// *essential*. A client registered today that sends an essential
/// `claims.id_token.acr` it cannot satisfy is served a code, as it always was,
/// with no `acr` claim — the refusal `unmet_authentication_requirements` is
/// the honour lane's, and does not leak onto a client that did not opt in.
#[actix_rt::test]
async fn t23_1_4_an_essential_acr_in_claims_is_ignored_on_the_ignore_lane() {
    let (db, org_id, tenant_id, user_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);
    let jwt = admin_jwt(&auth, user_id, tenant_id, org_id);
    let (client_id, secret) = create_client(&app, &jwt, ignore_client()).await;
    let (_, token) = session_token(
        &db,
        &auth,
        org_id,
        tenant_id,
        user_id,
        chrono::Duration::seconds(30),
        vec![Amr::Pwd],
    )
    .await;

    let claims_param: String = url::form_urlencoded::byte_serialize(
        br#"{"id_token":{"acr":{"essential":true,"values":["urn:axiam:acr:mfa"]}}}"#,
    )
    .collect();
    let claims = id_token_claims(
        &app,
        tenant_id,
        &token,
        &client_id,
        &secret,
        &format!("&claims={claims_param}"),
    )
    .await;
    for absent in ["auth_time", "acr", "amr"] {
        assert!(claims.get(absent).is_none(), "{absent} in {claims}");
    }
}

// ---------------------------------------------------------------------------
// The registration gate (M1–M4, layer 1) as the admin API answers it
// ---------------------------------------------------------------------------

/// **M1–M4, layer 1, through HTTP.** A `fapi2` client cannot register
/// `authn_request_params: honour` — on create or on update — which is what
/// makes "a `fapi2` ID token never carries `acr`" a property of the data rather
/// than of the request path.
#[actix_rt::test]
async fn m1_to_m4_registration_refuses_the_honour_lane_on_a_fapi2_client() {
    let (db, org_id, tenant_id, user_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);
    let jwt = admin_jwt(&auth, user_id, tenant_id, org_id);

    let fapi = serde_json::json!({
        "name": "FAPI Client",
        "redirect_uris": [REDIRECT_URI],
        "grant_types": ["authorization_code"],
        "scopes": ["openid"],
        "profile": "fapi2",
        "require_par": true,
        "token_endpoint_auth_method": "tls_client_auth",
        "tls_client_auth_san_dns": "rp.example.com",
        "tls_client_certificate_bound_access_tokens": true,
    });

    // On create.
    let mut with_honour = fapi.clone();
    with_honour["authn_request_params"] = serde_json::json!("honour");
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/oauth2-clients")
        .insert_header(("Authorization", format!("Bearer {jwt}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(&with_honour)
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        400,
        "a fapi2 client must not be registrable on the honour lane"
    );

    // On update, against a row that was created honestly.
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/oauth2-clients")
        .insert_header(("Authorization", format!("Bearer {jwt}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(&fapi)
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 201);
    let created: serde_json::Value = test::read_body_json(resp).await;

    let req = test::TestRequest::put()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!(
            "/api/v1/oauth2-clients/{}",
            created["id"].as_str().unwrap()
        ))
        .insert_header(("Authorization", format!("Bearer {jwt}")))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_TOKEN}")))
        .insert_header(("X-CSRF-Token", CSRF_TOKEN))
        .set_json(serde_json::json!({ "authn_request_params": "honour" }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        400,
        "…nor editable onto it afterwards"
    );
}

// ---------------------------------------------------------------------------
// #835 (D-N28) — the first leg marks a fresh-authentication demand
// ---------------------------------------------------------------------------

/// Push `extra` for `client_id` and return the `request_uri`, form-encoded.
async fn push_request(
    app: &impl TestApp,
    tenant_id: Uuid,
    client_id: &str,
    secret: &str,
    extra: &str,
) -> String {
    let form = format!(
        "response_type=code&client_id={client_id}&client_secret={secret}\
         &redirect_uri={REDIRECT_URI}&scope=openid&state=w4-state{extra}"
    );
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!("/oauth2/par?tenant_id={tenant_id}"))
        .insert_header(("Content-Type", "application/x-www-form-urlencoded"))
        .set_payload(form)
        .to_request();
    let resp = test::call_service(app, req).await;
    assert_eq!(resp.status().as_u16(), 201, "PAR must accept the push");
    let pushed: serde_json::Value = test::read_body_json(resp).await;
    url::form_urlencoded::byte_serialize(pushed["request_uri"].as_str().unwrap().as_bytes())
        .collect()
}

/// The `/login` hop's `fresh` parameter, after asserting the answer is a hop.
fn fresh_marker_of(resp: &actix_web::dev::ServiceResponse, case: &str) -> Option<String> {
    assert_eq!(resp.status().as_u16(), 302, "{case}");
    let loc = location(resp);
    assert!(loc.starts_with("/login?return_to="), "{case}: {loc}");
    query_param(&format!("https://spa.example.test{loc}"), "fresh")
}

/// Spellings the honour lane's parse reads as `prompt` naming `login` or
/// `max_age=0` — F4-W3-14's probe values among them — and ones it does not.
const FRESH_DEMANDS: [&str; 9] = [
    "&prompt=login",
    "&prompt=consent%20login",
    "&prompt=consent%09login",
    "&prompt=consent%0Alogin",
    "&max_age=0",
    "&max_age=00",
    "&max_age=%2B0",
    "&max_age=%200",
    "&prompt=consent&max_age=0",
];
const NOT_FRESH: [&str; 6] = [
    "",
    "&prompt=consent",
    "&prompt=select_account",
    "&max_age=1",
    "&max_age=3600",
    "&login_hint=ada",
];

/// **#835 (D-N28, F4-W3-12/-14), the query string.** An anonymous first leg
/// whose request demands a fresh authentication carries `fresh=1`, read by the
/// honour lane's own parse; anything else carries no marker.
#[actix_rt::test]
async fn d_n28_an_inline_fresh_authentication_demand_marks_the_first_leg() {
    let (db, org_id, tenant_id, user_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);
    let jwt = admin_jwt(&auth, user_id, tenant_id, org_id);
    let (client_id, _) = create_client(&app, &jwt, honour_client()).await;

    for extra in FRESH_DEMANDS {
        let resp = anonymous_authorize(
            &app,
            &format!("{}&tenant_id={tenant_id}{extra}", base_query(&client_id)),
            None,
        )
        .await;
        assert_eq!(
            fresh_marker_of(&resp, extra).as_deref(),
            Some("1"),
            "{extra} demands a fresh authentication"
        );
        assert!(
            !location(&resp).contains("reauth="),
            "{extra}: a first leg has no session to end, so it is not reauth"
        );
    }
    for extra in NOT_FRESH {
        let resp = anonymous_authorize(
            &app,
            &format!("{}&tenant_id={tenant_id}{extra}", base_query(&client_id)),
            None,
        )
        .await;
        assert_eq!(fresh_marker_of(&resp, extra), None, "{extra}");
    }
}

/// **#835 (D-N28, F4-W3-12), PAR.** The pushed copy is the request in force:
/// a pushed `prompt=login`/`max_age=0` marks the first leg, a pushed request
/// without one does not, and a query-string copy beside a `request_uri` is
/// not read (RFC 9126 §4).
#[actix_rt::test]
async fn d_n28_a_pushed_fresh_authentication_demand_marks_the_first_leg() {
    let (db, org_id, tenant_id, user_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);
    let jwt = admin_jwt(&auth, user_id, tenant_id, org_id);
    let (client_id, secret) = create_client(&app, &jwt, honour_client()).await;

    let first_leg = |request_uri: String, query_extra: &'static str| {
        format!(
            "client_id={client_id}&request_uri={request_uri}&tenant_id={tenant_id}{query_extra}"
        )
    };
    for extra in FRESH_DEMANDS {
        let request_uri = push_request(&app, tenant_id, &client_id, &secret, extra).await;
        let resp = anonymous_authorize(&app, &first_leg(request_uri, ""), None).await;
        assert_eq!(
            fresh_marker_of(&resp, extra).as_deref(),
            Some("1"),
            "pushed {extra} demands a fresh authentication"
        );
    }
    for extra in NOT_FRESH {
        let request_uri = push_request(&app, tenant_id, &client_id, &secret, extra).await;
        let resp = anonymous_authorize(&app, &first_leg(request_uri, ""), None).await;
        assert_eq!(fresh_marker_of(&resp, extra), None, "pushed {extra}");
    }
    let request_uri = push_request(&app, tenant_id, &client_id, &secret, "").await;
    let resp = anonymous_authorize(&app, &first_leg(request_uri, "&prompt=login"), None).await;
    assert_eq!(
        fresh_marker_of(&resp, "query prompt=login beside a request_uri"),
        None,
        "the query's copy beside a request_uri is not the request"
    );
}

/// **#835 (D-N28), the lanes.** Off the honour lane `prompt=login` and
/// `max_age` are dropped, nothing is asserted about freshness, and the hop
/// stays W3's: no marker, inline or pushed. With a session the interaction hop
/// says `reauth=1` and carries no marker either — it is a first-leg flag.
#[actix_rt::test]
async fn d_n28_the_marker_is_first_leg_and_honour_lane_only() {
    let (db, org_id, tenant_id, user_id) = setup_db().await;
    let auth = test_auth_config();
    let app = test_app!(db, auth);
    let jwt = admin_jwt(&auth, user_id, tenant_id, org_id);
    let (ignore_id, ignore_secret) = create_client(&app, &jwt, ignore_client()).await;
    for extra in FRESH_DEMANDS {
        let resp = anonymous_authorize(
            &app,
            &format!("{}&tenant_id={tenant_id}{extra}", base_query(&ignore_id)),
            None,
        )
        .await;
        assert_eq!(fresh_marker_of(&resp, extra), None, "ignore lane, {extra}");
        let request_uri = push_request(&app, tenant_id, &ignore_id, &ignore_secret, extra).await;
        let resp = anonymous_authorize(
            &app,
            &format!("client_id={ignore_id}&request_uri={request_uri}&tenant_id={tenant_id}"),
            None,
        )
        .await;
        assert_eq!(
            fresh_marker_of(&resp, extra),
            None,
            "ignore lane, pushed {extra}"
        );
    }

    let (honour_id, _) = create_client(&app, &jwt, honour_client()).await;
    let (_, token) = session_token(
        &db,
        &auth,
        org_id,
        tenant_id,
        user_id,
        chrono::Duration::seconds(30),
        vec![Amr::Pwd],
    )
    .await;
    let resp = authorize(
        &app,
        &token,
        &format!("{}&prompt=login", base_query(&honour_id)),
    )
    .await;
    let loc = location(&resp);
    assert!(loc.contains("&reauth=1"), "{loc}");
    assert_eq!(
        fresh_marker_of(&resp, "interaction hop"),
        None,
        "the interaction hop already says reauth=1"
    );
}

// ---------------------------------------------------------------------------
// H-009 — the first leg is recorded, and only a later sign-in is admitted
// ---------------------------------------------------------------------------

/// One deployment, an `honour` client, and sessions of any age.
struct HopWorld {
    db: Surreal<TestDb>,
    auth: AuthConfig,
    org_id: Uuid,
    tenant_id: Uuid,
    user_id: Uuid,
}

impl HopWorld {
    async fn new() -> Self {
        let (db, org_id, tenant_id, user_id) = setup_db().await;
        Self {
            db,
            auth: test_auth_config(),
            org_id,
            tenant_id,
            user_id,
        }
    }

    fn admin(&self) -> String {
        admin_jwt(&self.auth, self.user_id, self.tenant_id, self.org_id)
    }

    /// An access token of a session that authenticated `age_secs` ago.
    async fn session(&self, age_secs: i64) -> String {
        session_token(
            &self.db,
            &self.auth,
            self.org_id,
            self.tenant_id,
            self.user_id,
            chrono::Duration::seconds(age_secs),
            vec![Amr::Pwd],
        )
        .await
        .1
    }

    async fn records(&self) -> usize {
        let mut result = self
            .db
            .query("SELECT VALUE meta::id(id) FROM oauth2_login_hop")
            .await
            .unwrap();
        result.take::<Vec<String>>(0).unwrap().len()
    }
}

/// The `return_to` the server itself hands out is not a sign-in: navigating to
/// it in the session that was sent away is refused, for every value that asks
/// for an interaction. The record survives the refusal, so a sign-in after it
/// still finishes the request.
#[actix_rt::test]
async fn h009_the_return_to_the_server_hands_out_is_not_a_sign_in() {
    let w = HopWorld::new().await;
    let app = test_app!(w.db, w.auth);
    let (client_id, _) = create_client(&app, &w.admin(), honour_client()).await;
    let old = w.session(1).await;
    for demand in [
        "&prompt=login",
        "&max_age=0",
        "&prompt=consent",
        "&prompt=select_account",
    ] {
        let query = format!("{}{demand}", base_query(&client_id));
        let leg = return_leg_of(&authorize(&app, &old, &query).await);
        assert_login_required(&come_back(&app, &old, &leg).await, demand);

        let fresh = w.session(0).await;
        code_of(&come_back(&app, &fresh, &leg).await);
    }
}

/// One record, one code; and two tabs have one record each, so one sign-in
/// finishes both requests.
#[actix_rt::test]
async fn h009_a_record_is_spent_once_and_two_tabs_have_two() {
    let w = HopWorld::new().await;
    let app = test_app!(w.db, w.auth);
    let (client_id, _) = create_client(&app, &w.admin(), honour_client()).await;
    let old = w.session(3600).await;
    let query = format!("{}&prompt=login", base_query(&client_id));
    let tab_one = return_leg_of(&authorize(&app, &old, &query).await);
    let tab_two = return_leg_of(&authorize(&app, &old, &query).await);

    let fresh = w.session(0).await;
    code_of(&come_back(&app, &fresh, &tab_one).await);
    code_of(&come_back(&app, &fresh, &tab_two).await);
    assert_login_required(&come_back(&app, &fresh, &tab_one).await, "a spent record");
}

/// A record serves the browser and the client it was written for, for as long
/// as it lives.
#[actix_rt::test]
async fn h009_a_record_of_another_browser_client_or_time_admits_nothing() {
    let w = HopWorld::new().await;
    let app = test_app!(w.db, w.auth);
    let (client_id, _) = create_client(&app, &w.admin(), honour_client()).await;
    let (other_client, _) = create_client(&app, &w.admin(), honour_client()).await;
    let old = w.session(3600).await;
    let query = format!("{}&prompt=login", base_query(&client_id));
    let leg = return_leg_of(&authorize(&app, &old, &query).await);
    let cookie = leg.cookie.clone().expect("the binding cookie");
    let fresh = w.session(0).await;

    let no_cookie = ReturnLeg {
        query: leg.query.clone(),
        cookie: None,
    };
    assert_login_required(&come_back(&app, &fresh, &no_cookie).await, "no cookie");
    let foreign_cookie = ReturnLeg {
        query: leg.query.clone(),
        cookie: Some(format!("{}=foreign", cookie.split_once('=').unwrap().0)),
    };
    assert_login_required(
        &come_back(&app, &fresh, &foreign_cookie).await,
        "another browser's cookie",
    );
    let other = ReturnLeg {
        query: leg.query.replace(&client_id, &other_client),
        cookie: Some(cookie.clone()),
    };
    assert_login_required(&come_back(&app, &fresh, &other).await, "another client");

    w.db.query("UPDATE oauth2_login_hop SET expires_at = time::now() - 1s")
        .await
        .unwrap()
        .check()
        .unwrap();
    assert_login_required(&come_back(&app, &fresh, &leg).await, "an expired record");
}

/// The first leg of a browser with no session, inline and pushed: a sign-in
/// after it finishes the request, a session that is older does not.
#[actix_rt::test]
async fn h009_an_anonymous_first_leg_is_recorded_too() {
    let w = HopWorld::new().await;
    let app = test_app!(w.db, w.auth);
    let (client_id, secret) = create_client(&app, &w.admin(), honour_client()).await;
    let tenant_id = w.tenant_id;
    for demand in ["&prompt=login", "&max_age=0"] {
        for pushed in [false, true] {
            let case = format!("{demand}, pushed: {pushed}");
            let query = if pushed {
                let uri = push_request(&app, tenant_id, &client_id, &secret, demand).await;
                format!("client_id={client_id}&request_uri={uri}&tenant_id={tenant_id}")
            } else {
                format!("{}&tenant_id={tenant_id}{demand}", base_query(&client_id))
            };
            let older = w.session(60).await;
            let leg = return_leg_of(&anonymous_authorize(&app, &query, None).await);
            // A pushed request is spent by the first return leg, so each
            // half of the pushed case is its own request.
            if pushed {
                let uri = push_request(&app, tenant_id, &client_id, &secret, demand).await;
                let query =
                    format!("client_id={client_id}&request_uri={uri}&tenant_id={tenant_id}");
                let second = return_leg_of(&anonymous_authorize(&app, &query, None).await);
                assert_login_required(&come_back(&app, &older, &second).await, &case);
            } else {
                assert_login_required(&come_back(&app, &older, &leg).await, &case);
            }
            let fresh = w.session(0).await;
            code_of(&come_back(&app, &fresh, &leg).await);
        }
    }
}

/// `prompt=select_account` and `prompt=consent` ask a question, not for a
/// credential (D-N28): from a browser with no session they are answered by a
/// sign-in whose upstream provider authenticated the user earlier. Such a
/// record does not carry over to a request that demands a fresh one.
#[actix_rt::test]
async fn h009_a_question_is_answered_by_an_earlier_upstream_authentication() {
    let w = HopWorld::new().await;
    let app = test_app!(w.db, w.auth);
    let (client_id, _) = create_client(&app, &w.admin(), honour_client()).await;
    let federated = w.session(3600).await;
    let query = format!(
        "{}&tenant_id={}&prompt=select_account",
        base_query(&client_id),
        w.tenant_id
    );
    let leg = return_leg_of(&anonymous_authorize(&app, &query, None).await);
    let login = ReturnLeg {
        query: leg.query.replace("prompt=select_account", "prompt=login"),
        cookie: leg.cookie.clone(),
    };
    assert_login_required(&come_back(&app, &federated, &login).await, "prompt=login");
    code_of(&come_back(&app, &federated, &leg).await);
}

/// A record is written only where the return leg will need one: not for a
/// request that demands no interaction, and not off the honour lane. The
/// binding cookie reaches the authorization endpoint and nothing else.
#[actix_rt::test]
async fn h009_a_record_is_written_only_for_a_demanded_interaction() {
    let w = HopWorld::new().await;
    let app = test_app!(w.db, w.auth);
    let (honour_id, _) = create_client(&app, &w.admin(), honour_client()).await;
    let (ignore_id, _) = create_client(&app, &w.admin(), ignore_client()).await;
    for (client, extra) in [
        (&honour_id, ""),
        (&honour_id, "&max_age=60"),
        (&ignore_id, "&prompt=login"),
    ] {
        let query = format!("{}&tenant_id={}{extra}", base_query(client), w.tenant_id);
        let resp = anonymous_authorize(&app, &query, None).await;
        let leg = return_leg_of(&resp);
        assert!(leg.query.ends_with("&axiam_login_hop=1"), "{extra}");
        assert!(leg.cookie.is_none(), "{extra}");
    }
    assert_eq!(w.records().await, 0);

    let query = format!("{}&prompt=login", base_query(&honour_id));
    let resp = authorize(&app, &w.session(60).await, &query).await;
    assert_eq!(w.records().await, 1);
    let cookie = resp
        .response()
        .cookies_0_18()
        .find(|c| c.name().starts_with("axiam_login_hop_"))
        .expect("the binding cookie")
        .into_owned();
    assert_eq!(cookie.http_only(), Some(true));
    assert_eq!(cookie.secure(), Some(true));
    assert_eq!(cookie.path(), Some("/oauth2/authorize"));
    assert!(cookie.to_string().contains("SameSite=Lax"), "{cookie}");
}

/// S2 review B, L1: a record serves the request it was written for. The
/// binding cookie and the handle do not carry a sign-in over to a request with
/// another parameter; the request they belong to still finishes.
#[actix_rt::test]
async fn h009_a_record_does_not_serve_a_changed_request() {
    let w = HopWorld::new().await;
    let app = test_app!(w.db, w.auth);
    let (client_id, _) = create_client(&app, &w.admin(), honour_client()).await;
    let old = w.session(3600).await;
    let query = format!("{}&prompt=login", base_query(&client_id));
    let leg = return_leg_of(&authorize(&app, &old, &query).await);
    let fresh = w.session(0).await;

    for (case, changed) in [
        ("another state", leg.query.replace("w4-state", "other")),
        (
            "another scope",
            leg.query.replace("scope=openid", "scope=openid+profile"),
        ),
        ("one more parameter", format!("{}&nonce=n", leg.query)),
    ] {
        assert_ne!(changed, leg.query, "{case}");
        let changed = ReturnLeg {
            query: changed,
            cookie: leg.cookie.clone(),
        };
        assert_login_required(&come_back(&app, &fresh, &changed).await, case);
    }
    code_of(&come_back(&app, &fresh, &leg).await);
}

// ---------------------------------------------------------------------------
// S2-R3 — a pushed request that demands an interaction, with a live session
// ---------------------------------------------------------------------------

/// The `request_uri` a query carries, decoded.
fn request_uri_of(query: &str) -> String {
    query_param(&format!("https://op.example.test/?{query}"), "request_uri").expect("a request_uri")
}

/// The whole answer of a refused `request_uri`, wherever it was delivered.
async fn refusal_text(resp: actix_web::dev::ServiceResponse) -> String {
    let location = resp
        .headers()
        .get("Location")
        .map(|l| l.to_str().unwrap().to_owned())
        .unwrap_or_default();
    let body = String::from_utf8_lossy(&test::read_body(resp).await).into_owned();
    assert!(!location.contains("code="), "{location}");
    format!("{location} {body}")
}

/// Every demand a live session cannot answer is finished by the sign-in that
/// follows it. The client's `request_uri` is spent by the first leg, the one
/// that replaced it by the second.
#[actix_rt::test]
async fn s2r3_a_pushed_demand_with_a_live_session_is_finished_by_the_sign_in() {
    let w = HopWorld::new().await;
    let app = test_app!(w.db, w.auth);
    let (client_id, secret) = create_client(&app, &w.admin(), honour_client()).await;
    for demand in [
        "&prompt=login",
        "&max_age=0",
        "&prompt=consent",
        "&prompt=select_account",
        "&max_age=600",
    ] {
        let old = w.session(3600).await;
        let uri = push_request(&app, w.tenant_id, &client_id, &secret, demand).await;
        let first = format!("client_id={client_id}&request_uri={uri}");
        let leg = return_leg_of(&authorize(&app, &old, &first).await);
        assert_ne!(
            request_uri_of(&leg.query),
            request_uri_of(&first),
            "{demand}: the spent request_uri must not be what the browser returns with"
        );
        assert!(leg.cookie.is_some(), "{demand}: bound to the browser");

        // Coming back without having signed in finishes nothing.
        let again = push_request(&app, w.tenant_id, &client_id, &secret, demand).await;
        let skipped = return_leg_of(
            &authorize(
                &app,
                &old,
                &format!("client_id={client_id}&request_uri={again}"),
            )
            .await,
        );
        assert_login_required(&come_back(&app, &old, &skipped).await, demand);

        let fresh = w.session(0).await;
        code_of(&come_back(&app, &fresh, &leg).await);

        let spent = refusal_text(authorize(&app, &fresh, &first).await).await;
        assert!(spent.contains("request_uri"), "{demand}: {spent}");
        let replayed = refusal_text(come_back(&app, &fresh, &leg).await).await;
        assert!(replayed.contains("request_uri"), "{demand}: {replayed}");
    }
}

/// The replacement belongs to the browser, the client and the tenant of the
/// first leg. A stranger who holds it neither uses nor spends it.
#[actix_rt::test]
async fn s2r3_the_replacement_serves_one_browser_and_one_client() {
    let w = HopWorld::new().await;
    let app = test_app!(w.db, w.auth);
    let (client_id, secret) = create_client(&app, &w.admin(), honour_client()).await;
    let (other_client, _) = create_client(&app, &w.admin(), honour_client()).await;
    let fresh_of = async || w.session(0).await;
    // `max_age` leaves no login-hop record: the replacement alone carries the
    // binding there.
    for demand in ["&prompt=login", "&max_age=600"] {
        let old = w.session(3600).await;
        let uri = push_request(&app, w.tenant_id, &client_id, &secret, demand).await;
        let leg = return_leg_of(
            &authorize(
                &app,
                &old,
                &format!("client_id={client_id}&request_uri={uri}"),
            )
            .await,
        );
        let cookie = leg.cookie.clone().expect("a binding cookie");
        let name = cookie.split_once('=').unwrap().0;
        let fresh = fresh_of().await;
        for (case, query, cookie) in [
            ("no cookie", leg.query.clone(), None),
            (
                "another browser's cookie",
                leg.query.clone(),
                Some(format!("{name}=foreign")),
            ),
            (
                "another client",
                leg.query.replace(&client_id, &other_client),
                Some(cookie.clone()),
            ),
        ] {
            let answer =
                refusal_text(come_back(&app, &fresh, &ReturnLeg { query, cookie }).await).await;
            assert!(answer.contains("request_uri"), "{demand}, {case}: {answer}");
        }
        code_of(&come_back(&app, &fresh, &leg).await);
    }
}

/// Two tabs: two pushed requests, two replacements, one sign-in for both.
#[actix_rt::test]
async fn s2r3_two_tabs_each_finish_their_own_pushed_request() {
    let w = HopWorld::new().await;
    let app = test_app!(w.db, w.auth);
    let (client_id, secret) = create_client(&app, &w.admin(), honour_client()).await;
    let old = w.session(3600).await;
    let mut legs = Vec::new();
    for _ in 0..2 {
        let uri = push_request(&app, w.tenant_id, &client_id, &secret, "&prompt=login").await;
        let query = format!("client_id={client_id}&request_uri={uri}");
        legs.push(return_leg_of(&authorize(&app, &old, &query).await));
    }
    let jar = legs
        .iter()
        .map(|leg| leg.cookie.clone().unwrap())
        .collect::<Vec<_>>()
        .join("; ");
    let fresh = w.session(0).await;
    // One tab's record with the other tab's request.
    let handle =
        |q: &str| query_param(&format!("https://op.test/?{q}"), "axiam_login_hop").unwrap();
    let (one, two) = (handle(&legs[0].query), handle(&legs[1].query));
    let crossed = ReturnLeg {
        query: legs[0].query.replace(&one, &two),
        cookie: Some(jar.clone()),
    };
    assert_login_required(&come_back(&app, &fresh, &crossed).await, "crossed tabs");
    code_of(
        &come_back(
            &app,
            &fresh,
            &ReturnLeg {
                query: legs[1].query.clone(),
                cookie: Some(jar),
            },
        )
        .await,
    );
}

/// The replacement outlives the 60 seconds of the pushed one, stays below the
/// 600 seconds of FAPI 2.0 §5.3.2.2 counted from the push, and is refused once
/// it has expired or its client is gone or changed.
#[actix_rt::test]
async fn s2r3_the_replacement_is_bounded_and_dies_with_its_client() {
    let w = HopWorld::new().await;
    let app = test_app!(w.db, w.auth);
    let (client_id, secret) = create_client(&app, &w.admin(), honour_client()).await;
    let old = w.session(3600).await;
    let first_leg = async || {
        let uri = push_request(&app, w.tenant_id, &client_id, &secret, "&prompt=login").await;
        let query = format!("client_id={client_id}&request_uri={uri}");
        return_leg_of(&authorize(&app, &old, &query).await)
    };
    let run = async |statement: &str| {
        w.db.query(statement.to_owned())
            .await
            .unwrap()
            .check()
            .unwrap();
    };

    let leg = first_leg().await;
    let mut result =
        w.db.query(
            "SELECT VALUE duration::secs(expires_at - created_at) \
             FROM pushed_auth_request WHERE consumed = false",
        )
        .await
        .unwrap();
    let lifetimes: Vec<i64> = result.take(0).unwrap();
    assert_eq!(lifetimes.len(), 1);
    assert!((300..600).contains(&lifetimes[0]), "{lifetimes:?}");

    let fresh = w.session(0).await;
    run("UPDATE pushed_auth_request SET expires_at = time::now() - 1s WHERE consumed = false")
        .await;
    let expired = refusal_text(come_back(&app, &fresh, &leg).await).await;
    assert!(expired.contains("invalid_request_uri"), "{expired}");

    // The registration changed while the browser was at the sign-in page.
    let leg = first_leg().await;
    let fresh = w.session(0).await;
    run("UPDATE oauth2_client SET redirect_uris = ['https://moved.example.test/cb']").await;
    let moved = refusal_text(come_back(&app, &fresh, &leg).await).await;
    assert!(moved.contains("redirect_uri"), "{moved}");
}

/// When the replacement cannot be stored, the relying party is told; the
/// browser is not sent to a sign-in that could not be finished.
#[actix_rt::test]
async fn s2r3_a_replacement_that_cannot_be_stored_is_a_server_error() {
    let w = HopWorld::new().await;
    let app = test_app!(w.db, w.auth);
    let (client_id, secret) = create_client(&app, &w.admin(), honour_client()).await;
    let old = w.session(3600).await;
    for table in ["pushed_auth_request", "oauth2_login_hop"] {
        let uri = push_request(&app, w.tenant_id, &client_id, &secret, "&prompt=login").await;
        w.db.query(format!(
            "DEFINE EVENT refuse ON TABLE {table} WHEN $event = 'CREATE' THEN {{ THROW 'full' }}"
        ))
        .await
        .unwrap()
        .check()
        .unwrap();
        let query = format!("client_id={client_id}&request_uri={uri}");
        let resp = authorize(&app, &old, &query).await;
        assert_eq!(error_of(&resp), "server_error", "{table}");
        w.db.query(format!("REMOVE EVENT refuse ON TABLE {table}"))
            .await
            .unwrap()
            .check()
            .unwrap();
    }
}

/// S2 review B, L4: a browser keeps at most ten binding cookies, however often
/// it is sent to the endpoint, on the anonymous leg and on the signed-in one.
#[actix_rt::test]
async fn l4_binding_cookies_do_not_pile_up() {
    let w = HopWorld::new().await;
    let app = test_app!(w.db, w.auth);
    let (client_id, _) = create_client(&app, &w.admin(), honour_client()).await;
    let query = format!(
        "{}&tenant_id={}&prompt=login",
        base_query(&client_id),
        w.tenant_id
    );
    let old = w.session(3600).await;
    for anonymous in [true, false] {
        let mut jar: Vec<(String, String)> = vec![("unrelated".into(), "kept".into())];
        for n in 0..14 {
            let header = jar
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("; ");
            let resp = if anonymous {
                anonymous_authorize(&app, &query, Some(&header)).await
            } else {
                let leg = ReturnLeg {
                    query: query.clone(),
                    cookie: Some(header),
                };
                come_back(&app, &old, &leg).await
            };
            for cookie in resp.response().cookies_0_18() {
                assert!(cookie.name().starts_with("axiam_login_hop_"));
                jar.retain(|(k, _)| k != cookie.name());
                if !cookie.value().is_empty() {
                    jar.push((cookie.name().into(), cookie.value().into()));
                }
            }
            assert_eq!(jar.len(), 1 + (n + 1).min(10), "anonymous: {anonymous}");
            assert_eq!(jar[0].0, "unrelated");
        }
        // The newest is the one that was kept.
        let newest = jar.pop().unwrap();
        let mut result =
            w.db.query(
                "SELECT VALUE handle_hash FROM \
                 (SELECT handle_hash, created_at FROM oauth2_login_hop \
                  ORDER BY created_at DESC LIMIT 1)",
            )
            .await
            .unwrap();
        let hashes: Vec<String> = result.take(0).unwrap();
        assert!(newest.0.ends_with(&hashes[0][..16]), "{}", newest.0);
    }
}
