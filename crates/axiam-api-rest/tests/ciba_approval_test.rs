//! The CIBA approval API over HTTP (T23.7.2, G-7, D-68): the signed-in user's
//! half of a backchannel authentication request.
//!
//! `GET /api/v1/ciba/requests/{id}`, `POST …/approve`, `POST …/deny` — under
//! the user's own session, behind the CSRF check, every route in a rate-limit
//! bucket of its own, every refusal that would reveal whose a request is a
//! plain `404`, and both decisions audited without the client's
//! `binding_message`.
//!
//! No credential literal appears here: client secrets come from the
//! repository, passwords from `axiam_test_support`, keys from `rcgen`.
//!
//! The application state is held as a shared `web::Data` and never as a
//! by-value local, so the test futures stay small (the SAML suites' lesson).

use std::net::SocketAddr;
use std::sync::Arc;

use actix_web::{App, test, web};
use axiam_api_rest::authz::{AllowAllAuthzChecker, AuthzChecker};
use axiam_api_rest::state::AppState;
use axiam_api_rest::{RateLimitConfig, register_api_v1_routes};
use axiam_auth::config::AuthConfig;
use axiam_auth::token::{AUD_USER, issue_access_token};
use axiam_core::error::AxiamResult;
use axiam_core::models::ciba::{
    CIBA_GRANT_TYPE, CibaClientMetadata, CibaDeliveryMode, CibaRequestStatus,
};
use axiam_core::models::email_address::EmailSource;
use axiam_core::models::mail::{MailType, OutboundMailMessage};
use axiam_core::models::oauth2_client::{
    AuthnRequestParamsMode, ClientAuthMethod, ClientProfile, CreateOAuth2Client, ManagedBy,
};
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::session::{Amr, CreateSession};
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::{CreateUser, UpdateUser, UserStatus};
use axiam_core::repository::{
    AuditLogFilter, AuditLogRepository, CibaRequestRepository, MailPublisher,
    OAuth2ClientRepository, OrganizationRepository, Pagination, SessionRepository,
    TenantRepository, UserRepository,
};
use axiam_db::repository::{
    SurrealOAuth2ClientRepository, SurrealOrganizationRepository, SurrealTenantRepository,
    SurrealUserRepository,
};
use axiam_db::{SharedRateLimitConfig, SharedRateLimitCounter};
use axiam_oauth2::ciba::hash_auth_req_id;
use chrono::{Duration, Utc};
use serde_json::Value;
use surrealdb::Surreal;
use surrealdb::engine::local::{Db, Mem};
use uuid::Uuid;

type TestDb = Db;

const TEST_PEER: &str = "127.0.0.1:34567";
const CSRF_VALUE: &str = "csrf-double-submit-value";
const MFA: &str = "urn:axiam:acr:mfa";
/// The client's `binding_message`: personal-data-shaped on purpose, so a test
/// can assert it is in no audit row.
const BINDING: &str = "Confirm J.Doe 42 EUR";

/// The mail queue, as the notifier sees it: records what is published.
#[derive(Clone, Default)]
struct RecordingMail {
    sent: Arc<std::sync::Mutex<Vec<OutboundMailMessage>>>,
}

impl MailPublisher for RecordingMail {
    async fn publish(&self, msg: OutboundMailMessage) -> AxiamResult<()> {
        self.sent.lock().unwrap().push(msg);
        Ok(())
    }
}

struct CibaClient {
    client_id: String,
    secret: String,
}

struct World {
    db: Surreal<TestDb>,
    auth: AuthConfig,
    state: web::Data<AppState<TestDb>>,
    tenant_id: Uuid,
    org_id: Uuid,
    alice: Uuid,
    bob: Uuid,
    client: CibaClient,
}

fn auth_config() -> AuthConfig {
    let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("ed25519 keypair");
    AuthConfig {
        jwt_private_key_pem: kp.serialize_pem(),
        jwt_public_key_pem: kp.public_key_pem(),
        access_token_lifetime_secs: 900,
        jwt_issuer: "axiam-test".into(),
        oauth2_issuer_url: "https://id.test.example".into(),
        sso_spa_origins: Vec::new(),
        ..AuthConfig::default()
    }
}

fn limits() -> RateLimitConfig {
    RateLimitConfig {
        token_per_min: 10_000,
        bc_authorize_per_min: 10_000,
        ciba_approval_per_min: 10_000,
        ..RateLimitConfig::default()
    }
}

async fn active_user(db: &Surreal<TestDb>, tenant_id: Uuid, name: &str) -> Uuid {
    let users = SurrealUserRepository::new(db.clone());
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
                email_vouched_by: Some(EmailSource::Administrator),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    user.id
}

async fn world_db() -> (Surreal<TestDb>, Uuid, Uuid) {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    let org = SurrealOrganizationRepository::new(db.clone())
        .create(CreateOrganization {
            name: "ciba approval org".into(),
            slug: "org-ciba-approval".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let tenant = SurrealTenantRepository::new(db.clone())
        .create(CreateTenant {
            organization_id: org.id,
            kind: TenantKind::Standard,
            name: "ciba approval tenant".into(),
            slug: "tenant-ciba-approval".into(),
            metadata: None,
        })
        .await
        .unwrap();
    (db, org.id, tenant.id)
}

async fn ciba_client(db: &Surreal<TestDb>, tenant_id: Uuid) -> CibaClient {
    let (client, secret) = SurrealOAuth2ClientRepository::new(db.clone())
        .create(CreateOAuth2Client {
            tenant_id,
            name: "Call Centre".into(),
            redirect_uris: vec!["https://rp.test.example/cb".into()],
            grant_types: vec![CIBA_GRANT_TYPE.to_owned(), "refresh_token".to_owned()],
            scopes: vec!["openid".into(), "profile".into()],
            post_logout_redirect_uris: Vec::new(),
            backchannel_logout_uri: None,
            require_par: false,
            profile: ClientProfile::Standard,
            token_endpoint_auth_method: ClientAuthMethod::ClientSecretPost,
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
            ciba: CibaClientMetadata {
                backchannel_token_delivery_mode: Some(CibaDeliveryMode::Poll),
                ..Default::default()
            },
            default_idp: None,
            id_token_signed_response_alg: None,
        })
        .await
        .unwrap();
    CibaClient {
        client_id: client.client_id,
        secret,
    }
}

fn shared_state(db: &Surreal<TestDb>, auth: &AuthConfig) -> web::Data<AppState<TestDb>> {
    let mut state = AppState::for_test(db.clone(), auth.clone());
    state.rate_limit_cfg = limits();
    web::Data::new(state)
}

/// `w` with a state whose limits are `cfg`: the list's bucket is spent by its
/// handler from the state's configuration (D-4), not from the routes' argument.
fn with_limits(w: &mut World, cfg: RateLimitConfig) {
    let mut state = AppState::for_test(w.db.clone(), w.auth.clone());
    state.rate_limit_cfg = cfg;
    w.state = web::Data::new(state);
}

/// A state whose notifier is the production one, over `mail`.
fn mailing_state(
    db: &Surreal<TestDb>,
    auth: &AuthConfig,
    mail: RecordingMail,
) -> web::Data<AppState<TestDb>> {
    let mut state = AppState::for_test(db.clone(), auth.clone());
    state.rate_limit_cfg = limits();
    state.oauth2.ciba_notifier = Arc::new(axiam_oauth2::ciba_notifier::CibaMailNotifier::new(
        SurrealUserRepository::new(db.clone()),
        SurrealTenantRepository::new(db.clone()),
        mail,
        &auth.oauth2_issuer_url,
    ));
    web::Data::new(state)
}

async fn world() -> World {
    let (db, org_id, tenant_id) = Box::pin(world_db()).await;
    let alice = Box::pin(active_user(&db, tenant_id, "alice")).await;
    let bob = Box::pin(active_user(&db, tenant_id, "bob")).await;
    let client = Box::pin(ciba_client(&db, tenant_id)).await;
    let auth = auth_config();
    let state = shared_state(&db, &auth);
    World {
        db,
        auth,
        state,
        tenant_id,
        org_id,
        alice,
        bob,
        client,
    }
}

macro_rules! app {
    ($w:expr, $limits:expr) => {{
        let limits: RateLimitConfig = $limits;
        test::init_service(
            App::new()
                .app_data(web::Data::new($w.auth.clone()))
                .app_data($w.state.clone())
                .app_data(web::Data::new(
                    Arc::new(AllowAllAuthzChecker) as Arc<dyn AuthzChecker>
                ))
                .configure(|cfg| register_api_v1_routes::<TestDb>(cfg, &limits)),
        )
        .await
    }};
}

/// A session for `user` that authenticated with `amr`, and the bearer jwt the
/// console would hold for it (`jti` = the session id).
async fn session_token(w: &World, user: Uuid, amr: Vec<Amr>) -> String {
    let session = w
        .state
        .session_repo
        .create(CreateSession {
            tenant_id: w.tenant_id,
            user_id: user,
            token_hash: Uuid::new_v4().simple().to_string(),
            ip_address: None,
            user_agent: None,
            expires_at: Utc::now() + Duration::hours(1),
            authenticated_at: Utc::now() - Duration::seconds(20),
            amr,
            browser_token_hash: None,
            lineage_id: None,
        })
        .await
        .unwrap();
    issue_access_token(
        user,
        w.tenant_id,
        w.org_id,
        &[],
        &w.auth,
        session.id.to_string(),
        AUD_USER,
    )
    .unwrap()
}

/// A jwt whose `jti` names no session row: what a machine or a stale jwt
/// looks like to the approval routes.
fn sessionless_token(w: &World, user: Uuid) -> String {
    issue_access_token(
        user,
        w.tenant_id,
        w.org_id,
        &[],
        &w.auth,
        Uuid::new_v4().to_string(),
        AUD_USER,
    )
    .unwrap()
}

fn peer() -> SocketAddr {
    TEST_PEER.parse().unwrap()
}

fn enc(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

async fn form_post(
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
    path: &str,
    body: String,
) -> (u16, Value) {
    let req = test::TestRequest::post()
        .peer_addr(peer())
        .uri(path)
        .insert_header(("content-type", "application/x-www-form-urlencoded"))
        .set_payload(body)
        .to_request();
    let resp = test::call_service(app, req).await;
    let status = resp.status().as_u16();
    let bytes = test::read_body(resp).await;
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// `bc-authorize` as the world's client; returns `(auth_req_id, record id)`.
async fn start(
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
    w: &World,
    login_hint: &str,
    extra: &str,
) -> (String, Uuid) {
    start_as(app, w, &w.client, login_hint, extra).await
}

/// `bc-authorize` as `client`.
async fn start_as(
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
    w: &World,
    client: &CibaClient,
    login_hint: &str,
    extra: &str,
) -> (String, Uuid) {
    let (status, body) = form_post(
        app,
        &format!("/oauth2/bc-authorize?tenant_id={}", w.tenant_id),
        format!(
            "client_id={}&client_secret={}&scope=openid%20profile&login_hint={login_hint}\
             &binding_message={}{extra}",
            client.client_id,
            client.secret,
            enc(BINDING)
        ),
    )
    .await;
    assert_eq!(status, 200);
    let auth_req_id = body["auth_req_id"].as_str().unwrap().to_owned();
    let row = w
        .state
        .oauth2
        .ciba_service
        .requests()
        .get_by_hash(w.tenant_id, &hash_auth_req_id(&auth_req_id))
        .await
        .unwrap()
        .expect("stored");
    (auth_req_id, row.id)
}

async fn poll(
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
    w: &World,
    auth_req_id: &str,
) -> (u16, Value) {
    // Outside the polling interval, without sleeping five seconds.
    w.db.query(
        "UPDATE ciba_request SET last_polled_at = time::now() - 1m \
         WHERE auth_req_id_hash = $hash",
    )
    .bind(("hash", hash_auth_req_id(auth_req_id)))
    .await
    .unwrap();
    form_post(
        app,
        &format!("/oauth2/token?tenant_id={}", w.tenant_id),
        format!(
            "grant_type={}&client_id={}&client_secret={}&auth_req_id={}",
            enc(CIBA_GRANT_TYPE),
            w.client.client_id,
            w.client.secret,
            enc(auth_req_id)
        ),
    )
    .await
}

async fn get_page(
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
    id: Uuid,
    jwt: &str,
) -> (u16, Value) {
    let req = test::TestRequest::get()
        .peer_addr(peer())
        .uri(&format!("/api/v1/ciba/requests/{id}"))
        .insert_header(("Authorization", format!("Bearer {jwt}")))
        .to_request();
    let resp = test::call_service(app, req).await;
    let status = resp.status().as_u16();
    let bytes = test::read_body(resp).await;
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn get_list(
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
    query: &str,
    jwt: &str,
) -> (u16, Value) {
    let req = test::TestRequest::get()
        .peer_addr(peer())
        .uri(&format!("/api/v1/ciba/requests{query}"))
        .insert_header(("Authorization", format!("Bearer {jwt}")))
        .to_request();
    let resp = test::call_service(app, req).await;
    let status = resp.status().as_u16();
    let bytes = test::read_body(resp).await;
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn decide(
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
    id: Uuid,
    verb: &str,
    version: u64,
    jwt: &str,
) -> (u16, Value) {
    let req = test::TestRequest::post()
        .peer_addr(peer())
        .uri(&format!("/api/v1/ciba/requests/{id}/{verb}"))
        .insert_header(("Authorization", format!("Bearer {jwt}")))
        .insert_header(("X-CSRF-Token", CSRF_VALUE))
        .insert_header(("Cookie", format!("axiam_csrf={CSRF_VALUE}")))
        .set_json(serde_json::json!({ "version": version }))
        .to_request();
    let resp = test::call_service(app, req).await;
    let status = resp.status().as_u16();
    let bytes = test::read_body(resp).await;
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn row(w: &World, id: Uuid) -> axiam_core::models::ciba::CibaRequest {
    w.state
        .oauth2
        .ciba_service
        .requests()
        .get_by_id(w.tenant_id, id)
        .await
        .unwrap()
        .expect("the request row")
}

async fn audit_rows(w: &World, action: &str) -> Vec<axiam_core::models::audit::AuditLogEntry> {
    AuditLogRepository::list(
        &axiam_db::SurrealAuditLogRepository::new(w.db.clone()),
        w.tenant_id,
        AuditLogFilter {
            action: Some(action.into()),
            ..Default::default()
        },
        Pagination::default(),
    )
    .await
    .unwrap()
    .items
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

/// The signed-in user opens the request, approves it, and the client's poll
/// gets tokens that name the approving session. The page shows the client's
/// name, the scopes and the binding message — and never the `auth_req_id`.
#[actix_web::test]
async fn the_signed_in_user_approves_and_the_clients_poll_gets_tokens() {
    let w = world().await;
    let app = app!(w, limits());
    let (auth_req_id, id) = start(&app, &w, "alice", "").await;
    let jwt = session_token(&w, w.alice, vec![Amr::Pwd]).await;

    // Pending until she decides.
    let (status, body) = poll(&app, &w, &auth_req_id).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("authorization_pending"))
    );

    let (status, page) = get_page(&app, id, &jwt).await;
    assert_eq!(status, 200, "{page}");
    assert_eq!(page["client_name"], "Call Centre");
    assert_eq!(page["client_id"], w.client.client_id);
    assert_eq!(page["scopes"], serde_json::json!(["openid", "profile"]));
    assert_eq!(page["binding_message"], BINDING);
    assert_eq!(page["step_up_required"], Value::Null);
    assert_eq!(page["requested_acr"], serde_json::json!([]));
    assert!(page["expires_at"].is_string());
    let rendered = page.to_string();
    assert!(
        !rendered.contains(&auth_req_id) && !rendered.contains("auth_req_id"),
        "the page never carries the auth_req_id"
    );
    let version = page["version"].as_u64().unwrap();

    let (status, done) = decide(&app, id, "approve", version, &jwt).await;
    assert_eq!(status, 200, "{done}");
    assert_eq!(done["decision"], "approved");
    assert_eq!(row(&w, id).await.status, CibaRequestStatus::Approved);

    let (status, issued) = poll(&app, &w, &auth_req_id).await;
    assert_eq!(status, 200);
    let id_token = decode_unverified(issued["id_token"].as_str().unwrap());
    assert_eq!(id_token["sub"], w.alice.to_string());
    let access = decode_unverified(issued["access_token"].as_str().unwrap());
    let evidence = row(&w, id).await.approval.expect("evidence");
    assert_eq!(
        access["sid"],
        evidence.session_id.to_string(),
        "the tokens are bound to the approving session (D-67)"
    );
    assert_eq!(evidence.amr, vec![Amr::Pwd]);
    assert_eq!(
        evidence.lineage_id,
        Some(evidence.session_id),
        "the lineage of a sign-in is its first session (TA-07)"
    );

    // A request already decided is gone from the page.
    assert_eq!(get_page(&app, id, &jwt).await.0, 404);
}

/// W5 F4 review, T-447: a token AXIAM minted for an OAuth2 client names the
/// user and a live session, and the user extractor admits it — but approving
/// is the person's act on the console page. The CIBA client that redeemed one
/// request holds such a token; it cannot open, approve or refuse the next one
/// in the user's name, even knowing its record id.
#[actix_web::test]
async fn a_token_minted_for_a_client_cannot_decide_a_request() {
    let w = world().await;
    let app = app!(w, limits());
    let jwt = session_token(&w, w.alice, vec![Amr::Pwd]).await;

    // A first request, approved by Alice, redeemed by the client.
    let (first_auth_req_id, first) = start(&app, &w, "alice", "").await;
    let version = get_page(&app, first, &jwt).await.1["version"]
        .as_u64()
        .unwrap();
    assert_eq!(decide(&app, first, "approve", version, &jwt).await.0, 200);
    let (status, issued) = poll(&app, &w, &first_auth_req_id).await;
    assert_eq!(status, 200);
    let client_held = issued["access_token"].as_str().unwrap().to_owned();
    assert_eq!(
        decode_unverified(&client_held)["client_id"],
        w.client.client_id,
        "the token is the client's"
    );

    // A second request: the client's token is not a sign-in on the page.
    let (_, second) = start(&app, &w, "alice", "").await;
    assert_eq!(get_page(&app, second, &client_held).await.0, 403);
    let version = row(&w, second).await.version;
    for verb in ["approve", "deny"] {
        assert_eq!(
            decide(&app, second, verb, version, &client_held).await.0,
            403,
            "a client's token may not {verb}"
        );
    }
    assert_eq!(row(&w, second).await.status, CibaRequestStatus::Pending);

    // Alice's own sign-in still can.
    assert_eq!(decide(&app, second, "approve", version, &jwt).await.0, 200);
}

#[actix_web::test]
async fn the_signed_in_user_denies_and_the_clients_poll_gets_access_denied() {
    let w = world().await;
    let app = app!(w, limits());
    let (auth_req_id, id) = start(&app, &w, "alice", "").await;
    let jwt = session_token(&w, w.alice, vec![Amr::Pwd]).await;
    let (_, page) = get_page(&app, id, &jwt).await;

    let (status, done) = decide(&app, id, "deny", page["version"].as_u64().unwrap(), &jwt).await;
    assert_eq!(status, 200, "{done}");
    assert_eq!(done["decision"], "denied");
    assert_eq!(row(&w, id).await.status, CibaRequestStatus::Denied);

    let (status, body) = poll(&app, &w, &auth_req_id).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("access_denied"))
    );
}

/// Another user's request is indistinguishable from an unknown id — on the
/// page, on approve and on deny — and is left exactly as it was.
#[actix_web::test]
async fn another_users_request_is_a_404_identical_to_an_unknown_id() {
    let w = world().await;
    let app = app!(w, limits());
    let (_, id) = start(&app, &w, "alice", "").await;
    let alice = session_token(&w, w.alice, vec![Amr::Pwd]).await;
    let bob = session_token(&w, w.bob, vec![Amr::Pwd, Amr::Otp, Amr::Mfa]).await;
    let version = get_page(&app, id, &alice).await.1["version"]
        .as_u64()
        .unwrap();
    let unknown = Uuid::new_v4();

    let theirs = get_page(&app, id, &bob).await;
    let nobodys = get_page(&app, unknown, &bob).await;
    assert_eq!(theirs.0, 404);
    assert_eq!(
        theirs, nobodys,
        "one answer for 'not yours' and 'not there'"
    );
    for verb in ["approve", "deny"] {
        let theirs = decide(&app, id, verb, version, &bob).await;
        let nobodys = decide(&app, unknown, verb, version, &bob).await;
        assert_eq!(theirs.0, 404, "{verb}");
        assert_eq!(theirs, nobodys, "{verb}: one answer");
    }
    let still = row(&w, id).await;
    assert_eq!(still.status, CibaRequestStatus::Pending, "untouched");
    assert_eq!(still.version, version as u64);
    assert!(audit_rows(&w, "ciba.approved").await.is_empty());
    assert!(audit_rows(&w, "ciba.denied").await.is_empty());
}

/// A request for a hint that named nobody has no user: nobody can see or
/// decide it, and it answers like any unknown id.
#[actix_web::test]
async fn a_decoy_request_for_nobody_cannot_be_opened_by_anyone() {
    let w = world().await;
    let app = app!(w, limits());
    let (_, id) = start(&app, &w, "nobody-by-this-name", "").await;
    let jwt = session_token(&w, w.alice, vec![Amr::Pwd]).await;
    assert_eq!(get_page(&app, id, &jwt).await.0, 404);
    assert_eq!(decide(&app, id, "approve", 1, &jwt).await.0, 404);
}

/// A request that asks for MFA, from a password session: the page says so up
/// front, `approve` is refused with the class to step up to and changes
/// nothing, and a session that did multi-factor then approves it.
#[actix_web::test]
async fn a_request_for_mfa_needs_a_step_up_and_then_approves() {
    let w = world().await;
    let app = app!(w, limits());
    let (auth_req_id, id) = start(&app, &w, "alice", &format!("&acr_values={}", enc(MFA))).await;
    let weak = session_token(&w, w.alice, vec![Amr::Pwd]).await;

    let (status, page) = get_page(&app, id, &weak).await;
    assert_eq!(status, 200, "{page}");
    assert_eq!(page["requested_acr"], serde_json::json!([MFA]));
    assert_eq!(page["step_up_required"], MFA);
    let version = page["version"].as_u64().unwrap();

    let (status, refused) = decide(&app, id, "approve", version, &weak).await;
    assert_eq!(status, 403, "{refused}");
    assert_eq!(refused["error"], "step_up_required");
    assert_eq!(refused["required_acr"], MFA);
    assert_eq!(row(&w, id).await.status, CibaRequestStatus::Pending);
    assert!(audit_rows(&w, "ciba.approved").await.is_empty());

    // Refusing needs no step-up.
    // (Not done here: it would end the request; see the deny test above.)

    // The step-up: the same request, a session that did a second factor. The
    // request was not consumed by the weak attempt, so the page reads it fresh.
    let strong = session_token(&w, w.alice, vec![Amr::Pwd, Amr::Otp, Amr::Mfa]).await;
    let (status, page) = get_page(&app, id, &strong).await;
    assert_eq!(status, 200, "{page}");
    assert_eq!(page["step_up_required"], Value::Null);
    let (status, done) = decide(
        &app,
        id,
        "approve",
        page["version"].as_u64().unwrap(),
        &strong,
    )
    .await;
    assert_eq!(status, 200, "{done}");

    let (status, issued) = poll(&app, &w, &auth_req_id).await;
    assert_eq!(status, 200);
    let id_token = decode_unverified(issued["id_token"].as_str().unwrap());
    assert_eq!(id_token["acr"], MFA);
}

#[actix_web::test]
async fn refusing_needs_no_step_up() {
    let w = world().await;
    let app = app!(w, limits());
    let (_, id) = start(&app, &w, "alice", &format!("&acr_values={}", enc(MFA))).await;
    let weak = session_token(&w, w.alice, vec![Amr::Pwd]).await;
    let (_, page) = get_page(&app, id, &weak).await;
    let (status, done) = decide(&app, id, "deny", page["version"].as_u64().unwrap(), &weak).await;
    assert_eq!(status, 200, "{done}");
    assert_eq!(row(&w, id).await.status, CibaRequestStatus::Denied);
}

#[actix_web::test]
async fn an_expired_request_is_refused_on_the_page_and_on_both_decisions() {
    let w = world().await;
    let app = app!(w, limits());
    let (_, id) = start(&app, &w, "alice", "").await;
    let jwt = session_token(&w, w.alice, vec![Amr::Pwd]).await;
    let version = get_page(&app, id, &jwt).await.1["version"]
        .as_u64()
        .unwrap();

    w.db.query("UPDATE ciba_request SET expires_at = time::now() - 1m")
        .await
        .unwrap();

    assert_eq!(get_page(&app, id, &jwt).await.0, 404);
    assert_eq!(decide(&app, id, "approve", version, &jwt).await.0, 404);
    assert_eq!(decide(&app, id, "deny", version, &jwt).await.0, 404);
    assert_ne!(row(&w, id).await.status, CibaRequestStatus::Approved);
    assert!(audit_rows(&w, "ciba.approved").await.is_empty());
}

/// D-68: a decision is conditional on the version the page read.
#[actix_web::test]
async fn a_decision_on_a_stale_version_is_refused() {
    let w = world().await;
    let app = app!(w, limits());
    let (_, id) = start(&app, &w, "alice", "").await;
    let jwt = session_token(&w, w.alice, vec![Amr::Pwd]).await;
    let version = get_page(&app, id, &jwt).await.1["version"]
        .as_u64()
        .unwrap();
    for stale in [version + 1, version + 7] {
        for verb in ["approve", "deny"] {
            assert_eq!(decide(&app, id, verb, stale, &jwt).await.0, 404, "{verb}");
        }
    }
    assert_eq!(row(&w, id).await.status, CibaRequestStatus::Pending);
    assert_eq!(decide(&app, id, "approve", version, &jwt).await.0, 200);
    // And a second decision on the decided request is the same 404.
    assert_eq!(decide(&app, id, "deny", version, &jwt).await.0, 404);
}

/// Approval and refusal are audited — the user, the request, the client and
/// the mode, and for an approval the `acr` — and never the binding message.
#[actix_web::test]
async fn both_decisions_are_audited_without_the_binding_message() {
    let w = world().await;
    let app = app!(w, limits());
    let (_, approved) = start(&app, &w, "alice", "").await;
    let (_, denied) = start(&app, &w, "alice", "").await;
    let jwt = session_token(&w, w.alice, vec![Amr::Pwd, Amr::Otp, Amr::Mfa]).await;
    for (id, verb) in [(approved, "approve"), (denied, "deny")] {
        let version = get_page(&app, id, &jwt).await.1["version"]
            .as_u64()
            .unwrap();
        assert_eq!(decide(&app, id, verb, version, &jwt).await.0, 200);
    }

    let yes = audit_rows(&w, "ciba.approved").await;
    let no = audit_rows(&w, "ciba.denied").await;
    assert_eq!((yes.len(), no.len()), (1, 1));
    assert_eq!(yes[0].actor_id, w.alice);
    assert_eq!(yes[0].resource_id, Some(approved));
    assert_eq!(no[0].actor_id, w.alice);
    assert_eq!(no[0].resource_id, Some(denied));
    let metadata = yes[0].metadata.clone();
    assert_eq!(metadata["client_id"], w.client.client_id);
    assert_eq!(metadata["delivery_mode"], "poll");
    assert_eq!(metadata["acr"], MFA);
    // W5 F4 review, T-435: the session that decided is in the row, for a
    // refusal as for an approval (the request row is swept, and a refusal
    // records no session on it).
    let deciding_session = decode_unverified(&jwt)["jti"].as_str().unwrap().to_owned();
    for entry in yes.iter().chain(no.iter()) {
        assert_eq!(
            entry.metadata["session_id"],
            deciding_session.as_str(),
            "the deciding session is recorded"
        );
    }
    for entry in yes.iter().chain(no.iter()) {
        let rendered = serde_json::to_string(entry).unwrap();
        assert!(
            !rendered.contains("J.Doe") && !rendered.contains("42 EUR"),
            "the binding message is never in the audit log"
        );
    }
}

#[actix_web::test]
async fn the_routes_need_a_session_and_a_csrf_token() {
    let w = world().await;
    let app = app!(w, limits());
    let (_, id) = start(&app, &w, "alice", "").await;

    // No credential at all.
    let req = test::TestRequest::get()
        .peer_addr(peer())
        .uri(&format!("/api/v1/ciba/requests/{id}"))
        .to_request();
    assert_eq!(test::call_service(&app, req).await.status().as_u16(), 401);

    // A jwt for the right user whose session is not in the store: refused,
    // by every route, and nothing is decided.
    let sessionless = sessionless_token(&w, w.alice);
    assert_eq!(get_page(&app, id, &sessionless).await.0, 403);
    assert_eq!(decide(&app, id, "approve", 1, &sessionless).await.0, 403);
    assert_eq!(decide(&app, id, "deny", 1, &sessionless).await.0, 403);
    assert_eq!(row(&w, id).await.status, CibaRequestStatus::Pending);

    // A browser's session is a cookie, so a decision without the CSRF header
    // is a cross-site POST: refused, and nothing is decided. (A bearer jwt is
    // no ambient credential and is not subject to the check.)
    let jwt = session_token(&w, w.alice, vec![Amr::Pwd]).await;
    let version = get_page(&app, id, &jwt).await.1["version"]
        .as_u64()
        .unwrap();
    let req = test::TestRequest::post()
        .peer_addr(peer())
        .uri(&format!("/api/v1/ciba/requests/{id}/approve"))
        .insert_header((
            "Cookie",
            format!("axiam_access={jwt}; axiam_csrf={CSRF_VALUE}"),
        ))
        .set_json(serde_json::json!({ "version": version }))
        .to_request();
    assert_eq!(test::call_service(&app, req).await.status().as_u16(), 403);
    assert_eq!(row(&w, id).await.status, CibaRequestStatus::Pending);

    // The same request with the header the console's client adds is decided.
    let req = test::TestRequest::post()
        .peer_addr(peer())
        .uri(&format!("/api/v1/ciba/requests/{id}/approve"))
        .insert_header((
            "Cookie",
            format!("axiam_access={jwt}; axiam_csrf={CSRF_VALUE}"),
        ))
        .insert_header(("X-CSRF-Token", CSRF_VALUE))
        .set_json(serde_json::json!({ "version": version }))
        .to_request();
    assert_eq!(test::call_service(&app, req).await.status().as_u16(), 200);
    assert_eq!(row(&w, id).await.status, CibaRequestStatus::Approved);
}

/// Each route has its own bucket, and the limiter counts it: with an allowance
/// of two, the third call to a route is `429` while the other two routes still
/// have theirs.
#[actix_web::test]
async fn each_route_has_a_rate_limit_bucket_of_its_own() {
    let w = world().await;
    let tight = RateLimitConfig {
        ciba_approval_per_min: 2,
        ..limits()
    };
    let app = app!(w, tight);
    let jwt = session_token(&w, w.alice, vec![Amr::Pwd]).await;
    let unknown = Uuid::new_v4();

    let mut reads = Vec::new();
    for _ in 0..4 {
        reads.push(get_page(&app, unknown, &jwt).await.0);
    }
    assert_eq!(reads, [404, 404, 429, 429], "the page route is counted");

    // The decision routes did not spend the page's allowance, nor each other's.
    for verb in ["approve", "deny"] {
        let mut seen = Vec::new();
        for _ in 0..4 {
            seen.push(decide(&app, unknown, verb, 1, &jwt).await.0);
        }
        assert_eq!(seen, [404, 404, 429, 429], "{verb} has its own bucket");
    }
}

// ---------------------------------------------------------------------------
// #566 (P23W6-07, D-74): the pending-request list
// ---------------------------------------------------------------------------

/// A federated account is `PendingVerification` for life (T-160) and has no
/// vouched address, so D-74 mails it nothing and no link ever reaches it. The
/// list is how it finds its request: it sees it, opens it by the id the list
/// carries, and approves.
#[actix_web::test]
async fn a_federated_user_with_no_verified_address_sees_and_approves_their_request() {
    let mut w = world().await;
    let mail = RecordingMail::default();
    w.state = mailing_state(&w.db, &w.auth, mail.clone());
    // Left as `create` writes it: `PendingVerification`, no `email_verified_at`.
    let fed = SurrealUserRepository::new(w.db.clone())
        .create(CreateUser {
            tenant_id: w.tenant_id,
            username: "fed".into(),
            email: "fed@example.com".into(),
            password: axiam_test_support::test_password(),
            metadata: None,
        })
        .await
        .unwrap();
    assert_eq!(fed.status, UserStatus::PendingVerification);
    assert!(fed.email_verified_at.is_none());
    let app = app!(w, limits());
    let (auth_req_id, id) = start(&app, &w, "fed", "").await;
    let jwt = session_token(&w, fed.id, vec![Amr::Pwd]).await;
    assert!(
        settled(&mail).await.is_empty(),
        "D-74: nothing vouches for the address, so no mail went out"
    );

    let (status, list) = get_list(&app, "?status=pending", &jwt).await;
    assert_eq!(status, 200, "{list}");
    let entries = list["requests"].as_array().unwrap();
    assert_eq!(entries.len(), 1, "{list}");
    let entry = &entries[0];
    assert_eq!(entry["request_id"], id.to_string());
    assert_eq!(entry["client_name"], "Call Centre");
    assert_eq!(entry["binding_message"], BINDING);
    assert_eq!(entry["scopes"], serde_json::json!(["openid", "profile"]));
    assert!(entry["expires_at"].is_string());
    assert!(
        !list.to_string().contains(&auth_req_id) && !list.to_string().contains("auth_req_id"),
        "the list never carries the auth_req_id"
    );

    // The list's id opens the existing page, which agrees with the list on the
    // version it must send back.
    let (status, page) = get_page(&app, id, &jwt).await;
    assert_eq!(status, 200, "{page}");
    assert_eq!(page["version"], entry["version"]);
    let (status, done) = decide(&app, id, "approve", page["version"].as_u64().unwrap(), &jwt).await;
    assert_eq!(status, 200, "{done}");
    assert_eq!(row(&w, id).await.status, CibaRequestStatus::Approved);
    assert_eq!(audit_rows(&w, "ciba.approved").await.len(), 1);

    // Decided: gone from the list.
    assert_eq!(
        get_list(&app, "?status=pending", &jwt).await.1["requests"],
        serde_json::json!([])
    );
}

/// The list holds the caller's own requests and nobody's else, and a decided or
/// expired request is simply absent — the same absence as an unknown id, so the
/// list is no oracle either (T-430).
#[actix_web::test]
async fn another_users_request_is_not_listed() {
    let w = world().await;
    let app = app!(w, limits());
    let (_, alices) = start(&app, &w, "alice", "").await;
    let (_, bobs) = start(&app, &w, "bob", "").await;
    let (_, decided) = start(&app, &w, "alice", "").await;
    let (_, expired) = start(&app, &w, "alice", "").await;
    let alice = session_token(&w, w.alice, vec![Amr::Pwd]).await;
    let bob = session_token(&w, w.bob, vec![Amr::Pwd]).await;

    let version = row(&w, decided).await.version;
    assert_eq!(decide(&app, decided, "deny", version, &alice).await.0, 200);
    w.db.query(format!(
        "UPDATE ciba_request SET expires_at = time::now() - 1m \
         WHERE meta::id(id) = '{expired}'"
    ))
    .await
    .unwrap();

    let ids = |list: &Value| -> Vec<String> {
        list["requests"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["request_id"].as_str().unwrap().to_owned())
            .collect()
    };
    let (status, list) = get_list(&app, "?status=pending", &alice).await;
    assert_eq!(status, 200);
    assert_eq!(ids(&list), vec![alices.to_string()], "{list}");
    let (status, list) = get_list(&app, "", &bob).await;
    assert_eq!(status, 200);
    assert_eq!(ids(&list), vec![bobs.to_string()], "{list}");

    // Only `pending` is a status.
    assert_eq!(get_list(&app, "?status=approved", &alice).await.0, 400);
}

/// W5 F4 review, T-447, for the list: the CIBA client's own token names the
/// user and a live session but is not a console sign-in, so it lists nothing.
#[actix_web::test]
async fn a_token_minted_for_a_client_cannot_list_requests() {
    let w = world().await;
    let app = app!(w, limits());
    let jwt = session_token(&w, w.alice, vec![Amr::Pwd]).await;
    let (first_auth_req_id, first) = start(&app, &w, "alice", "").await;
    let version = row(&w, first).await.version;
    assert_eq!(decide(&app, first, "approve", version, &jwt).await.0, 200);
    let (status, issued) = poll(&app, &w, &first_auth_req_id).await;
    assert_eq!(status, 200);
    let client_held = issued["access_token"].as_str().unwrap().to_owned();
    assert_eq!(
        decode_unverified(&client_held)["client_id"],
        w.client.client_id
    );

    let _ = start(&app, &w, "alice", "").await;
    let (status, body) = get_list(&app, "?status=pending", &client_held).await;
    assert_eq!(status, 403, "{body}");
    assert!(body.get("requests").is_none());
    // A token with no session row is refused alike, and no credential is 401.
    let sessionless = sessionless_token(&w, w.alice);
    assert_eq!(get_list(&app, "", &sessionless).await.0, 403);
    let req = test::TestRequest::get()
        .peer_addr(peer())
        .uri("/api/v1/ciba/requests")
        .to_request();
    assert_eq!(test::call_service(&app, req).await.status().as_u16(), 401);
}

/// The list has a bucket of its own in `ciba_approval_per_min`: spending it
/// moves neither the page's nor the decisions'.
#[actix_web::test]
async fn the_pending_list_has_a_rate_limit_bucket_of_its_own() {
    let mut w = world().await;
    let tight = RateLimitConfig {
        ciba_approval_per_min: 2,
        ..limits()
    };
    with_limits(&mut w, tight.clone());
    let app = app!(w, tight);
    let jwt = session_token(&w, w.alice, vec![Amr::Pwd]).await;
    let mut seen = Vec::new();
    for _ in 0..4 {
        seen.push(get_list(&app, "?status=pending", &jwt).await.0);
    }
    assert_eq!(seen, [200, 200, 429, 429], "the list route is counted");
    assert_eq!(get_page(&app, Uuid::new_v4(), &jwt).await.0, 404);
}

#[actix_web::test]
async fn the_shipped_allowance_is_thirty_a_minute_per_route() {
    assert_eq!(RateLimitConfig::default().ciba_approval_per_min, 30);
}

/// The two registered clients' names reach the page; a deleted client falls
/// back to its id rather than failing the page.
#[actix_web::test]
async fn a_deleted_client_falls_back_to_its_id_on_the_page() {
    let w = world().await;
    let app = app!(w, limits());
    let (_, id) = start(&app, &w, "alice", "").await;
    let jwt = session_token(&w, w.alice, vec![Amr::Pwd]).await;
    let repo = SurrealOAuth2ClientRepository::new(w.db.clone());
    let client = repo
        .get_by_client_id(w.tenant_id, &w.client.client_id)
        .await
        .unwrap();
    repo.delete(w.tenant_id, client.id).await.unwrap();
    let (status, page) = get_page(&app, id, &jwt).await;
    assert_eq!(status, 200, "{page}");
    assert_eq!(page["client_name"], w.client.client_id);
}

// ---------------------------------------------------------------------------
// T-424: the sign-in prompt flood
// ---------------------------------------------------------------------------

/// Do not straddle a minute boundary: the per-user budget is per minute.
async fn avoid_the_minute_boundary() {
    use chrono::Timelike;
    let second = Utc::now().second();
    if second >= 54 {
        tokio::time::sleep(std::time::Duration::from_secs(u64::from(61 - second))).await;
    }
}

async fn settled(mail: &RecordingMail) -> Vec<OutboundMailMessage> {
    // The notifications are detached from the responses: wait until the count
    // has stopped moving.
    let mut last = usize::MAX;
    let mut stable = 0;
    for _ in 0..200 {
        let now = mail.sent.lock().unwrap().len();
        if now == last {
            stable += 1;
            if stable >= 15 {
                break;
            }
        } else {
            stable = 0;
            last = now;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    mail.sent.lock().unwrap().clone()
}

/// A flood of `bc-authorize` for one user, from four clients, cannot produce
/// more than the budgeted mails — three a minute — while every request is still
/// stored and answered like any other, so the throttle reveals nothing about the
/// user (D-63, D-70). The mail that does go carries the binding message and a
/// link, and never the `auth_req_id`. Four clients because one client may make
/// only three requests for one hint in ten minutes (#599): twelve requests is
/// three each.
#[actix_web::test]
async fn a_flood_of_requests_for_one_user_sends_at_most_three_mails_a_minute() {
    avoid_the_minute_boundary().await;
    let mut w = world().await;
    let mail = RecordingMail::default();
    w.state = mailing_state(&w.db, &w.auth, mail.clone());
    let extra_clients = [
        ciba_client(&w.db, w.tenant_id).await,
        ciba_client(&w.db, w.tenant_id).await,
        ciba_client(&w.db, w.tenant_id).await,
    ];
    let app = app!(w, limits());

    let mut auth_req_ids = Vec::new();
    for i in 0..12 {
        let client = match i % 4 {
            0 => &w.client,
            n => &extra_clients[n - 1],
        };
        let (id, _) = start_as(&app, &w, client, "alice", "").await;
        auth_req_ids.push(id);
    }
    assert_eq!(
        auth_req_ids.len(),
        12,
        "every request was stored and answered"
    );

    let sent = settled(&mail).await;
    assert_eq!(
        sent.len(),
        3,
        "twelve requests, three mails: the per-user budget no preset moves"
    );
    for message in &sent {
        assert_eq!(message.mail_type, MailType::CibaApproval);
        assert_eq!(message.user_id, w.alice);
        let ctx = message.template_context.as_object().unwrap();
        assert_eq!(ctx["binding_message"], BINDING);
        assert!(
            ctx["action_url"]
                .as_str()
                .unwrap()
                .starts_with("https://id.test.example/ciba/approve?request_id="),
        );
        let rendered = serde_json::to_string(message).unwrap();
        for auth_req_id in &auth_req_ids {
            assert!(
                !rendered.contains(auth_req_id.as_str()),
                "no auth_req_id in a mail"
            );
        }
    }

    // Another user has a budget of their own.
    let (_, _) = start_as(&app, &w, &w.client, "bob", "").await;
    let sent = settled(&mail).await;
    assert_eq!(sent.len(), 4);
    assert_eq!(sent[3].user_id, w.bob);
}

/// A user who is unknown, or who may not sign in, is mailed nothing — and the
/// response is the same, so the mail cannot be used to find them.
#[actix_web::test]
async fn a_request_for_nobody_sends_no_mail() {
    let mut w = world().await;
    let mail = RecordingMail::default();
    w.state = mailing_state(&w.db, &w.auth, mail.clone());
    let app = app!(w, limits());
    let _ = start(&app, &w, "nobody-by-this-name", "").await;
    assert!(settled(&mail).await.is_empty());
}

// ---------------------------------------------------------------------------
// #599 (R1W2-13, T-424): the pending list's bounds
// ---------------------------------------------------------------------------

/// `bc-authorize` as `client`, status and body as they came.
async fn start_raw(
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
    w: &World,
    client: &CibaClient,
    login_hint: &str,
) -> (u16, Value) {
    form_post(
        app,
        &format!("/oauth2/bc-authorize?tenant_id={}", w.tenant_id),
        format!(
            "client_id={}&client_secret={}&scope=openid%20profile&login_hint={login_hint}\
             &binding_message={}",
            client.client_id,
            client.secret,
            enc(BINDING)
        ),
    )
    .await
}

async fn open_requests(w: &World, user: Uuid) -> u64 {
    w.state
        .oauth2
        .ciba_service
        .requests()
        .count_pending_for_user(w.tenant_id, user, None)
        .await
        .unwrap()
}

/// One client may make three `bc-authorize` calls for one hint in the cap's
/// window: the fourth is refused before it is stored, with the per-client
/// limiter's `429 slow_down`. Another user, another client and another hint are
/// not affected; a hint naming nobody is refused at the same call (T-422); and
/// since the cap counts calls, not open requests, deciding or expiring a
/// request frees no place — only the window's passing does.
#[actix_web::test]
async fn the_fourth_request_of_one_client_for_one_hint_is_refused() {
    let w = world().await;
    let other_client = ciba_client(&w.db, w.tenant_id).await;
    let app = app!(w, limits());

    let mut ids = Vec::new();
    for _ in 0..3 {
        ids.push(start(&app, &w, "alice", "").await.1);
    }
    let (status, body) = start_raw(&app, &w, &w.client, "alice").await;
    assert_eq!(status, 429, "{body}");
    assert_eq!(body["error"], "slow_down");
    assert_eq!(
        open_requests(&w, w.alice).await,
        3,
        "the fourth was not stored"
    );

    // Another user of the same client, and another client of the same user.
    assert_eq!(start_raw(&app, &w, &w.client, "bob").await.0, 200);
    assert_eq!(start_raw(&app, &w, &other_client, "alice").await.0, 200);
    assert_eq!(open_requests(&w, w.alice).await, 4);

    // A hint naming nobody meets the cap at the same call, with the same body.
    for _ in 0..3 {
        assert_eq!(
            start_raw(&app, &w, &w.client, "nobody-by-this-name")
                .await
                .0,
            200
        );
    }
    let (status, nobody) = start_raw(&app, &w, &w.client, "nobody-by-this-name").await;
    assert_eq!((status, &nobody), (429, &body));

    // Deciding a request frees no place, nor does its expiry: the cap counts
    // calls in the window.
    let alice = session_token(&w, w.alice, vec![Amr::Pwd]).await;
    let version = row(&w, ids[0]).await.version;
    assert_eq!(decide(&app, ids[0], "deny", version, &alice).await.0, 200);
    assert_eq!(start_raw(&app, &w, &w.client, "alice").await.0, 429);
    w.db.query(format!(
        "UPDATE ciba_request SET expires_at = time::now() - 1m WHERE meta::id(id) = '{}'",
        ids[1]
    ))
    .await
    .unwrap();
    assert_eq!(start_raw(&app, &w, &w.client, "alice").await.0, 429);

    // Once the window, and the one before it, have passed, the hint starts
    // afresh — for a real user and for nobody alike.
    w.db.query("UPDATE rate_limit_bucket SET window_start = d'2000-01-01T00:00:00Z'")
        .await
        .unwrap()
        .check()
        .unwrap();
    assert_eq!(start_raw(&app, &w, &w.client, "alice").await.0, 200);
    assert_eq!(
        start_raw(&app, &w, &w.client, "nobody-by-this-name")
            .await
            .0,
        200
    );
}

/// The list is in creation order whatever each request's expiry, carries the
/// count of every open request, and says when it left some out.
#[actix_web::test]
async fn the_list_is_in_creation_order_and_says_when_it_is_truncated() {
    let w = world().await;
    let app = app!(w, limits());
    let alice = session_token(&w, w.alice, vec![Amr::Pwd]).await;

    // The first request has the longest life: the old order put it last.
    let (_, first) = start(&app, &w, "alice", "&requested_expiry=600").await;
    let (_, second) = start(&app, &w, "alice", "&requested_expiry=60").await;
    let (status, list) = get_list(&app, "", &alice).await;
    assert_eq!(status, 200);
    let ids: Vec<&str> = list["requests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["request_id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, [first.to_string(), second.to_string()]);
    assert_eq!(list["total_pending"], 2);
    assert_eq!(list["truncated"], false);

    // Fifty more, from clients of their own (a client may hold three).
    let repo = w.state.oauth2.ciba_service.requests();
    for i in 0..50 {
        repo.create(axiam_core::models::ciba::CreateCibaRequest {
            tenant_id: w.tenant_id,
            client_id: format!("flood-{}", i % 25),
            auth_req_id_hash: hash_auth_req_id(&format!("flood-{i}")),
            user_id: Some(w.alice),
            scopes: vec!["openid".into()],
            binding_message: None,
            acr_values: Vec::new(),
            resource: None,
            delivery_mode: CibaDeliveryMode::Poll,
            ping: None,
            interval_secs: 5,
            expires_at: Utc::now() + Duration::seconds(30),
        })
        .await
        .unwrap();
    }
    let (status, list) = get_list(&app, "", &alice).await;
    assert_eq!(status, 200);
    let requests = list["requests"].as_array().unwrap();
    assert_eq!(requests.len(), 50);
    assert_eq!(list["total_pending"], 52);
    assert_eq!(list["truncated"], true);
    assert_eq!(requests[0]["request_id"], first.to_string());
    assert_eq!(requests[1]["request_id"], second.to_string());
    // A client that cannot be read is named by its id.
    assert_eq!(requests[2]["client_name"], requests[2]["client_id"]);
    // The registered client is named once, however many entries carry it.
    assert_eq!(requests[0]["client_name"], "Call Centre");
}

async fn get_list_from(
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
    jwt: &str,
    from: &str,
) -> u16 {
    let req = test::TestRequest::get()
        .peer_addr(from.parse().unwrap())
        .uri("/api/v1/ciba/requests")
        .insert_header(("Authorization", format!("Bearer {jwt}")))
        .to_request();
    test::call_service(app, req).await.status().as_u16()
}

/// D-4 (#599): the list's bucket is the signed-in user's. Two users behind one
/// address do not share it; one user's tabs behind two addresses do.
#[actix_web::test]
async fn the_list_bucket_is_the_signed_in_users_not_the_address() {
    let mut w = world().await;
    let tight = RateLimitConfig {
        ciba_approval_per_min: 2,
        ..limits()
    };
    with_limits(&mut w, tight.clone());
    let app = app!(w, tight);
    let alice = session_token(&w, w.alice, vec![Amr::Pwd]).await;
    let bob = session_token(&w, w.bob, vec![Amr::Pwd]).await;
    let office = "203.0.113.7:40000";
    let home = "198.51.100.9:40000";

    // Alice spends her two from the office address and is refused a third.
    assert_eq!(get_list_from(&app, &alice, office).await, 200);
    assert_eq!(get_list_from(&app, &alice, office).await, 200);
    assert_eq!(get_list_from(&app, &alice, office).await, 429);
    // Bob, behind the same address, has his own.
    assert_eq!(get_list_from(&app, &bob, office).await, 200);
    assert_eq!(get_list_from(&app, &bob, office).await, 200);
    assert_eq!(get_list_from(&app, &bob, office).await, 429);
    // Alice from another address is the same bucket.
    assert_eq!(get_list_from(&app, &alice, home).await, 429);
    // A token AXIAM minted for a client does not spend the user's bucket.
    let (auth_req_id, id) = start(&app, &w, "alice", "").await;
    let version = row(&w, id).await.version;
    let fresh = session_token(&w, w.alice, vec![Amr::Pwd]).await;
    assert_eq!(decide(&app, id, "approve", version, &fresh).await.0, 200);
    let (status, issued) = poll(&app, &w, &auth_req_id).await;
    assert_eq!(status, 200);
    let client_held = issued["access_token"].as_str().unwrap().to_owned();
    for _ in 0..4 {
        assert_eq!(get_list_from(&app, &client_held, home).await, 403);
    }
}

/// R101W3-04: with the shared counter switched off
/// (`AXIAM__RATE_LIMIT__SHARED=off`), which admits everything, the list still
/// carries the signed-in user's allowance — an in-process limiter in the state
/// — and the user is still the key, not the address.
#[actix_web::test]
async fn the_list_keeps_its_per_user_limit_when_the_shared_counter_is_off() {
    let mut w = world().await;
    let tight = RateLimitConfig {
        ciba_approval_per_min: 2,
        ..limits()
    };
    with_limits(&mut w, tight.clone());
    let mut state = AppState::for_test(w.db.clone(), w.auth.clone());
    state.rate_limit_cfg = tight.clone();
    state.shared_rate_limit = SharedRateLimitCounter::disabled(SharedRateLimitConfig::default());
    assert!(!state.shared_rate_limit.is_enabled());
    w.state = web::Data::new(state);
    let app = app!(w, tight);
    let alice = session_token(&w, w.alice, vec![Amr::Pwd]).await;
    let bob = session_token(&w, w.bob, vec![Amr::Pwd]).await;
    let office = "203.0.113.7:40000";
    let home = "198.51.100.9:40000";

    // Alice spends her two and is refused a third, in the limiter's shape.
    assert_eq!(get_list_from(&app, &alice, office).await, 200);
    assert_eq!(get_list_from(&app, &alice, office).await, 200);
    let req = test::TestRequest::get()
        .peer_addr(office.parse().unwrap())
        .uri("/api/v1/ciba/requests")
        .insert_header(("Authorization", format!("Bearer {alice}")))
        .to_request();
    let refused = test::call_service(&app, req).await;
    assert_eq!(refused.status().as_u16(), 429);
    assert_eq!(
        refused.headers().get("retry-after").map(|v| v.as_bytes()),
        Some(&b"60"[..])
    );
    let body = test::read_body(refused).await;
    assert_eq!(&body[..], br#"{"error":"rate_limit_exceeded"}"#);
    // Bob, behind the same address, is not refused.
    assert_eq!(get_list_from(&app, &bob, office).await, 200);
    assert_eq!(get_list_from(&app, &bob, office).await, 200);
    assert_eq!(get_list_from(&app, &bob, office).await, 429);
    // Alice from another address is the same bucket.
    assert_eq!(get_list_from(&app, &alice, home).await, 429);
    // The in-process map holds the two users it has seen, nothing else.
    assert_eq!(w.state.ciba_list_limiter.len(), 2);
}

/// With the shared counter on, the in-process limiter is not consulted: the
/// shared bucket decides, as before.
#[actix_web::test]
async fn the_in_process_list_limiter_is_not_spent_while_the_shared_counter_is_on() {
    let mut w = world().await;
    let tight = RateLimitConfig {
        ciba_approval_per_min: 2,
        ..limits()
    };
    with_limits(&mut w, tight.clone());
    assert!(w.state.shared_rate_limit.is_enabled());
    let app = app!(w, tight);
    let alice = session_token(&w, w.alice, vec![Amr::Pwd]).await;
    for expected in [200, 200, 429] {
        assert_eq!(
            get_list_from(&app, &alice, "203.0.113.7:40000").await,
            expected
        );
    }
    assert!(w.state.ciba_list_limiter.is_empty());
}

/// R101W3-04: the route's per-address backstop. A request that never reaches
/// the handler's per-user check (a token that does not authenticate) is counted
/// by address: ten times `ciba_approval_per_min`, so an office behind one NAT
/// never meets it, while a burst without a valid token is refused past it — in
/// both modes of the shared counter — and another address is not. (A request
/// with no credential at all is `401`ed by the scope's middleware before any
/// resource layer, at the cost of a header lookup.)
#[actix_web::test]
async fn the_list_route_has_a_nat_sized_per_address_backstop() {
    for shared_on in [true, false] {
        let mut w = world().await;
        let tight = RateLimitConfig {
            ciba_approval_per_min: 2,
            ..limits()
        };
        let mut state = AppState::for_test(w.db.clone(), w.auth.clone());
        state.rate_limit_cfg = tight.clone();
        if !shared_on {
            state.shared_rate_limit =
                SharedRateLimitCounter::disabled(SharedRateLimitConfig::default());
        }
        w.state = web::Data::new(state);
        let app = app!(w, tight);
        let attacker = "192.0.2.50:40000";
        let mut seen = Vec::new();
        for _ in 0..25 {
            // A credential that does not authenticate: the scope's middleware
            // lets it through (it only checks that one is present), and the
            // handler's extractor refuses it, so only the route's own
            // per-address layer can count it.
            let req = test::TestRequest::get()
                .peer_addr(attacker.parse().unwrap())
                .uri("/api/v1/ciba/requests")
                .insert_header(("Authorization", "Bearer not-a-jwt"))
                .to_request();
            seen.push(test::call_service(&app, req).await.status().as_u16());
        }
        assert!(
            seen[..20].iter().all(|s| *s == 401),
            "shared={shared_on}: ten times the per-user allowance is admitted to the handler: {seen:?}"
        );
        assert!(
            seen[20..].iter().all(|s| *s == 429),
            "shared={shared_on}: past the backstop the address is refused: {seen:?}"
        );
        // Another address is not refused, and a signed-in user behind it works.
        let alice = session_token(&w, w.alice, vec![Amr::Pwd]).await;
        assert_eq!(get_list_from(&app, &alice, "203.0.113.7:40000").await, 200);
    }
}

/// TA-76: the tokens are bound to the `resource` the client asked for, so the
/// page and the pending list name it. Absent when none was asked.
#[actix_web::test]
async fn ta76_the_page_and_the_list_name_the_requested_resource() {
    let w = world().await;
    let app = app!(w, limits());
    let jwt = session_token(&w, w.alice, vec![Amr::Pwd]).await;
    let (_, unbound) = start(&app, &w, "alice", "").await;
    w.db.query("UPDATE oauth2_client SET allowed_resources = ['https://mcp.example.com/tools']")
        .await
        .unwrap()
        .check()
        .unwrap();
    let extra = format!("&resource={}", enc("https://mcp.example.com/tools"));
    let (_, bound) = start(&app, &w, "alice", &extra).await;

    let (status, page) = get_page(&app, bound, &jwt).await;
    assert_eq!(status, 200, "{page}");
    assert_eq!(page["resource"], "https://mcp.example.com/tools");
    let (_, page) = get_page(&app, unbound, &jwt).await;
    assert!(page.get("resource").is_none(), "{page}");

    let (status, list) = get_list(&app, "", &jwt).await;
    assert_eq!(status, 200, "{list}");
    let resources: Vec<_> = list["requests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r.get("resource").and_then(Value::as_str))
        .collect();
    assert_eq!(resources, [None, Some("https://mcp.example.com/tools")]);
}
