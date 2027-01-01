//! M-5 (T-597): a relying party that joined a session gets exactly one logout
//! token, whichever door ended the session. Two doors are silent by decision: a
//! sign-out confirmed on the cookie hop and a refresh-token replay.
//!
//! The relying party is a loopback receiver, so each test reads what arrived.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration as Wait;

use actix_web::http::Method;
use actix_web::{App, test, web};
use axiam_api_rest::RateLimitConfig;
use axiam_api_rest::authz::{AllowAllAuthzChecker, AuthzChecker};
use axiam_api_rest::register_api_v1_routes;
use axiam_api_rest::state::AppState;
use axiam_auth::config::AuthConfig;
use axiam_auth::token::{
    AUD_USER, hash_browser_session_token, hash_refresh_token, issue_access_token,
};
use axiam_core::models::oauth2_client::{
    CreateAuthorizationCode, CreateOAuth2Client, CreateRefreshToken, CreateSessionClient,
};
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::password_reset::CreatePasswordResetToken;
use axiam_core::models::session::{CreateSession, Session};
use axiam_core::models::settings::system_defaults;
use axiam_core::models::ssf::{
    NewSsfStream, SsfDeliveryMethod, SsfEventType, SsfFuture, SsfOutbox, SsfOutboxError,
    SsfPendingEvent, SsfStream, SsfStreamStatus, SsfSubjectFormat,
};
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::{CreateUser, UpdateUser, UserStatus};
use axiam_core::repository::{
    AuthorizationCodeRepository, OAuth2ClientRepository, OrganizationRepository,
    PasswordResetTokenRepository, RefreshTokenRepository, SessionClientRepository,
    SessionRepository, SettingsRepository, SsfStreamRepository, TenantRepository, UserRepository,
};
use axiam_db::repository::{
    SurrealOAuth2ClientRepository, SurrealOrganizationRepository,
    SurrealPasswordResetTokenRepository, SurrealRefreshTokenRepository,
    SurrealSessionClientRepository, SurrealSessionRepository, SurrealSettingsRepository,
    SurrealSsfStreamRepository, SurrealTenantRepository, SurrealUserRepository,
};
use axiam_test_support::MockServer;
use base64::Engine;
use chrono::{Duration, Utc};
use serde_json::{Value, json};
use surrealdb::Surreal;
use surrealdb::engine::local::{Db, Mem};
use uuid::Uuid;

const CSRF: &str = "test-csrf-token";
const PEER: &str = "127.0.0.1:12345";
const ISSUER: &str = "https://id.test.example";
const OP_COOKIE: &str = "the-browsers-op-session-value";

struct World {
    db: Surreal<Db>,
    auth: AuthConfig,
    org_id: Uuid,
    org_tenant: Uuid,
    admin: Uuid,
    tenant: Uuid,
    alice: Uuid,
    client_id: String,
    client_secret: String,
    rp: MockServer,
}

async fn world() -> World {
    world_with(AuthConfig::default()).await
}

async fn world_with(auth: AuthConfig) -> World {
    axiam_api_rest::backchannel_logout::admit_private_networks_for_tests();
    let rp = MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .respond_with(wiremock::ResponseTemplate::new(200))
        .mount(&rp)
        .await;
    let keys = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let auth = AuthConfig {
        jwt_private_key_pem: keys.serialize_pem(),
        jwt_public_key_pem: keys.public_key_pem(),
        jwt_issuer: "axiam-test".into(),
        oauth2_issuer_url: ISSUER.into(),
        access_token_lifetime_secs: 900,
        ..auth
    };

    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    let org = SurrealOrganizationRepository::new(db.clone())
        .create(CreateOrganization {
            name: "Doors Org".into(),
            slug: "doors-org".into(),
            metadata: None,
        })
        .await
        .unwrap();
    SurrealSettingsRepository::new(db.clone())
        .set_org_settings(org.id, system_defaults())
        .await
        .unwrap();
    let tenants = SurrealTenantRepository::new(db.clone());
    let org_tenant = tenants
        .create(CreateTenant::organization_scope(org.id))
        .await
        .unwrap();
    let tenant = tenants
        .create(CreateTenant {
            organization_id: org.id,
            kind: TenantKind::Standard,
            name: "Doors".into(),
            slug: "doors".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let admin = active_user(&db, org_tenant.id, "admin").await;
    let alice = active_user(&db, tenant.id, "alice").await;
    let (client, client_secret) = SurrealOAuth2ClientRepository::new(db.clone())
        .create(
            serde_json::from_value::<CreateOAuth2Client>(json!({
                "tenant_id": tenant.id,
                "name": "portal",
                "redirect_uris": ["https://portal.example.com/cb"],
                "grant_types": ["authorization_code", "refresh_token"],
                "scopes": ["openid"],
                "backchannel_logout_uri": format!("{}/backchannel", rp.uri()),
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    World {
        db,
        auth,
        org_id: org.id,
        org_tenant: org_tenant.id,
        admin,
        tenant: tenant.id,
        alice,
        client_id: client.client_id,
        client_secret,
        rp,
    }
}

async fn active_user(db: &Surreal<Db>, tenant_id: Uuid, name: &str) -> Uuid {
    let users = SurrealUserRepository::new(db.clone());
    let id = users
        .create(CreateUser {
            tenant_id,
            username: name.into(),
            email: format!("{name}@example.com"),
            password: axiam_test_support::test_password(),
            metadata: None,
        })
        .await
        .unwrap()
        .id;
    let active = UpdateUser {
        status: Some(UserStatus::Active),
        ..Default::default()
    };
    users.update(tenant_id, id, active).await.unwrap();
    id
}

impl World {
    fn sessions(&self) -> SurrealSessionRepository<Db> {
        SurrealSessionRepository::new(self.db.clone())
    }

    /// A session of `user` whose refresh token is its id.
    async fn session(&self, tenant_id: Uuid, user_id: Uuid, lineage: Option<Uuid>) -> Session {
        self.sessions()
            .create(CreateSession {
                tenant_id,
                user_id,
                token_hash: hash_refresh_token(&format!("rt-{}", Uuid::new_v4())),
                ip_address: None,
                user_agent: None,
                expires_at: Utc::now() + Duration::hours(1),
                authenticated_at: Utc::now(),
                amr: Vec::new(),
                browser_token_hash: None,
                lineage_id: lineage,
            })
            .await
            .unwrap()
    }

    /// The relying party joins `session_id`.
    async fn join(&self, session_id: Uuid) {
        SurrealSessionClientRepository::new(self.db.clone())
            .record(CreateSessionClient {
                tenant_id: self.tenant,
                session_id,
                client_id: self.client_id.clone(),
                user_id: self.alice,
                issuer: None,
            })
            .await
            .unwrap();
    }

    /// A session of alice that the relying party joined.
    async fn joined(&self) -> Session {
        let session = self.session(self.tenant, self.alice, None).await;
        self.join(session.id).await;
        session
    }

    fn token(&self, tenant: Uuid, user: Uuid, session: Uuid) -> String {
        issue_access_token(
            user,
            tenant,
            self.org_id,
            &[],
            &self.auth,
            session.to_string(),
            AUD_USER,
        )
        .unwrap()
    }

    /// An administrator of the tenant, signed in.
    async fn tenant_admin(&self) -> String {
        let user = active_user(&self.db, self.tenant, "helpdesk").await;
        let session = self.session(self.tenant, user, None).await;
        self.token(self.tenant, user, session.id)
    }

    /// The claims of every logout token that arrived.
    async fn told(&self) -> Vec<Value> {
        let requests = self.rp.received_requests().await.unwrap();
        requests
            .iter()
            .map(|r| {
                let token = url::form_urlencoded::parse(&r.body)
                    .find(|(k, _)| k == "logout_token")
                    .expect("a logout_token")
                    .1
                    .into_owned();
                let payload = token.split('.').nth(1).unwrap().to_owned();
                serde_json::from_slice(
                    &base64::engine::general_purpose::URL_SAFE_NO_PAD
                        .decode(payload)
                        .unwrap(),
                )
                .unwrap()
            })
            .collect()
    }

    /// Wait for a first token, then long enough for a second one to show up.
    async fn settled(&self) -> Vec<Value> {
        for _ in 0..60 {
            if !self.told().await.is_empty() {
                break;
            }
            tokio::time::sleep(Wait::from_millis(50)).await;
        }
        tokio::time::sleep(Wait::from_millis(400)).await;
        self.told().await
    }

    /// Exactly one delivery, for alice and the `sid` the relying party holds.
    async fn told_once(&self, sid: Uuid) {
        let told = self.settled().await;
        assert_eq!(told.len(), 1, "exactly one logout token: {told:?}");
        assert_eq!(told[0]["sid"], sid.to_string());
        assert_eq!(told[0]["sub"], self.alice.to_string());
        assert_eq!(told[0]["aud"], self.client_id);
        assert_eq!(told[0]["iss"], ISSUER);
    }

    async fn is_live(&self, session: Uuid) -> bool {
        self.sessions()
            .get_by_id(self.tenant, session)
            .await
            .is_ok()
    }
}

macro_rules! app {
    ($w:expr) => {
        app!($w, AppState::for_test($w.db.clone(), $w.auth.clone()))
    };
    ($w:expr, $state:expr) => {
        test::init_service(
            App::new()
                .app_data(web::Data::new($w.auth.clone()))
                .app_data(web::Data::new($state))
                .app_data(web::Data::new(
                    Arc::new(AllowAllAuthzChecker) as Arc<dyn AuthzChecker>
                ))
                .configure(|cfg| register_api_v1_routes::<Db>(cfg, &RateLimitConfig::default())),
        )
        .await
    };
}

async fn call<S>(app: &S, method: Method, uri: &str, token: Option<&str>, body: Value) -> u16
where
    S: actix_web::dev::Service<
            actix_http::Request,
            Response = actix_web::dev::ServiceResponse,
            Error = actix_web::Error,
        >,
{
    let mut req = test::TestRequest::default()
        .method(method)
        .uri(uri)
        .peer_addr(PEER.parse::<SocketAddr>().unwrap())
        .insert_header(("Cookie", format!("axiam_csrf={CSRF}")))
        .insert_header(("X-CSRF-Token", CSRF))
        .set_json(body);
    if let Some(token) = token {
        req = req.insert_header(("Authorization", format!("Bearer {token}")));
    }
    let response = test::call_service(app, req.to_request()).await;
    let status = response.status().as_u16();
    // To its end: an audit export writes its receipt there.
    test::read_body(response).await;
    status
}

#[actix_rt::test]
async fn disabling_or_locking_an_account_tells_the_relying_party_once() {
    for status in ["Inactive", "Locked"] {
        let w = world().await;
        let app = app!(w);
        let admin = w.tenant_admin().await;
        let session = w.joined().await;
        let uri = format!("/api/v1/users/{}", w.alice);
        let body = json!({ "status": status });
        assert_eq!(call(&app, Method::PUT, &uri, Some(&admin), body).await, 200);
        w.told_once(session.id).await;
    }
}

#[actix_rt::test]
async fn deleting_an_account_tells_the_relying_party_once() {
    let w = world().await;
    let app = app!(w);
    let admin = w.tenant_admin().await;
    let session = w.joined().await;
    let uri = format!("/api/v1/users/{}", w.alice);
    let status = call(&app, Method::DELETE, &uri, Some(&admin), Value::Null).await;
    assert_eq!(status, 204);
    w.told_once(session.id).await;
}

#[actix_rt::test]
async fn resetting_mfa_tells_the_relying_party_once() {
    let w = world().await;
    let app = app!(w);
    let admin = w.tenant_admin().await;
    let session = w.joined().await;
    let uri = format!("/api/v1/users/{}/reset-mfa", w.alice);
    let status = call(&app, Method::POST, &uri, Some(&admin), Value::Null).await;
    assert!((200..300).contains(&status), "{status}");
    w.told_once(session.id).await;
}

#[actix_rt::test]
async fn a_password_reset_tells_the_relying_party_once() {
    let w = world().await;
    let app = app!(w);
    let session = w.joined().await;
    let raw = axiam_auth::token::generate_refresh_token();
    SurrealPasswordResetTokenRepository::new(w.db.clone())
        .create(CreatePasswordResetToken {
            tenant_id: w.tenant,
            user_id: w.alice,
            token_hash: hash_refresh_token(&raw),
            expires_at: Utc::now() + Duration::hours(1),
        })
        .await
        .unwrap();
    let body = json!({
        "tenant_id": w.tenant,
        "token": raw,
        "new_password": axiam_test_support::other_password(),
    });
    let uri = "/api/v1/auth/reset/confirm";
    assert_eq!(call(&app, Method::POST, uri, None, body).await, 200);
    w.told_once(session.id).await;
}

/// The session that changes the password goes on, so its relying parties are
/// left alone; those of the other sessions are told.
#[actix_rt::test]
async fn a_password_change_tells_the_relying_parties_of_the_other_sessions() {
    let w = world().await;
    let app = app!(w);
    let kept = w.joined().await;
    let other = w.joined().await;
    let token = w.token(w.tenant, w.alice, kept.id);
    let body = json!({
        "current_password": axiam_test_support::test_password(),
        "new_password": axiam_test_support::other_password(),
    });
    let uri = "/api/v1/auth/password/change";
    let status = call(&app, Method::POST, uri, Some(&token), body).await;
    assert!((200..300).contains(&status), "{status}");
    assert!(w.is_live(kept.id).await);
    w.told_once(other.id).await;
}

#[actix_rt::test]
async fn an_erasure_request_tells_the_relying_party_once() {
    let w = world().await;
    let app = app!(w);
    let session = w.joined().await;
    let token = w.token(w.tenant, w.alice, session.id);
    let uri = "/api/v1/account/delete";
    let status = call(&app, Method::POST, uri, Some(&token), json!({})).await;
    assert_eq!(status, 200);
    w.told_once(session.id).await;
}

/// The relying party joined before a console refresh, so it holds the older
/// `sid`, and the token names that one.
#[actix_rt::test]
async fn an_api_logout_tells_the_relying_party_once_with_the_sid_it_holds() {
    let w = world().await;
    let app = app!(w);
    let first = w.joined().await;
    assert!(w.sessions().consume(w.tenant, first.id).await.unwrap());
    let live = w.session(w.tenant, w.alice, Some(first.lineage_id)).await;
    let token = w.token(w.tenant, w.alice, live.id);
    let uri = "/api/v1/auth/logout";
    let status = call(&app, Method::POST, uri, Some(&token), json!({})).await;
    assert_eq!(status, 204);
    w.told_once(first.id).await;
}

/// An administrator's revocation is on no issuer's path. The token names the
/// issuer the relying party signed in under, and the tenant's when its record is
/// older than that.
#[actix_rt::test]
async fn the_logout_token_names_the_issuer_the_relying_party_signed_in_under() {
    let tenant_paths = AuthConfig {
        tenant_issuer_paths: true,
        ..AuthConfig::default()
    };
    for recorded in [Some(ISSUER.to_owned()), None] {
        let w = world_with(tenant_paths.clone()).await;
        let app = app!(w);
        let admin = w.tenant_admin().await;
        let session = w.session(w.tenant, w.alice, None).await;
        SurrealSessionClientRepository::new(w.db.clone())
            .record(CreateSessionClient {
                tenant_id: w.tenant,
                session_id: session.id,
                client_id: w.client_id.clone(),
                user_id: w.alice,
                issuer: recorded.clone(),
            })
            .await
            .unwrap();
        let uri = format!("/api/v1/users/{}", w.alice);
        let body = json!({ "status": "Inactive" });
        assert_eq!(call(&app, Method::PUT, &uri, Some(&admin), body).await, 200);
        let told = w.settled().await;
        assert_eq!(told.len(), 1);
        let expected = recorded.unwrap_or_else(|| format!("{ISSUER}/t/{}", w.tenant));
        assert_eq!(told[0]["iss"], expected);
    }
}

/// The suspension's transaction ends the sessions; a second pass follows it.
#[actix_rt::test]
async fn suspending_a_tenant_tells_the_relying_party_once() {
    let w = world().await;
    let app = app!(w);
    let session = w.joined().await;
    let org_session = w.session(w.org_tenant, w.admin, None).await;
    let admin = w.token(w.org_tenant, w.admin, org_session.id);
    let uri = format!("/api/v1/organizations/{}/tenants/{}", w.org_id, w.tenant);
    let body = json!({ "status": "Suspended" });
    assert_eq!(call(&app, Method::PUT, &uri, Some(&admin), body).await, 200);
    assert!(!w.is_live(session.id).await);
    w.told_once(session.id).await;
}

#[actix_rt::test]
async fn deleting_a_tenant_tells_the_relying_party_once() {
    let w = world().await;
    let app = app!(w);
    let session = w.joined().await;
    let org_session = w.session(w.org_tenant, w.admin, None).await;
    let admin = w.token(w.org_tenant, w.admin, org_session.id);
    let uri = format!("/api/v1/organizations/{}/tenants/{}", w.org_id, w.tenant);
    let export = format!("{uri}/audit-export");
    let status = call(&app, Method::POST, &export, Some(&admin), json!({})).await;
    assert_eq!(status, 200);
    let status = call(&app, Method::DELETE, &uri, Some(&admin), Value::Null).await;
    assert_eq!(status, 204);
    w.told_once(session.id).await;
}

/// The account was shut out while a console refresh held the session row, so the
/// revocation found no session. The refused refresh ended it.
#[actix_rt::test]
async fn a_refresh_refused_for_a_disabled_account_tells_the_relying_party_once() {
    let w = world().await;
    let app = app!(w);
    let raw = axiam_auth::token::generate_refresh_token();
    let session = w.joined().await;
    w.db.query("UPDATE type::record('session', $id) SET token_hash = $hash")
        .bind(("id", session.id.to_string()))
        .bind(("hash", hash_refresh_token(&raw)))
        .await
        .unwrap()
        .check()
        .unwrap();
    w.db.query("UPDATE type::record('user', $id) SET status = 'Inactive'")
        .bind(("id", w.alice.to_string()))
        .await
        .unwrap()
        .check()
        .unwrap();
    let req = test::TestRequest::post()
        .peer_addr(PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/auth/refresh")
        .insert_header(("Cookie", format!("axiam_refresh={raw}; axiam_csrf={CSRF}")))
        .insert_header(("X-CSRF-Token", CSRF))
        .set_json(json!({ "tenant_id": w.tenant }))
        .to_request();
    let status = test::call_service(&app, req).await.status().as_u16();
    assert!((400..500).contains(&status), "{status}");
    assert!(!w.is_live(session.id).await);
    w.told_once(session.id).await;
}

/// A revocation never waits for a relying party, and one that does not answer
/// does not hold back another.
#[actix_rt::test]
async fn a_relying_party_that_does_not_answer_delays_neither_the_door_nor_another_one() {
    let w = world().await;
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (client, _) = SurrealOAuth2ClientRepository::new(w.db.clone())
        .create(
            serde_json::from_value::<CreateOAuth2Client>(json!({
                "tenant_id": w.tenant,
                "name": "silent",
                "redirect_uris": ["https://silent.example.com/cb"],
                "grant_types": ["authorization_code"],
                "scopes": ["openid"],
                "backchannel_logout_uri":
                    format!("http://{}/backchannel", silent.local_addr().unwrap()),
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    let app = app!(w);
    let admin = w.tenant_admin().await;
    let session = w.session(w.tenant, w.alice, None).await;
    // The silent one joined first.
    SurrealSessionClientRepository::new(w.db.clone())
        .record(CreateSessionClient {
            tenant_id: w.tenant,
            session_id: session.id,
            client_id: client.client_id,
            user_id: w.alice,
            issuer: None,
        })
        .await
        .unwrap();
    w.join(session.id).await;

    let uri = format!("/api/v1/users/{}", w.alice);
    let started = std::time::Instant::now();
    let body = json!({ "status": "Inactive" });
    assert_eq!(call(&app, Method::PUT, &uri, Some(&admin), body).await, 200);
    w.told_once(session.id).await;
    assert!(
        started.elapsed() < Wait::from_secs(4),
        "the silent relying party's own timeout is five seconds"
    );
}

/// What the transmitter was asked to send.
#[derive(Default)]
struct Recorded(std::sync::Mutex<Vec<SsfPendingEvent>>);

impl SsfOutbox for Recorded {
    fn submit<'a>(
        &'a self,
        _stream: &'a SsfStream,
        event: &'a SsfPendingEvent,
    ) -> SsfFuture<'a, Result<(), SsfOutboxError>> {
        self.0.lock().unwrap().push(event.clone());
        Box::pin(async { Ok(()) })
    }
}

impl Recorded {
    /// The `session-revoked` events: session id and initiator.
    fn revoked(&self) -> Vec<(String, Value)> {
        let uri = SsfEventType::SessionRevoked.uri();
        let events = self.0.lock().unwrap();
        let revoked = events.iter().filter(|e| e.event_uri == uri);
        revoked
            .map(|e| {
                let id = e.sub_id["session"]["id"].as_str().unwrap().to_owned();
                (id, e.event["initiating_entity"].clone())
            })
            .collect()
    }
}

/// A world with SSF on, a push stream of the tenant and its transmitter.
async fn transmitting() -> (World, AppState<Db>, Arc<Recorded>) {
    // Several tenants share the deployment, so each needs its own issuer (D-55).
    let w = world_with(AuthConfig {
        tenant_issuer_paths: true,
        ..AuthConfig::default()
    })
    .await;
    let mut settings = system_defaults();
    settings.ssf_enabled = true;
    SurrealSettingsRepository::new(w.db.clone())
        .set_org_settings(w.org_id, settings)
        .await
        .unwrap();
    SurrealSsfStreamRepository::new(w.db.clone(), None)
        .create(NewSsfStream {
            tenant_id: w.tenant,
            receiver_client_id: "receiver".into(),
            audience: "https://receiver.example.test".into(),
            description: None,
            delivery_method: SsfDeliveryMethod::Push,
            endpoint_url: Some("https://receiver.example.test/events".into()),
            authorization_header: None,
            events_allowed: SsfEventType::ALL.to_vec(),
            events_requested: SsfEventType::ALL.to_vec(),
            subject_format: SsfSubjectFormat::IssSub,
            status: SsfStreamStatus::Enabled,
            status_reason: None,
        })
        .await
        .unwrap();
    let outbox = Arc::new(Recorded::default());
    let mut state = AppState::for_test(w.db.clone(), w.auth.clone());
    state.ssf.bind_outbox(outbox.clone() as Arc<dyn SsfOutbox>);
    (w, state, outbox)
}

/// F-19: a suspended tenant keeps its streams, and they hear of every session.
#[actix_rt::test]
async fn suspending_a_tenant_reports_its_sessions_to_its_ssf_streams() {
    let (w, state, outbox) = transmitting().await;
    let app = app!(w, state);
    let one = w.session(w.tenant, w.alice, None).await;
    let bob = active_user(&w.db, w.tenant, "bob").await;
    let two = w.session(w.tenant, bob, None).await;
    let org_session = w.session(w.org_tenant, w.admin, None).await;
    let admin = w.token(w.org_tenant, w.admin, org_session.id);
    let uri = format!("/api/v1/organizations/{}/tenants/{}", w.org_id, w.tenant);
    let body = json!({ "status": "Suspended" });
    assert_eq!(call(&app, Method::PUT, &uri, Some(&admin), body).await, 200);
    for _ in 0..60 {
        if outbox.revoked().len() >= 2 {
            break;
        }
        tokio::time::sleep(Wait::from_millis(50)).await;
    }
    tokio::time::sleep(Wait::from_millis(200)).await;
    let mut revoked = outbox.revoked();
    revoked.sort_by(|a, b| a.0.cmp(&b.0));
    let mut expected = vec![
        (one.id.to_string(), json!("admin")),
        (two.id.to_string(), json!("admin")),
    ];
    expected.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(revoked, expected);
}

/// N-022: the events of an erasure say who asked for it.
#[actix_rt::test]
async fn the_sessions_an_erasure_ends_are_reported_with_their_initiator() {
    for (by_admin, initiator) in [(false, "user"), (true, "admin")] {
        let (w, state, outbox) = transmitting().await;
        let app = app!(w, state);
        let session = w.session(w.tenant, w.alice, None).await;
        let (token, body) = if by_admin {
            (w.tenant_admin().await, json!({ "user_id": w.alice }))
        } else {
            (w.token(w.tenant, w.alice, session.id), json!({}))
        };
        let uri = "/api/v1/account/delete";
        let status = call(&app, Method::POST, uri, Some(&token), body).await;
        assert_eq!(status, 200);
        assert_eq!(
            outbox.revoked(),
            vec![(session.id.to_string(), json!(initiator))]
        );
    }
}

/// Exception 1: a sign-out confirmed on the cookie hop proves no session to
/// anyone but this browser.
#[actix_rt::test]
async fn a_sign_out_confirmed_on_the_cookie_hop_tells_nobody() {
    let w = world().await;
    let app = app!(w);
    let session = w.joined().await;
    w.db.query("UPDATE type::record('session', $id) SET browser_token_hash = $hash")
        .bind(("id", session.id.to_string()))
        .bind(("hash", hash_browser_session_token(OP_COOKIE)))
        .await
        .unwrap()
        .check()
        .unwrap();
    let uri = format!("/oauth2/authorize/logout?tenant_id={}", w.tenant);
    let hop = |method: Method| {
        test::TestRequest::default()
            .method(method)
            .peer_addr(PEER.parse::<SocketAddr>().unwrap())
            .uri(&uri)
            .insert_header(("Cookie", format!("axiam_op_session={OP_COOKIE}")))
    };
    let page = test::call_and_read_body(&app, hop(Method::GET).to_request()).await;
    let page = String::from_utf8(page.to_vec()).unwrap();
    let confirmation = page
        .split("name=\"confirmation\" value=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("the sign-out question")
        .to_owned();
    let answer = hop(Method::POST)
        .set_form([("confirmation", confirmation)])
        .to_request();
    assert_eq!(test::call_service(&app, answer).await.status(), 200);
    assert!(!w.is_live(session.id).await, "the session is ended");
    tokio::time::sleep(Wait::from_millis(600)).await;
    assert!(w.told().await.is_empty());
}

/// Exception 2: a refused refresh-token replay.
#[actix_rt::test]
async fn a_refresh_token_replay_tells_nobody() {
    let w = world().await;
    let app = app!(w);
    let session = w.joined().await;
    let raw = format!("rt-{}", Uuid::new_v4());
    SurrealRefreshTokenRepository::new(w.db.clone())
        .create(CreateRefreshToken {
            tenant_id: w.tenant,
            token_hash: hash_refresh_token(&raw),
            client_id: w.client_id.clone(),
            user_id: Some(w.alice),
            scopes: vec!["openid".into()],
            session_id: Some(session.id),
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
    for expected in [200, 400] {
        let req = test::TestRequest::post()
            .peer_addr(PEER.parse::<SocketAddr>().unwrap())
            .uri(&format!("/oauth2/token?tenant_id={}", w.tenant))
            .set_form([
                ("grant_type", "refresh_token"),
                ("refresh_token", raw.as_str()),
                ("client_id", w.client_id.as_str()),
                ("client_secret", w.client_secret.as_str()),
            ])
            .to_request();
        assert_eq!(test::call_service(&app, req).await.status(), expected);
    }
    assert!(!w.is_live(session.id).await, "the replay ended the session");
    tokio::time::sleep(Wait::from_millis(600)).await;
    assert!(w.told().await.is_empty());
}

/// TA-61 (R-05): a replayed authorization code ends the session behind it. The
/// relying party and the SSF stream hear of it, also when the console refreshed
/// the session since, under the `sid` the relying party holds.
#[actix_rt::test]
async fn a_code_replay_after_a_console_refresh_tells_the_relying_party_once() {
    let (w, state, outbox) = transmitting().await;
    let app = app!(w, state);
    let first = w.joined().await;
    let raw = format!("code-{}", Uuid::new_v4());
    let hash = axiam_oauth2::authorize::hash_code(&raw);
    let redirect_uri = "https://portal.example.com/cb";
    let codes = axiam_db::repository::SurrealAuthorizationCodeRepository::new(w.db.clone());
    codes
        .create(CreateAuthorizationCode {
            tenant_id: w.tenant,
            client_id: w.client_id.clone(),
            user_id: w.alice,
            code_hash: hash.clone(),
            redirect_uri: redirect_uri.into(),
            scopes: vec!["openid".into()],
            code_challenge: None,
            code_challenge_method: None,
            nonce: None,
            session_id: Some(first.id),
            lineage_id: Some(first.lineage_id),
            auth_time: None,
            acr: None,
            amr: Vec::new(),
            dpop_jkt: None,
            requested_userinfo_claims: Vec::new(),
            resource: None,
            expires_at: Utc::now() + Duration::minutes(5),
        })
        .await
        .unwrap();
    codes
        .consume(w.tenant, &hash, &w.client_id, redirect_uri)
        .await
        .unwrap();
    assert!(w.sessions().consume(w.tenant, first.id).await.unwrap());
    let refreshed = w.session(w.tenant, w.alice, Some(first.lineage_id)).await;

    for _ in 0..2 {
        let req = test::TestRequest::post()
            .peer_addr(PEER.parse::<SocketAddr>().unwrap())
            .uri(&format!("/oauth2/token?tenant_id={}", w.tenant))
            .set_form([
                ("grant_type", "authorization_code"),
                ("code", raw.as_str()),
                ("redirect_uri", redirect_uri),
                ("client_id", w.client_id.as_str()),
                ("client_secret", w.client_secret.as_str()),
            ])
            .to_request();
        assert_eq!(test::call_service(&app, req).await.status(), 400);
    }
    assert!(!w.is_live(refreshed.id).await, "the session is ended");
    let told = w.settled().await;
    assert_eq!(told.len(), 1, "exactly one logout token: {told:?}");
    assert_eq!(told[0]["sid"], first.id.to_string());
    let mut revoked: Vec<String> = outbox.revoked().into_iter().map(|(id, _)| id).collect();
    revoked.sort();
    let mut expected = vec![first.id.to_string(), refreshed.id.to_string()];
    expected.sort();
    assert_eq!(revoked, expected);
}
