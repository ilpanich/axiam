//! Integration tests for the RFC 8693 token-exchange grant (B3).
//!
//! The scope-narrowing arithmetic is proved exhaustively in
//! `axiam-oauth2`'s own unit tests. What this file exercises is what only
//! exists once the grant is mounted: that the token endpoint routes it, that
//! the exchanging client is authenticated, and — most of all — that the
//! narrowing rules survive the trip through the wire in both directions.
//!
//! Every test here is named after the thing it stops.

use actix_web::{App, test, web};
use axiam_api_rest::RateLimitConfig;
use axiam_api_rest::authz::{AllowAllAuthzChecker, AuthzChecker};
use axiam_api_rest::register_api_v1_routes;
use axiam_api_rest::state::AppState;
use axiam_auth::config::AuthConfig;
use axiam_auth::token::{
    AUD_M2M, AUD_USER, issue_access_token, issue_access_token_for_client,
    issue_client_credentials_token, issue_service_account_client_credentials_token,
};
use axiam_core::models::oauth2_client::AuthnRequestParamsMode;
use axiam_core::models::oauth2_client::CreateOAuth2Client;
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::service_account::{CreateServiceAccount, UpdateServiceAccount};
use axiam_core::models::session::CreateSession;
use axiam_core::models::sign_in_refusal::AUDIT_LOGIN_REFUSED_ACCOUNT_STATUS;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::{CreateUser, UpdateUser, UserStatus};
use axiam_core::repository::{
    AuditLogRepository, OAuth2ClientRepository, OrganizationRepository, ServiceAccountRepository,
    SessionRepository, TenantRepository, UserRepository,
};
use axiam_db::repository::{
    SurrealOAuth2ClientRepository, SurrealOrganizationRepository, SurrealServiceAccountRepository,
    SurrealSessionRepository, SurrealTenantRepository, SurrealUserRepository,
};
use axiam_oauth2::token_exchange::{
    MAY_IMPERSONATE_GRANT, TOKEN_EXCHANGE_GRANT_TYPE, TOKEN_TYPE_ACCESS_TOKEN,
};
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;

type TestDb = surrealdb::engine::local::Db;

const TEST_PASSWORD: &str = "test-only-placeholder-not-a-real-password"; // gitleaks:allow
const TEST_PEER: &str = "127.0.0.1:34567";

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
        oauth2_issuer_url: "https://id.test.example".into(),
        sso_spa_origins: Vec::new(),
        ..AuthConfig::default()
    }
}

struct Fixture {
    db: Surreal<TestDb>,
    auth: AuthConfig,
    tenant_id: Uuid,
    org_id: Uuid,
    user_id: Uuid,
    /// The user's live sign-in session. A user subject (or actor) token must
    /// name a live session to be exchanged (wave-5 review F2, the N3 rule).
    session_id: Uuid,
    /// Registered for the exchange grant, scopes {read, write}.
    client_id: String,
    client_secret: String,
    /// Same, plus the impersonation grant.
    imp_client_id: String,
    imp_client_secret: String,
}

async fn setup() -> Fixture {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();

    let org = SurrealOrganizationRepository::new(db.clone())
        .create(CreateOrganization {
            name: "Exchange Org".into(),
            slug: "org-exchange".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let tenant = SurrealTenantRepository::new(db.clone())
        .create(CreateTenant {
            organization_id: org.id,
            kind: TenantKind::Standard,
            name: "Exchange Tenant".into(),
            slug: "tenant-exchange".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let user_repo = SurrealUserRepository::new(db.clone());
    let user = user_repo
        .create(CreateUser {
            tenant_id: tenant.id,
            username: "mesh-user".into(),
            email: "mesh-user@example.com".into(),
            password: TEST_PASSWORD.into(),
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

    let session = SurrealSessionRepository::new(db.clone())
        .create(CreateSession {
            tenant_id: tenant.id,
            user_id: user.id,
            token_hash: Uuid::new_v4().to_string(),
            ip_address: None,
            user_agent: None,
            expires_at: chrono::Utc::now() + chrono::Duration::hours(1),
            authenticated_at: chrono::Utc::now(),
            amr: vec![],
            browser_token_hash: None,
            lineage_id: None,
        })
        .await
        .unwrap();

    let client_repo = SurrealOAuth2ClientRepository::new(db.clone());
    let (client, secret) = client_repo
        .create(CreateOAuth2Client {
            tenant_id: tenant.id,
            name: "orders-service".into(),
            redirect_uris: vec!["https://orders.internal".into()],
            grant_types: vec![TOKEN_EXCHANGE_GRANT_TYPE.into()],
            scopes: vec!["read".into(), "write".into()],
            post_logout_redirect_uris: Vec::new(),
            backchannel_logout_uri: None,
            require_par: false,
            profile: axiam_core::models::oauth2_client::ClientProfile::Standard,
            token_endpoint_auth_method:
                axiam_core::models::oauth2_client::ClientAuthMethod::ClientSecretPost,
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
            managed_by: axiam_core::models::oauth2_client::ManagedBy::Admin,
            registered_with_initial_access_token: false,
            ciba: Default::default(),
            default_idp: None,
            id_token_signed_response_alg: None,
        })
        .await
        .unwrap();
    let (imp_client, imp_secret) = client_repo
        .create(CreateOAuth2Client {
            tenant_id: tenant.id,
            name: "support-console".into(),
            redirect_uris: vec![],
            grant_types: vec![
                TOKEN_EXCHANGE_GRANT_TYPE.into(),
                MAY_IMPERSONATE_GRANT.into(),
            ],
            scopes: vec!["read".into(), "write".into()],
            post_logout_redirect_uris: Vec::new(),
            backchannel_logout_uri: None,
            require_par: false,
            profile: axiam_core::models::oauth2_client::ClientProfile::Standard,
            token_endpoint_auth_method:
                axiam_core::models::oauth2_client::ClientAuthMethod::ClientSecretPost,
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
            managed_by: axiam_core::models::oauth2_client::ManagedBy::Admin,
            registered_with_initial_access_token: false,
            ciba: Default::default(),
            default_idp: None,
            id_token_signed_response_alg: None,
        })
        .await
        .unwrap();

    Fixture {
        db,
        auth: test_auth_config(),
        tenant_id: tenant.id,
        org_id: org.id,
        user_id: user.id,
        session_id: session.id,
        client_id: client.client_id,
        client_secret: secret,
        imp_client_id: imp_client.client_id,
        imp_client_secret: imp_secret,
    }
}

/// Mint a subject token for the seeded user with the given scopes: a console
/// sign-in's token, whose `jti` is its live session's id.
fn subject_token(f: &Fixture, scopes: &[&str]) -> String {
    let scopes: Vec<String> = scopes.iter().map(|s| (*s).to_string()).collect();
    issue_access_token(
        f.user_id,
        f.tenant_id,
        f.org_id,
        &scopes,
        &f.auth,
        f.session_id.to_string(),
        AUD_USER,
    )
    .unwrap()
}

/// The claims of a JWT, without verifying it.
///
/// Deliberately not `decode_access_token`: that helper accepts only AXIAM's own
/// two audiences, so it cannot read a token minted for a third-party target —
/// and a test that could only inspect the tokens the server is willing to
/// re-accept would be blind to exactly the ones worth checking.
fn decode_claims(token: &str) -> Value {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let payload = token.split('.').nth(1).expect("a JWT has three parts");
    let bytes = URL_SAFE_NO_PAD.decode(payload).expect("base64url payload");
    serde_json::from_slice(&bytes).expect("claims are JSON")
}

#[path = "support/event_gate.rs"]
mod event_gate;

macro_rules! test_app {
    ($f:expr) => {
        test_app!($f, None)
    };
    // SB-18 (N17): the exchange service with a reactor gate installed, as the
    // composition root installs it.
    ($f:expr, $gate:expr) => {
        test_app!($f, $gate, false)
    };
    // B10: with `AXIAM__AUDIT__MINIMISE`, where the third is `true`.
    ($f:expr, $gate:expr, $minimise:expr) => {
        test::init_service(
            App::new()
                .app_data(web::Data::new($f.auth.clone()))
                .app_data(web::Data::new({
                    let mut state = AppState::for_test($f.db.clone(), $f.auth.clone());
                    let gate: Option<axiam_core::models::reactor::SharedReactorGate> = $gate;
                    if let Some(gate) = gate {
                        state.oauth2.token_exchange_service = state
                            .oauth2
                            .token_exchange_service
                            .clone()
                            .with_reactor_gate(gate.clone());
                        state.oauth2.token_service = state
                            .oauth2
                            .token_service
                            .clone()
                            .with_reactor_gate(gate.clone());
                        state.events.reactor_gate = gate;
                    }
                    state.oauth2.token_exchange_service = state
                        .oauth2
                        .token_exchange_service
                        .clone()
                        .with_audit_minimisation(
                            axiam_core::audit_minimisation::AuditMinimisation::new($minimise),
                        );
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

/// Form-encode a token-exchange request. Only the values in these tests need
/// escaping, and only for the grant/token-type URNs' colons.
fn enc(s: &str) -> String {
    s.replace(':', "%3A").replace('/', "%2F")
}

macro_rules! exchange {
    ($app:expr, $f:expr, $client_id:expr, $secret:expr, $extra:expr) => {{
        let body = format!(
            "grant_type={}&client_id={}&client_secret={}{}",
            enc(TOKEN_EXCHANGE_GRANT_TYPE),
            $client_id,
            $secret,
            $extra
        );
        let req = test::TestRequest::post()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri(&format!("/oauth2/token?tenant_id={}", $f.tenant_id))
            .insert_header(("content-type", "application/x-www-form-urlencoded"))
            .set_payload(body)
            .to_request();
        let resp = test::call_service(&$app, req).await;
        let status = resp.status().as_u16();
        let json: Value = test::read_body_json(resp).await;
        (status, json)
    }};
}

/// Subject parameters ONLY — no actor token.
///
/// Absence of an actor token means *impersonation*, which is refused unless
/// the client holds the grant. Only the impersonation tests want this shape;
/// every other test wants delegation, below.
fn subject_only_params(f: &Fixture, scopes: &[&str]) -> String {
    format!(
        "&subject_token={}&subject_token_type={}",
        subject_token(f, scopes),
        enc(TOKEN_TYPE_ACCESS_TOKEN)
    )
}

/// Subject **and** actor parameters — a delegation exchange.
///
/// This is the default shape for every test that is about something other
/// than impersonation, because the impersonation gate sits before the scope,
/// audience and lifetime checks: a request without an actor token never
/// reaches them, and a test written that way would assert
/// `unauthorized_client` while believing it was testing scope narrowing.
///
/// The actor is the exchanging client's own client-credentials token (#518:
/// an actor token must have been issued to the exchanging client).
fn subject_params(f: &Fixture, scopes: &[&str]) -> String {
    actor_params(f, scopes, &own_actor_token(f))
}

/// Subject parameters with the given actor token.
fn actor_params(f: &Fixture, scopes: &[&str], actor_token: &str) -> String {
    format!(
        "{}&actor_token={}&actor_token_type={}",
        subject_only_params(f, scopes),
        actor_token,
        enc(TOKEN_TYPE_ACCESS_TOKEN)
    )
}

/// A client-credentials token for the exchanging client: `sub` is its
/// `client_id`, the audience `axiam:m2m`, and no `client_id` claim.
fn own_actor_token(f: &Fixture) -> String {
    issue_client_credentials_token(
        &f.client_id,
        f.tenant_id,
        f.org_id,
        &["read".to_owned()],
        &f.auth,
    )
    .unwrap()
}

/// A user token from the code grant of `client_id`, carrying RFC 9068's
/// `client_id` claim and the user's live session as `sid`.
fn code_grant_token(f: &Fixture, client_id: &str) -> String {
    client_user_token(f, client_id, Some(f.session_id))
}

/// A user token minted for `client_id`, naming `session` as `sid` (`None` is
/// the device grant's shape: a client's user token that names no session).
fn client_user_token(f: &Fixture, client_id: &str, session: Option<Uuid>) -> String {
    issue_access_token_for_client(
        f.user_id,
        f.tenant_id,
        f.org_id,
        &["read".to_owned()],
        &f.auth,
        Uuid::new_v4().to_string(),
        AUD_USER,
        None,
        None,
        Some(client_id),
        session,
        &[],
    )
    .unwrap()
}

// ---------------------------------------------------------------------------
// The happy path
// ---------------------------------------------------------------------------

#[actix_web::test]
async fn an_exchange_narrows_the_subjects_scopes() {
    let f = setup().await;
    let app = test_app!(f);

    let extra = format!("{}&scope=read", subject_params(&f, &["read", "write"]));
    let (status, body) = exchange!(app, f, f.client_id, f.client_secret, extra);

    assert_eq!(status, 200, "exchange returned {body:?}");
    assert!(!body["access_token"].as_str().unwrap().is_empty());
    assert_eq!(body["scope"], "read");
    assert_eq!(body["token_type"], "Bearer");
    // RFC 8693 §2.2.1 makes this mandatory: a client that asked for one token
    // type and got another must be able to tell.
    assert_eq!(body["issued_token_type"], TOKEN_TYPE_ACCESS_TOKEN);
    // A refresh token would let the holder outlive the subject token
    // indefinitely — the lifetime cap, defeated.
    assert!(
        body.get("refresh_token").is_none(),
        "an exchange must never issue a refresh token: {body:?}"
    );
}

#[actix_web::test]
async fn omitting_scope_inherits_the_subjects_own() {
    let f = setup().await;
    let app = test_app!(f);

    let (status, body) = exchange!(
        app,
        f,
        f.client_id,
        f.client_secret,
        subject_params(&f, &["read", "write"])
    );
    assert_eq!(status, 200, "exchange returned {body:?}");
    let granted: Vec<&str> = body["scope"].as_str().unwrap().split(' ').collect();
    assert!(granted.contains(&"read") && granted.contains(&"write"));
}

// ---------------------------------------------------------------------------
// Narrowing — the rule the whole feature exists to preserve
// ---------------------------------------------------------------------------

#[actix_web::test]
async fn a_scope_the_subject_does_not_hold_is_refused() {
    let f = setup().await;
    let app = test_app!(f);

    // The client is registered for `write`; the subject token is not.
    let extra = format!("{}&scope=write", subject_params(&f, &["read"]));
    let (status, body) = exchange!(app, f, f.client_id, f.client_secret, extra);

    assert_eq!(status, 400);
    // Refused, not silently narrowed to nothing: a quietly-dropped scope
    // produces a token that works for some calls and not others, and the
    // caller finds out at the second service.
    assert_eq!(body["error"], "invalid_scope");
}

#[actix_web::test]
async fn the_clients_registration_bounds_a_broader_subject_token() {
    let f = setup().await;
    let app = test_app!(f);

    // The headline case: the subject holds `admin`, the client does not.
    // A compromised low-privilege service holding an admin's token must not
    // be able to mint an admin token.
    let extra = format!("{}&scope=admin", subject_params(&f, &["read", "admin"]));
    let (status, body) = exchange!(app, f, f.client_id, f.client_secret, extra);

    assert_eq!(status, 400);
    assert_eq!(body["error"], "invalid_scope");
}

#[actix_web::test]
async fn an_exchanged_token_never_outlives_its_subject() {
    let f = setup().await;
    let app = test_app!(f);

    let (status, body) = exchange!(
        app,
        f,
        f.client_id,
        f.client_secret,
        subject_params(&f, &["read"])
    );
    assert_eq!(status, 200, "exchange returned {body:?}");

    // The subject was minted with the config lifetime, so the exchanged token
    // can be at most that — never more. Without the cap an exchange launders
    // lifetime: hold a token briefly, exchange it, hold the result for the
    // full window.
    let expires_in = body["expires_in"].as_u64().unwrap();
    assert!(
        expires_in <= f.auth.access_token_lifetime_secs,
        "exchanged token lives {expires_in}s, longer than its subject's \
         {}s ceiling",
        f.auth.access_token_lifetime_secs
    );
    assert!(expires_in > 0);
}

// ---------------------------------------------------------------------------
// Delegation: the actor must be the exchanging client's (#518)
// ---------------------------------------------------------------------------

/// The exchanging client's own client-credentials token is an actor it may
/// name, and `act.sub` is that token's `sub` — the client's `client_id`.
#[actix_web::test]
async fn an_actor_token_issued_to_the_exchanging_client_is_named_in_act() {
    let f = setup().await;
    let app = test_app!(f);

    let (status, body) = exchange!(
        app,
        f,
        f.client_id,
        f.client_secret,
        subject_params(&f, &["read"])
    );
    assert_eq!(status, 200, "exchange returned {body:?}");
    let claims = decode_claims(body["access_token"].as_str().unwrap());
    assert_eq!(claims["sub"], f.user_id.to_string());
    assert_eq!(claims["act"]["sub"], f.client_id.as_str(), "{claims}");

    // A user token from this client's own code grant carries the client in
    // its `client_id` claim, and is accepted too; `act.sub` is its `sub`.
    let actor = code_grant_token(&f, &f.client_id);
    let (status, body) = exchange!(
        app,
        f,
        f.client_id,
        f.client_secret,
        actor_params(&f, &["read"], &actor)
    );
    assert_eq!(status, 200, "exchange returned {body:?}");
    let claims = decode_claims(body["access_token"].as_str().unwrap());
    assert_eq!(claims["act"]["sub"], f.user_id.to_string(), "{claims}");
}

/// P23W1-06: a valid same-tenant token issued to **another** client — the
/// kind an MCP server receives by design — does not name the actor. Before
/// #518 its `sub` went into `act` and the exchange answered `200`.
#[actix_web::test]
async fn an_actor_token_issued_to_another_client_is_refused() {
    let f = setup().await;
    let app = test_app!(f);

    let foreign_cc = issue_client_credentials_token(
        &f.imp_client_id,
        f.tenant_id,
        f.org_id,
        &["read".to_owned()],
        &f.auth,
    )
    .unwrap();
    let foreign_code = code_grant_token(&f, &f.imp_client_id);
    for actor in [foreign_cc, foreign_code] {
        let (status, body) = exchange!(
            app,
            f,
            f.client_id,
            f.client_secret,
            actor_params(&f, &["read"], &actor)
        );
        assert_eq!(status, 400, "body was {body:?}");
        assert_eq!(body["error"], "invalid_request");
        assert_eq!(
            body["error_description"], "actor_token was not issued to the exchanging client",
            "{body}"
        );
    }
}

/// A token that names no client at all — a console sign-in, or a service
/// account's — was not issued to the exchanging client either, and is refused
/// the same way: the exchanging client cannot show it acts as that party.
#[actix_web::test]
async fn an_actor_token_naming_no_client_is_refused() {
    let f = setup().await;
    let app = test_app!(f);

    let console = subject_token(&f, &["read"]);
    // `axiam:m2m` like a client's, but its `sub` is the account's UUID.
    let service_account = issue_service_account_client_credentials_token(
        Uuid::new_v4(),
        f.tenant_id,
        f.org_id,
        &[],
        &f.auth,
    )
    .unwrap();
    for actor in [console, service_account] {
        let (status, body) = exchange!(
            app,
            f,
            f.client_id,
            f.client_secret,
            actor_params(&f, &["read"], &actor)
        );
        assert_eq!(status, 400, "body was {body:?}");
        assert_eq!(body["error"], "invalid_request");
    }
}

// ---------------------------------------------------------------------------
// G-D (#819): `client_id` on exchanged tokens, and never as an actor
// ---------------------------------------------------------------------------

/// RFC 7662 introspection of `token`, authenticated as `client_id`.
macro_rules! introspect {
    ($app:expr, $f:expr, $client_id:expr, $secret:expr, $token:expr) => {{
        let req = test::TestRequest::post()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri(&format!("/oauth2/introspect?tenant_id={}", $f.tenant_id))
            .insert_header(("content-type", "application/x-www-form-urlencoded"))
            .set_payload(format!(
                "token={}&client_id={}&client_secret={}",
                $token, $client_id, $secret
            ))
            .to_request();
        let resp = test::call_service(&$app, req).await;
        assert_eq!(resp.status().as_u16(), 200, "introspection status");
        let json: Value = test::read_body_json(resp).await;
        json
    }};
}

/// RFC 9068 §2.2 makes `client_id` REQUIRED on a JWT access token; before
/// #819 an exchanged token had none. Both B3 shapes — delegation and
/// impersonation — now name the client that ran the exchange, carry the
/// `axiam_exchanged` marker, still come with no refresh token, and
/// introspection reports the `client_id`.
#[actix_web::test]
async fn an_exchanged_token_names_the_exchanging_client() {
    let f = setup().await;
    let app = test_app!(f);

    let cases = [
        (
            f.client_id.as_str(),
            f.client_secret.as_str(),
            subject_params(&f, &["read"]),
        ),
        (
            f.imp_client_id.as_str(),
            f.imp_client_secret.as_str(),
            subject_only_params(&f, &["read"]),
        ),
    ];
    for (client_id, secret, params) in cases {
        let (status, body) = exchange!(app, f, client_id, secret, params);
        assert_eq!(status, 200, "exchange status for {client_id}");
        assert!(
            body.get("refresh_token").is_none(),
            "an exchange never issues a refresh token"
        );
        let token = body["access_token"].as_str().unwrap();
        let claims = decode_claims(token);
        assert_eq!(claims["client_id"], client_id, "client_id claim");
        assert_eq!(claims["axiam_exchanged"], true, "exchange marker");
        assert_eq!(
            claims["sub"],
            f.user_id.to_string(),
            "sub is still the user"
        );

        let introspected = introspect!(app, f, client_id, secret, token);
        assert_eq!(introspected["active"], true);
        assert_eq!(
            introspected["client_id"], client_id,
            "introspected client_id"
        );
        assert!(
            introspected.get("axiam_exchanged").is_none(),
            "the marker is a token claim, not an introspection member"
        );
    }
}

/// G-D regression for #518 (D-5). The rule (`actor_token_client`): an
/// `actor_token` is accepted only if the token itself shows it was issued to
/// the exchanging client — its RFC 9068 `client_id` is that client, or it is
/// that client's own client-credentials token (`axiam:m2m`, `sub` = the
/// client) — and **a token minted by a token exchange never is**, even though
/// since #819 it carries the exchanging client's `client_id`.
///
/// Without that last clause the client reopens #518 in two requests: a token
/// issued to ANOTHER client (refused as an actor directly) is exchanged as the
/// SUBJECT — a delegation with the client's own client-credentials actor —
/// and the result, which names this client, is then presented as the
/// `actor_token`, writing the foreign token's `sub` into `act`. The probe that
/// found this answered 200 with `act.sub` = that user. Refused here for both
/// B3 shapes, each presented by the very client it was issued to.
#[actix_web::test]
async fn an_exchanged_token_is_refused_as_an_actor_even_by_its_own_client() {
    let f = setup().await;
    let app = test_app!(f);

    // Step 0: the foreign token is refused as an actor directly (#518).
    let foreign_code = code_grant_token(&f, &f.imp_client_id);
    let (status, _) = exchange!(
        app,
        f,
        f.client_id,
        f.client_secret,
        actor_params(&f, &["read"], &foreign_code)
    );
    assert_eq!(status, 400, "direct use of a foreign actor token");

    // Step 1a: launder it through a delegation exchange as the SUBJECT.
    let laundering = format!(
        "&subject_token={}&subject_token_type={}&actor_token={}&actor_token_type={}&scope=read",
        foreign_code,
        enc(TOKEN_TYPE_ACCESS_TOKEN),
        own_actor_token(&f),
        enc(TOKEN_TYPE_ACCESS_TOKEN)
    );
    let (status, body) = exchange!(app, f, f.client_id, f.client_secret, laundering);
    assert_eq!(status, 200, "delegation exchange status");
    let delegated = body["access_token"].as_str().unwrap().to_owned();
    assert_eq!(decode_claims(&delegated)["client_id"], f.client_id.as_str());

    // Step 1b: an impersonation exchange, by the client holding that grant.
    let (status, body) = exchange!(
        app,
        f,
        f.imp_client_id,
        f.imp_client_secret,
        subject_only_params(&f, &["read"])
    );
    assert_eq!(status, 200, "impersonation exchange status");
    let impersonated = body["access_token"].as_str().unwrap().to_owned();
    let claims = decode_claims(&impersonated);
    assert_eq!(claims["client_id"], f.imp_client_id.as_str());
    assert!(claims.get("act").is_none(), "impersonation carries no act");

    // Step 2: each presented as the actor by its OWN exchanging client, and
    // by the other client, is refused with #518's description.
    let attempts = [
        (&delegated, f.client_id.as_str(), f.client_secret.as_str()),
        (
            &delegated,
            f.imp_client_id.as_str(),
            f.imp_client_secret.as_str(),
        ),
        (
            &impersonated,
            f.imp_client_id.as_str(),
            f.imp_client_secret.as_str(),
        ),
        (
            &impersonated,
            f.client_id.as_str(),
            f.client_secret.as_str(),
        ),
    ];
    for (actor, client_id, secret) in attempts {
        let (status, body) = exchange!(
            app,
            f,
            client_id,
            secret,
            actor_params(&f, &["read"], actor)
        );
        assert_eq!(
            status, 400,
            "exchanged actor token presented by {client_id}"
        );
        assert_eq!(body["error"], "invalid_request");
        assert_eq!(
            body["error_description"], "actor_token was not issued to the exchanging client",
            "error description for {client_id}"
        );
    }
}

// ---------------------------------------------------------------------------
// Impersonation
// ---------------------------------------------------------------------------

#[actix_web::test]
async fn impersonation_is_refused_without_the_grant() {
    let f = setup().await;
    let app = test_app!(f);

    // No actor_token means impersonation. This client does not hold the
    // grant, so it must be REFUSED rather than silently downgraded to
    // delegation — a downgrade would hand back a token that is not the one
    // the caller asked for.
    let (status, body) = exchange!(
        app,
        f,
        f.client_id,
        f.client_secret,
        subject_only_params(&f, &["read"])
    );
    assert_eq!(status, 400);
    assert_eq!(body["error"], "unauthorized_client");
}

#[actix_web::test]
async fn impersonation_succeeds_for_a_client_that_holds_the_grant() {
    let f = setup().await;
    let app = test_app!(f);

    let (status, body) = exchange!(
        app,
        f,
        f.imp_client_id,
        f.imp_client_secret,
        subject_only_params(&f, &["read"])
    );
    assert_eq!(status, 200, "exchange returned {body:?}");
    assert!(!body["access_token"].as_str().unwrap().is_empty());
}

/// H-091 — a user under a failed-login lockout cannot exchange its own live
/// token, as subject of an impersonation or of a delegation.
#[actix_web::test]
async fn a_locked_out_subject_is_refused() {
    let f = setup().await;
    SurrealUserRepository::new(f.db.clone())
        .update(
            f.tenant_id,
            f.user_id,
            UpdateUser {
                locked_until: Some(Some(chrono::Utc::now() + chrono::Duration::hours(1))),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let app = test_app!(f);

    for (client, secret, extra) in [
        (
            &f.imp_client_id,
            &f.imp_client_secret,
            subject_only_params(&f, &["read"]),
        ),
        (
            &f.client_id,
            &f.client_secret,
            subject_params(&f, &["read"]),
        ),
    ] {
        let (status, body) = exchange!(app, f, client, secret, extra);
        assert_eq!(status, 400, "{body:?}");
        assert_eq!(body["error"], "invalid_grant", "{body:?}");
    }
}

// ---------------------------------------------------------------------------
// Client authentication and grant registration
// ---------------------------------------------------------------------------

#[actix_web::test]
async fn the_exchanging_client_must_authenticate() {
    let f = setup().await;
    let app = test_app!(f);

    let extra = subject_params(&f, &["read"]);
    let (status, body) = exchange!(app, f, f.client_id, "the-wrong-secret", extra);
    assert_eq!(status, 401, "body was {body:?}");
    assert_eq!(body["error"], "invalid_client");
}

#[actix_web::test]
async fn an_unknown_client_is_indistinguishable_from_a_wrong_secret() {
    let f = setup().await;
    let app = test_app!(f);

    let extra = subject_params(&f, &["read"]);
    let (unknown_status, unknown) = exchange!(app, f, "oa_does_not_exist", "whatever", extra);
    let extra = subject_params(&f, &["read"]);
    let (wrong_status, wrong) = exchange!(app, f, f.client_id, "the-wrong-secret", extra);

    // Identical code AND description, so the endpoint cannot be used to probe
    // which client ids exist (SEC-086).
    assert_eq!(unknown_status, wrong_status);
    assert_eq!(unknown["error"], wrong["error"]);
    assert_eq!(unknown["error_description"], wrong["error_description"]);
}

// ---------------------------------------------------------------------------
// Audience
// ---------------------------------------------------------------------------

#[actix_web::test]
async fn an_unregistered_audience_is_invalid_target() {
    let f = setup().await;
    let app = test_app!(f);

    let extra = format!(
        "{}&audience={}",
        subject_params(&f, &["read"]),
        enc("https://someone-elses.internal")
    );
    let (status, body) = exchange!(app, f, f.client_id, f.client_secret, extra);

    assert_eq!(status, 400);
    // Its own code rather than invalid_request: the target is well-formed, it
    // is simply not this client's to address. An unconstrained `aud` would be
    // the mesh equivalent of an open redirect.
    assert_eq!(body["error"], "invalid_target");
}

#[actix_web::test]
async fn a_registered_audience_is_accepted() {
    let f = setup().await;
    let app = test_app!(f);

    let extra = format!(
        "{}&audience={}",
        subject_params(&f, &["read"]),
        enc("https://orders.internal")
    );
    let (status, body) = exchange!(app, f, f.client_id, f.client_secret, extra);
    assert_eq!(status, 200, "exchange returned {body:?}");
}

#[actix_web::test]
async fn axiams_own_audiences_are_always_addressable() {
    let f = setup().await;
    let app = test_app!(f);

    // Narrowing a user token to an M2M one is the common mesh case; refusing
    // it would make the feature unable to express its main use.
    let extra = format!(
        "{}&audience={}",
        subject_params(&f, &["read"]),
        enc(AUD_M2M)
    );
    let (status, body) = exchange!(app, f, f.client_id, f.client_secret, extra);
    assert_eq!(status, 200, "exchange returned {body:?}");
}

#[actix_web::test]
async fn narrowing_to_the_machine_audience_keeps_sub_and_sub_kind_consistent() {
    // SEC-088. The `sub_kind` claim is the instruction for how to read `sub`:
    // `AuthenticatedServiceAccount` documents `oauth2_client` as meaning `sub`
    // IS an OAuth2 client id (`oa_…`). An earlier revision rewrote `sub_kind`
    // to `oauth2_client` whenever the target audience was `axiam:m2m` while
    // leaving `sub` as the user's UUID — the one pairing the contract says
    // cannot occur, aimed at whoever writes the first consumer.
    //
    // Asserted as a PAIR rather than on `sub_kind` alone: the property that
    // matters is that the two claims still agree, not that either has some
    // particular value.
    let f = setup().await;
    let app = test_app!(f);

    let extra = format!(
        "{}&audience={}",
        subject_params(&f, &["read"]),
        enc(AUD_M2M)
    );
    let (status, body) = exchange!(app, f, f.client_id, f.client_secret, extra);
    assert_eq!(status, 200, "exchange returned {body:?}");

    let token = body["access_token"].as_str().expect("access_token");
    let claims = decode_claims(token);
    assert_eq!(
        claims["sub"].as_str().unwrap(),
        f.user_id.to_string(),
        "the subject is still the user"
    );
    assert_eq!(
        claims["sub_kind"].as_str().unwrap(),
        "user",
        "the subject kind must still describe the subject, not the audience"
    );
    assert_eq!(claims["aud"].as_str().unwrap(), AUD_M2M);
}

#[actix_web::test]
async fn audience_and_resource_must_agree_when_both_are_given() {
    let f = setup().await;
    let app = test_app!(f);

    let extra = format!(
        "{}&audience={}&resource={}",
        subject_params(&f, &["read"]),
        enc("https://orders.internal"),
        enc("https://something-else.internal")
    );
    let (status, body) = exchange!(app, f, f.client_id, f.client_secret, extra);

    assert_eq!(status, 400);
    // Silently preferring one would make the request mean something the
    // caller did not write.
    assert_eq!(body["error"], "invalid_request");
}

// ---------------------------------------------------------------------------
// Malformed and cross-tenant inputs
// ---------------------------------------------------------------------------

#[actix_web::test]
async fn a_missing_subject_token_is_invalid_request() {
    let f = setup().await;
    let app = test_app!(f);
    let (status, body) = exchange!(app, f, f.client_id, f.client_secret, "");
    assert_eq!(status, 400);
    assert_eq!(body["error"], "invalid_request");
}

#[actix_web::test]
async fn an_unsupported_subject_token_type_is_refused() {
    let f = setup().await;
    let app = test_app!(f);

    let extra = format!(
        "&subject_token={}&subject_token_type={}",
        subject_token(&f, &["read"]),
        enc("urn:ietf:params:oauth:token-type:saml2")
    );
    let (status, body) = exchange!(app, f, f.client_id, f.client_secret, extra);
    assert_eq!(status, 400);
    assert_eq!(body["error"], "invalid_request");
}

/// Asking for a refresh token must fail, not quietly yield an access token.
///
/// This is the lifetime cap seen from the request side: the whole grant is
/// built on the exchanged token not outliving its subject, and a refresh token
/// is exactly the thing that would defeat it. Substituting an access token
/// would satisfy the response *shape* while answering a different question, and
/// the caller would find out when their refresh call 400s somewhere else.
#[actix_web::test]
async fn asking_for_a_refresh_token_is_refused_not_substituted() {
    let f = setup().await;
    let app = test_app!(f);

    let extra = format!(
        "{}&requested_token_type={}",
        subject_params(&f, &["read"]),
        enc("urn:ietf:params:oauth:token-type:refresh_token")
    );
    let (status, body) = exchange!(app, f, f.client_id, f.client_secret, extra);
    assert_eq!(status, 400, "returned {body:?}");
    assert_eq!(body["error"], "invalid_request");
}

/// Naming the type we do issue is accepted — the check refuses mismatches, it
/// does not refuse the parameter.
#[actix_web::test]
async fn explicitly_requesting_an_access_token_is_accepted() {
    let f = setup().await;
    let app = test_app!(f);

    let extra = format!(
        "{}&requested_token_type={}",
        subject_params(&f, &["read"]),
        enc(TOKEN_TYPE_ACCESS_TOKEN)
    );
    let (status, body) = exchange!(app, f, f.client_id, f.client_secret, extra);
    assert_eq!(status, 200, "returned {body:?}");
    assert_eq!(body["issued_token_type"], TOKEN_TYPE_ACCESS_TOKEN);
}

#[actix_web::test]
async fn a_garbage_subject_token_is_invalid_grant() {
    let f = setup().await;
    let app = test_app!(f);

    let extra = format!(
        "&subject_token=not.a.jwt&subject_token_type={}",
        enc(TOKEN_TYPE_ACCESS_TOKEN)
    );
    let (status, body) = exchange!(app, f, f.client_id, f.client_secret, extra);
    assert_eq!(status, 400);
    assert_eq!(body["error"], "invalid_grant");
}

#[actix_web::test]
async fn a_subject_token_from_another_tenant_is_invalid_grant() {
    let f = setup().await;
    let app = test_app!(f);

    // Same signing key, different tenant claim: the token verifies
    // cryptographically and must still be refused.
    let foreign = issue_access_token(
        f.user_id,
        Uuid::new_v4(),
        f.org_id,
        &["read".to_string()],
        &f.auth,
        Uuid::new_v4().to_string(),
        AUD_USER,
    )
    .unwrap();
    let extra = format!(
        "&subject_token={foreign}&subject_token_type={}",
        enc(TOKEN_TYPE_ACCESS_TOKEN)
    );
    let (status, body) = exchange!(app, f, f.client_id, f.client_secret, extra);

    assert_eq!(status, 400);
    // Deliberately the same answer as an invalid token: a caller learning
    // their token is valid SOMEWHERE ELSE is a tenant-enumeration signal.
    assert_eq!(body["error"], "invalid_grant");
}

// ---------------------------------------------------------------------------
// Discovery
// ---------------------------------------------------------------------------

#[actix_web::test]
async fn discovery_advertises_the_exchange_grant() {
    let f = setup().await;
    let app = test_app!(f);

    let req = test::TestRequest::get()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/.well-known/openid-configuration")
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);
    let body: Value = test::read_body_json(resp).await;

    let grants: Vec<String> =
        serde_json::from_value(body["grant_types_supported"].clone()).unwrap();
    assert!(
        grants.iter().any(|g| g == TOKEN_EXCHANGE_GRANT_TYPE),
        "discovery advertises {grants:?}, missing {TOKEN_EXCHANGE_GRANT_TYPE}"
    );
}

// ---------------------------------------------------------------------------
// SEC-096 — the profile gate and the binding decision reach this grant
// ---------------------------------------------------------------------------

/// A client registered for **DPoP-bound access tokens** that exchanges without
/// presenting a proof is refused, instead of receiving a plain bearer token.
///
/// This is the concrete shape of SEC-096's first consequence. Before the fix
/// the token-exchange grant `return`ed from `handlers::token` *above*
/// `dpop_from_request`, so no proof was ever verified on this path and neither
/// `fapi::enforce_token_request` nor `certificate_binding_for` was consulted —
/// which meant a client holding a `cnf.jkt`-bound token could exchange it and
/// get back an unconstrained token with the same subject and a subset of the
/// same scopes. `certificate_binding_for`'s own doc comment calls that silent
/// downgrade "the worst possible behaviour"; the exchange path did it by
/// omission.
///
/// Before the fix this returns `200`.
#[actix_web::test]
async fn a_binding_client_cannot_launder_its_constraint_away_through_an_exchange() {
    let f = setup().await;

    // Turn the exchanging client into one that requires DPoP binding. Written
    // through the repository rather than the admin API so the test is about
    // the token endpoint, not about registration validation.
    axiam_db::repository::SurrealOAuth2ClientRepository::new(f.db.clone())
        .update(
            f.tenant_id,
            client_row_id(&f).await,
            axiam_core::models::oauth2_client::UpdateOAuth2Client {
                dpop_bound_access_tokens: Some(true),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let app = test_app!(f);
    let (status, json) = exchange!(
        app,
        f,
        f.client_id,
        f.client_secret,
        subject_params(&f, &["read"])
    );

    assert_eq!(
        status, 401,
        "a client that registered binding and presented nothing must be refused, \
         not handed an unbound token: {json}"
    );
    assert_eq!(json["error"], "invalid_client");
}

/// The other half, and the one that protects every existing deployment: a
/// client that registered **no** binding is completely unaffected — same
/// status, same `token_type`, no `cnf`.
#[actix_web::test]
async fn an_unbound_client_sees_no_change_from_sec_096() {
    let f = setup().await;
    let app = test_app!(f);

    let (status, json) = exchange!(
        app,
        f,
        f.client_id,
        f.client_secret,
        subject_params(&f, &["read"])
    );

    assert_eq!(status, 200, "{json}");
    assert_eq!(json["token_type"], "Bearer");

    let claims =
        axiam_auth::token::decode_access_token(json["access_token"].as_str().unwrap(), &f.auth)
            .unwrap();
    assert!(
        claims.cnf.is_none(),
        "an unbound client's exchanged token must carry no confirmation claim"
    );
}

/// The exchanging client's row id, for the repository-level edit above.
async fn client_row_id(f: &Fixture) -> uuid::Uuid {
    use axiam_core::repository::OAuth2ClientRepository;
    axiam_db::repository::SurrealOAuth2ClientRepository::new(f.db.clone())
        .get_by_client_id(f.tenant_id, &f.client_id)
        .await
        .unwrap()
        .id
}

// ---------------------------------------------------------------------------
// T21.3 / D2 — the audience allow-list moves to `allowed_resources`
// ---------------------------------------------------------------------------

/// In-memory writer, so the deprecation warning can be asserted on rather than
/// assumed. The same shape `gdpr_audit_dlq_test.rs` and
/// `client_secret_basic_test.rs` already use.
#[derive(Clone)]
struct BufWriter(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for BufWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for BufWriter {
    type Writer = BufWriter;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// Everything logged since the first call, by every test of this binary.
///
/// Global, not `set_default`. tracing caches each callsite's interest for the
/// whole process. Several tests in this binary reach the same events, and when
/// one registered a callsite from a thread with no subscriber, the cache said
/// "nobody listens" and a thread-local subscriber never saw the event: it
/// failed about two runs in three, on 3.x and 4.0 alike. A global subscriber is
/// visible from every thread, so no ordering can disable the callsite. Nothing
/// else in this binary installs one.
fn captured_logs() -> Arc<std::sync::Mutex<Vec<u8>>> {
    static LOGS: std::sync::OnceLock<Arc<std::sync::Mutex<Vec<u8>>>> = std::sync::OnceLock::new();
    LOGS.get_or_init(|| {
        let captured = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(BufWriter(captured.clone()))
            .with_ansi(false)
            .finish();
        tracing::subscriber::set_global_default(subscriber)
            .expect("no other test in this binary installs a global subscriber");
        captured
    })
    .clone()
}

/// The `axiam::audit` lines about this fixture's client, oldest first.
fn audit_lines(f: &Fixture) -> Vec<String> {
    String::from_utf8(captured_logs().lock().unwrap().clone())
        .unwrap()
        .lines()
        .filter(|l| l.contains("axiam::audit") && l.contains(&f.client_id))
        .map(str::to_owned)
        .collect()
}

/// D2 — `allowed_resources` is the field that means "audiences this client may
/// address", and the exchange grant honours it.
///
/// Registered as a resource and **not** as a redirect URI, so a pass here
/// cannot come from the deprecated branch below.
#[actix_web::test]
async fn an_audience_registered_as_a_resource_is_accepted() {
    let f = setup().await;
    let app = test_app!(f);

    const TARGET: &str = "https://mcp.example.com/mcp";
    axiam_db::repository::SurrealOAuth2ClientRepository::new(f.db.clone())
        .update(
            f.tenant_id,
            client_row_id(&f).await,
            axiam_core::models::oauth2_client::UpdateOAuth2Client {
                allowed_resources: Some(vec![TARGET.into()]),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let extra = format!("{}&audience={}", subject_params(&f, &["read"]), enc(TARGET));
    let (status, body) = exchange!(app, f, f.client_id, f.client_secret, extra);
    assert_eq!(status, 200, "exchange returned {body:?}");
    assert_eq!(
        decode_claims(body["access_token"].as_str().unwrap())["aud"],
        TARGET
    );
}

/// D2's deprecation half. SEC-089's rule — a registered `redirect_uri` doubles
/// as a token audience — still works, because removing it outright would break
/// every deployment with a working exchange on the day they upgrade.
///
/// The warning is asserted, not assumed. It is the only thing that turns "this
/// still works" into "this still works and the operator has been told which
/// registrations to migrate", and a deprecation nobody is told about is a
/// deprecation that never ends.
#[actix_web::test]
async fn the_deprecated_redirect_uri_branch_still_works_and_says_so() {
    let captured = captured_logs();

    let f = setup().await;
    let app = test_app!(f);

    // `https://orders.internal` is this client's registered redirect URI
    // and is NOT in its (empty) `allowed_resources`.
    let extra = format!(
        "{}&audience={}",
        subject_params(&f, &["read"]),
        enc("https://orders.internal")
    );
    let (status, body) = exchange!(app, f, f.client_id, f.client_secret, extra);
    assert_eq!(
        status, 200,
        "the deprecated branch must still work: {body:?}"
    );

    // The global subscriber also hears the other tests that take this branch,
    // so look for the line naming THIS test's client, never just any line.
    let logs = String::from_utf8(captured.lock().unwrap().clone()).unwrap();
    let line = logs
        .lines()
        .find(|l| l.contains("DEPRECATED") && l.contains(&f.client_id))
        .unwrap_or_else(|| {
            panic!(
                "the redirect-URI branch must announce itself for client {}: {logs}",
                f.client_id
            )
        });
    assert!(
        line.contains("allowed_resources"),
        "and must name the remedy: {line}"
    );
    assert!(
        line.contains("https://orders.internal"),
        "and the registration to migrate: {line}"
    );
}

/// The union widens nothing: a target on neither list is still
/// `invalid_target`.
#[actix_web::test]
async fn a_target_on_neither_list_is_still_invalid_target() {
    let f = setup().await;
    let app = test_app!(f);

    let extra = format!(
        "{}&audience={}",
        subject_params(&f, &["read"]),
        enc("https://mcp.example.com/mcp")
    );
    let (status, body) = exchange!(app, f, f.client_id, f.client_secret, extra);
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"], "invalid_target");
}

// ---------------------------------------------------------------------------
// SB-18 (N17) — `token.pre_issue` on the same-domain exchange (audit D-3)
// ---------------------------------------------------------------------------

/// Every grant that mints an access token runs `token.pre_issue`; the
/// same-domain exchange mints one, so a reactor's veto refuses it.
#[actix_web::test]
async fn a_token_pre_issue_veto_refuses_the_same_domain_exchange() {
    let f = setup().await;
    let (gate, seen) = event_gate::denying(&["token.pre_issue"]);
    let app = test_app!(f, Some(gate));

    let extra = format!("{}&scope=read", subject_params(&f, &["read", "write"]));
    let (status, body) = exchange!(app, f, f.client_id, f.client_secret, extra);

    assert_eq!(status, 400, "a veto must refuse the exchange: {body:?}");
    assert_eq!(body["error"], "invalid_grant", "{body:?}");
    assert!(body.get("access_token").is_none(), "{body:?}");
    let calls = event_gate::calls(&seen, "token.pre_issue");
    assert_eq!(
        calls.len(),
        1,
        "the gate was not asked: {:?}",
        event_gate::events(&seen)
    );
    assert_eq!(calls[0]["sub"], f.user_id.to_string());
    assert_eq!(calls[0]["sub_kind"], "user");
    assert_eq!(calls[0]["client_id"], f.client_id);
    assert_eq!(calls[0]["scopes"], serde_json::json!(["read"]));
    assert!(
        event_gate::calls(&seen, "login.post_auth").is_empty(),
        "login.post_auth belongs to the external exchange, where the partner's \
         token is the credential; here the subject token already was a sign-in"
    );
}

/// The enrichment an allowing reactor writes reaches the exchanged token.
#[actix_web::test]
async fn a_token_pre_issue_patch_enriches_the_same_domain_exchange() {
    let f = setup().await;
    let (gate, _) = event_gate::enriching(&[("ext.region", "eu")]);
    let app = test_app!(f, Some(gate));

    let extra = format!("{}&scope=read", subject_params(&f, &["read", "write"]));
    let (status, body) = exchange!(app, f, f.client_id, f.client_secret, extra);

    assert_eq!(status, 200, "{body:?}");
    let claims = decode_claims(body["access_token"].as_str().unwrap());
    assert_eq!(claims["ext"]["region"], "eu", "{claims:?}");
}

// ---------------------------------------------------------------------------
// Wave-5 review F2 — the N3 rule on same-domain exchange: a user subject (or
// actor) must name a live session of an account that may still act, and the
// exchanged token ends with that session.
// ---------------------------------------------------------------------------

/// Invalidate the fixture user's session (a logout).
async fn log_out(f: &Fixture) {
    SurrealSessionRepository::new(f.db.clone())
        .invalidate(f.tenant_id, f.session_id)
        .await
        .unwrap();
}

/// A logged-out user's still-unexpired token buys no exchanged token, by
/// delegation or by impersonation.
#[actix_web::test]
async fn a_logged_out_subject_is_refused() {
    let f = setup().await;
    let app = test_app!(f);
    let delegation = subject_params(&f, &["read"]);
    let impersonation = subject_only_params(&f, &["read"]);
    log_out(&f).await;

    for (client_id, secret, params) in [
        (&f.client_id, &f.client_secret, delegation),
        (&f.imp_client_id, &f.imp_client_secret, impersonation),
    ] {
        let (status, body) = exchange!(app, f, client_id, secret, params);
        assert_eq!(
            status, 400,
            "a logged-out subject token was exchanged: {body}"
        );
        assert_eq!(body["error"], "invalid_grant", "{body}");
        assert!(body.get("access_token").is_none(), "{body}");
    }
}

/// A locked account's token buys nothing either.
#[actix_web::test]
async fn a_locked_subject_is_refused() {
    let f = setup().await;
    let app = test_app!(f);
    SurrealUserRepository::new(f.db.clone())
        .update(
            f.tenant_id,
            f.user_id,
            UpdateUser {
                status: Some(UserStatus::Locked),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let (status, body) = exchange!(
        app,
        f,
        f.client_id,
        f.client_secret,
        subject_params(&f, &["read"])
    );
    assert_eq!(
        status, 400,
        "a locked account's token was exchanged: {body}"
    );
    assert_eq!(body["error"], "invalid_grant", "{body}");
}

/// H-041: a user token is live only while it names a session of its own
/// subject. One naming another user's live session buys no exchanged token,
/// answered exactly as a logged-out user's, and introspects as inactive.
#[actix_web::test]
async fn a_token_naming_another_users_session_is_not_live() {
    let f = setup().await;
    let app = test_app!(f);
    let users = SurrealUserRepository::new(f.db.clone());
    let other = users
        .create(CreateUser {
            tenant_id: f.tenant_id,
            username: "mallory".into(),
            email: "mallory@example.test".into(),
            password: axiam_test_support::test_password(),
            metadata: None,
        })
        .await
        .unwrap();
    users
        .update(
            f.tenant_id,
            other.id,
            UpdateUser {
                status: Some(UserStatus::Active),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    // Mallory's subject, the seeded user's session.
    let mismatched = issue_access_token(
        other.id,
        f.tenant_id,
        f.org_id,
        &["read".to_owned()],
        &f.auth,
        f.session_id.to_string(),
        AUD_USER,
    )
    .unwrap();
    let params = |token: &str| {
        format!(
            "&subject_token={}&subject_token_type={}&scope=read",
            token,
            enc(TOKEN_TYPE_ACCESS_TOKEN)
        )
    };
    let own = subject_token(&f, &["read"]);

    let state = introspect!(app, f, f.client_id, f.client_secret, mismatched);
    let (status, refused) = exchange!(
        app,
        f,
        f.imp_client_id,
        f.imp_client_secret,
        params(&mismatched)
    );
    assert_eq!(
        (&state["active"], status),
        (&Value::Bool(false), 400),
        "introspection and exchange of a mismatched token: {refused}"
    );

    log_out(&f).await;
    let (_, logged_out) = exchange!(app, f, f.imp_client_id, f.imp_client_secret, params(&own));
    assert_eq!(refused, logged_out, "one answer for both");
}

/// H-026: a machine subject is held to the same rule. A disabled service
/// account's token, and a deleted client's, buy no new token, and introspection
/// reports each inactive at once rather than at its `exp`.
#[actix_web::test]
async fn a_disabled_accounts_and_a_deleted_clients_tokens_are_not_live() {
    let f = setup().await;
    let app = test_app!(f);
    let accounts = SurrealServiceAccountRepository::new(f.db.clone());
    let clients = SurrealOAuth2ClientRepository::new(f.db.clone());
    let (account, _secret) = accounts
        .create(CreateServiceAccount {
            tenant_id: f.tenant_id,
            name: "worker".into(),
            description: None,
        })
        .await
        .unwrap();
    let scopes = ["read".to_owned()];
    let account_token = issue_service_account_client_credentials_token(
        account.id,
        f.tenant_id,
        f.org_id,
        &scopes,
        &f.auth,
    )
    .unwrap();
    let client_token =
        issue_client_credentials_token(&f.imp_client_id, f.tenant_id, f.org_id, &scopes, &f.auth)
            .unwrap();
    let params = |subject: &str| {
        format!(
            "&subject_token={}&subject_token_type={}&actor_token={}&actor_token_type={}&scope=read",
            subject,
            enc(TOKEN_TYPE_ACCESS_TOKEN),
            own_actor_token(&f),
            enc(TOKEN_TYPE_ACCESS_TOKEN)
        )
    };
    let subjects = [
        ("service account", &account_token),
        ("client", &client_token),
    ];
    for (what, token) in subjects {
        let (status, body) = exchange!(app, f, f.client_id, f.client_secret, params(token));
        assert_eq!(status, 200, "a live {what}'s token: {body}");
        let state = introspect!(app, f, f.client_id, f.client_secret, token);
        assert_eq!(state["active"], true, "a live {what}'s token");
    }

    accounts
        .update(
            f.tenant_id,
            account.id,
            UpdateServiceAccount {
                status: Some(UserStatus::Inactive),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let client = clients
        .get_by_client_id(f.tenant_id, &f.imp_client_id)
        .await
        .unwrap();
    clients.delete(f.tenant_id, client.id).await.unwrap();

    let mut admitted = Vec::new();
    for (what, token) in subjects {
        let (status, body) = exchange!(app, f, f.client_id, f.client_secret, params(token));
        if status != 400 || body["error"] != "invalid_grant" {
            admitted.push(format!("{what}: exchange answered {status}"));
        }
        let state = introspect!(app, f, f.client_id, f.client_secret, token);
        if state["active"] != false {
            admitted.push(format!("{what}: introspected active"));
        }
    }
    assert!(admitted.is_empty(), "{admitted:?}");
}

/// #1112: a user's token issued through a client that has since been deleted,
/// and a service account's from before its secret was rotated, buy no new token
/// and are introspected inactive.
#[actix_web::test]
async fn a_token_through_a_deleted_client_or_from_before_a_rotation_is_not_live() {
    let f = setup().await;
    let app = test_app!(f);
    let accounts = SurrealServiceAccountRepository::new(f.db.clone());
    let clients = SurrealOAuth2ClientRepository::new(f.db.clone());
    let (account, _secret) = accounts
        .create(CreateServiceAccount {
            tenant_id: f.tenant_id,
            name: "worker".into(),
            description: None,
        })
        .await
        .unwrap();
    let account_token = issue_service_account_client_credentials_token(
        account.id,
        f.tenant_id,
        f.org_id,
        &["read".to_owned()],
        &f.auth,
    )
    .unwrap();
    let params = |subject: &str| {
        format!(
            "&subject_token={}&subject_token_type={}&actor_token={}&actor_token_type={}&scope=read",
            subject,
            enc(TOKEN_TYPE_ACCESS_TOKEN),
            own_actor_token(&f),
            enc(TOKEN_TYPE_ACCESS_TOKEN)
        )
    };
    let subjects = [
        ("client", code_grant_token(&f, &f.imp_client_id)),
        ("rotation", account_token),
    ];
    for (what, token) in &subjects {
        let (status, body) = exchange!(app, f, f.client_id, f.client_secret, params(token));
        assert_eq!(status, 200, "{what}: {body}");
        let state = introspect!(app, f, f.client_id, f.client_secret, token);
        assert_eq!(state["active"], true, "{what}");
    }

    let client = clients
        .get_by_client_id(f.tenant_id, &f.imp_client_id)
        .await
        .unwrap();
    clients.delete(f.tenant_id, client.id).await.unwrap();
    accounts
        .rotate_secret(f.tenant_id, account.id)
        .await
        .unwrap();

    let mut admitted = Vec::new();
    for (what, token) in &subjects {
        let (status, body) = exchange!(app, f, f.client_id, f.client_secret, params(token));
        if status != 400 || body["error"] != "invalid_grant" {
            admitted.push(format!("{what}: exchange answered {status}"));
        }
        let state = introspect!(app, f, f.client_id, f.client_secret, token);
        if state["active"] != false {
            admitted.push(format!("{what}: introspected active"));
        }
    }
    assert!(admitted.is_empty(), "{admitted:?}");
}

/// #1112: a secret rotated while a reactor holds up the answer ends the sign-in
/// with the old secret and the exchange of an old token. Both would otherwise
/// issue a token later than the rotation, which nothing would end.
#[actix_web::test]
async fn a_rotation_while_a_reactor_answers_ends_what_the_old_secret_started() {
    let f = setup().await;
    let accounts = SurrealServiceAccountRepository::new(f.db.clone());
    let (account, secret) = accounts
        .create(CreateServiceAccount {
            tenant_id: f.tenant_id,
            name: "worker".into(),
            description: None,
        })
        .await
        .unwrap();
    let subject = || {
        issue_service_account_client_credentials_token(
            account.id,
            f.tenant_id,
            f.org_id,
            &["read".to_owned()],
            &f.auth,
        )
        .unwrap()
    };
    let (tenant_id, id) = (f.tenant_id, account.id);
    let rotate = {
        let accounts = accounts.clone();
        move || {
            let accounts = accounts.clone();
            async move {
                accounts.rotate_secret(tenant_id, id).await.unwrap();
                // Past the second the rotation still covers by itself.
                tokio::time::sleep(std::time::Duration::from_millis(2_100)).await;
            }
        }
    };
    let (gate, _) = event_gate::meanwhile("token.pre_issue", rotate);
    let app = test_app!(f, Some(gate));

    let params = format!(
        "&subject_token={}&subject_token_type={}&actor_token={}&actor_token_type={}&scope=read",
        subject(),
        enc(TOKEN_TYPE_ACCESS_TOKEN),
        own_actor_token(&f),
        enc(TOKEN_TYPE_ACCESS_TOKEN)
    );
    // The sign-in first: the exchange's rotation ends the first secret.
    let body = format!(
        "grant_type=client_credentials&client_id={}&client_secret={secret}",
        account.client_id
    );
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!("/oauth2/token?tenant_id={}", f.tenant_id))
        .insert_header(("content-type", "application/x-www-form-urlencoded"))
        .set_payload(body)
        .to_request();
    let resp = test::call_service(&app, req).await;
    let status = resp.status().as_u16();
    let body: Value = test::read_body_json(resp).await;
    assert_eq!((status, &body["error"]), (401, &json!("invalid_client")));

    let fresh = params.replacen(
        params.split('&').nth(1).unwrap(),
        &format!("subject_token={}", subject()),
        1,
    );
    let (status, body) = exchange!(app, f, f.client_id, f.client_secret, fresh);
    assert_eq!((status, &body["error"]), (400, &json!("invalid_grant")));
}

/// A client's user token that names no session (the device grant's shape)
/// cannot show it is live, so it is not exchanged.
#[actix_web::test]
async fn a_user_subject_naming_no_session_is_refused() {
    let f = setup().await;
    let app = test_app!(f);
    let sessionless = client_user_token(&f, &f.client_id, None);
    let params = format!(
        "&subject_token={}&subject_token_type={}&actor_token={}&actor_token_type={}&scope=read",
        sessionless,
        enc(TOKEN_TYPE_ACCESS_TOKEN),
        own_actor_token(&f),
        enc(TOKEN_TYPE_ACCESS_TOKEN)
    );
    let (status, body) = exchange!(app, f, f.client_id, f.client_secret, params);
    assert_eq!(
        status, 400,
        "a sessionless user token was exchanged: {body}"
    );
    assert_eq!(body["error"], "invalid_grant", "{body}");
}

/// A delegation's user actor is held to the same rule: a logged-out user's
/// code-grant token is not an actor.
#[actix_web::test]
async fn a_logged_out_user_actor_is_refused() {
    let f = setup().await;
    let app = test_app!(f);
    // The subject is the exchanging client's own machine token (no session to
    // check); the actor is the user's code-grant token for that client.
    let actor = code_grant_token(&f, &f.client_id);
    let params = format!(
        "&subject_token={}&subject_token_type={}&actor_token={}&actor_token_type={}&scope=read",
        own_actor_token(&f),
        enc(TOKEN_TYPE_ACCESS_TOKEN),
        actor,
        enc(TOKEN_TYPE_ACCESS_TOKEN)
    );
    let (status, body) = exchange!(app, f, f.client_id, f.client_secret, params.clone());
    assert_eq!(status, 200, "the live actor is accepted: {body}");

    log_out(&f).await;
    let (status, body) = exchange!(app, f, f.client_id, f.client_secret, params);
    assert_eq!(status, 400, "a logged-out actor was accepted: {body}");
    assert_eq!(body["error"], "invalid_grant", "{body}");
}

/// The exchanged token names the subject's session as `sid`, so it ends with
/// that session (introspection reports it inactive at once) instead of living
/// to its `exp`.
#[actix_web::test]
async fn an_exchanged_token_ends_with_the_subjects_session() {
    let f = setup().await;
    let app = test_app!(f);
    let (status, body) = exchange!(
        app,
        f,
        f.imp_client_id,
        f.imp_client_secret,
        subject_only_params(&f, &["read"])
    );
    assert_eq!(status, 200, "{body}");
    let token = body["access_token"].as_str().unwrap().to_owned();
    assert_eq!(
        decode_claims(&token)["sid"],
        f.session_id.to_string(),
        "the exchanged token must carry the subject's session"
    );
    assert_eq!(
        introspect!(app, f, f.imp_client_id, f.imp_client_secret, token)["active"],
        true
    );

    log_out(&f).await;
    assert_eq!(
        introspect!(app, f, f.imp_client_id, f.imp_client_secret, token)["active"],
        false,
        "an exchanged token must not outlive the session it rests on"
    );
}

/// With a session the exchanged token is still minted for a client
/// (`client_id`), so an approval surface refuses it as it refuses every token
/// a client holds (F1: it gains no console reach).
#[actix_web::test]
async fn an_exchanged_token_is_not_a_console_sign_in() {
    let f = setup().await;
    let app = test_app!(f);
    let (status, body) = exchange!(
        app,
        f,
        f.imp_client_id,
        f.imp_client_secret,
        subject_only_params(&f, &["read"])
    );
    assert_eq!(status, 200, "{body}");
    let token = body["access_token"].as_str().unwrap().to_owned();

    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/api/v1/auth/mfa/enroll")
        .insert_header(("Authorization", format!("Bearer {token}")))
        .to_request();
    let status = test::call_service(&app, req).await.status().as_u16();
    assert_eq!(
        status, 403,
        "an exchanged token reached a console-sign-in-only route"
    );
}

/// An RPT carries UMA permissions, not a sign-in: it buys no exchanged token
/// and names no actor. Its session is live here, so the refusal is the RPT's.
#[actix_web::test]
async fn an_rpt_is_neither_a_subject_nor_an_actor() {
    let f = setup().await;
    let app = test_app!(f);
    let permissions = || {
        vec![axiam_core::models::uma::RptPermission {
            resource_id: Uuid::new_v4(),
            resource_scopes: vec!["read".into()],
            exp: chrono::Utc::now().timestamp() + 300,
        }]
    };
    let rpt = axiam_auth::token::issue_rpt(
        f.user_id,
        f.tenant_id,
        f.org_id,
        permissions(),
        300,
        Some(f.session_id),
        &f.auth,
        None,
    )
    .unwrap();

    let as_subject = |actor: String| {
        format!(
            "&subject_token={rpt}&subject_token_type={0}&actor_token={actor}&actor_token_type={0}",
            enc(TOKEN_TYPE_ACCESS_TOKEN)
        )
    };
    let cases = [
        ("subject", as_subject(own_actor_token(&f))),
        ("actor", actor_params(&f, &["read"], &rpt)),
    ];
    for (role, params) in cases {
        let (status, body) = exchange!(app, f, f.client_id, f.client_secret, params);
        assert_eq!(status, 400, "an RPT was accepted as {role}: {body}");
        assert_eq!(body["error"], "invalid_grant", "an RPT as {role}: {body}");
    }
}

/// The refused-account audit rows of the tenant, as `(account, metadata)`.
async fn refused_account_rows(f: &Fixture) -> Vec<(Option<Uuid>, Value)> {
    axiam_db::SurrealAuditLogRepository::new(f.db.clone())
        .list(
            f.tenant_id,
            axiam_core::repository::AuditLogFilter {
                action: Some(AUDIT_LOGIN_REFUSED_ACCOUNT_STATUS.into()),
                ..Default::default()
            },
            Default::default(),
        )
        .await
        .unwrap()
        .items
        .into_iter()
        .map(|row| (row.resource_id, row.metadata))
        .collect()
}

/// S2 review A, L2 and L3 — the account behind a user actor is held to the rule
/// of a subject's, a failed-login lockout included, and each refusal for the
/// account's sake leaves the one audit row a refused sign-in leaves. The
/// caller learns nothing it did not learn before.
#[actix_web::test]
async fn a_refused_account_is_recorded_whether_subject_or_actor() {
    let locked_out = UpdateUser {
        locked_until: Some(Some(chrono::Utc::now() + chrono::Duration::hours(1))),
        ..Default::default()
    };
    let disabled = UpdateUser {
        status: Some(UserStatus::Inactive),
        ..Default::default()
    };
    for (update, recorded) in [(locked_out, "locked"), (disabled, "inactive")] {
        let f = setup().await;
        let app = test_app!(f);
        let as_actor = format!(
            "&subject_token={}&subject_token_type={}&actor_token={}&actor_token_type={}&scope=read",
            own_actor_token(&f),
            enc(TOKEN_TYPE_ACCESS_TOKEN),
            code_grant_token(&f, &f.client_id),
            enc(TOKEN_TYPE_ACCESS_TOKEN)
        );
        let as_subject = subject_params(&f, &["read"]);
        for params in [&as_actor, &as_subject] {
            let (status, body) = exchange!(app, f, f.client_id, f.client_secret, params.clone());
            assert_eq!(status, 200, "{recorded}, before: {body}");
        }
        SurrealUserRepository::new(f.db.clone())
            .update(f.tenant_id, f.user_id, update)
            .await
            .unwrap();

        for (params, path) in [
            (as_actor, "token_exchange_actor"),
            (as_subject, "token_exchange_subject"),
        ] {
            let before = refused_account_rows(&f).await.len();
            let (status, body) = exchange!(app, f, f.client_id, f.client_secret, params);
            assert_eq!(status, 400, "{path}: {body}");
            assert_eq!(body["error"], "invalid_grant");
            assert_eq!(body["error_description"], "subject token is not valid");
            let rows = refused_account_rows(&f).await;
            assert_eq!(rows.len(), before + 1, "{path}: one row");
            assert!(
                rows.contains(&(
                    Some(f.user_id),
                    serde_json::json!({ "status": recorded, "path": path })
                )),
                "{path}: the row names the account and the path"
            );
        }
    }
}

/// Only a refusal for the account's sake is recorded so: a logged-out session
/// says nothing about the account.
#[actix_web::test]
async fn a_logged_out_subject_leaves_no_refused_account_row() {
    let f = setup().await;
    let app = test_app!(f);
    log_out(&f).await;
    let params = subject_params(&f, &["read"]);
    let (status, body) = exchange!(app, f, f.client_id, f.client_secret, params);
    assert_eq!(status, 400, "{body}");
    assert!(refused_account_rows(&f).await.is_empty());
}

// ---------------------------------------------------------------------------
// H-149 — the end user's address, as the calling backend states it
// ---------------------------------------------------------------------------

/// It is recorded in canonical form beside the backend's own address, in the
/// audit event and in what the reactor sees, and is in no token.
#[actix_web::test]
async fn a_stated_client_ip_is_recorded_as_unverified() {
    captured_logs();
    let f = setup().await;
    let (gate, seen) = event_gate::allowing();
    let app = test_app!(f, Some(gate));
    let params = subject_params(&f, &["read"]);
    for (stated, recorded) in [
        ("203.0.113.9", "203.0.113.9"),
        ("2001%3ADB8%3A0%3A0%3A0%3A0%3A0%3A9", "2001:db8::9"),
        ("%3A%3Affff%3A203.0.113.9", "203.0.113.9"),
        ("10.0.0.7", "10.0.0.7"),
    ] {
        let extra = format!("{params}&axiam_client_ip={stated}");
        let (status, body) = exchange!(app, f, f.client_id, f.client_secret, extra);
        assert_eq!(status, 200, "{stated}: {body}");
        let claims = decode_claims(body["access_token"].as_str().unwrap()).to_string();
        assert!(!claims.contains(recorded), "{claims}");
        assert!(!body.to_string().contains(recorded), "{body}");

        let payload = event_gate::calls(&seen, "token.pre_issue").pop().unwrap();
        assert_eq!(payload["client_ip_unverified"], recorded);
        let line = audit_lines(&f).pop().unwrap();
        assert!(
            line.contains(&format!("client_ip_unverified=\"{recorded}\"")),
            "{line}"
        );
    }

    // B10: with minimisation the log line has it as the audit row would. The
    // reactor is asked with the address it needs, and always was.
    let (gate, asked) = event_gate::allowing();
    let minimising = test_app!(f, Some(gate), true);
    let extra = format!("{params}&axiam_client_ip=203.0.113.9");
    let (status, body) = exchange!(minimising, f, f.client_id, f.client_secret, extra);
    assert_eq!(status, 200, "{body}");
    let payload = event_gate::calls(&asked, "token.pre_issue").pop().unwrap();
    assert_eq!(payload["client_ip_unverified"], "203.0.113.9");
    let line = audit_lines(&f).pop().unwrap();
    assert!(
        line.contains("client_ip_unverified=\"203.0.113.0/24\""),
        "{line}"
    );

    // Absent, not null, when it is not sent.
    let (status, body) = exchange!(app, f, f.client_id, f.client_secret, params);
    assert_eq!(status, 200, "{body}");
    let payload = event_gate::calls(&seen, "token.pre_issue").pop().unwrap();
    assert!(payload.get("client_ip_unverified").is_none(), "{payload}");
    let line = audit_lines(&f).pop().unwrap();
    assert!(!line.contains("client_ip_unverified"), "{line}");
}

/// Anything but one address, a repeated parameter included, is refused, but
/// only to a caller that authenticated.
#[actix_web::test]
async fn a_malformed_or_repeated_client_ip_is_refused_after_authentication() {
    let f = setup().await;
    let app = test_app!(f);
    let params = subject_params(&f, &["read"]);
    for stated in [
        "&axiam_client_ip=",
        "&axiam_client_ip=203.0.113.9%3A443",
        "&axiam_client_ip=%5B2001%3Adb8%3A%3A9%5D",
        "&axiam_client_ip=fe80%3A%3A1%25eth0",
        "&axiam_client_ip=203.0.113.9%2C10.0.0.7",
        "&axiam_client_ip=backend.example",
        "&axiam_client_ip=203.0.113.9&axiam_client_ip=203.0.113.9",
    ] {
        let extra = format!("{params}{stated}");
        let (status, body) = exchange!(app, f, f.client_id, f.client_secret, extra.clone());
        assert_eq!(status, 400, "{stated}: {body}");
        assert_eq!(body["error"], "invalid_request", "{stated}: {body}");
        assert_eq!(
            body["error_description"], "axiam_client_ip is not a valid IP address",
            "{stated}"
        );

        let (status, body) = exchange!(
            app,
            f,
            f.client_id,
            &axiam_test_support::other_password(),
            extra
        );
        assert_eq!(status, 401, "{stated}: {body}");
        assert_eq!(body["error"], "invalid_client", "{stated}");
    }
}

/// Every other grant treats it as the unknown parameter it is there.
#[actix_web::test]
async fn other_grants_ignore_a_client_ip() {
    captured_logs();
    let f = setup().await;
    let app = test_app!(f);
    let named = "198.51.100.177";
    let token = async |extra: &str| {
        let req = test::TestRequest::post()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri(&format!("/oauth2/token?tenant_id={}", f.tenant_id))
            .insert_header(("content-type", "application/x-www-form-urlencoded"))
            .set_payload(format!(
                "client_id={}&client_secret={}&{extra}",
                f.client_id, f.client_secret
            ))
            .to_request();
        let resp = test::call_service(&app, req).await;
        let status = resp.status().as_u16();
        let body: Value = test::read_body_json(resp).await;
        (
            status,
            body["error"].clone(),
            body["error_description"].clone(),
        )
    };
    let stated = format!("&axiam_client_ip={named}&axiam_client_ip={named}&axiam_client_ip=x");
    for grant in [
        "grant_type=client_credentials&scope=read",
        "grant_type=refresh_token&refresh_token=unknown",
        "grant_type=authorization_code&code=unknown&redirect_uri=https%3A%2F%2Forders.internal",
        "grant_type=no-such-grant",
    ] {
        let without = token(grant).await;
        assert_eq!(token(&format!("{grant}{stated}")).await, without, "{grant}");
    }
    let logs = String::from_utf8(captured_logs().lock().unwrap().clone()).unwrap();
    assert!(!logs.contains(named), "it is not logged either");
}

/// A repeated declared parameter still refuses the whole body.
#[actix_web::test]
async fn a_repeated_declared_parameter_is_still_refused() {
    let f = setup().await;
    let app = test_app!(f);
    for body in [
        "grant_type=client_credentials&scope=read&scope=write",
        "scope=read",
    ] {
        let req = test::TestRequest::post()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri(&format!("/oauth2/token?tenant_id={}", f.tenant_id))
            .insert_header(("content-type", "application/x-www-form-urlencoded"))
            .set_payload(body)
            .to_request();
        assert_eq!(test::call_service(&app, req).await.status().as_u16(), 400);
    }
}

/// The exchange's own limit counts the client, whatever addresses it names.
#[actix_web::test]
async fn a_client_ip_does_not_move_the_rate_limit() {
    let f = setup().await;
    let limited = |stated: bool| {
        let f = &f;
        async move {
            let mut state = AppState::for_test(f.db.clone(), f.auth.clone());
            state.rate_limit_cfg.token_exchange_per_min = 3;
            let app = test::init_service(
                App::new()
                    .app_data(web::Data::new(f.auth.clone()))
                    .app_data(web::Data::new(state))
                    .app_data(web::Data::new(
                        Arc::new(AllowAllAuthzChecker) as Arc<dyn AuthzChecker>
                    ))
                    .configure(|cfg| {
                        register_api_v1_routes::<TestDb>(cfg, &RateLimitConfig::default())
                    }),
            )
            .await;
            let mut answers = Vec::new();
            for n in 0..5 {
                let mut params = subject_params(f, &["read"]);
                if stated {
                    params.push_str(&format!("&axiam_client_ip=203.0.113.{n}"));
                }
                let (status, _) = exchange!(app, f, f.client_id, f.client_secret, params);
                answers.push(status);
            }
            answers
        }
    };
    let without = limited(false).await;
    assert_eq!(without, [200, 200, 200, 429, 429]);
    assert_eq!(limited(true).await, without);
}

/// The refused-account row and the refusal event name it, beside the backend's
/// own address; the account's lockout state is what it was.
#[actix_web::test]
async fn a_refused_account_is_recorded_with_the_stated_client_ip() {
    captured_logs();
    let f = setup().await;
    let app = test_app!(f);
    let users = SurrealUserRepository::new(f.db.clone());
    let until = chrono::Utc::now() + chrono::Duration::hours(1);
    users
        .update(
            f.tenant_id,
            f.user_id,
            UpdateUser {
                locked_until: Some(Some(until)),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let before = users.get_by_id(f.tenant_id, f.user_id).await.unwrap();

    let params = subject_params(&f, &["read"]);
    let extra = format!("{params}&axiam_client_ip=203.0.113.9");
    let (status, body) = exchange!(app, f, f.client_id, f.client_secret, extra);
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"], "invalid_grant");

    let row = axiam_db::SurrealAuditLogRepository::new(f.db.clone())
        .list(f.tenant_id, Default::default(), Default::default())
        .await
        .unwrap()
        .items
        .into_iter()
        .find(|row| row.action == AUDIT_LOGIN_REFUSED_ACCOUNT_STATUS)
        .expect("the refused-account row");
    assert_eq!(row.ip_address.as_deref(), Some("127.0.0.1"));
    assert_eq!(
        row.metadata,
        serde_json::json!({
            "status": "locked",
            "path": "token_exchange_subject",
            "client_ip_unverified": "203.0.113.9",
        })
    );
    let lines = audit_lines(&f);
    for event in [
        "oauth2.token_exchange.subject_refused",
        "token exchange refused",
    ] {
        let line = lines.iter().find(|l| l.contains(event)).expect(event);
        assert!(
            line.contains("client_ip_unverified=\"203.0.113.9\""),
            "{line}"
        );
    }
    // B10: both lines, when addresses are minimised.
    let minimising = test_app!(f, None, true);
    let extra = format!("{params}&axiam_client_ip=203.0.113.9");
    let (status, body) = exchange!(minimising, f, f.client_id, f.client_secret, extra);
    assert_eq!(status, 400, "{body}");
    let minimised = audit_lines(&f)[lines.len()..].to_vec();
    assert_eq!(minimised.len(), lines.len(), "{minimised:?}");
    for line in minimised {
        assert!(
            line.contains("client_ip_unverified=\"203.0.113.0/24\"") && !line.contains("113.9"),
            "{line}"
        );
    }
    let after = users.get_by_id(f.tenant_id, f.user_id).await.unwrap();
    assert_eq!(after.locked_until, before.locked_until);
    assert_eq!(after.failed_login_attempts, before.failed_login_attempts);
}

/// The published schema of the token request names the parameter, which its
/// Rust type does not have.
#[actix_web::test]
async fn the_api_description_names_the_client_ip_parameter() {
    let spec = serde_json::to_value(axiam_api_rest::openapi::api_doc()).unwrap();
    let properties = &spec["components"]["schemas"]["TokenRequest"]["properties"];
    let parameter = &properties["axiam_client_ip"];
    assert_eq!(parameter["type"], serde_json::json!(["string", "null"]));
    assert_eq!(parameter["type"], properties["audience"]["type"]);
}
