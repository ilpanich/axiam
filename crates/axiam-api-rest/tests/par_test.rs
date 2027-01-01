//! Integration tests for RFC 9126 pushed authorization requests (B5).
//!
//! The generation and hashing arithmetic is unit-tested in `axiam-oauth2`.
//! What this file exercises is what only exists once the endpoint is mounted:
//! that `/oauth2/par` is routed and authenticates its caller, that the
//! `request_uri` it mints is single-use and short-lived, that the authorize
//! endpoint honours it, and that the two parameter channels do not mix.
//!
//! Every test is named after the thing it stops.

use actix_web::{App, test, web};
use axiam_api_rest::RateLimitConfig;
use axiam_api_rest::authz::{AllowAllAuthzChecker, AuthzChecker};
use axiam_api_rest::register_api_v1_routes;
use axiam_api_rest::state::AppState;
use axiam_auth::config::AuthConfig;
use axiam_auth::token::{AUD_USER, issue_access_token};
use axiam_core::models::oauth2_client::AuthnRequestParamsMode;
use axiam_core::models::oauth2_client::{CreateOAuth2Client, UpdateOAuth2Client};
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::{CreateUser, UpdateUser, UserStatus};
use axiam_core::repository::{
    OAuth2ClientRepository, OrganizationRepository, PushedAuthRequestRepository, TenantRepository,
    UserRepository,
};
use axiam_db::repository::{
    SurrealOAuth2ClientRepository, SurrealOrganizationRepository,
    SurrealPushedAuthRequestRepository, SurrealTenantRepository, SurrealUserRepository,
};
use axiam_oauth2::par::{REQUEST_URI_PREFIX, hash_request_uri};
use serde_json::Value;
use std::net::SocketAddr;
use std::sync::Arc;
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;

type TestDb = surrealdb::engine::local::Db;

const TEST_PASSWORD: &str = "test-only-placeholder-not-a-real-password"; // gitleaks:allow
const TEST_PEER: &str = "127.0.0.1:34567";
const REDIRECT_URI: &str = "https://rp.test.example/callback";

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
    client_uuid: Uuid,
    client_id: String,
    client_secret: String,
    /// A second registered client, for the cross-client theft test.
    other_client_id: String,
    other_client_secret: String,
}

async fn setup() -> Fixture {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();

    let org = SurrealOrganizationRepository::new(db.clone())
        .create(CreateOrganization {
            name: "PAR Org".into(),
            slug: "org-par".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let tenant = SurrealTenantRepository::new(db.clone())
        .create(CreateTenant {
            organization_id: org.id,
            kind: TenantKind::Standard,
            name: "PAR Tenant".into(),
            slug: "tenant-par".into(),
            metadata: None,
        })
        .await
        .unwrap();

    let user_repo = SurrealUserRepository::new(db.clone());
    let user = user_repo
        .create(CreateUser {
            tenant_id: tenant.id,
            username: "par-user".into(),
            email: "par-user@example.com".into(),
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

    let client_repo = SurrealOAuth2ClientRepository::new(db.clone());
    let (client, secret) = client_repo
        .create(CreateOAuth2Client {
            tenant_id: tenant.id,
            name: "web-rp".into(),
            redirect_uris: vec![REDIRECT_URI.into()],
            grant_types: vec!["authorization_code".into()],
            scopes: vec!["openid".into(), "profile".into()],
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
    let (other, other_secret) = client_repo
        .create(CreateOAuth2Client {
            tenant_id: tenant.id,
            name: "other-rp".into(),
            redirect_uris: vec![REDIRECT_URI.into()],
            grant_types: vec!["authorization_code".into()],
            scopes: vec!["openid".into()],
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
        client_uuid: client.id,
        client_id: client.client_id,
        client_secret: secret,
        other_client_id: other.client_id,
        other_client_secret: other_secret,
    }
}

fn user_token(f: &Fixture) -> String {
    issue_access_token(
        f.user_id,
        f.tenant_id,
        f.org_id,
        &["openid".to_string()],
        &f.auth,
        Uuid::new_v4().to_string(),
        AUD_USER,
    )
    .unwrap()
}

/// The shipped limits with the browser-endpoint preset (`end_session_per_min`,
/// which sizes the `oauth2_authorize` bucket) lifted out of reach. The preset
/// gives a peer first seen partway through a minute its whole budget (the
/// counter's cold-entry seed is not applied to the browser-endpoint buckets),
/// so the lift is not for timing; it is because 30 a minute is a count a test
/// driving many authorizations from one peer can meet across a run (#532). The
/// limit is pinned by
/// `oauth2_tenant_path_sso_test::p23w3_09_authorize_is_rate_limited_on_both_mounts`.
fn permissive_rate_limits() -> RateLimitConfig {
    RateLimitConfig {
        end_session_per_min: 100_000,
        ..RateLimitConfig::default()
    }
}

macro_rules! test_app {
    ($f:expr) => {
        test::init_service(
            App::new()
                .app_data(web::Data::new($f.auth.clone()))
                .app_data(web::Data::new(AppState::for_test(
                    $f.db.clone(),
                    $f.auth.clone(),
                )))
                .app_data(web::Data::new(
                    Arc::new(AllowAllAuthzChecker) as Arc<dyn AuthzChecker>
                ))
                .configure(|cfg| register_api_v1_routes::<TestDb>(cfg, &permissive_rate_limits())),
        )
        .await
    };
}

fn enc(s: &str) -> String {
    s.replace(':', "%3A").replace('/', "%2F")
}

/// POST a pushed authorization request.
macro_rules! par {
    ($app:expr, $f:expr, $client_id:expr, $secret:expr, $extra:expr) => {{
        let body = format!(
            "client_id={}&client_secret={}&response_type=code&redirect_uri={}{}",
            $client_id,
            $secret,
            enc(REDIRECT_URI),
            $extra
        );
        let req = test::TestRequest::post()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri(&format!("/oauth2/par?tenant_id={}", $f.tenant_id))
            .insert_header(("content-type", "application/x-www-form-urlencoded"))
            .set_payload(body)
            .to_request();
        let resp = test::call_service(&$app, req).await;
        let status = resp.status().as_u16();
        let json: Value = test::read_body_json(resp).await;
        (status, json)
    }};
}

/// GET the authorize endpoint as the seeded user.
macro_rules! authorize {
    ($app:expr, $f:expr, $query:expr) => {{
        let req = test::TestRequest::get()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri(&format!("/oauth2/authorize?{}", $query))
            .insert_header(("Authorization", format!("Bearer {}", user_token($f))))
            .to_request();
        let resp = test::call_service(&$app, req).await;
        resp.status().as_u16()
    }};
}

// ---------------------------------------------------------------------------
// The endpoint exists and authenticates
// ---------------------------------------------------------------------------

#[actix_web::test]
async fn par_is_mounted_and_returns_a_prefixed_request_uri() {
    let f = setup().await;
    let app = test_app!(f);
    let (status, body) = par!(app, f, f.client_id, f.client_secret, "");

    // 201, not 200 — RFC 9126 §2.2 specifies Created.
    assert_eq!(status, 201, "body: {body}");
    let uri = body["request_uri"].as_str().expect("request_uri");
    assert!(
        uri.starts_with(REQUEST_URI_PREFIX),
        "request_uri must carry the RFC URN prefix, got {uri}"
    );
    assert!(body["expires_in"].as_i64().unwrap() > 0);
}

#[actix_web::test]
async fn par_refuses_a_wrong_client_secret() {
    let f = setup().await;
    let app = test_app!(f);
    let (status, body) = par!(app, f, f.client_id, "not-the-secret", "");
    assert_eq!(status, 401, "body: {body}");
    assert_eq!(body["error"], "invalid_client");
}

#[actix_web::test]
async fn par_refuses_an_unregistered_redirect_uri() {
    // Validated at push time, while the client is authenticated, rather than
    // deferred to authorize — so the browser never receives a request_uri
    // standing for a request that was going to fail.
    let f = setup().await;
    let app = test_app!(f);
    let body = format!(
        "client_id={}&client_secret={}&response_type=code&redirect_uri={}",
        f.client_id,
        f.client_secret,
        enc("https://attacker.example/steal")
    );
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!("/oauth2/par?tenant_id={}", f.tenant_id))
        .insert_header(("content-type", "application/x-www-form-urlencoded"))
        .set_payload(body)
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
}

// ---------------------------------------------------------------------------
// Single use, and the storage posture behind it
// ---------------------------------------------------------------------------

#[actix_web::test]
async fn a_request_uri_works_once_and_then_never_again() {
    // The rule the whole feature rests on: a replayable request_uri is a
    // replayable authorization request.
    let f = setup().await;
    let app = test_app!(f);
    let (_, body) = par!(app, f, f.client_id, f.client_secret, "");
    let uri = body["request_uri"].as_str().unwrap().to_string();

    let query = format!("client_id={}&request_uri={}", f.client_id, enc(&uri));
    let first = authorize!(app, &f, query);
    assert_eq!(first, 302, "first use must redirect with a code");

    let second = authorize!(app, &f, query);
    assert_eq!(second, 400, "second use of the same request_uri must fail");
}

#[actix_web::test]
async fn the_plaintext_request_uri_is_never_stored() {
    // For the 60 s it lives the request_uri is a bearer credential; a database
    // read must not hand an attacker a usable one.
    let f = setup().await;
    let app = test_app!(f);
    let (_, body) = par!(app, f, f.client_id, f.client_secret, "");
    let uri = body["request_uri"].as_str().unwrap();
    let component = uri.strip_prefix(REQUEST_URI_PREFIX).unwrap();

    let repo = SurrealPushedAuthRequestRepository::new(f.db.clone());
    // Consuming by the hash proves the stored key is the hash: if the
    // plaintext had been stored, this lookup would miss.
    let found = repo
        .consume(f.tenant_id, &hash_request_uri(uri))
        .await
        .unwrap();
    let found = found.expect("stored under the hash of the request_uri");
    assert_ne!(found.request_uri_hash, component);
    assert_eq!(found.request_uri_hash.len(), 64);
}

#[actix_web::test]
async fn an_unknown_request_uri_is_refused() {
    let f = setup().await;
    let app = test_app!(f);
    let bogus = format!("{REQUEST_URI_PREFIX}aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    let query = format!("client_id={}&request_uri={}", f.client_id, enc(&bogus));
    assert_eq!(authorize!(app, &f, query), 400);
}

#[actix_web::test]
async fn a_value_without_the_urn_prefix_is_refused() {
    let f = setup().await;
    let app = test_app!(f);
    let query = format!("client_id={}&request_uri={}", f.client_id, "just-a-string");
    assert_eq!(authorize!(app, &f, query), 400);
}

// ---------------------------------------------------------------------------
// The pushed request belongs to the client that pushed it
// ---------------------------------------------------------------------------

#[actix_web::test]
async fn another_client_cannot_spend_a_request_uri() {
    // Without this check a second client could redeem the first's pushed
    // request and receive a code minted against the first's registration.
    let f = setup().await;
    let app = test_app!(f);
    let (_, body) = par!(app, f, f.client_id, f.client_secret, "");
    let uri = body["request_uri"].as_str().unwrap().to_string();

    let query = format!("client_id={}&request_uri={}", f.other_client_id, enc(&uri));
    assert_eq!(authorize!(app, &f, query), 400);
    // The other client's secret is registered and valid — this is a
    // request_uri ownership failure, not an authentication one.
    assert!(!f.other_client_secret.is_empty());
}

// ---------------------------------------------------------------------------
// The two parameter channels do not mix — the pushed one wins
// ---------------------------------------------------------------------------

#[actix_web::test]
async fn request_uri_combined_with_inline_params_is_accepted() {
    // RFC 9101 §5: a client MAY duplicate the pushed parameters in the query
    // string. §6.3: the authorization server MUST only use the ones from the
    // pushed request. RFC 9126 §4 adopts both by reference.
    //
    // This is the operator-facing contract, and it is hard-coded here rather
    // than derived from the handler: an earlier revision refused these
    // requests, which failed every FAPI 2.0 authorization module because the
    // OIDF conformance suite sends exactly this shape.
    let f = setup().await;
    let app = test_app!(f);

    for extra in [
        "&response_type=code",
        &format!("&redirect_uri={}", enc(REDIRECT_URI)),
        "&scope=openid",
        "&code_challenge=abc",
    ] {
        // A fresh handle per iteration: a request_uri is single-use.
        let (_, body) = par!(app, f, f.client_id, f.client_secret, "");
        let uri = body["request_uri"].as_str().unwrap().to_string();
        let query = format!(
            "client_id={}&request_uri={}{}",
            f.client_id,
            enc(&uri),
            extra
        );
        assert_eq!(
            authorize!(app, &f, query),
            302,
            "duplicated inline param {extra} must be ignored, not refused"
        );
    }
}

#[actix_web::test]
async fn a_query_string_copy_cannot_override_the_pushed_parameters() {
    // The other half of §6.3, and the reason ignoring is as safe as refusing:
    // the inline value is never read, so it cannot be the one that decides
    // where the browser is sent. `state` is the observable proof — it is the
    // only pushed parameter that comes back out in the redirect.
    let f = setup().await;
    let app = test_app!(f);
    let (_, body) = par!(app, f, f.client_id, f.client_secret, "&state=pushed-state");
    let uri = body["request_uri"].as_str().unwrap().to_string();

    let req = test::TestRequest::get()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!(
            "/oauth2/authorize?client_id={}&request_uri={}&state=attacker-state\
             &scope=openid&response_type=code",
            f.client_id,
            enc(&uri)
        ))
        .insert_header(("Authorization", format!("Bearer {}", user_token(&f))))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 302);
    let location = resp
        .headers()
        .get("Location")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    assert!(
        location.contains("state=pushed-state"),
        "the pushed state must win over a query-string copy, got {location}"
    );
    assert!(
        !location.contains("attacker-state"),
        "the query-string state must not reach the redirect, got {location}"
    );
}

/// RFC 9126 §2.3 — the PAR endpoint's error response is the token endpoint's:
/// a JSON object. A body `web::Form` cannot deserialize is rejected before the
/// handler runs, and actix's default rendering is `text/plain` ("Parse error:
/// missing field `redirect_uri`."), which two FAPI 2.0 modules reported as
/// "Pushed Authorization did not return a JSON object".
#[actix_web::test]
async fn a_body_that_does_not_deserialize_still_gets_a_json_oauth2_error() {
    let f = setup().await;
    let app = test_app!(f);

    // Well-formed urlencoding, missing a required field — the shape that
    // reaches the extractor's error path rather than the handler's.
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!("/oauth2/par?tenant_id={}", f.tenant_id))
        .insert_header(("content-type", "application/x-www-form-urlencoded"))
        .set_payload(format!(
            "client_id={}&client_secret={}&response_type=code",
            f.client_id, f.client_secret
        ))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);

    let content_type = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    assert!(
        content_type.starts_with("application/json"),
        "PAR must answer errors as JSON, got content-type {content_type}"
    );

    // `read_body_json` would panic on the plain-text body this test exists to
    // prevent, so the assertion above is not redundant with this one.
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(
        body["error"], "invalid_request",
        "RFC 9126 §2.3 error object, got {body}"
    );
}

#[actix_web::test]
async fn authorize_without_request_uri_still_requires_its_parameters() {
    // The parameters became optional so a PAR request could omit them; that
    // must not make them optional for everyone else.
    let f = setup().await;
    let app = test_app!(f);
    let query = format!("client_id={}", f.client_id);
    assert_eq!(authorize!(app, &f, query), 400);
}

// ---------------------------------------------------------------------------
// require_par
// ---------------------------------------------------------------------------

#[actix_web::test]
async fn a_require_par_client_cannot_authorize_directly() {
    let f = setup().await;
    let app = test_app!(f);
    SurrealOAuth2ClientRepository::new(f.db.clone())
        .update(
            f.tenant_id,
            f.client_uuid,
            UpdateOAuth2Client {
                require_par: Some(true),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let query = format!(
        "client_id={}&response_type=code&redirect_uri={}",
        f.client_id,
        enc(REDIRECT_URI)
    );
    // The refusal is the client's to handle, at the URI it registered; what
    // the redirect carries is pinned in `oauth2_login_hop_test.rs`.
    assert_eq!(authorize!(app, &f, query), 302);
    // Any other URI arrived by the very channel this setting forbids and
    // matches nothing: it is never redirected to.
    let query = query.replace(&enc(REDIRECT_URI), &enc("https://evil.example/cb"));
    assert_eq!(authorize!(app, &f, query), 400);
}

#[actix_web::test]
async fn a_require_par_client_can_still_authorize_via_par() {
    let f = setup().await;
    let app = test_app!(f);
    let (_, body) = par!(app, f, f.client_id, f.client_secret, "");
    let uri = body["request_uri"].as_str().unwrap().to_string();

    SurrealOAuth2ClientRepository::new(f.db.clone())
        .update(
            f.tenant_id,
            f.client_uuid,
            UpdateOAuth2Client {
                require_par: Some(true),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let query = format!("client_id={}&request_uri={}", f.client_id, enc(&uri));
    assert_eq!(authorize!(app, &f, query), 302);
}

// ---------------------------------------------------------------------------
// The pushed values are the ones that count
// ---------------------------------------------------------------------------

#[actix_web::test]
async fn the_pushed_state_is_used_not_a_query_string_copy() {
    // `state` was the client's to choose at push time; honouring a
    // query-string copy would let the browser substitute its own.
    let f = setup().await;
    let app = test_app!(f);
    let (_, body) = par!(app, f, f.client_id, f.client_secret, "&state=pushed-state");
    let uri = body["request_uri"].as_str().unwrap().to_string();

    let req = test::TestRequest::get()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!(
            "/oauth2/authorize?client_id={}&request_uri={}",
            f.client_id,
            enc(&uri)
        ))
        .insert_header(("Authorization", format!("Bearer {}", user_token(&f))))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 302);
    let location = resp
        .headers()
        .get("Location")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    assert!(
        location.contains("state=pushed-state"),
        "the pushed state must reach the redirect, got {location}"
    );
}

// ---------------------------------------------------------------------------
// Discovery
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// RFC 9449 §10.1 — the two carriers of a DPoP key binding, and their agreement
// ---------------------------------------------------------------------------
//
//   Both mechanisms MUST be supported by an authorization server that supports
//   PAR and DPoP.  If both mechanisms are used at the same time, the
//   authorization server MUST reject the request if the JWK Thumbprint in
//   dpop_jkt does not match the public key in the DPoP header.
//
// "Both mechanisms MUST be supported" is why there is a test per carrier and
// not only one for the refusal: an implementation that honoured `dpop_jkt` and
// ignored the header would pass the mismatch test and still be wrong, because
// §10.1 says the header alone must "behave as if the contained public key's
// thumbprint was provided using dpop_jkt".

/// An Ed25519 keypair, its JWK, and that JWK's RFC 7638 thumbprint.
struct ProofKey {
    encoding: jsonwebtoken::EncodingKey,
    jwk: Value,
    jkt: String,
}

fn proof_key() -> ProofKey {
    use base64::Engine as _;
    let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("generate Ed25519");
    let encoding = jsonwebtoken::EncodingKey::from_ed_pem(kp.serialize_pem().as_bytes())
        .expect("encoding key");
    let spki = kp.public_key_raw();
    let x = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&spki[spki.len() - 32..]);
    let jwk = serde_json::json!({ "kty": "OKP", "crv": "Ed25519", "x": x });
    let parsed: jsonwebtoken::jwk::Jwk =
        serde_json::from_value(jwk.clone()).expect("a well-formed OKP JWK");
    let jkt = axiam_oauth2::jose::jwk_thumbprint(&parsed).expect("thumbprint");
    ProofKey { encoding, jwk, jkt }
}

/// A DPoP proof for `POST /oauth2/par`.
///
/// `htu` is built from the same two pieces `dpop_htu` uses on the server side
/// — the configured issuer and the request path — and deliberately carries no
/// `?tenant_id=`: RFC 9449 §4.2 defines `htu` as the target URI without its
/// query, and a proof that included one would be testing the wrong thing.
fn par_proof(key: &ProofKey, issuer: &str) -> String {
    let header: jsonwebtoken::Header = serde_json::from_value(serde_json::json!({
        "typ": axiam_oauth2::dpop::DPOP_TYP,
        "alg": "EdDSA",
        "jwk": key.jwk,
    }))
    .expect("proof header");
    let claims = serde_json::json!({
        "jti": Uuid::new_v4().to_string(),
        "htm": "POST",
        "htu": format!("{issuer}/oauth2/par"),
        "iat": chrono::Utc::now().timestamp(),
    });
    jsonwebtoken::encode(&header, &claims, &key.encoding).expect("sign the proof")
}

/// POST a pushed authorization request carrying an optional `DPoP` header.
macro_rules! par_with_proof {
    ($app:expr, $f:expr, $extra:expr, $proof:expr) => {{
        let body = format!(
            "client_id={}&client_secret={}&response_type=code&redirect_uri={}{}",
            $f.client_id,
            $f.client_secret,
            enc(REDIRECT_URI),
            $extra
        );
        let mut req = test::TestRequest::post()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri(&format!("/oauth2/par?tenant_id={}", $f.tenant_id))
            .insert_header(("content-type", "application/x-www-form-urlencoded"));
        if let Some(proof) = $proof {
            req = req.insert_header(("DPoP", proof));
        }
        let resp = test::call_service(&$app, req.set_payload(body).to_request()).await;
        let status = resp.status().as_u16();
        let json: Value = test::read_body_json(resp).await;
        (status, json)
    }};
}

/// Read back the binding the endpoint actually stored.
async fn stored_dpop_jkt(f: &Fixture, request_uri: &str) -> Option<String> {
    let repo = SurrealPushedAuthRequestRepository::new(f.db.clone());
    repo.consume(f.tenant_id, &hash_request_uri(request_uri))
        .await
        .unwrap()
        .expect("the pushed request must exist")
        .params
        .dpop_jkt
}

#[actix_web::test]
async fn a_dpop_jkt_naming_a_different_key_from_the_proof_is_refused() {
    let f = setup().await;
    let app = test_app!(f);
    let key = proof_key();
    let other = proof_key();
    assert_ne!(key.jkt, other.jkt, "two generated keys must differ");

    let (status, body) = par_with_proof!(
        app,
        f,
        format!("&dpop_jkt={}", enc(&other.jkt)),
        Some(par_proof(&key, f.auth.effective_issuer()))
    );

    assert_eq!(
        status, 400,
        "§10.1 requires the request to be rejected, and 201 was the defect \
         `ensure-mismatched-dpop-jkt-fails` reported: {body}"
    );
    assert_eq!(body["error"], "invalid_dpop_proof", "body: {body}");
}

#[actix_web::test]
async fn a_dpop_jkt_that_agrees_with_the_proof_is_accepted_and_bound() {
    let f = setup().await;
    let app = test_app!(f);
    let key = proof_key();

    let (status, body) = par_with_proof!(
        app,
        f,
        format!("&dpop_jkt={}", enc(&key.jkt)),
        Some(par_proof(&key, f.auth.effective_issuer()))
    );

    assert_eq!(status, 201, "body: {body}");
    assert_eq!(
        stored_dpop_jkt(&f, body["request_uri"].as_str().unwrap()).await,
        Some(key.jkt),
        "agreement must bind, not merely pass"
    );
}

/// The header on its own binds — §10.1's "behave as if the contained public
/// key's thumbprint was provided using dpop_jkt".
#[actix_web::test]
async fn a_dpop_proof_with_no_dpop_jkt_parameter_still_binds_the_request() {
    let f = setup().await;
    let app = test_app!(f);
    let key = proof_key();

    let (status, body) =
        par_with_proof!(app, f, "", Some(par_proof(&key, f.auth.effective_issuer())));

    assert_eq!(status, 201, "body: {body}");
    assert_eq!(
        stored_dpop_jkt(&f, body["request_uri"].as_str().unwrap()).await,
        Some(key.jkt),
        "a proof at PAR binds the code even though no dpop_jkt parameter was sent"
    );
}

/// The parameter on its own binds, with no proof anywhere — the plain §10 case.
#[actix_web::test]
async fn a_dpop_jkt_parameter_with_no_proof_still_binds_the_request() {
    let f = setup().await;
    let app = test_app!(f);
    let key = proof_key();

    let (status, body) = par_with_proof!(
        app,
        f,
        format!("&dpop_jkt={}", enc(&key.jkt)),
        None::<String>
    );

    assert_eq!(status, 201, "body: {body}");
    assert_eq!(
        stored_dpop_jkt(&f, body["request_uri"].as_str().unwrap()).await,
        Some(key.jkt)
    );
}

/// The non-regression control: a push with neither carrier binds nothing, so
/// every client registered today redeems its codes exactly as before.
#[actix_web::test]
async fn a_push_with_neither_carrier_binds_no_key() {
    let f = setup().await;
    let app = test_app!(f);
    let (status, body) = par!(app, f, f.client_id, f.client_secret, "");
    assert_eq!(status, 201, "body: {body}");
    assert_eq!(
        stored_dpop_jkt(&f, body["request_uri"].as_str().unwrap()).await,
        None
    );
}

/// Read back the provider hint the endpoint actually stored.
async fn stored_idp_hint(f: &Fixture, request_uri: &str) -> Option<String> {
    let repo = SurrealPushedAuthRequestRepository::new(f.db.clone());
    repo.consume(f.tenant_id, &hash_request_uri(request_uri))
        .await
        .unwrap()
        .expect("the pushed request must exist")
        .params
        .axiam_idp_hint
}

/// F4-W3-09 — a pushed `axiam_idp_hint` is bounded at push time by the same
/// rule as the query string's (`MAX_HINT_LEN`, trimmed, U+FFFD refused): an
/// over-long one is accepted and stored as no hint — exactly as the push treats
/// an over-long `login_hint`, which it also never refuses — and a usable one is
/// stored trimmed.
#[actix_web::test]
async fn a_pushed_idp_hint_is_bounded_at_push_time_and_never_refused() {
    let f = setup().await;
    let app = test_app!(f);
    let max = axiam_oauth2::authn_params::MAX_HINT_LEN;

    let (status, body) = par!(
        app,
        f,
        f.client_id,
        f.client_secret,
        format!("&login_hint={}", "a".repeat(max + 1))
    );
    assert_eq!(
        status, 201,
        "an over-long pushed login_hint is not refused at push: {body}"
    );

    let (status, body) = par!(
        app,
        f,
        f.client_id,
        f.client_secret,
        format!("&axiam_idp_hint={}", "a".repeat(max + 1))
    );
    assert_eq!(status, 201, "nor is an over-long pushed hint: {body}");
    assert_eq!(
        stored_idp_hint(&f, body["request_uri"].as_str().unwrap()).await,
        None,
        "an over-long hint is stored as no hint, never truncated"
    );

    let (status, body) = par!(
        app,
        f,
        f.client_id,
        f.client_secret,
        format!("&axiam_idp_hint=%20{}%09", "a".repeat(max))
    );
    assert_eq!(status, 201, "body: {body}");
    assert_eq!(
        stored_idp_hint(&f, body["request_uri"].as_str().unwrap()).await,
        Some("a".repeat(max)),
        "a hint at the bound is kept, trimmed like the query's"
    );
}

// ---------------------------------------------------------------------------
// The authorization endpoint answers a person in a language they can read
// ---------------------------------------------------------------------------
//
// Five OIDF modules end in REVIEW with instructions of the form "it must show
// an error page saying the request_uri is invalid - upload a screenshot of the
// error page". The screenshot they were handed was a raw JSON object.

#[actix_web::test]
async fn a_browser_gets_a_readable_page_when_a_request_uri_cannot_be_resolved() {
    let f = setup().await;
    let app = test_app!(f);
    let bogus = format!("{REQUEST_URI_PREFIX}aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    let req = test::TestRequest::get()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!(
            "/oauth2/authorize?client_id={}&request_uri={}",
            f.client_id,
            enc(&bogus)
        ))
        .insert_header(("Authorization", format!("Bearer {}", user_token(&f))))
        .insert_header((
            "Accept",
            "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        ))
        .to_request();
    let resp = test::call_service(&app, req).await;

    assert_eq!(resp.status().as_u16(), 400);
    let content_type = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    assert!(
        content_type.starts_with("text/html"),
        "a browser must be answered with a page, got {content_type}"
    );

    let body = String::from_utf8(test::read_body(resp).await.to_vec()).unwrap();
    assert!(body.starts_with("<!doctype html"), "body: {body}");
    assert!(
        body.contains("Error code: <code>invalid_request</code>"),
        "the page must still name the error code a developer needs: {body}"
    );
    // The reviewer is told to look for a page that says the request_uri is
    // invalid. Asserting on the rendered words is the only way this test
    // fails when the page stops saying so.
    assert!(
        body.contains("request_uri"),
        "the page must say what was wrong: {body}"
    );
}

/// The refusal reaches the RELYING PARTY when the request named a
/// `redirect_uri` this client registered.
///
/// This is the path a certification run actually takes. The browser that
/// re-presents a spent `request_uri` is the one that completed the first
/// authorization, so it carries a session and never reaches the login hop's
/// early refusal — the handler's own `consume` is what fails. RFC 6749
/// §4.1.2.1 permits reporting that by redirect, and OIDC Core §3.1.2.6 names
/// the code: `EnsureInvalidRequestUriError` in the OIDF suite accepts
/// `invalid_request_uri` and nothing else, so the `invalid_request` that
/// `ParService::consume` produces fails two FAPI 2.0 modules the moment the
/// refusal starts reaching the client at all.
#[actix_web::test]
async fn a_dead_request_uri_is_reported_to_the_client_when_it_named_a_registered_uri() {
    let f = setup().await;
    let app = test_app!(f);
    let bogus = format!("{REQUEST_URI_PREFIX}aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    let req = test::TestRequest::get()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!(
            "/oauth2/authorize?client_id={}&request_uri={}&redirect_uri={}&state=rp-state",
            f.client_id,
            enc(&bogus),
            enc(REDIRECT_URI)
        ))
        .insert_header(("Authorization", format!("Bearer {}", user_token(&f))))
        .to_request();
    let resp = test::call_service(&app, req).await;

    assert_eq!(resp.status().as_u16(), 302, "the refusal is redirected");
    let location = resp
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    assert!(location.starts_with(REDIRECT_URI), "{location}");
    assert!(
        location.contains("error=invalid_request_uri"),
        "OIDC Core §3.1.2.6 defines this code for exactly this state: {location}"
    );
    assert!(location.contains("state=rp-state"), "{location}");
}

/// And it does **not** reach a `redirect_uri` the client never registered.
///
/// The target is compared against the registration before anything is sent to
/// it, so a browser cannot nominate where a refusal goes — the same rule the
/// `prompt=none` and `user_declined` arms apply, and the reason this endpoint
/// still has a page to render at all.
#[actix_web::test]
async fn a_dead_request_uri_is_never_reported_to_an_unregistered_uri() {
    let f = setup().await;
    let app = test_app!(f);
    let bogus = format!("{REQUEST_URI_PREFIX}aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    let req = test::TestRequest::get()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!(
            "/oauth2/authorize?client_id={}&request_uri={}&redirect_uri={}",
            f.client_id,
            enc(&bogus),
            enc("https://attacker.example/steal")
        ))
        .insert_header(("Authorization", format!("Bearer {}", user_token(&f))))
        .to_request();
    let resp = test::call_service(&app, req).await;

    assert_eq!(resp.status().as_u16(), 400);
    assert!(
        resp.headers().get("location").is_none(),
        "an unregistered redirect_uri must not be redirected to"
    );
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(body["error"], "invalid_request");
}

/// The same refusal, to an API client, is byte-for-byte what it was before the
/// page existed. This is the non-regression half: content negotiation is only
/// safe if the un-negotiated answer is untouched.
#[actix_web::test]
async fn a_non_browser_still_gets_the_json_error_object() {
    let f = setup().await;
    let app = test_app!(f);
    let bogus = format!("{REQUEST_URI_PREFIX}aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    for accept in ["application/json", "*/*"] {
        let req = test::TestRequest::get()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri(&format!(
                "/oauth2/authorize?client_id={}&request_uri={}",
                f.client_id,
                enc(&bogus)
            ))
            .insert_header(("Authorization", format!("Bearer {}", user_token(&f))))
            .insert_header(("Accept", accept))
            .to_request();
        let resp = test::call_service(&app, req).await;
        assert_eq!(resp.status().as_u16(), 400);
        let body: Value = test::read_body_json(resp).await;
        assert_eq!(
            body["error"], "invalid_request",
            "Accept: {accept} must keep the JSON object"
        );
    }
}

#[actix_web::test]
async fn discovery_advertises_the_par_endpoint() {
    let f = setup().await;
    let app = test_app!(f);
    let req = test::TestRequest::get()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/.well-known/openid-configuration")
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);
    let doc: Value = test::read_body_json(resp).await;
    assert!(
        doc["pushed_authorization_request_endpoint"]
            .as_str()
            .unwrap()
            .ends_with("/oauth2/par")
    );
    // The server-wide default is false: PAR is available to every client but
    // demanded of none. Per-client enforcement is not discoverable.
    assert_eq!(doc["require_pushed_authorization_requests"], false);
}

// ---------------------------------------------------------------------------
// T23.1.1 — the X7.1 gate is applied to the pushed carrier exactly as to the
// inline one, request objects are refused on both, and a repeated parameter
// is refused on both
// ---------------------------------------------------------------------------

/// A valid `S256` challenge, so a `fapi2` request fails for the reason a test
/// is about rather than for missing PKCE.
const PKCE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

fn form(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

/// GET the authorize endpoint as the seeded user; `(status, Location)`.
macro_rules! authorize_at {
    ($app:expr, $f:expr, $query:expr) => {{
        let req = test::TestRequest::get()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri(&format!("/oauth2/authorize?{}", $query))
            .insert_header(("Authorization", format!("Bearer {}", user_token($f))))
            .to_request();
        let resp = test::call_service(&$app, req).await;
        let location = resp
            .headers()
            .get("Location")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        (resp.status().as_u16(), location)
    }};
}

/// The query members of a redirect, as a map.
fn query_of(location: &str) -> std::collections::HashMap<String, String> {
    url::Url::parse(location)
        .expect("an absolute redirect")
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

/// Turn the fixture's first client into an honest, complete `fapi2`
/// registration — the row an operator gets through the admin API — by writing
/// the row directly. The PAR endpoint needs client authentication this
/// harness can only perform with a shared secret, so every push in these
/// tests happens first, while the client is still `standard`; the pushed rows
/// are keyed by `client_id` and outlive the change.
async fn make_fapi2(f: &Fixture, honour: bool) {
    use axiam_core::models::oauth2_client::{ClientAuthMethod, ClientProfile};
    let row = SurrealOAuth2ClientRepository::new(f.db.clone())
        .update(
            f.tenant_id,
            f.client_uuid,
            UpdateOAuth2Client {
                profile: Some(ClientProfile::Fapi2),
                require_par: Some(true),
                token_endpoint_auth_method: Some(ClientAuthMethod::TlsClientAuth),
                tls_client_auth_san_dns: Some("rp.test.example".into()),
                tls_client_certificate_bound_access_tokens: Some(true),
                authn_request_params: Some(if honour {
                    AuthnRequestParamsMode::Honour
                } else {
                    AuthnRequestParamsMode::Ignore
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        axiam_oauth2::fapi::validate_registration(&row).is_ok(),
        !honour,
        "fixture precondition: the honest row validates and the honour row is one \
         only a database edit can produce"
    );
}

/// **M1–M4 (and M3's `claims.id_token.acr`), layer 2, on the PAR carrier.**
///
/// A `fapi2` client is a `require_par` client, so PAR is the only carrier it
/// has — a gate that held for the query string and not for a pushed request
/// would hold for no `fapi2` client at all. Each security-bearing parameter is
/// pushed, and the authorization request that redeems it is refused
/// `invalid_request`, by redirect to the registered URI and with no code.
///
/// Three twins in the same test: the same pushes from a `standard`/`ignore`
/// client are served a code as before (I4); a `fapi2` push carrying a
/// `claims` that asks only for `userinfo` members is served a code (it is
/// honoured, so there is nothing to refuse); and a `fapi2` push carrying
/// nothing new is served a code (P2 at the HTTP layer).
#[actix_web::test]
async fn a_fapi2_client_is_refused_what_it_pushed_exactly_as_what_it_sent_inline() {
    let f = setup().await;
    let app = test_app!(f);
    let pkce = format!("&code_challenge={PKCE}&code_challenge_method=S256&scope=openid");

    let refused_cases = [
        ("prompt", "none".to_owned()),
        ("prompt", "login".to_owned()),
        ("max_age", "0".to_owned()),
        ("acr_values", "urn:axiam:acr:mfa".to_owned()),
        ("id_token_hint", "ey.header.payload".to_owned()),
        (
            "claims",
            form(r#"{"id_token":{"acr":{"essential":true,"values":["urn:axiam:acr:mfa"]}}}"#),
        ),
    ];

    // Push everything while the client is still `standard`.
    let mut refused = Vec::new();
    let mut twins = Vec::new();
    for (name, value) in &refused_cases {
        let extra = format!("{pkce}&{name}={value}");
        let (status, body) = par!(app, f, f.client_id, f.client_secret, extra.clone());
        assert_eq!(status, 201, "push {name}: {body}");
        refused.push((*name, body["request_uri"].as_str().unwrap().to_owned()));

        let (status, body) = par!(app, f, f.other_client_id, f.other_client_secret, extra);
        assert_eq!(status, 201, "twin push {name}: {body}");
        twins.push((*name, body["request_uri"].as_str().unwrap().to_owned()));
    }
    let userinfo_claims = format!(
        "{pkce}&claims={}",
        form(r#"{"userinfo":{"name":{"essential":true}}}"#)
    );
    let (_, body) = par!(app, f, f.client_id, f.client_secret, userinfo_claims);
    let userinfo_only = body["request_uri"].as_str().unwrap().to_owned();
    let (_, body) = par!(app, f, f.client_id, f.client_secret, pkce.clone());
    let plain = body["request_uri"].as_str().unwrap().to_owned();

    make_fapi2(&f, false).await;

    for (name, uri) in refused {
        let (status, location) = authorize_at!(
            app,
            &f,
            format!("client_id={}&request_uri={}", f.client_id, enc(&uri))
        );
        assert_eq!(
            status, 302,
            "{name}: refused by redirect, the URI is registered"
        );
        let q = query_of(&location.unwrap());
        assert_eq!(
            q.get("error").map(String::as_str),
            Some("invalid_request"),
            "{name}: {q:?}"
        );
        assert!(
            !q.contains_key("code"),
            "{name}: no code may be issued: {q:?}"
        );
        assert!(
            q.get("error_description").is_some_and(|d| d.contains(name)),
            "{name}: the refusal must name the parameter: {q:?}"
        );
    }

    for (name, uri) in twins {
        let (status, location) = authorize_at!(
            app,
            &f,
            format!("client_id={}&request_uri={}", f.other_client_id, enc(&uri))
        );
        assert_eq!(status, 302, "{name} (I4)");
        assert!(
            query_of(&location.unwrap()).contains_key("code"),
            "{name} (I4): a standard/ignore client must still be served a code"
        );
    }

    for (what, uri) in [
        ("userinfo-only claims", userinfo_only),
        ("nothing new (P2)", plain),
    ] {
        let (status, location) = authorize_at!(
            app,
            &f,
            format!("client_id={}&request_uri={}", f.client_id, enc(&uri))
        );
        assert_eq!(status, 302, "{what}");
        let q = query_of(&location.unwrap());
        assert!(
            q.contains_key("code"),
            "{what}: a fapi2 client must be served a code: {q:?}"
        );
    }
}

/// **D-12 (T23.1.4), on the PAR carrier.** A `fapi2` client that pushes
/// `claims` asking for `id_token.auth_time` as **essential** is refused
/// `invalid_request` when the pushed request is redeemed — OIDC Core §2 makes
/// the claim REQUIRED then, and a `fapi2` ID token never carries it, so
/// serving the request would be a silent downgrade, the one `id_token.acr`
/// was refused for in T23.1.1. The refusal names the member.
///
/// Twins in the same test: the same push from a `standard`/`ignore` client is
/// served a code as before (invariant 1), and a `fapi2` push asking for
/// `auth_time` **voluntarily** is served a code too, because an OP may decline
/// a voluntary claim and refusing it would turn away a request AXIAM can
/// answer truthfully.
#[actix_web::test]
async fn a_fapi2_client_is_refused_an_essential_auth_time_it_pushed() {
    let f = setup().await;
    let app = test_app!(f);
    let pkce = format!("&code_challenge={PKCE}&code_challenge_method=S256&scope=openid");

    let essential = format!(
        "{pkce}&claims={}",
        form(r#"{"id_token":{"auth_time":{"essential":true}}}"#)
    );
    let unreadable = format!(
        "{pkce}&claims={}",
        form(r#"{"id_token":{"auth_time":{"essential":"yes"}}}"#)
    );
    let voluntary = format!(
        "{pkce}&claims={}",
        form(r#"{"id_token":{"auth_time":{"essential":false}}}"#)
    );

    // Push everything while the client is still `standard`.
    let mut pushed = Vec::new();
    for (what, extra) in [
        ("essential", &essential),
        ("unreadable", &unreadable),
        ("voluntary", &voluntary),
    ] {
        let (status, body) = par!(app, f, f.client_id, f.client_secret, extra.clone());
        assert_eq!(status, 201, "push {what}: {body}");
        pushed.push((what, body["request_uri"].as_str().unwrap().to_owned()));
    }
    let (status, body) = par!(
        app,
        f,
        f.other_client_id,
        f.other_client_secret,
        essential.clone()
    );
    assert_eq!(status, 201, "twin push: {body}");
    let twin = body["request_uri"].as_str().unwrap().to_owned();

    make_fapi2(&f, false).await;

    for (what, uri) in &pushed {
        let (status, location) = authorize_at!(
            app,
            &f,
            format!("client_id={}&request_uri={}", f.client_id, enc(uri))
        );
        assert_eq!(status, 302, "{what}: the URI is registered, so by redirect");
        let q = query_of(&location.unwrap());
        if *what == "voluntary" {
            assert!(
                q.contains_key("code"),
                "{what}: a voluntary auth_time request must still be served a code: {q:?}"
            );
            continue;
        }
        assert_eq!(
            q.get("error").map(String::as_str),
            Some("invalid_request"),
            "{what}: {q:?}"
        );
        assert!(
            !q.contains_key("code"),
            "{what}: no code may be issued: {q:?}"
        );
        assert!(
            q.get("error_description")
                .is_some_and(|d| d.contains("claims") && d.contains("auth_time")),
            "{what}: the refusal must name the member: {q:?}"
        );
    }

    let (status, location) = authorize_at!(
        app,
        &f,
        format!("client_id={}&request_uri={}", f.other_client_id, enc(&twin))
    );
    assert_eq!(status, 302, "I1 twin");
    assert!(
        query_of(&location.unwrap()).contains_key("code"),
        "I1 twin: a standard/ignore client must still be served a code"
    );
}

/// **M1 layer 2, the defence-in-depth case, at the HTTP layer.** A `fapi2`
/// row that says `honour` cannot have passed `validate_registration` on create
/// or on update, so it was edited in the database. The authorization request is
/// refused even when it carries none of the parameters the lane would act on.
#[actix_web::test]
async fn a_fapi2_row_edited_to_honour_in_the_database_is_refused_at_authorize() {
    let f = setup().await;
    let app = test_app!(f);
    let pkce = format!("&code_challenge={PKCE}&code_challenge_method=S256&scope=openid");
    let (_, body) = par!(app, f, f.client_id, f.client_secret, pkce);
    let uri = body["request_uri"].as_str().unwrap().to_owned();

    make_fapi2(&f, true).await;

    let (status, location) = authorize_at!(
        app,
        &f,
        format!("client_id={}&request_uri={}", f.client_id, enc(&uri))
    );
    assert_eq!(status, 302);
    let q = query_of(&location.unwrap());
    assert_eq!(
        q.get("error").map(String::as_str),
        Some("invalid_request"),
        "{q:?}"
    );
    assert!(!q.contains_key("code"), "{q:?}");
}

/// **X7 G12 on the PAR carrier.** A request object by value is refused
/// `request_not_supported` at `/oauth2/par`, as it is at `/oauth2/authorize`.
///
/// Before T23.1.1 serde dropped the member and the push answered `201`, so a
/// client that put `max_age=0` inside a request object — which RFC 9101 §6.3
/// tells it is the only copy the server will use — had it discarded without a
/// word, never reaching the gate that refuses it on `fapi2` or the lane that
/// acts on it elsewhere. A blank value is a template and is not an object, as
/// on the authorization endpoint.
#[actix_web::test]
async fn a_request_object_pushed_to_par_is_refused_with_request_not_supported() {
    let f = setup().await;
    let app = test_app!(f);

    // `{"alg":"none"}` . `{"max_age":0}` . — the shape that used to vanish.
    let (status, body) = par!(
        app,
        f,
        f.client_id,
        f.client_secret,
        "&request=eyJhbGciOiJub25lIn0.eyJtYXhfYWdlIjowfQ."
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"], "request_not_supported", "{body}");
    assert!(
        body.get("request_uri").is_none(),
        "nothing may be minted: {body}"
    );

    // Refused before client authentication: it names a parameter, not the
    // client, so a wrong secret gets the same answer.
    let (status, body) = par!(
        app,
        f,
        f.client_id,
        "not-the-secret",
        "&request=eyJhbGciOiJub25lIn0.eyJtYXhfYWdlIjowfQ."
    );
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("request_not_supported"))
    );

    let (status, body) = par!(app, f, f.client_id, f.client_secret, "&request=");
    assert_eq!(
        status, 201,
        "a blank request is a template, not an object: {body}"
    );
}

/// A parameter that arrives twice is refused on **both** carriers, before any
/// handler code runs, so there is no "first one wins here, last one wins
/// there" for a gate and the code it guards to disagree about.
#[actix_web::test]
async fn a_repeated_authentication_parameter_is_refused_on_both_carriers() {
    let f = setup().await;
    let app = test_app!(f);

    let (status, body) = par!(
        app,
        f,
        f.client_id,
        f.client_secret,
        "&max_age=600&max_age=0"
    );
    assert_eq!(status, 400, "PAR: {body}");
    assert_eq!(body["error"], "invalid_request", "PAR: {body}");

    let (status, location) = authorize_at!(
        app,
        &f,
        format!(
            "client_id={}&response_type=code&redirect_uri={}&scope=openid\
             &prompt=login&prompt=none",
            f.client_id,
            enc(REDIRECT_URI)
        )
    );
    assert_eq!(
        status, 400,
        "authorize: a repeated prompt must not be served"
    );
    assert!(location.is_none(), "authorize: and no code may be issued");
}
