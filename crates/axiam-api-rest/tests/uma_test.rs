//! Integration tests for the UMA 2.0 HTTP surface (X2).
//!
//! The ticket arithmetic and the grant's own refusal logic are unit-tested in
//! `axiam-oauth2::uma`. What this file exercises is what only exists once the
//! endpoints are mounted: that `/uma2/perm` is routed and rejects a token that
//! is not a PAT, that the uma-ticket grant reaches the **real** RBAC engine —
//! so a deny rule vetoes an RPT exactly as it vetoes a live check — and that
//! the RPT carries the permissions claim.
//!
//! The authz checker here is a real [`AuthorizationEngine`], not
//! `AllowAllAuthzChecker`. That is the point: X2's acceptance criterion is
//! about what the engine decides, and an allow-all fake would pass every test
//! in this file while proving nothing.
//!
//! Every test is named after the thing it stops.

use actix_web::{App, test, web};
use axiam_api_rest::RateLimitConfig;
use axiam_api_rest::authz::AuthzChecker;
use axiam_api_rest::register_api_v1_routes;
use axiam_api_rest::state::AppState;
use axiam_auth::config::AuthConfig;
use axiam_auth::machine::{MachineAdmission, MachinePrincipals};
use axiam_auth::token::{AUD_M2M, AUD_USER, SubjectKind, issue_access_token};
use axiam_authz::AuthorizationEngine;
use axiam_authz::decision_cache::{DecisionCache, DecisionCacheConfig};
use axiam_authz::types::{AccessRequest, SubjectScope};
use axiam_core::models::oauth2_client::AuthnRequestParamsMode;
use axiam_core::models::oauth2_client::CreateOAuth2Client;
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::permission::{CreatePermission, PermissionEffect};
use axiam_core::models::resource::CreateResource;
use axiam_core::models::role::AssignmentScope;
use axiam_core::models::role::CreateRole;
use axiam_core::models::scope::CreateScope;
use axiam_core::models::session::CreateSession;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::uma::UMA_TICKET_GRANT_TYPE;
use axiam_core::models::user::{CreateUser, UpdateUser, UserStatus};
use axiam_core::repository::{
    OAuth2ClientRepository, OrganizationRepository, PermissionRepository, ResourceRepository,
    RoleRepository, ScopeRepository, SessionRepository, TenantRepository, UserRepository,
};
use axiam_db::repository::{
    SurrealGroupRepository, SurrealOAuth2ClientRepository, SurrealOrganizationRepository,
    SurrealPermissionRepository, SurrealResourceRepository, SurrealRoleRepository,
    SurrealScopeRepository, SurrealServiceAccountRepository, SurrealSessionRepository,
    SurrealTenantRepository, SurrealUserRepository,
};
use axiam_db::{SharedRateLimitConfig, SharedRateLimitCounter};
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;

type TestDb = surrealdb::engine::local::Db;

const TEST_PASSWORD: &str = "test-only-placeholder-not-a-real-password"; // gitleaks:allow
const TEST_PEER: &str = "127.0.0.1:34567";

const REDIRECT_URI: &str = "https://rs.test.example/callback";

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
    /// The requesting party — granted `view` on `resource_id`, denied
    /// `redact` by an explicit deny rule.
    user_id: Uuid,
    /// The requesting party's live sign-in session. Introspection reports a
    /// user token inactive once the session its `sid`/`jti` names is gone, so
    /// `user_token` must carry this id, as a real sign-in token does.
    session_id: Uuid,
    /// A resource set the resource server (`rs_client_id`) registered.
    resource_id: Uuid,
    /// A resource made as `/api/v1/resources` makes one (no
    /// `uma_registered_by`), declaring the same scopes.
    plain_resource_id: Uuid,
    /// The resource server. The Protection API binds a ticket to whichever
    /// client minted it, so the binding tests need a second registered client
    /// to present the same ticket as somebody else.
    rs_client_id: String,
    rs_client_secret: String,
    other_client_id: String,
    other_client_secret: String,
}

fn make_authz(db: &Surreal<TestDb>) -> Arc<dyn AuthzChecker> {
    Arc::new(AuthorizationEngine::new(
        SurrealRoleRepository::new(db.clone()),
        SurrealPermissionRepository::new(db.clone()),
        SurrealResourceRepository::new(db.clone()),
        SurrealScopeRepository::new(db.clone()),
        SurrealGroupRepository::new(db.clone()),
    ))
}

/// Seeds one resource set the resource server registered and one ordinary
/// resource, each declaring three scopes, and a user holding a role on the set
/// that **allows** `view`, **denies** `redact`, and says nothing about `export`.
///
/// Those three cases are the whole point of the fixture: allow, explicit deny,
/// and default-deny are three different outcomes and the grant must tell them
/// apart.
async fn setup() -> Fixture {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();

    let org = SurrealOrganizationRepository::new(db.clone())
        .create(CreateOrganization {
            name: "UMA Org".into(),
            slug: "org-uma".into(),
            metadata: None,
        })
        .await
        .unwrap();
    let tenant = SurrealTenantRepository::new(db.clone())
        .create(CreateTenant {
            organization_id: org.id,
            kind: TenantKind::Standard,
            name: "UMA Tenant".into(),
            slug: "tenant-uma".into(),
            metadata: None,
        })
        .await
        .unwrap();

    let user_repo = SurrealUserRepository::new(db.clone());
    let user = user_repo
        .create(CreateUser {
            tenant_id: tenant.id,
            username: "requesting-party".into(),
            email: "rq@example.com".into(),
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
    let (rs, rs_secret) = client_repo
        .create(CreateOAuth2Client {
            tenant_id: tenant.id,
            name: "resource-server-1".into(),
            redirect_uris: vec![REDIRECT_URI.into()],
            grant_types: vec!["client_credentials".into()],
            scopes: vec!["uma_protection".into()],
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
            name: "resource-server-2".into(),
            redirect_uris: vec![REDIRECT_URI.into()],
            grant_types: vec!["client_credentials".into()],
            scopes: vec!["uma_protection".into()],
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

    // #745 — the resource server asks for tickets only on what it registered,
    // so the fixture's resource is registered by it, through the same
    // repository call `/uma2/rreg` makes. `plain` is made as
    // `/api/v1/resources` makes one, declares the same scopes, and is refused
    // at the permission endpoint.
    let resource_repo = SurrealResourceRepository::new(db.clone());
    let resource = resource_repo
        .create_uma_registered(
            CreateResource {
                tenant_id: tenant.id,
                name: "patient-record-42".into(),
                resource_type: "document".into(),
                parent_id: None,
                metadata: None,
            },
            &rs.client_id,
        )
        .await
        .unwrap();
    let plain = resource_repo
        .create(CreateResource {
            tenant_id: tenant.id,
            name: "patient-record-43".into(),
            resource_type: "document".into(),
            parent_id: None,
            metadata: None,
        })
        .await
        .unwrap();

    // The declared scope set: the allow-list of names a resource server may
    // ask for. `export` is declared but never granted, which is what makes
    // "declared but denied" distinguishable from "never declared".
    let scope_repo = SurrealScopeRepository::new(db.clone());
    for resource_id in [resource.id, plain.id] {
        for name in ["view", "redact", "export"] {
            scope_repo
                .create(CreateScope {
                    tenant_id: tenant.id,
                    resource_id,
                    name: name.into(),
                    description: String::new(),
                })
                .await
                .unwrap();
        }
    }

    let role_repo = SurrealRoleRepository::new(db.clone());
    let perm_repo = SurrealPermissionRepository::new(db.clone());
    let role = role_repo
        .create(CreateRole {
            tenant_id: tenant.id,
            name: "record-reader".into(),
            description: String::new(),
            is_global: false,
        })
        .await
        .unwrap();

    let view = perm_repo
        .create(CreatePermission {
            tenant_id: tenant.id,
            action: "view".into(),
            description: String::new(),
        })
        .await
        .unwrap();
    let redact = perm_repo
        .create(CreatePermission {
            tenant_id: tenant.id,
            action: "redact".into(),
            description: String::new(),
        })
        .await
        .unwrap();

    perm_repo
        .grant_to_role_with_effect(tenant.id, role.id, view.id, vec![], PermissionEffect::Allow)
        .await
        .unwrap();
    perm_repo
        .grant_to_role_with_effect(
            tenant.id,
            role.id,
            redact.id,
            vec![],
            PermissionEffect::Deny,
        )
        .await
        .unwrap();

    role_repo
        .assign_to_user(
            tenant.id,
            user.id,
            role.id,
            AssignmentScope::resource(resource.id),
        )
        .await
        .unwrap();

    Fixture {
        db,
        auth: test_auth_config(),
        tenant_id: tenant.id,
        org_id: org.id,
        user_id: user.id,
        session_id: session.id,
        resource_id: resource.id,
        plain_resource_id: plain.id,
        rs_client_id: rs.client_id,
        rs_client_secret: rs_secret,
        other_client_id: other.client_id,
        other_client_secret: other_secret,
    }
}

/// The UMA routes with the cross-replica rate limiter switched off; each
/// route's in-memory governor still applies.
///
/// The shared counter seeds a key it first sees partway through a wall-clock
/// minute with up to 90% of the bucket's limit (`COLD_ENTRY_BURST_FRACTION`,
/// for limits of 20 and above), so at the shipped 120 a test sending eighteen
/// `/uma2/perm` requests from one peer, first seen in the last three seconds
/// of a minute, answered `429` where it asserts `201`: a flake by time of day,
/// in tests of the Protection API's contract, not of the limiter. The bucket
/// names are pinned by `rate_limit_bucket_names_test`, the seed by
/// `axiam-db`'s counter tests.
fn uma_state(f: &Fixture) -> AppState<TestDb> {
    let mut state = AppState::for_test(f.db.clone(), f.auth.clone());
    state.shared_rate_limit = SharedRateLimitCounter::disabled(SharedRateLimitConfig::default());
    state
}

/// The machine-principal check the composition root registers (H-026).
fn machine_admission(db: &Surreal<TestDb>) -> Arc<dyn MachineAdmission> {
    Arc::new(MachinePrincipals::new(
        SurrealServiceAccountRepository::new(db.clone()),
        SurrealOAuth2ClientRepository::new(db.clone()),
    ))
}

macro_rules! test_app {
    ($f:expr) => {
        test::init_service(
            App::new()
                .app_data(web::Data::new($f.auth.clone()))
                .app_data(web::Data::new(machine_admission(&$f.db)))
                .app_data(web::Data::new(uma_state(&$f)))
                .app_data(web::Data::new(make_authz(&$f.db)))
                .configure(|cfg| {
                    register_api_v1_routes::<TestDb>(cfg, &RateLimitConfig::default())
                }),
        )
        .await
    };
}

/// A Protection API Token: an OAuth2-client-subject token carrying
/// `uma_protection`. `sub` is the client id, which is what the ticket binds to.
fn pat(f: &Fixture, client_id: &str) -> String {
    client_token(f, client_id, &["uma_protection".to_string()])
}

/// A client-credentials-shaped token. Built with the same claim shape
/// `issue_client_credentials_token` produces (`sub` = client id, `sub_kind` =
/// `OAuth2Client`, `aud` = m2m) so the PAT checks see a realistic token.
fn client_token(f: &Fixture, client_id: &str, scopes: &[String]) -> String {
    axiam_auth::token::issue_client_credentials_token(
        client_id,
        f.tenant_id,
        f.org_id,
        scopes,
        &f.auth,
    )
    .unwrap()
}

/// The requesting party's own access token — the `claim_token` of the grant.
fn user_token(f: &Fixture) -> String {
    issue_access_token(
        f.user_id,
        f.tenant_id,
        f.org_id,
        &[],
        &f.auth,
        f.session_id.to_string(),
        AUD_USER,
    )
    .unwrap()
}

/// POST /uma2/perm with the given bearer token and requested pairs.
macro_rules! perm {
    ($app:expr, $f:expr, $token:expr, $body:expr) => {{
        let req = test::TestRequest::post()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri("/uma2/perm")
            .insert_header(("Authorization", format!("Bearer {}", $token)))
            .set_json($body)
            .to_request();
        let resp = test::call_service(&$app, req).await;
        let status = resp.status().as_u16();
        let json: Value = test::read_body_json(resp).await;
        (status, json)
    }};
}

/// Redeem a ticket at the token endpoint.
macro_rules! redeem {
    ($app:expr, $f:expr, $client_id:expr, $secret:expr, $ticket:expr, $claim_token:expr) => {{
        let body = format!(
            "grant_type={}&client_id={}&client_secret={}&ticket={}&claim_token={}",
            UMA_TICKET_GRANT_TYPE.replace(':', "%3A"),
            $client_id,
            $secret,
            $ticket,
            $claim_token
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

// ---------------------------------------------------------------------------
// Discovery
// ---------------------------------------------------------------------------

/// The discovery document must not advertise an endpoint that does not exist:
/// a conforming client routes on the strength of it.
#[actix_web::test]
async fn discovery_advertises_only_the_endpoints_v1_actually_serves() {
    let f = setup().await;
    let app = test_app!(f);

    let req = test::TestRequest::get()
        .uri("/.well-known/uma2-configuration")
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);
    let doc: Value = test::read_body_json(resp).await;

    assert_eq!(
        doc["permission_endpoint"],
        "https://id.test.example/uma2/perm"
    );
    assert_eq!(
        doc["token_endpoint"],
        "https://id.test.example/oauth2/token"
    );
    assert_eq!(
        doc["grant_types_supported"][0], UMA_TICKET_GRANT_TYPE,
        "the ticket grant must be advertised"
    );
    assert_eq!(
        doc["resource_registration_endpoint"],
        "https://id.test.example/uma2/rreg/resource_set"
    );
    // Fetched, not compared with a constant: the address has to answer.
    let jwks_path = doc["jwks_uri"]
        .as_str()
        .and_then(|uri| uri.strip_prefix("https://id.test.example"))
        .expect("jwks_uri under the issuer");
    let req = test::TestRequest::get()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(jwks_path)
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200, "{jwks_path} must be served");
    let jwks: Value = test::read_body_json(resp).await;
    assert_eq!(jwks["keys"].as_array().map(Vec::len), Some(1));
    assert!(
        doc.get("claims_interaction_endpoint").is_none(),
        "claims-gathering is deferred to v2 and must not be advertised"
    );
}

// ---------------------------------------------------------------------------
// The permission endpoint authenticates as a PAT
// ---------------------------------------------------------------------------

/// Without the `uma_protection` scope an ordinary client token is not a PAT,
/// and the Protection API must say so rather than minting a ticket.
#[actix_web::test]
async fn permission_endpoint_refuses_a_token_without_the_protection_scope() {
    let f = setup().await;
    let app = test_app!(f);

    let token = client_token(&f, &f.rs_client_id, &["openid".to_string()]);
    let (status, _) = perm!(
        app,
        f,
        token,
        json!([{ "resource_id": f.resource_id, "resource_scopes": ["view"] }])
    );
    assert_eq!(status, 403, "a token without uma_protection is not a PAT");
}

/// A user token has no client identity in it. Minting a ticket from one would
/// mean inventing the `client_id` the ticket is bound to.
#[actix_web::test]
async fn permission_endpoint_refuses_a_user_token_even_with_the_scope() {
    let f = setup().await;
    let app = test_app!(f);

    // A user-subject token that nonetheless carries the scope.
    let token = issue_access_token(
        f.user_id,
        f.tenant_id,
        f.org_id,
        &["uma_protection".to_string()],
        &f.auth,
        Uuid::new_v4().to_string(),
        AUD_USER,
    )
    .unwrap();

    let (status, _) = perm!(
        app,
        f,
        token,
        json!([{ "resource_id": f.resource_id, "resource_scopes": ["view"] }])
    );
    assert_eq!(
        status, 403,
        "a permission ticket must be bound to a client, and a user token names none"
    );
}

/// H-026: a PAT ends with the client it was issued to. Deleting the resource
/// server's client refuses the token it still holds, instead of leaving it good
/// until its `exp`; another client's PAT is unaffected.
#[actix_web::test]
async fn permission_endpoint_refuses_the_pat_of_a_deleted_client() {
    let f = setup().await;
    let app = test_app!(f);
    let clients = SurrealOAuth2ClientRepository::new(f.db.clone());
    let ask = json!([{ "resource_id": f.resource_id, "resource_scopes": ["view"] }]);

    let (status, body) = perm!(app, f, pat(&f, &f.rs_client_id), ask.clone());
    assert_eq!(status, 201, "a live client's PAT: {body}");

    let client = clients
        .get_by_client_id(f.tenant_id, &f.rs_client_id)
        .await
        .unwrap();
    clients.delete(f.tenant_id, client.id).await.unwrap();
    let (status, body) = perm!(app, f, pat(&f, &f.rs_client_id), ask.clone());
    assert_eq!(status, 401, "a deleted client's PAT: {body}");
}

/// #1112: a PAT obtained by a token exchange names the exchanging client in
/// `client_id`, and ends with it, as it does at every other door, although the
/// client it speaks for is still registered.
#[actix_web::test]
async fn permission_endpoint_refuses_a_pat_whose_exchanging_client_is_deleted() {
    let f = setup().await;
    let app = test_app!(f);
    let clients = SurrealOAuth2ClientRepository::new(f.db.clone());
    let (exchanging, _secret) = clients
        .create(
            serde_json::from_value(json!({
                "tenant_id": f.tenant_id,
                "name": "exchanging",
                "redirect_uris": [],
                "grant_types": ["client_credentials"],
                "scopes": ["uma_protection"],
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    let token =
        axiam_auth::token::AccessTokenSpec::oauth2_client(&f.rs_client_id, f.tenant_id, f.org_id)
            .scopes(&["uma_protection".to_owned()])
            .client_id(Some(&exchanging.client_id))
            .issue(&f.auth)
            .unwrap();
    let ask = json!([{ "resource_id": f.resource_id, "resource_scopes": ["view"] }]);

    let (status, _) = perm!(app, f, token, ask.clone());
    assert_eq!(status, 201, "both clients are registered");
    clients.delete(f.tenant_id, exchanging.id).await.unwrap();
    let (status, _) = perm!(app, f, token, ask.clone());
    assert_eq!(status, 401, "the exchanging client is deleted");
}

/// A scope the resource never declared is refused at mint time. The resource
/// server learns it asked for something that does not exist, rather than
/// receiving a credential guaranteed to fail 60 seconds later.
#[actix_web::test]
async fn permission_endpoint_refuses_an_undeclared_scope_rather_than_minting() {
    let f = setup().await;
    let app = test_app!(f);

    let (status, _) = perm!(
        app,
        f,
        pat(&f, &f.rs_client_id),
        json!([{ "resource_id": f.resource_id, "resource_scopes": ["incinerate"] }])
    );
    assert_eq!(
        status, 400,
        "an undeclared scope is a bad request, not a denial"
    );
}

// ---------------------------------------------------------------------------
// The grant reaches the real engine
// ---------------------------------------------------------------------------

/// The happy path, end to end: mint a ticket for an allowed pair, redeem it,
/// and get an RPT whose `permissions` claim names what was granted.
#[actix_web::test]
async fn an_allowed_pair_yields_an_rpt_carrying_the_permissions_claim() {
    let f = setup().await;
    let app = test_app!(f);

    let (status, body) = perm!(
        app,
        f,
        pat(&f, &f.rs_client_id),
        json!([{ "resource_id": f.resource_id, "resource_scopes": ["view"] }])
    );
    assert_eq!(status, 201, "minting failed: {body}");
    let ticket = body["ticket"].as_str().unwrap().to_string();

    let (status, body) = redeem!(
        app,
        f,
        f.rs_client_id,
        f.rs_client_secret,
        ticket,
        user_token(&f)
    );
    assert_eq!(status, 200, "redemption failed: {body}");

    let rpt = body["access_token"].as_str().unwrap();
    let claims = axiam_auth::token::validate_access_token(rpt, &f.auth)
        .expect("the RPT must be an ordinary, verifiable AXIAM access token")
        .0;

    assert_eq!(
        claims.sub,
        f.user_id.to_string(),
        "the RPT is the requesting party's"
    );
    assert_eq!(claims.sub_kind, SubjectKind::User);
    let permissions = claims
        .permissions
        .expect("an RPT without a permissions claim is not an RPT");
    assert_eq!(permissions.len(), 1);
    assert_eq!(permissions[0].resource_id, f.resource_id);
    assert_eq!(permissions[0].resource_scopes, vec!["view".to_string()]);

    // X2: an RPT must never outlive the authorization it rests on.
    let expires_in = body["expires_in"].as_i64().unwrap();
    assert!(
        expires_in <= 300,
        "RPT lifetime {expires_in} exceeds the 300 s protocol ceiling"
    );
}

/// **The X2 acceptance criterion.** An explicit deny rule must veto an RPT
/// exactly as it vetoes a live check. This is the test that would fail if the
/// UMA scope were ever remapped onto the AXIAM `scope` field instead of the
/// action, because deny-override would stop applying.
#[actix_web::test]
async fn a_deny_rule_vetoes_an_rpt_exactly_as_it_vetoes_a_live_check() {
    let f = setup().await;
    let app = test_app!(f);

    let (status, body) = perm!(
        app,
        f,
        pat(&f, &f.rs_client_id),
        json!([{ "resource_id": f.resource_id, "resource_scopes": ["redact"] }])
    );
    assert_eq!(
        status, 201,
        "the ticket mints — `redact` is a declared scope"
    );
    let ticket = body["ticket"].as_str().unwrap().to_string();

    let (status, body) = redeem!(
        app,
        f,
        f.rs_client_id,
        f.rs_client_secret,
        ticket,
        user_token(&f)
    );
    assert_eq!(status, 403, "a deny rule must refuse the exchange: {body}");
    assert_eq!(body["error"], "access_denied");
}

/// Default-deny is a refusal too: a declared scope nobody granted must not
/// produce an RPT just because no deny rule names it.
#[actix_web::test]
async fn a_scope_with_no_grant_at_all_is_refused() {
    let f = setup().await;
    let app = test_app!(f);

    let (_, body) = perm!(
        app,
        f,
        pat(&f, &f.rs_client_id),
        json!([{ "resource_id": f.resource_id, "resource_scopes": ["export"] }])
    );
    let ticket = body["ticket"].as_str().unwrap().to_string();

    let (status, _) = redeem!(
        app,
        f,
        f.rs_client_id,
        f.rs_client_secret,
        ticket,
        user_token(&f)
    );
    assert_eq!(status, 403, "no grant means no RPT");
}

/// Partial grants are refused whole, never trimmed. A trimmed RPT would hand
/// the client a token that silently does less than it asked for.
#[actix_web::test]
async fn a_ticket_mixing_an_allowed_and_a_denied_pair_is_refused_whole() {
    let f = setup().await;
    let app = test_app!(f);

    let (_, body) = perm!(
        app,
        f,
        pat(&f, &f.rs_client_id),
        json!([{ "resource_id": f.resource_id, "resource_scopes": ["view", "redact"] }])
    );
    let ticket = body["ticket"].as_str().unwrap().to_string();

    let (status, _) = redeem!(
        app,
        f,
        f.rs_client_id,
        f.rs_client_secret,
        ticket,
        user_token(&f)
    );
    assert_eq!(
        status, 403,
        "one denied pair refuses the whole ticket rather than trimming it"
    );
}

// ---------------------------------------------------------------------------
// Ticket single-use and binding
// ---------------------------------------------------------------------------

/// UMA 2.0 §3.3 requires a ticket to be single-use. This is the HTTP-level
/// regression test for it; the datastore-level race is covered — and its
/// residual documented — in `axiam-db`.
#[actix_web::test]
async fn a_ticket_cannot_be_redeemed_twice() {
    let f = setup().await;
    let app = test_app!(f);

    let (_, body) = perm!(
        app,
        f,
        pat(&f, &f.rs_client_id),
        json!([{ "resource_id": f.resource_id, "resource_scopes": ["view"] }])
    );
    let ticket = body["ticket"].as_str().unwrap().to_string();

    let (first, _) = redeem!(
        app,
        f,
        f.rs_client_id,
        f.rs_client_secret,
        ticket.clone(),
        user_token(&f)
    );
    assert_eq!(first, 200);

    let (second, body) = redeem!(
        app,
        f,
        f.rs_client_id,
        f.rs_client_secret,
        ticket,
        user_token(&f)
    );
    assert_eq!(second, 400, "a replayed ticket must be refused");
    assert_eq!(body["error"], "invalid_grant");
}

/// A ticket leaked to another client is not a usable credential — and, just as
/// importantly, the wrong client's attempt must not **burn** it. Destroying the
/// rightful holder's ticket on someone else's failed attempt would turn a leak
/// into a denial of service.
#[actix_web::test]
async fn a_wrong_client_redemption_neither_succeeds_nor_burns_the_ticket() {
    let f = setup().await;
    let app = test_app!(f);

    let (_, body) = perm!(
        app,
        f,
        pat(&f, &f.rs_client_id),
        json!([{ "resource_id": f.resource_id, "resource_scopes": ["view"] }])
    );
    let ticket = body["ticket"].as_str().unwrap().to_string();

    let (status, _) = redeem!(
        app,
        f,
        f.other_client_id,
        f.other_client_secret,
        ticket.clone(),
        user_token(&f)
    );
    assert_eq!(
        status, 400,
        "a ticket is bound to the client that minted it"
    );

    let (status, body) = redeem!(
        app,
        f,
        f.rs_client_id,
        f.rs_client_secret,
        ticket,
        user_token(&f)
    );
    assert_eq!(
        status, 200,
        "the rightful holder's ticket must survive someone else's attempt: {body}"
    );
}

// ---------------------------------------------------------------------------
// The grant's own required parameters
// ---------------------------------------------------------------------------

/// `claim_token` is the only channel through which v1 can name a requesting
/// party. Its absence must be an explicit refusal, not a default subject.
#[actix_web::test]
async fn the_grant_refuses_a_ticket_with_no_claim_token() {
    let f = setup().await;
    let app = test_app!(f);

    let (_, body) = perm!(
        app,
        f,
        pat(&f, &f.rs_client_id),
        json!([{ "resource_id": f.resource_id, "resource_scopes": ["view"] }])
    );
    let ticket = body["ticket"].as_str().unwrap();

    let body = format!(
        "grant_type={}&client_id={}&client_secret={}&ticket={}",
        UMA_TICKET_GRANT_TYPE.replace(':', "%3A"),
        f.rs_client_id,
        f.rs_client_secret,
        ticket
    );
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!("/oauth2/token?tenant_id={}", f.tenant_id))
        .insert_header(("content-type", "application/x-www-form-urlencoded"))
        .set_payload(body)
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
    let json: Value = test::read_body_json(resp).await;
    assert_eq!(json["error"], "invalid_request");
}

/// A claim token from another tenant must not be evaluated against this
/// tenant's grants. Without the check, tenant isolation would depend on the
/// subject id not colliding across tenants.
#[actix_web::test]
async fn the_grant_refuses_a_claim_token_from_another_tenant() {
    let f = setup().await;
    let app = test_app!(f);

    let (_, body) = perm!(
        app,
        f,
        pat(&f, &f.rs_client_id),
        json!([{ "resource_id": f.resource_id, "resource_scopes": ["view"] }])
    );
    let ticket = body["ticket"].as_str().unwrap().to_string();

    let foreign = issue_access_token(
        f.user_id,
        Uuid::new_v4(), // a tenant this ticket was not minted in
        f.org_id,
        &[],
        &f.auth,
        Uuid::new_v4().to_string(),
        AUD_USER,
    )
    .unwrap();

    let (status, body) = redeem!(app, f, f.rs_client_id, f.rs_client_secret, ticket, foreign);
    assert_eq!(status, 400, "cross-tenant redemption must be refused");
    assert_eq!(body["error"], "invalid_grant");
}

/// The PAT audience is a machine audience — asserted so that a future change to
/// `issue_client_credentials_token` cannot silently turn PATs into user tokens.
#[actix_web::test]
async fn a_pat_is_a_machine_token() {
    let f = setup().await;
    let claims = axiam_auth::token::validate_access_token(&pat(&f, &f.rs_client_id), &f.auth)
        .unwrap()
        .0;
    assert_eq!(claims.aud.as_deref(), Some(AUD_M2M));
    assert_eq!(claims.sub, f.rs_client_id);
    assert_eq!(claims.sub_kind, SubjectKind::OAuth2Client);
}

// ---------------------------------------------------------------------------
// Resource registration (FedAuthz §2.2)
// ---------------------------------------------------------------------------

/// Register a resource set.
macro_rules! rreg_create {
    ($app:expr, $f:expr, $body:expr) => {{
        let req = test::TestRequest::post()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri("/uma2/rreg/resource_set")
            .insert_header((
                "Authorization",
                format!("Bearer {}", pat(&$f, &$f.rs_client_id)),
            ))
            .set_json($body)
            .to_request();
        let resp = test::call_service(&$app, req).await;
        let status = resp.status().as_u16();
        let json: Value = test::read_body_json(resp).await;
        (status, json)
    }};
}

/// A registered resource set is an ordinary AXIAM resource: the `_id` the
/// Protection API hands back is the resource id, not a parallel identifier, and
/// the declared scopes are real `Scope` rows the permission endpoint validates
/// against.
#[actix_web::test]
async fn a_registered_resource_set_is_an_ordinary_axiam_resource() {
    let f = setup().await;
    let app = test_app!(f);

    let (status, body) = rreg_create!(
        app,
        f,
        json!({ "name": "invoice-7", "type": "document", "resource_scopes": ["view", "pay"] })
    );
    assert_eq!(status, 201, "registration failed: {body}");

    let id: Uuid = serde_json::from_value(body["_id"].clone()).unwrap();

    // The id resolves in the ordinary resource store — no translation layer.
    let resource = SurrealResourceRepository::new(f.db.clone())
        .get_by_id(f.tenant_id, id)
        .await
        .expect("the UMA _id must BE the AXIAM resource id");
    assert_eq!(resource.name, "invoice-7");

    // The declared scopes are real scope rows.
    let scopes: Vec<String> = SurrealScopeRepository::new(f.db.clone())
        .list_by_resource(f.tenant_id, id)
        .await
        .unwrap()
        .into_iter()
        .map(|s| s.name)
        .collect();
    assert!(scopes.contains(&"view".to_string()));
    assert!(scopes.contains(&"pay".to_string()));
}

/// Registration is what makes a scope askable. A resource registered through
/// the Protection API must be immediately usable at `/uma2/perm` — the two
/// endpoints share one scope store, and this is the test that would fail if a
/// parallel one were ever introduced.
#[actix_web::test]
async fn a_scope_declared_through_rreg_is_immediately_askable_at_the_permission_endpoint() {
    let f = setup().await;
    let app = test_app!(f);

    let (_, body) = rreg_create!(
        app,
        f,
        json!({ "name": "invoice-8", "type": "document", "resource_scopes": ["pay"] })
    );
    let id: Uuid = serde_json::from_value(body["_id"].clone()).unwrap();

    let (status, body) = perm!(
        app,
        f,
        pat(&f, &f.rs_client_id),
        json!([{ "resource_id": id, "resource_scopes": ["pay"] }])
    );
    assert_eq!(
        status, 201,
        "a freshly declared scope must be askable: {body}"
    );

    // And one that was never declared still is not.
    let (status, _) = perm!(
        app,
        f,
        pat(&f, &f.rs_client_id),
        json!([{ "resource_id": id, "resource_scopes": ["shred"] }])
    );
    assert_eq!(status, 400);
}

/// An update **replaces** the scope list. A merge would make removal
/// impossible, which would keep an authority the resource server tried to drop.
#[actix_web::test]
async fn updating_a_resource_set_removes_scopes_it_no_longer_names() {
    let f = setup().await;
    let app = test_app!(f);

    let (_, body) = rreg_create!(
        app,
        f,
        json!({ "name": "invoice-9", "type": "document", "resource_scopes": ["view", "pay"] })
    );
    let id: Uuid = serde_json::from_value(body["_id"].clone()).unwrap();

    let req = test::TestRequest::put()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!("/uma2/rreg/resource_set/{id}"))
        .insert_header((
            "Authorization",
            format!("Bearer {}", pat(&f, &f.rs_client_id)),
        ))
        .set_json(json!({ "name": "invoice-9", "type": "document", "resource_scopes": ["view"] }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);

    let scopes: Vec<String> = SurrealScopeRepository::new(f.db.clone())
        .list_by_resource(f.tenant_id, id)
        .await
        .unwrap()
        .into_iter()
        .map(|s| s.name)
        .collect();
    assert_eq!(scopes, vec!["view".to_string()], "`pay` should be gone");

    // And the dropped scope is no longer askable.
    let (status, _) = perm!(
        app,
        f,
        pat(&f, &f.rs_client_id),
        json!([{ "resource_id": id, "resource_scopes": ["pay"] }])
    );
    assert_eq!(status, 400, "a removed scope must stop being askable");
}

/// A scope that survives an update keeps its id, because permission grants
/// reference scope ids — recreating it would silently detach every grant that
/// named it.
#[actix_web::test]
async fn an_unchanged_scope_keeps_its_id_across_an_update() {
    let f = setup().await;
    let app = test_app!(f);

    let (_, body) = rreg_create!(
        app,
        f,
        json!({ "name": "invoice-10", "type": "document", "resource_scopes": ["view", "pay"] })
    );
    let id: Uuid = serde_json::from_value(body["_id"].clone()).unwrap();

    let scope_repo = SurrealScopeRepository::new(f.db.clone());
    let before = scope_repo
        .list_by_resource(f.tenant_id, id)
        .await
        .unwrap()
        .into_iter()
        .find(|s| s.name == "view")
        .unwrap()
        .id;

    let req = test::TestRequest::put()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!("/uma2/rreg/resource_set/{id}"))
        .insert_header((
            "Authorization",
            format!("Bearer {}", pat(&f, &f.rs_client_id)),
        ))
        .set_json(json!({ "name": "invoice-10", "type": "document", "resource_scopes": ["view", "refund"] }))
        .to_request();
    test::call_service(&app, req).await;

    let after = scope_repo
        .list_by_resource(f.tenant_id, id)
        .await
        .unwrap()
        .into_iter()
        .find(|s| s.name == "view")
        .unwrap()
        .id;

    assert_eq!(
        before, after,
        "an untouched scope must not be deleted and recreated"
    );
}

/// The listing is scoped to the calling client. A resource server holding only
/// a protection scope must not be able to enumerate the tenant's whole resource
/// tree through it.
#[actix_web::test]
async fn the_listing_shows_only_what_this_client_registered() {
    let f = setup().await;
    let app = test_app!(f);

    let (_, body) = rreg_create!(
        app,
        f,
        json!({ "name": "mine", "type": "document", "resource_scopes": [] })
    );
    let mine: Uuid = serde_json::from_value(body["_id"].clone()).unwrap();

    let req = test::TestRequest::get()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/uma2/rreg/resource_set")
        .insert_header((
            "Authorization",
            format!("Bearer {}", pat(&f, &f.rs_client_id)),
        ))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let ids: Vec<Uuid> = test::read_body_json(resp).await;

    assert!(ids.contains(&mine));
    assert!(
        !ids.contains(&f.plain_resource_id),
        "the fixture's hand-made resource was not registered through UMA and \
         must not appear"
    );

    // The other resource server sees none of it.
    let req = test::TestRequest::get()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/uma2/rreg/resource_set")
        .insert_header((
            "Authorization",
            format!("Bearer {}", pat(&f, &f.other_client_id)),
        ))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let other_ids: Vec<Uuid> = test::read_body_json(resp).await;
    assert!(!other_ids.contains(&mine));
}

/// One request against a resource set with a PAT; status and raw body.
async fn rreg_call(
    app: &impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
    method: test::TestRequest,
    id: Uuid,
    token: String,
    body: Option<Value>,
) -> (u16, Vec<u8>) {
    let mut req = method
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!("/uma2/rreg/resource_set/{id}"))
        .insert_header(("Authorization", format!("Bearer {token}")));
    if let Some(b) = body {
        req = req.set_json(b);
    }
    let resp = test::call_service(app, req.to_request()).await;
    let status = resp.status().as_u16();
    (status, test::read_body(resp).await.to_vec())
}

/// T-488 (#705): a resource server sees only what it registered. Another
/// resource server's resource set, and a resource made through the ordinary
/// resource API, answer exactly as an unknown id does — for get, update and
/// delete — and the owner's own calls still work.
#[actix_web::test]
async fn a_resource_server_cannot_touch_a_resource_it_did_not_register() {
    let f = setup().await;
    let app = test_app!(f);

    let (_, body) = rreg_create!(
        app,
        f,
        json!({ "name": "a-owns-this", "type": "document", "resource_scopes": ["view"] })
    );
    let a_set: Uuid = serde_json::from_value(body["_id"].clone()).unwrap();
    // The fixture's plain resource was made by hand, as `/api/v1/resources` makes one.
    let plain = f.plain_resource_id;
    let unknown = Uuid::new_v4();
    let b = || pat(&f, &f.other_client_id);
    let update = || Some(json!({ "name": "hijacked", "type": "document", "resource_scopes": [] }));

    for (label, id) in [
        ("another server's set", a_set),
        ("an ordinary resource", plain),
    ] {
        for (verb, make, body) in [
            ("get", test::TestRequest::get as fn() -> _, None),
            ("put", test::TestRequest::put as fn() -> _, update()),
            ("delete", test::TestRequest::delete as fn() -> _, None),
        ] {
            let (status, refused) = rreg_call(&app, make(), id, b(), body.clone()).await;
            let (u_status, absent) = rreg_call(&app, make(), unknown, b(), body).await;
            assert_eq!((status, u_status), (404, 404), "{verb} on {label}");
            // Same body modulo the id it echoes.
            let norm = |bytes: &[u8], id: Uuid| {
                String::from_utf8_lossy(bytes).replace(&id.to_string(), "<id>")
            };
            assert_eq!(
                norm(&refused, id),
                norm(&absent, unknown),
                "{verb} on {label}"
            );
        }
    }

    // Nothing changed: A's set is intact and still readable by A.
    let (status, bytes) = rreg_call(
        &app,
        test::TestRequest::get(),
        a_set,
        pat(&f, &f.rs_client_id),
        None,
    )
    .await;
    assert_eq!(status, 200);
    let read: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(read["name"], "a-owns-this");
    assert_eq!(read["resource_scopes"], json!(["view"]));
    SurrealResourceRepository::new(f.db.clone())
        .get_by_id(f.tenant_id, plain)
        .await
        .expect("the ordinary resource is untouched");

    // The owner's own update and delete work.
    let (status, _) = rreg_call(
        &app,
        test::TestRequest::put(),
        a_set,
        pat(&f, &f.rs_client_id),
        Some(json!({ "name": "renamed", "type": "document", "resource_scopes": ["view"] })),
    )
    .await;
    assert_eq!(status, 200);
    let (status, _) = rreg_call(
        &app,
        test::TestRequest::delete(),
        a_set,
        pat(&f, &f.rs_client_id),
        None,
    )
    .await;
    assert_eq!(status, 204);
}

/// T-488 / #745 (R111W3-02): a resource server requests permission tickets
/// only on the resource sets it registered (UMA 2.0 Federated Authorization
/// §4.1). Another resource server's set and a resource made through the
/// ordinary resource API answer exactly as an id that does not exist — same
/// status, same body — for a scope they declare and for one they do not, so
/// the permission endpoint tells neither ownership nor existence. The owner's
/// own request is still served.
#[actix_web::test]
async fn the_permission_endpoint_mints_only_for_a_set_the_resource_server_registered() {
    let f = setup().await;
    let app = test_app!(f);

    let (_, body) = rreg_create!(
        app,
        f,
        json!({ "name": "a-registered-this", "type": "document", "resource_scopes": ["view"] })
    );
    let a_set: Uuid = serde_json::from_value(body["_id"].clone()).unwrap();
    let a = || pat(&f, &f.rs_client_id);
    let b = || pat(&f, &f.other_client_id);
    let unknown = Uuid::new_v4();
    let norm = |body: &Value, id: Uuid| body.to_string().replace(&id.to_string(), "<id>");

    for (label, token, id) in [
        ("B on A's registered set", b(), a_set),
        ("B on the fixture's set A registered", b(), f.resource_id),
        (
            "A on an administrator-made resource",
            a(),
            f.plain_resource_id,
        ),
        (
            "B on an administrator-made resource",
            b(),
            f.plain_resource_id,
        ),
    ] {
        for scope in ["view", "shred"] {
            let (status, refused) = perm!(
                app,
                f,
                token.clone(),
                json!([{ "resource_id": id, "resource_scopes": [scope] }])
            );
            let (u_status, absent) = perm!(
                app,
                f,
                token.clone(),
                json!([{ "resource_id": unknown, "resource_scopes": [scope] }])
            );
            assert_eq!(
                (status, u_status),
                (400, 400),
                "{label}, {scope}: {refused}"
            );
            assert!(refused.get("ticket").is_none(), "{label}: {refused}");
            assert_eq!(
                norm(&refused, id),
                norm(&absent, unknown),
                "{label}, {scope}"
            );
        }
    }

    // A's own set, and the fixture's set A registered, are still ticketable.
    for id in [a_set, f.resource_id] {
        let (status, body) = perm!(
            app,
            f,
            a(),
            json!([{ "resource_id": id, "resource_scopes": ["view"] }])
        );
        assert_eq!(status, 201, "{body}");
        assert!(!body["ticket"].as_str().unwrap().is_empty());
    }
}

/// Provenance must be unforgeable through the ordinary resource API — the
/// badge asserts that the Protection API registered the resource, so a marker
/// any admin could write would be decoration that reads like evidence.
#[actix_web::test]
async fn provenance_cannot_be_forged_through_the_ordinary_resource_api() {
    let f = setup().await;

    let repo = SurrealResourceRepository::new(f.db.clone());

    // A hand-made resource carries no provenance...
    let plain = repo
        .create(CreateResource {
            tenant_id: f.tenant_id,
            name: "hand-made".into(),
            resource_type: "document".into(),
            parent_id: None,
            metadata: Some(json!({ "uma_registered_by": "resource-server-1" })),
        })
        .await
        .unwrap();
    assert_eq!(
        plain.uma_registered_by, None,
        "metadata must not be able to spoof the provenance field"
    );

    // ...and `UpdateResource` has no way to set one: the struct has no such
    // field, so this is enforced by the type, not by a runtime check.
    let updated = repo
        .update(
            f.tenant_id,
            plain.id,
            axiam_core::models::resource::UpdateResource {
                name: Some("renamed".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(updated.uma_registered_by, None);
}

/// Deregistration removes the resource.
#[actix_web::test]
async fn deregistering_a_resource_set_removes_it() {
    let f = setup().await;
    let app = test_app!(f);

    let (_, body) = rreg_create!(
        app,
        f,
        json!({ "name": "temporary", "type": "document", "resource_scopes": [] })
    );
    let id: Uuid = serde_json::from_value(body["_id"].clone()).unwrap();

    let req = test::TestRequest::delete()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!("/uma2/rreg/resource_set/{id}"))
        .insert_header((
            "Authorization",
            format!("Bearer {}", pat(&f, &f.rs_client_id)),
        ))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 204);

    assert!(
        SurrealResourceRepository::new(f.db.clone())
            .get_by_id(f.tenant_id, id)
            .await
            .is_err(),
        "the resource should be gone"
    );
}

/// The rreg endpoints are behind the same PAT gate as the permission endpoint.
#[actix_web::test]
async fn rreg_refuses_a_token_without_the_protection_scope() {
    let f = setup().await;
    let app = test_app!(f);

    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri("/uma2/rreg/resource_set")
        .insert_header((
            "Authorization",
            format!(
                "Bearer {}",
                client_token(&f, &f.rs_client_id, &["openid".to_string()])
            ),
        ))
        .set_json(json!({ "name": "nope", "type": "document", "resource_scopes": [] }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 403);
}

// ---------------------------------------------------------------------------
// RPT introspection
// ---------------------------------------------------------------------------

/// Introspecting an RPT returns the `permissions` array in the Keycloak-
/// compatible shape, so a resource server migrating from Keycloak reads it
/// without a translation layer.
#[actix_web::test]
async fn introspecting_an_rpt_returns_its_permissions() {
    let f = setup().await;
    let app = test_app!(f);

    let (_, body) = perm!(
        app,
        f,
        pat(&f, &f.rs_client_id),
        json!([{ "resource_id": f.resource_id, "resource_scopes": ["view"] }])
    );
    let ticket = body["ticket"].as_str().unwrap().to_string();
    let (_, body) = redeem!(
        app,
        f,
        f.rs_client_id,
        f.rs_client_secret,
        ticket,
        user_token(&f)
    );
    let rpt = body["access_token"].as_str().unwrap().to_string();

    let form = format!(
        "token={}&client_id={}&client_secret={}",
        rpt, f.rs_client_id, f.rs_client_secret
    );
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!("/oauth2/introspect?tenant_id={}", f.tenant_id))
        .insert_header(("content-type", "application/x-www-form-urlencoded"))
        .set_payload(form)
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);
    let json: Value = test::read_body_json(resp).await;

    assert_eq!(json["active"], true);
    let permissions = json["permissions"]
        .as_array()
        .expect("an RPT's introspection must carry the permissions array");
    assert_eq!(permissions.len(), 1);
    assert_eq!(permissions[0]["resource_id"], f.resource_id.to_string());
    assert_eq!(permissions[0]["resource_scopes"][0], "view");
}

/// An ordinary access token is not an RPT, so introspecting one must omit the
/// key entirely rather than returning an empty array — a resource server tells
/// "no permissions" from "not an RPT" by its absence.
#[actix_web::test]
async fn introspecting_a_plain_access_token_omits_the_permissions_key() {
    let f = setup().await;
    let app = test_app!(f);

    let form = format!(
        "token={}&client_id={}&client_secret={}",
        user_token(&f),
        f.rs_client_id,
        f.rs_client_secret
    );
    let req = test::TestRequest::post()
        .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
        .uri(&format!("/oauth2/introspect?tenant_id={}", f.tenant_id))
        .insert_header(("content-type", "application/x-www-form-urlencoded"))
        .set_payload(form)
        .to_request();
    let resp = test::call_service(&app, req).await;
    let json: Value = test::read_body_json(resp).await;

    assert_eq!(json["active"], true);
    assert!(
        json.get("permissions").is_none(),
        "a non-RPT must not carry the key at all"
    );
}

// ---------------------------------------------------------------------------
// SB-16 / N3: the claim_token must still be a live principal
// ---------------------------------------------------------------------------

/// Mint a ticket for `resource_id` / `view` and return it.
macro_rules! mint_view_ticket {
    ($app:expr, $f:expr) => {{
        let (status, body) = perm!(
            $app,
            $f,
            pat(&$f, &$f.rs_client_id),
            json!([{ "resource_id": $f.resource_id, "resource_scopes": ["view"] }])
        );
        assert_eq!(status, 201, "minting failed: {body}");
        body["ticket"].as_str().unwrap().to_string()
    }};
}

/// POST /oauth2/introspect for `token` as the resource server.
macro_rules! introspect {
    ($app:expr, $f:expr, $token:expr) => {{
        let form = format!(
            "token={}&client_id={}&client_secret={}",
            $token, $f.rs_client_id, $f.rs_client_secret
        );
        let req = test::TestRequest::post()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri(&format!("/oauth2/introspect?tenant_id={}", $f.tenant_id))
            .insert_header(("content-type", "application/x-www-form-urlencoded"))
            .set_payload(form)
            .to_request();
        let resp = test::call_service(&$app, req).await;
        assert_eq!(resp.status().as_u16(), 200);
        let json: Value = test::read_body_json(resp).await;
        json
    }};
}

/// #1112: an RPT names the client that redeemed the ticket and ends with it,
/// before its own `exp`. One without the claim, as 1.8 issued them, does not.
#[actix_web::test]
async fn an_rpt_names_its_client_and_ends_with_it() {
    let f = setup().await;
    let app = test_app!(f);
    let clients = SurrealOAuth2ClientRepository::new(f.db.clone());
    let (asking, secret) = clients
        .create(
            serde_json::from_value(json!({
                "tenant_id": f.tenant_id,
                "name": "asking",
                "redirect_uris": [],
                "grant_types": ["client_credentials"],
                "scopes": [],
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    let introspect = async |token: &str| -> Value {
        let form = format!(
            "token={token}&client_id={}&client_secret={secret}",
            asking.client_id
        );
        let req = test::TestRequest::post()
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri(&format!("/oauth2/introspect?tenant_id={}", f.tenant_id))
            .insert_header(("content-type", "application/x-www-form-urlencoded"))
            .set_payload(form)
            .to_request();
        let resp = test::call_service(&app, req).await;
        assert_eq!(resp.status().as_u16(), 200);
        test::read_body_json(resp).await
    };

    let ticket = mint_view_ticket!(app, f);
    let claim = user_token(&f);
    let (status, body) = redeem!(app, f, f.rs_client_id, f.rs_client_secret, ticket, claim);
    assert_eq!(status, 200);
    let rpt = body["access_token"].as_str().unwrap();
    let from_1_8 = axiam_auth::token::issue_rpt(
        f.user_id,
        f.tenant_id,
        f.org_id,
        vec![],
        300,
        Some(f.session_id),
        &f.auth,
        None,
    )
    .unwrap();

    let state = introspect(rpt).await;
    assert_eq!(state["active"], true);
    assert_eq!(state["client_id"], f.rs_client_id);
    assert_eq!(introspect(&from_1_8).await["active"], true);

    let client = clients
        .get_by_client_id(f.tenant_id, &f.rs_client_id)
        .await
        .unwrap();
    clients.delete(f.tenant_id, client.id).await.unwrap();
    assert_eq!(introspect(rpt).await["active"], false);
    assert_eq!(introspect(&from_1_8).await["active"], true);
}

/// **N3.** A logged-out user's still-unexpired access token must not be
/// accepted as the `claim_token`: REST admission, introspection and every
/// other grant refuse it, and an RPT minted from it would introspect active.
#[actix_web::test]
async fn the_grant_refuses_a_claim_token_whose_session_is_revoked() {
    let f = setup().await;
    let app = test_app!(f);
    let ticket = mint_view_ticket!(app, f);
    let claim = user_token(&f);

    // The user logs out: the session row goes, the token is still unexpired.
    SurrealSessionRepository::new(f.db.clone())
        .invalidate(f.tenant_id, f.session_id)
        .await
        .unwrap();

    let (status, body) = redeem!(app, f, f.rs_client_id, f.rs_client_secret, ticket, claim);
    assert_eq!(
        status, 400,
        "a claim_token of a revoked session minted an RPT: {body}"
    );
    assert_eq!(body["error"], "invalid_grant");
}

/// #1112: a `claim_token` issued through a client that has since been deleted
/// is refused as one whose session is revoked.
#[actix_web::test]
async fn the_grant_refuses_a_claim_token_of_a_deleted_client() {
    let f = setup().await;
    let app = test_app!(f);
    let clients = SurrealOAuth2ClientRepository::new(f.db.clone());
    let (client, _secret) = clients
        .create(
            serde_json::from_value(json!({
                "tenant_id": f.tenant_id,
                "name": "app",
                "redirect_uris": ["https://app.example.test/cb"],
                "grant_types": ["authorization_code"],
                "scopes": [],
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    let claim = axiam_auth::token::AccessTokenSpec::user(
        f.user_id,
        f.tenant_id,
        f.org_id,
        Uuid::new_v4().to_string(),
    )
    .client_id(Some(&client.client_id))
    .session(Some(f.session_id))
    .issue(&f.auth)
    .unwrap();
    let ticket = mint_view_ticket!(app, f);
    let (status, body) = redeem!(app, f, f.rs_client_id, f.rs_client_secret, ticket, claim);
    assert_eq!(status, 200, "the client is registered: {body}");

    clients.delete(f.tenant_id, client.id).await.unwrap();
    let ticket = mint_view_ticket!(app, f);
    let (status, body) = redeem!(app, f, f.rs_client_id, f.rs_client_secret, ticket, claim);
    assert_eq!(status, 400, "the client is deleted");
    assert_eq!(body["error"], "invalid_grant");
}

/// H-041: a `claim_token` naming another user's live session is refused as one
/// whose session is revoked.
#[actix_web::test]
async fn the_grant_refuses_a_claim_token_naming_another_users_session() {
    let f = setup().await;
    let app = test_app!(f);
    let ticket = mint_view_ticket!(app, f);
    // The requesting party's own token, over a session that is somebody else's.
    let foreign = SurrealSessionRepository::new(f.db.clone())
        .create(CreateSession {
            tenant_id: f.tenant_id,
            user_id: Uuid::new_v4(),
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
    let claim = issue_access_token(
        f.user_id,
        f.tenant_id,
        f.org_id,
        &[],
        &f.auth,
        foreign.id.to_string(),
        AUD_USER,
    )
    .unwrap();

    let (status, body) = redeem!(app, f, f.rs_client_id, f.rs_client_secret, ticket, claim);
    assert_eq!(
        status, 400,
        "a mismatched claim_token minted an RPT: {body}"
    );
    assert_eq!(body["error"], "invalid_grant");
}

/// **N3.** A locked account's token is refused too, so a resource server that
/// verifies RPTs locally never receives one.
#[actix_web::test]
async fn the_grant_refuses_a_claim_token_of_a_locked_account() {
    let f = setup().await;
    let app = test_app!(f);
    let ticket = mint_view_ticket!(app, f);
    let claim = user_token(&f);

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

    let (status, body) = redeem!(app, f, f.rs_client_id, f.rs_client_secret, ticket, claim);
    assert_eq!(
        status, 400,
        "a claim_token of a locked account minted an RPT: {body}"
    );
    assert_eq!(body["error"], "invalid_grant");
}

/// **N3.** Only a user token names a requesting party. A machine token whose
/// `sub` happens to parse as a user id must not be evaluated as that user.
#[actix_web::test]
async fn the_grant_refuses_a_claim_token_that_is_not_a_user_token() {
    let f = setup().await;
    let app = test_app!(f);
    let ticket = mint_view_ticket!(app, f);
    let machine = client_token(&f, &f.user_id.to_string(), &[]);

    let (status, body) = redeem!(app, f, f.rs_client_id, f.rs_client_secret, ticket, machine);
    assert_eq!(status, 400, "a machine claim_token minted an RPT: {body}");
    assert_eq!(body["error"], "invalid_grant");
}

/// **N3.** The RPT names the session it rests on, so it dies with it: after
/// the user logs out, the RPT introspects inactive at once, not at its `exp`.
#[actix_web::test]
async fn an_rpt_ends_with_the_session_it_was_minted_from() {
    let f = setup().await;
    let app = test_app!(f);
    let ticket = mint_view_ticket!(app, f);

    let (status, body) = redeem!(
        app,
        f,
        f.rs_client_id,
        f.rs_client_secret,
        ticket,
        user_token(&f)
    );
    assert_eq!(status, 200, "redemption failed: {body}");
    let rpt = body["access_token"].as_str().unwrap().to_string();

    let claims = axiam_auth::token::validate_access_token(&rpt, &f.auth)
        .unwrap()
        .0;
    assert_eq!(
        claims.sid.as_deref(),
        Some(f.session_id.to_string().as_str()),
        "the RPT must carry the session of its claim_token as sid"
    );
    assert_eq!(introspect!(app, f, rpt)["active"], true);

    SurrealSessionRepository::new(f.db.clone())
        .invalidate(f.tenant_id, f.session_id)
        .await
        .unwrap();

    assert_eq!(
        introspect!(app, f, rpt)["active"],
        false,
        "an RPT must not outlive the session it was minted from"
    );
}

/// Present `token` as a bearer credential to `uri` with `method`, and answer
/// the status.
macro_rules! present {
    ($app:expr, $req:expr, $token:expr) => {{
        let req = $req
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .insert_header(("Authorization", format!("Bearer {}", $token)))
            .to_request();
        test::call_service(&$app, req).await.status().as_u16()
    }};
}

/// Wave-5 review F1. Since N3 an RPT names its session as `sid` and, like a
/// console sign-in's token, carries no `client_id`. It must still never be a
/// user credential on the REST API: neither on an ordinary `/api/v1` route
/// nor on an approval surface ([`ConsoleSignIn`]). Introspection keeps
/// reading it, and still ends it with the session.
#[actix_web::test]
async fn an_rpt_is_never_a_user_credential_on_the_rest_api() {
    let f = setup().await;
    let app = test_app!(f);
    let ticket = mint_view_ticket!(app, f);
    let (status, body) = redeem!(
        app,
        f,
        f.rs_client_id,
        f.rs_client_secret,
        ticket,
        user_token(&f)
    );
    assert_eq!(status, 200, "redemption failed: {body}");
    let rpt = body["access_token"].as_str().unwrap().to_string();

    // The requesting party's own token is admitted on both routes, so a
    // refusal below is about the RPT and not about the route or the session.
    let own = user_token(&f);
    assert_eq!(
        present!(
            app,
            test::TestRequest::get().uri("/api/v1/account/consents"),
            own
        ),
        200,
        "the user's own token must reach /api/v1/account/consents"
    );

    let api = present!(
        app,
        test::TestRequest::get().uri("/api/v1/account/consents"),
        rpt
    );
    assert!(
        api == 401 || api == 403,
        "an RPT was admitted as a user credential on /api/v1: {api}"
    );
    let console = present!(
        app,
        test::TestRequest::post().uri("/api/v1/auth/mfa/enroll"),
        rpt
    );
    assert!(
        console == 401 || console == 403,
        "an RPT was admitted on a console-sign-in-only route: {console}"
    );

    // Introspection still reads it, and still ends it with the session.
    assert_eq!(introspect!(app, f, rpt)["active"], true);
    SurrealSessionRepository::new(f.db.clone())
        .invalidate(f.tenant_id, f.session_id)
        .await
        .unwrap();
    assert_eq!(introspect!(app, f, rpt)["active"], false);
}

/// An RPT is not the requesting party's sign-in, so it cannot be the
/// `claim_token` of another ticket: a client holding one RPT could otherwise
/// obtain further permissions of that user. The refusal comes before the
/// ticket is consumed, so the user's own token still redeems it.
#[actix_web::test]
async fn the_grant_refuses_an_rpt_as_the_claim_token() {
    let f = setup().await;
    let app = test_app!(f);
    let first = mint_view_ticket!(app, f);
    let own = user_token(&f);
    let (status, body) = redeem!(app, f, f.rs_client_id, f.rs_client_secret, first, own);
    assert_eq!(status, 200, "redemption failed: {body}");
    let rpt = body["access_token"].as_str().unwrap().to_string();

    let second = mint_view_ticket!(app, f);
    let (status, body) = redeem!(app, f, f.rs_client_id, f.rs_client_secret, second, rpt);
    assert_eq!(status, 400, "an RPT redeemed another ticket: {body}");
    assert_eq!(body["error"], "invalid_grant", "{body}");
    assert_eq!(
        body["error_description"], "the claim_token is not a live user access token",
        "the refusal must read like every other claim_token refusal"
    );

    let (status, body) = redeem!(app, f, f.rs_client_id, f.rs_client_secret, second, own);
    assert_eq!(
        status, 200,
        "the refused claim_token burned the ticket: {body}"
    );
}

/// Wave-5 review F5. Every claim_token refusal answers the same
/// `error_description`, so a client cannot tell a locked account from a
/// revoked session or a machine token.
#[actix_web::test]
async fn every_claim_token_refusal_answers_one_description() {
    let f = setup().await;
    let app = test_app!(f);

    let ticket = mint_view_ticket!(app, f);
    let machine = client_token(&f, &f.user_id.to_string(), &[]);
    let (_, not_user) = redeem!(app, f, f.rs_client_id, f.rs_client_secret, ticket, machine);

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
    let ticket = mint_view_ticket!(app, f);
    let (_, locked) = redeem!(
        app,
        f,
        f.rs_client_id,
        f.rs_client_secret,
        ticket,
        user_token(&f)
    );

    SurrealSessionRepository::new(f.db.clone())
        .invalidate(f.tenant_id, f.session_id)
        .await
        .unwrap();
    let ticket = mint_view_ticket!(app, f);
    let (_, revoked) = redeem!(
        app,
        f,
        f.rs_client_id,
        f.rs_client_secret,
        ticket,
        user_token(&f)
    );

    for body in [&not_user, &locked, &revoked] {
        assert_eq!(body["error"], "invalid_grant", "{body}");
    }
    assert_eq!(
        not_user["error_description"], locked["error_description"],
        "a machine token and a locked account must be indistinguishable"
    );
    assert_eq!(
        locked["error_description"], revoked["error_description"],
        "a locked account and a revoked session must be indistinguishable"
    );
}

// ---------------------------------------------------------------------------
// SB-18 (N17) — `token.pre_issue` on the uma-ticket grant (audit D-3)
// ---------------------------------------------------------------------------

#[path = "support/event_gate.rs"]
mod event_gate;

fn uma_state_with_gate(
    f: &Fixture,
    gate: axiam_core::models::reactor::SharedReactorGate,
) -> AppState<TestDb> {
    let mut state = uma_state(f);
    state.events.reactor_gate = gate;
    state
}

/// An RPT is an access token, so the grant that mints one runs the
/// `token.pre_issue` veto like every other.
#[actix_web::test]
async fn a_token_pre_issue_veto_refuses_the_uma_ticket_grant() {
    let f = setup().await;
    let (gate, seen) = event_gate::denying(&["token.pre_issue"]);
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(f.auth.clone()))
            .app_data(web::Data::new(uma_state_with_gate(&f, gate)))
            .app_data(web::Data::new(make_authz(&f.db)))
            .configure(|cfg| register_api_v1_routes::<TestDb>(cfg, &RateLimitConfig::default())),
    )
    .await;

    let (status, body) = perm!(
        app,
        f,
        pat(&f, &f.rs_client_id),
        json!([{ "resource_id": f.resource_id, "resource_scopes": ["view"] }])
    );
    assert_eq!(status, 201, "minting failed: {body}");
    let ticket = body["ticket"].as_str().unwrap().to_string();

    let (status, body) = redeem!(
        app,
        f,
        f.rs_client_id,
        f.rs_client_secret,
        ticket,
        user_token(&f)
    );

    assert_eq!(status, 400, "a veto must refuse the RPT: {body}");
    assert_eq!(body["error"], "invalid_grant", "{body}");
    assert!(body.get("access_token").is_none(), "{body}");
    let calls = event_gate::calls(&seen, "token.pre_issue");
    assert_eq!(
        calls.len(),
        1,
        "the gate was not asked: {:?}",
        event_gate::events(&seen)
    );
    assert_eq!(calls[0]["sub"], f.user_id.to_string());
    assert_eq!(calls[0]["sub_kind"], "user");
    assert_eq!(calls[0]["client_id"], f.rs_client_id);
    assert_eq!(calls[0]["scopes"], json!(["view"]));
}

/// An enriching reactor's claims reach the RPT, which keeps its `permissions`.
#[actix_web::test]
async fn a_token_pre_issue_patch_enriches_the_rpt() {
    let f = setup().await;
    let (gate, _) = event_gate::enriching(&[("ext.region", "eu")]);
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(f.auth.clone()))
            .app_data(web::Data::new(uma_state_with_gate(&f, gate)))
            .app_data(web::Data::new(make_authz(&f.db)))
            .configure(|cfg| register_api_v1_routes::<TestDb>(cfg, &RateLimitConfig::default())),
    )
    .await;

    let (_, body) = perm!(
        app,
        f,
        pat(&f, &f.rs_client_id),
        json!([{ "resource_id": f.resource_id, "resource_scopes": ["view"] }])
    );
    let ticket = body["ticket"].as_str().unwrap().to_string();
    let (status, body) = redeem!(
        app,
        f,
        f.rs_client_id,
        f.rs_client_secret,
        ticket,
        user_token(&f)
    );

    assert_eq!(status, 200, "{body}");
    let claims =
        axiam_auth::token::validate_access_token(body["access_token"].as_str().unwrap(), &f.auth)
            .unwrap()
            .0;
    assert_eq!(claims.ext.expect("ext claims")["region"], "eu");
    assert!(
        claims.permissions.is_some(),
        "the RPT keeps its permissions"
    );
}

/// S2 review N1, #1061: narrowing or deregistering a resource set takes access
/// away as the resource routes do, so it flushes the decision cache, also when a
/// retry finds the scope or the set gone.
#[actix_web::test]
async fn narrowing_or_deregistering_a_resource_set_flushes_the_decision_cache() {
    let f = setup().await;
    let cache = Arc::new(DecisionCache::new(DecisionCacheConfig {
        ttl: std::time::Duration::from_secs(300),
        max_entries_per_tenant: 1000,
    }));
    let engine: Arc<dyn AuthzChecker> = Arc::new(
        AuthorizationEngine::new(
            SurrealRoleRepository::new(f.db.clone()),
            SurrealPermissionRepository::new(f.db.clone()),
            SurrealResourceRepository::new(f.db.clone()),
            SurrealScopeRepository::new(f.db.clone()),
            SurrealGroupRepository::new(f.db.clone()),
        )
        .with_decision_cache(Arc::clone(&cache)),
    );
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(f.auth.clone()))
            .app_data(web::Data::new(machine_admission(&f.db)))
            .app_data(web::Data::new(uma_state(&f)))
            .app_data(web::Data::new(Arc::clone(&engine)))
            .configure(|cfg| register_api_v1_routes::<TestDb>(cfg, &RateLimitConfig::default())),
    )
    .await;

    let put = || {
        test::TestRequest::put()
            .set_json(json!({ "name": "narrowed", "type": "document", "resource_scopes": [] }))
    };
    for (what, request, status) in [
        ("update", put(), 200),
        ("repeated update", put(), 200),
        ("delete", test::TestRequest::delete(), 204),
        ("repeated delete", test::TestRequest::delete(), 404),
    ] {
        engine
            .check_access(&AccessRequest {
                tenant_id: f.tenant_id,
                subject_scope: SubjectScope::Tenant,
                subject_id: f.user_id,
                action: "view".into(),
                resource_id: f.resource_id,
                scope: None,
            })
            .await
            .unwrap();
        assert_eq!(cache.tenant_len(f.tenant_id), 1, "{what}: cached");
        let request = request
            .peer_addr(TEST_PEER.parse::<SocketAddr>().unwrap())
            .uri(&format!("/uma2/rreg/resource_set/{}", f.resource_id))
            .insert_header((
                "Authorization",
                format!("Bearer {}", pat(&f, &f.rs_client_id)),
            ))
            .to_request();
        assert_eq!(
            test::call_service(&app, request).await.status(),
            status,
            "{what}"
        );
        assert_eq!(cache.tenant_len(f.tenant_id), 0, "{what}: flushed");
    }
}

// ---------------------------------------------------------------------------
// TA-71 (R-16) — `grant.pre_assign` before a denied scope goes
// ---------------------------------------------------------------------------

/// What `/uma2/rreg` writes of the fixture's set: its name, and the id and name
/// of each scope.
async fn set_as_stored(f: &Fixture) -> Option<(String, Vec<(Uuid, String)>)> {
    let resource = SurrealResourceRepository::new(f.db.clone())
        .get_by_id(f.tenant_id, f.resource_id)
        .await
        .ok()?;
    let scopes = SurrealScopeRepository::new(f.db.clone())
        .list_by_resource(f.tenant_id, f.resource_id)
        .await
        .unwrap();
    let scopes = scopes.into_iter().map(|s| (s.id, s.name)).collect();
    Some((resource.name, scopes))
}

/// A role that denies an action for the scope `name` of the fixture's set.
/// Returns the scope, the role and the permission.
async fn deny_scope(f: &Fixture, name: &str) -> (Uuid, Uuid, Uuid) {
    deny_scope_in(&f.db, f.tenant_id, f.resource_id, name).await
}

async fn deny_scope_in(
    db: &Surreal<TestDb>,
    tenant_id: Uuid,
    resource_id: Uuid,
    name: &str,
) -> (Uuid, Uuid, Uuid) {
    let scope = SurrealScopeRepository::new(db.clone())
        .list_by_resource(tenant_id, resource_id)
        .await
        .unwrap()
        .into_iter()
        .find(|s| s.name == name)
        .unwrap()
        .id;
    let role = SurrealRoleRepository::new(db.clone())
        .create(CreateRole {
            tenant_id,
            name: format!("no-{name}"),
            description: String::new(),
            is_global: false,
        })
        .await
        .unwrap()
        .id;
    let permissions = SurrealPermissionRepository::new(db.clone());
    let permission = permissions
        .create(CreatePermission {
            tenant_id,
            action: format!("do-{name}"),
            description: String::new(),
        })
        .await
        .unwrap()
        .id;
    permissions
        .grant_to_role_with_effect(
            tenant_id,
            role,
            permission,
            vec![scope],
            PermissionEffect::Deny,
        )
        .await
        .unwrap();
    (scope, role, permission)
}

/// One request of the resource server on the fixture's set, `gate` in place.
async fn rreg_with_gate(
    f: &Fixture,
    gate: axiam_core::models::reactor::SharedReactorGate,
    method: test::TestRequest,
    body: Option<Value>,
) -> (u16, String) {
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(f.auth.clone()))
            .app_data(web::Data::new(machine_admission(&f.db)))
            .app_data(web::Data::new(uma_state_with_gate(f, gate)))
            .app_data(web::Data::new(make_authz(&f.db)))
            .configure(|cfg| register_api_v1_routes::<TestDb>(cfg, &RateLimitConfig::default())),
    )
    .await;
    let token = pat(f, &f.rs_client_id);
    let (status, body) = rreg_call(&app, method, f.resource_id, token, body).await;
    (status, String::from_utf8_lossy(&body).into_owned())
}

fn renamed_to(name: &str, scopes: &[&str]) -> Option<Value> {
    Some(json!({ "name": name, "type": "document", "resource_scopes": scopes }))
}

/// A resource server cannot take a deny away by leaving the scope out of its
/// set, or by deleting the set: without the approver's consent it gets a `403`
/// and the set is as it was, its name included.
#[actix_web::test]
async fn a_resource_server_cannot_drop_a_denied_scope_without_consent() {
    let f = setup().await;
    let (view, no_view, do_view) = deny_scope(&f, "view").await;
    let before = set_as_stored(&f).await;
    for (method, body) in [
        (
            test::TestRequest::put(),
            renamed_to("renamed", &["redact", "print"]),
        ),
        (test::TestRequest::delete(), None),
    ] {
        let (gate, seen) = event_gate::denying(&["grant.pre_assign"]);
        let (status, text) = rreg_with_gate(&f, gate, method, body).await;
        assert_eq!(set_as_stored(&f).await, before, "written, and {status}");
        assert_eq!(status, 403, "{text}");
        assert!(text.contains("refused by a reactor"), "{text}");
        let calls = event_gate::calls(&seen, "grant.pre_assign");
        assert_eq!(
            calls,
            [json!({
                "grantee_kind": "deny_removal", "removed": "scope",
                "resource_id": f.resource_id, "scope_ids": [view],
                "role_ids": [no_view], "permission_ids": [do_view],
                "tenant_id": f.tenant_id,
                "actor_id": null, "actor_type": "oauth2_client", "client_id": f.rs_client_id,
            })]
        );
    }
}

/// With consent the set is updated, and a scope that no role denies goes
/// without a question.
#[actix_web::test]
async fn a_resource_server_drops_a_scope_with_consent_or_if_nobody_denies_it() {
    let f = setup().await;
    deny_scope(&f, "view").await;
    let names = async || -> Vec<String> {
        let (_, scopes) = set_as_stored(&f).await.unwrap();
        scopes.into_iter().map(|(_, name)| name).collect()
    };

    let (gate, seen) = event_gate::denying(&["grant.pre_assign"]);
    let body = renamed_to("one", &["view", "redact", "print"]);
    let (status, text) = rreg_with_gate(&f, gate, test::TestRequest::put(), body).await;
    assert_eq!(status, 200, "{text}");
    assert!(
        event_gate::events(&seen).is_empty(),
        "`export` is in no deny"
    );
    assert_eq!(names().await, ["view", "redact", "print"]);

    let (gate, _) = event_gate::allowing();
    let body = renamed_to("two", &["print"]);
    let (status, text) = rreg_with_gate(&f, gate, test::TestRequest::put(), body).await;
    assert_eq!(status, 200, "{text}");
    assert_eq!(names().await, ["print"]);
    assert_eq!(set_as_stored(&f).await.unwrap().0, "two");

    let (gate, seen) = event_gate::denying(&["grant.pre_assign"]);
    let (status, text) = rreg_with_gate(&f, gate, test::TestRequest::delete(), None).await;
    assert_eq!(status, 204, "{text}");
    assert!(event_gate::events(&seen).is_empty());
    assert!(set_as_stored(&f).await.is_none());
}

/// A deny written while the approver decides is not taken away unasked, and the
/// set is not left half updated.
#[actix_web::test]
async fn a_deny_written_during_the_question_keeps_the_resource_set_as_it_was() {
    for deleting in [false, true] {
        let f = setup().await;
        deny_scope(&f, "view").await;
        let before = set_as_stored(&f).await;
        let (db, tenant_id, resource_id) = (f.db.clone(), f.tenant_id, f.resource_id);
        let (gate, _) = event_gate::meanwhile("grant.pre_assign", move || {
            let db = db.clone();
            async move {
                deny_scope_in(&db, tenant_id, resource_id, "export").await;
            }
        });
        let (method, body) = if deleting {
            (test::TestRequest::delete(), None)
        } else {
            (test::TestRequest::put(), renamed_to("renamed", &["print"]))
        };
        let (status, text) = rreg_with_gate(&f, gate, method, body).await;
        assert_eq!(status, 409, "{text}");
        assert_eq!(set_as_stored(&f).await, before);
    }
}
