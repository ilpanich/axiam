//! A federation-linked account that signs in with a *local* password (SB-09, N4).
//!
//! SCIM PATCH is the only path that gives a federation-linked account a known
//! password (JIT accounts hold an undisclosed random one, reset is refused for
//! them, SCIM PUT does not write passwords). Maintainer decision D-5: such a
//! password is a supported configuration, so a local sign-in with it must face
//! the tenant's enforced MFA exactly like any other local account. Only a
//! sign-in that really came from the identity provider is waived the setup
//! token; that path never goes through `/auth/login`.
//!
//! Assertion messages name the case; none formats a password or a hash.

use std::sync::Arc;

use actix_web::{App, test, web};
use axiam_api_rest::RateLimitConfig;
use axiam_api_rest::authz::AuthzChecker;
use axiam_api_rest::permissions::PERMISSION_REGISTRY;
use axiam_api_rest::register_api_v1_routes;
use axiam_api_rest::state::AppState;
use axiam_auth::config::AuthConfig;
use axiam_auth::token::{AUD_USER, issue_access_token};
use axiam_authz::AuthorizationEngine;
use axiam_core::models::federation::{
    CreateFederationConfig, CreateFederationLink, FederationProtocol,
};
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::role::AssignmentScope;
use axiam_core::models::settings::system_defaults;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::{CreateUser, UpdateUser, UserStatus};
use axiam_core::repository::{
    FederationConfigRepository, FederationLinkRepository, OrganizationRepository, Pagination,
    RoleRepository, SettingsRepository, TenantRepository, UserRepository,
};
use axiam_db::repository::{
    SurrealFederationConfigRepository, SurrealFederationLinkRepository, SurrealGroupRepository,
    SurrealOrganizationRepository, SurrealPermissionRepository, SurrealResourceRepository,
    SurrealRoleRepository, SurrealScopeRepository, SurrealSettingsRepository,
    SurrealTenantRepository, SurrealUserRepository,
};
use axiam_db::{seed_default_roles, seed_permissions};
use serde_json::json;
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;

type TestDb = surrealdb::engine::local::Db;

fn generated_secret(prefix: &str) -> String {
    format!("{prefix}-Aa1-{}", Uuid::new_v4().simple())
}

fn auth_config() -> AuthConfig {
    AuthConfig {
        jwt_private_key_pem: "\
-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEINvQFIZqeI5OX7TDEFKcYhLxO5R75FOv/nC4+o+HHPfM
-----END PRIVATE KEY-----"
            .into(),
        jwt_public_key_pem: "\
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAcweT2rPwpUxadO56wIhW1XBoMF63aWOE2UMAVsRudhs=
-----END PUBLIC KEY-----"
            .into(),
        access_token_lifetime_secs: 900,
        jwt_issuer: "axiam-test".into(),
        mfa_encryption_key: Some([42u8; 32]),
        totp_issuer: "AXIAM-Test".into(),
        ..AuthConfig::default()
    }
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

fn peer() -> std::net::SocketAddr {
    "203.0.113.9:5000".parse().expect("valid test peer address")
}

/// A tenant whose organisation enforces MFA.
async fn setup() -> (Surreal<TestDb>, Uuid, Uuid) {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    let org = SurrealOrganizationRepository::new(db.clone())
        .create(CreateOrganization {
            name: "Federated MFA Org".into(),
            slug: format!("org-{}", Uuid::new_v4().simple()),
            metadata: None,
        })
        .await
        .unwrap();
    let tenant = SurrealTenantRepository::new(db.clone())
        .create(CreateTenant {
            organization_id: org.id,
            kind: TenantKind::Standard,
            name: "Federated MFA Tenant".into(),
            slug: format!("tenant-{}", Uuid::new_v4().simple()),
            metadata: None,
        })
        .await
        .unwrap();
    seed_permissions(&db, tenant.id, PERMISSION_REGISTRY)
        .await
        .unwrap();
    seed_default_roles(&db, tenant.id, PERMISSION_REGISTRY)
        .await
        .unwrap();
    let mut defaults = system_defaults();
    defaults.mfa_enforced = true;
    SurrealSettingsRepository::new(db.clone())
        .set_org_settings(org.id, defaults)
        .await
        .unwrap();
    (db, org.id, tenant.id)
}

async fn active_user(db: &Surreal<TestDb>, tenant_id: Uuid, password: &str) -> (Uuid, String) {
    let users = SurrealUserRepository::new(db.clone());
    let username = format!("u-{}", Uuid::new_v4().simple());
    let user = users
        .create(CreateUser {
            tenant_id,
            username: username.clone(),
            email: format!("{username}@example.com"),
            password: password.into(),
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
                ..Default::default()
            },
        )
        .await
        .unwrap();
    (user.id, username)
}

async fn admin(db: &Surreal<TestDb>, tenant_id: Uuid) -> Uuid {
    let (id, _) = active_user(db, tenant_id, &generated_secret("pw")).await;
    let roles = SurrealRoleRepository::new(db.clone());
    let role = roles
        .list(
            tenant_id,
            Pagination {
                offset: 0,
                limit: 1000,
                search: None,
            },
        )
        .await
        .unwrap()
        .items
        .into_iter()
        .find(|r| r.name == "admin")
        .expect("default role seeded");
    roles
        .assign_to_user(tenant_id, id, role.id, AssignmentScope::global())
        .await
        .unwrap();
    id
}

/// Link `user_id` to an OIDC provider, as a JIT provisioning would have.
async fn link_to_idp(db: &Surreal<TestDb>, tenant_id: Uuid, user_id: Uuid) {
    let config = SurrealFederationConfigRepository::new(db.clone())
        .create(CreateFederationConfig {
            id: None,
            encrypted_client_secret: None,
            tenant_id,
            provider: "Google".into(),
            protocol: FederationProtocol::OidcConnect,
            metadata_url: None,
            client_id: "test-client-id".into(),
            client_secret: generated_secret("cs"),
            attribute_map: None,
            idp_signing_cert_pem: None,
            allowed_algorithms: None,
            native_login: None,
            token_exchange: None,
            provider_kind: None,
            provider_slug: None,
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
        })
        .await
        .unwrap();
    SurrealFederationLinkRepository::new(db.clone())
        .create(CreateFederationLink {
            tenant_id,
            user_id,
            federation_config_id: config.id,
            external_subject: generated_secret("sub"),
            external_email: None,
        })
        .await
        .unwrap();
}

macro_rules! app {
    ($db:expr, $auth:expr) => {
        test::init_service(
            App::new()
                .app_data(web::Data::new($auth.clone()))
                .app_data(web::Data::new(make_authz(&$db)))
                .app_data(web::Data::new(AppState::for_test(
                    $db.clone(),
                    $auth.clone(),
                )))
                .configure(axiam_scim::scim_routes::<TestDb>)
                .configure(|cfg| {
                    register_api_v1_routes::<TestDb>(cfg, &RateLimitConfig::default())
                }),
        )
        .await
    };
}

/// The one door that gives a linked account a known password.
async fn scim_set_password<S, B>(app: &S, token: &str, target: Uuid, password: &str)
where
    S: actix_web::dev::Service<
            actix_http::Request,
            Response = actix_web::dev::ServiceResponse<B>,
            Error = actix_web::Error,
        >,
{
    let req = test::TestRequest::patch()
        .peer_addr(peer())
        .uri(&format!("/scim/v2/Users/{target}"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .set_json(json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{ "op": "replace", "path": "password", "value": password }]
        }))
        .to_request();
    let resp = test::call_service(app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        200,
        "SCIM PATCH must write the password of a federation-linked account"
    );
}

async fn local_login<S, B>(
    app: &S,
    org_id: Uuid,
    tenant_id: Uuid,
    username: &str,
    password: &str,
) -> (u16, serde_json::Value)
where
    S: actix_web::dev::Service<
            actix_http::Request,
            Response = actix_web::dev::ServiceResponse<B>,
            Error = actix_web::Error,
        >,
    B: actix_web::body::MessageBody,
{
    let req = test::TestRequest::post()
        .peer_addr(peer())
        .uri("/api/v1/auth/login")
        .set_json(json!({
            "tenant_id": tenant_id,
            "org_id": org_id,
            "username_or_email": username,
            "password": password,
        }))
        .to_request();
    let resp = test::call_service(app, req).await;
    let status = resp.status().as_u16();
    let body = test::read_body(resp).await;
    (status, serde_json::from_slice(&body).unwrap_or_default())
}

fn bearer(auth: &AuthConfig, user_id: Uuid, tenant_id: Uuid, org_id: Uuid) -> String {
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

/// The report's validation test: link, SCIM-set password, local login.
#[actix_rt::test]
async fn a_local_login_of_a_linked_account_is_held_at_mfa_setup() {
    let (db, org_id, tenant_id) = setup().await;
    let auth = auth_config();
    let app = app!(db, auth);
    let token = bearer(&auth, admin(&db, tenant_id).await, tenant_id, org_id);

    let (linked, linked_name) = active_user(&db, tenant_id, &generated_secret("random")).await;
    link_to_idp(&db, tenant_id, linked).await;
    let known = generated_secret("known");
    scim_set_password(&app, &token, linked, &known).await;

    let (status, body) = local_login(&app, org_id, tenant_id, &linked_name, &known).await;
    assert_eq!(
        status, 403,
        "a linked account's local sign-in must be held at MFA setup, not given a session"
    );
    assert_eq!(body["mfa_setup_required"], true);
    assert!(body["setup_token"].is_string(), "a setup token is issued");

    // Contrast: an unlinked local account in the same state.
    let plain_pw = generated_secret("plain");
    let (_, plain_name) = active_user(&db, tenant_id, &plain_pw).await;
    let (status, body) = local_login(&app, org_id, tenant_id, &plain_name, &plain_pw).await;
    assert_eq!(status, 403, "the unlinked account is held at MFA setup");
    assert_eq!(body["mfa_setup_required"], true);
}

/// An enrolled linked account meets the challenge, as any local account does.
#[actix_rt::test]
async fn a_local_login_of_an_enrolled_linked_account_meets_the_challenge() {
    let (db, org_id, tenant_id) = setup().await;
    let auth = auth_config();
    let app = app!(db, auth);
    let token = bearer(&auth, admin(&db, tenant_id).await, tenant_id, org_id);

    let (linked, linked_name) = active_user(&db, tenant_id, &generated_secret("random")).await;
    link_to_idp(&db, tenant_id, linked).await;
    let known = generated_secret("known");
    scim_set_password(&app, &token, linked, &known).await;
    SurrealUserRepository::new(db.clone())
        .update(
            tenant_id,
            linked,
            UpdateUser {
                mfa_enabled: Some(true),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let (status, body) = local_login(&app, org_id, tenant_id, &linked_name, &known).await;
    assert_eq!(status, 202, "an MFA challenge is answered with 202");
    assert_eq!(body["mfa_required"], true, "challenge, not a session");
    assert!(body["challenge_token"].is_string());
}
