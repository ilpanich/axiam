//! N14 (SB-14) — `DELETE /scim/v2/Users/{id}` ends every credential of the
//! account, as the administrator's `DELETE /api/v1/users/{id}` and the Art. 17
//! purge do: its `User` certificates are revoked (and listed on the issuer's
//! revocation list), its passkeys, federation links, password history, OPAQUE
//! record and SCIM tokens are deleted, and its group memberships and role
//! assignments are removed.

use std::sync::Arc;

use actix_web::{App, test, web};
use axiam_api_rest::authz::AuthzChecker;
use axiam_api_rest::permissions::PERMISSION_REGISTRY;
use axiam_api_rest::state::AppState;
use axiam_auth::config::AuthConfig;
use axiam_auth::token::{AUD_USER, issue_access_token};
use axiam_authz::AuthorizationEngine;
use axiam_core::models::certificate::{
    CertificateStatus, CertificateType, KeyAlgorithm, StoreCertificate,
};
use axiam_core::models::federation::{
    CreateFederationConfig, CreateFederationLink, FederationProtocol,
};
use axiam_core::models::group::CreateGroup;
use axiam_core::models::opaque::{CreateOpaqueCredential, OpaqueKsf, OpaqueKsfParams, OpaqueSuite};
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::password_history::CreatePasswordHistoryEntry;
use axiam_core::models::role::AssignmentScope;
use axiam_core::models::scim_token::CreateScimToken;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::{CreateUser, UpdateUser, UserStatus};
use axiam_core::models::webauthn_credential::{CreateWebauthnCredential, WebauthnCredentialType};
use axiam_core::repository::{
    CertificateRepository, FederationConfigRepository, FederationLinkRepository, GroupRepository,
    OpaqueCredentialRepository, OrganizationRepository, Pagination, PasswordHistoryRepository,
    RoleRepository, ScimTokenRepository, TenantRepository, UserRepository,
    WebauthnCredentialRepository,
};
use axiam_db::repository::{
    SurrealCertificateRepository, SurrealFederationConfigRepository,
    SurrealFederationLinkRepository, SurrealGroupRepository, SurrealOpaqueCredentialRepository,
    SurrealOrganizationRepository, SurrealPasswordHistoryRepository, SurrealPermissionRepository,
    SurrealResourceRepository, SurrealRoleRepository, SurrealScimTokenRepository,
    SurrealScopeRepository, SurrealTenantRepository, SurrealUserRepository,
    SurrealWebauthnCredentialRepository,
};
use axiam_db::{seed_default_roles, seed_permissions};
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;

type TestDb = surrealdb::engine::local::Db;

fn generated_secret(prefix: &str) -> String {
    format!("{prefix}-{}", Uuid::new_v4().simple())
}

fn test_auth_config() -> AuthConfig {
    let private_key = "\
-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEINvQFIZqeI5OX7TDEFKcYhLxO5R75FOv/nC4+o+HHPfM
-----END PRIVATE KEY-----";
    let public_key = "\
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAcweT2rPwpUxadO56wIhW1XBoMF63aWOE2UMAVsRudhs=
-----END PUBLIC KEY-----";
    AuthConfig {
        jwt_private_key_pem: private_key.into(),
        jwt_public_key_pem: public_key.into(),
        access_token_lifetime_secs: 900,
        jwt_issuer: "axiam-test".into(),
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

macro_rules! test_app {
    ($db:expr, $auth:expr, $authz:expr) => {
        test::init_service(
            App::new()
                .app_data(web::Data::new($auth.clone()))
                .app_data(web::Data::new($authz.clone()))
                .app_data(web::Data::new(AppState::for_test(
                    $db.clone(),
                    $auth.clone(),
                )))
                .configure(axiam_scim::scim_routes::<TestDb>),
        )
        .await
    };
}

fn peer() -> std::net::SocketAddr {
    "203.0.113.9:5000".parse().expect("valid test peer address")
}

struct World {
    db: Surreal<TestDb>,
    org_id: Uuid,
    tenant_id: Uuid,
}

async fn setup_tenant() -> World {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    let org = SurrealOrganizationRepository::new(db.clone())
        .create(CreateOrganization {
            name: "O-7c Org".into(),
            slug: format!("org-{}", Uuid::new_v4().simple()),
            metadata: None,
        })
        .await
        .unwrap();
    let tenant = SurrealTenantRepository::new(db.clone())
        .create(CreateTenant {
            organization_id: org.id,
            kind: TenantKind::Standard,
            name: "O-7c Tenant".into(),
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
    World {
        db,
        org_id: org.id,
        tenant_id: tenant.id,
    }
}

async fn user_with_role(w: &World, role_name: &str) -> Uuid {
    let user_repo = SurrealUserRepository::new(w.db.clone());
    let user = user_repo
        .create(CreateUser {
            tenant_id: w.tenant_id,
            username: format!("u-{}", Uuid::new_v4().simple()),
            email: format!("u-{}@example.com", Uuid::new_v4().simple()),
            password: generated_secret("pw"),
            metadata: None,
        })
        .await
        .unwrap();
    user_repo
        .update(
            w.tenant_id,
            user.id,
            UpdateUser {
                status: Some(UserStatus::Active),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let role_repo = SurrealRoleRepository::new(w.db.clone());
    let role = role_repo
        .list(
            w.tenant_id,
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
        .find(|r| r.name == role_name)
        .unwrap_or_else(|| panic!("default role `{role_name}` not seeded"));
    role_repo
        .assign_to_user(w.tenant_id, user.id, role.id, AssignmentScope::global())
        .await
        .unwrap();
    user.id
}

fn mint_token(auth: &AuthConfig, w: &World, user_id: Uuid) -> String {
    issue_access_token(
        user_id,
        w.tenant_id,
        w.org_id,
        &[],
        auth,
        Uuid::new_v4().to_string(),
        AUD_USER,
    )
    .unwrap()
}

/// What is left of the account's credentials, read from the stores.
#[derive(Debug, PartialEq, Eq)]
struct Residue {
    certificate: CertificateStatus,
    on_crl: bool,
    groups: usize,
    roles: usize,
    passkeys: usize,
    links: usize,
    history: usize,
    opaque_record: bool,
    scim_tokens: usize,
}

async fn residue(w: &World, user_id: Uuid, cert_id: Uuid, issuer: Uuid) -> Residue {
    let certs = SurrealCertificateRepository::new(w.db.clone());
    Residue {
        certificate: certs.get_by_id(w.tenant_id, cert_id).await.unwrap().status,
        on_crl: certs
            .list_revoked_by_issuer(issuer, chrono::Utc::now())
            .await
            .unwrap()
            .iter()
            .any(|entry| entry.fingerprint == "fp-n14"),
        groups: SurrealGroupRepository::new(w.db.clone())
            .get_user_groups(w.tenant_id, user_id)
            .await
            .unwrap()
            .len(),
        roles: SurrealRoleRepository::new(w.db.clone())
            .get_user_role_assignments(w.tenant_id, user_id)
            .await
            .unwrap()
            .len(),
        passkeys: SurrealWebauthnCredentialRepository::new(w.db.clone())
            .list_by_user(w.tenant_id, user_id)
            .await
            .unwrap()
            .len(),
        links: SurrealFederationLinkRepository::new(w.db.clone())
            .get_by_user_id(w.tenant_id, user_id)
            .await
            .unwrap()
            .len(),
        history: SurrealPasswordHistoryRepository::new(w.db.clone())
            .get_recent(w.tenant_id, user_id, 100)
            .await
            .unwrap()
            .len(),
        opaque_record: SurrealOpaqueCredentialRepository::new(w.db.clone())
            .get_by_user(w.tenant_id, user_id)
            .await
            .is_ok(),
        scim_tokens: SurrealScimTokenRepository::new(w.db.clone())
            .list_for_tenant(w.tenant_id)
            .await
            .unwrap()
            .into_iter()
            .filter(|t| t.user_id == user_id)
            .count(),
    }
}

/// N14 — the IdP's deprovisioning call leaves no credential behind.
#[actix_web::test]
async fn n14_a_scim_delete_ends_every_credential_of_the_account() {
    let w = setup_tenant().await;
    let auth = test_auth_config();
    let authz = make_authz(&w.db);
    let provisioner = user_with_role(&w, "admin").await;
    let token = mint_token(&auth, &w, provisioner);
    let target = user_with_role(&w, "viewer").await;

    // A group that carries a role, with the account in it.
    let groups = SurrealGroupRepository::new(w.db.clone());
    let group = groups
        .create(CreateGroup {
            tenant_id: w.tenant_id,
            name: "n14-group".into(),
            description: String::new(),
            metadata: None,
        })
        .await
        .unwrap();
    let roles = SurrealRoleRepository::new(w.db.clone());
    let role = roles
        .list(
            w.tenant_id,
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
        .find(|r| r.name == "viewer")
        .unwrap();
    roles
        .assign_to_group(w.tenant_id, group.id, role.id, AssignmentScope::global())
        .await
        .unwrap();
    groups
        .add_member(w.tenant_id, target, group.id)
        .await
        .unwrap();

    // A `User` certificate bound to the account.
    let issuer = Uuid::new_v4();
    let cert = SurrealCertificateRepository::new(w.db.clone())
        .create(StoreCertificate {
            tenant_id: w.tenant_id,
            issuer_ca_id: issuer,
            subject: "n14-laptop".into(),
            public_cert_pem: "not-a-parsed-certificate".into(),
            fingerprint: "fp-n14".into(),
            cert_type: CertificateType::User,
            key_algorithm: KeyAlgorithm::Ed25519,
            not_before: chrono::Utc::now() - chrono::Duration::minutes(1),
            not_after: chrono::Utc::now() + chrono::Duration::days(30),
            metadata: serde_json::json!({}),
            user_id: Some(target),
        })
        .await
        .unwrap();

    // A passkey, a federation link, an OPAQUE record and a SCIM token.
    SurrealWebauthnCredentialRepository::new(w.db.clone())
        .create(CreateWebauthnCredential {
            tenant_id: w.tenant_id,
            user_id: target,
            credential_id: format!("cred-{}", Uuid::new_v4()),
            name: "n14 key".into(),
            credential_type: WebauthnCredentialType::Passkey,
            passkey_json: r#"{"encrypted":"placeholder"}"#.into(),
            aaguid: None,
            attestation_format: None,
            attested: false,
            authenticator_name: None,
            algorithm: None,
        })
        .await
        .unwrap();
    let config = SurrealFederationConfigRepository::new(w.db.clone())
        .create(CreateFederationConfig {
            id: None,
            encrypted_client_secret: None,
            tenant_id: w.tenant_id,
            provider: "Google".into(),
            protocol: FederationProtocol::OidcConnect,
            metadata_url: None,
            client_id: "n14-client".into(),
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
    SurrealFederationLinkRepository::new(w.db.clone())
        .create(CreateFederationLink {
            tenant_id: w.tenant_id,
            user_id: target,
            federation_config_id: config.id,
            external_subject: generated_secret("sub"),
            external_email: None,
        })
        .await
        .unwrap();
    SurrealOpaqueCredentialRepository::new(w.db.clone())
        .upsert(CreateOpaqueCredential {
            tenant_id: w.tenant_id,
            user_id: target,
            credential_identifier: "ab".repeat(32),
            suite: OpaqueSuite::default(),
            ksf_params: OpaqueKsfParams::defaults_for(OpaqueKsf::Argon2id),
            record: "cd".repeat(192),
        })
        .await
        .unwrap();
    SurrealScimTokenRepository::new(w.db.clone())
        .create(CreateScimToken {
            tenant_id: w.tenant_id,
            user_id: target,
            name: "n14".into(),
            token_hash: "ef".repeat(32),
            created_by: provisioner,
            expires_at: chrono::Utc::now() + chrono::Duration::days(30),
        })
        .await
        .unwrap();
    SurrealPasswordHistoryRepository::new(w.db.clone())
        .create(CreatePasswordHistoryEntry {
            tenant_id: w.tenant_id,
            user_id: target,
            password_hash: "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA".into(),
        })
        .await
        .unwrap();

    let before = residue(&w, target, cert.id, issuer).await;
    eprintln!("n14 before: {before:?}");
    assert!(before.groups == 1 && before.passkeys == 1 && before.links == 1);

    let app = test_app!(w.db, auth, authz);
    let req = test::TestRequest::delete()
        .peer_addr(peer())
        .uri(&format!("/scim/v2/Users/{target}"))
        .insert_header(("Authorization", format!("Bearer {token}")))
        .to_request();
    let status = test::call_service(&app, req).await.status().as_u16();
    assert_eq!(status, 204, "the SCIM delete succeeds");

    let after = residue(&w, target, cert.id, issuer).await;
    eprintln!("n14 after: {after:?}");
    assert_eq!(
        after,
        Residue {
            certificate: CertificateStatus::Revoked,
            on_crl: true,
            groups: 0,
            roles: 0,
            passkeys: 0,
            links: 0,
            history: 0,
            opaque_record: false,
            scim_tokens: 0,
        }
    );
    let account = SurrealUserRepository::new(w.db.clone())
        .get_by_id(w.tenant_id, target)
        .await
        .unwrap();
    assert_eq!(account.status, UserStatus::Deleted);
}
