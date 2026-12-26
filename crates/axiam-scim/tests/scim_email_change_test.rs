//! H-085 — an address written through SCIM is not a verified one.
//!
//! `PUT` and `PATCH /scim/v2/Users/{id}` replaced the e-mail and kept
//! `email_verified_at`, so relying parties were told `email_verified: true` for
//! an address nobody had confirmed. A changed address is now unverified and is
//! sent the verification mail, as after `PUT /api/v1/users/{id}`. Addresses are
//! compared as they are written, as everywhere in AXIAM.
//!
//! Also PWD-NOTICE: the mails a password written through SCIM causes.

use std::sync::{Arc, Mutex};

use actix_web::{App, test, web};
use axiam_api_rest::authz::AuthzChecker;
use axiam_api_rest::permissions::PERMISSION_REGISTRY;
use axiam_api_rest::state::AppState;
use axiam_auth::config::AuthConfig;
use axiam_auth::token::{AUD_USER, issue_access_token};
use axiam_authz::AuthorizationEngine;
use axiam_core::error::AxiamResult;
use axiam_core::models::mail::{MailType, OutboundMailMessage};
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::role::AssignmentScope;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::{CreateUser, UpdateUser, User, UserStatus};
use axiam_core::repository::{
    MailPublisher, OrganizationRepository, Pagination, RoleRepository, TenantRepository,
    UserRepository,
};
use axiam_db::repository::{
    SurrealGroupRepository, SurrealOrganizationRepository, SurrealPermissionRepository,
    SurrealResourceRepository, SurrealRoleRepository, SurrealScopeRepository,
    SurrealTenantRepository, SurrealUserRepository,
};
use axiam_db::{seed_default_roles, seed_permissions};
use serde_json::{Value, json};
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;

type TestDb = surrealdb::engine::local::Db;

const OLD: &str = "worker@example.com";
const NEW: &str = "renamed@example.com";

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

/// The mail queue: records what is published.
#[derive(Clone, Default)]
struct RecordingMail {
    sent: Arc<Mutex<Vec<OutboundMailMessage>>>,
}

impl MailPublisher for RecordingMail {
    async fn publish(&self, msg: OutboundMailMessage) -> AxiamResult<()> {
        self.sent.lock().unwrap().push(msg);
        Ok(())
    }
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

/// An active user whose address [`OLD`] is verified, and the world around it.
struct Fixture {
    w: World,
    target: Uuid,
    mail: RecordingMail,
}

impl Fixture {
    async fn new() -> Self {
        let w = setup_tenant().await;
        let users = SurrealUserRepository::new(w.db.clone());
        let target = users
            .create(CreateUser {
                tenant_id: w.tenant_id,
                username: "worker".into(),
                email: OLD.into(),
                password: generated_secret("pw"),
                metadata: None,
            })
            .await
            .unwrap()
            .id;
        users
            .update(
                w.tenant_id,
                target,
                UpdateUser {
                    status: Some(UserStatus::Active),
                    email_verified_at: Some(Some(chrono::Utc::now())),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        Self {
            w,
            target,
            mail: RecordingMail::default(),
        }
    }

    async fn user(&self) -> User {
        SurrealUserRepository::new(self.w.db.clone())
            .get_by_id(self.w.tenant_id, self.target)
            .await
            .unwrap()
    }

    async fn send(&self, req: test::TestRequest) -> (u16, Value) {
        let auth = test_auth_config();
        let mut state = AppState::for_test(self.w.db.clone(), auth.clone());
        state.mail.mail_outbound_publisher = Arc::new(self.mail.clone());
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(auth.clone()))
                .app_data(web::Data::new(make_authz(&self.w.db)))
                .app_data(web::Data::new(state))
                .configure(axiam_scim::scim_routes::<TestDb>),
        )
        .await;
        let caller = user_with_role(&self.w, "admin").await;
        let token = issue_access_token(
            caller,
            self.w.tenant_id,
            self.w.org_id,
            &[],
            &auth,
            Uuid::new_v4().to_string(),
            AUD_USER,
        )
        .unwrap();
        let resp = test::call_service(
            &app,
            req.uri(&format!("/scim/v2/Users/{}", self.target))
                .peer_addr("203.0.113.9:5000".parse().unwrap())
                .insert_header(("Authorization", format!("Bearer {token}")))
                .to_request(),
        )
        .await;
        let status = resp.status().as_u16();
        let body = test::read_body(resp).await;
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }

    async fn put(&self, email: &str) -> (u16, Value) {
        self.send(test::TestRequest::put().set_json(json!({
            "userName": "worker",
            "active": true,
            "emails": [{ "value": email, "primary": true }]
        })))
        .await
    }

    async fn patch(&self, email: &str) -> (u16, Value) {
        self.send(test::TestRequest::patch().set_json(json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{
                "op": "replace", "path": "emails", "value": [{ "value": email, "primary": true }]
            }]
        })))
        .await
    }

    async fn write(&self, put: bool, email: &str) -> (u16, Value) {
        if put {
            self.put(email).await
        } else {
            self.patch(email).await
        }
    }

    fn sent(&self) -> Vec<OutboundMailMessage> {
        self.mail.sent.lock().unwrap().clone()
    }
}

/// The new address is unverified until its own link is followed, and the link
/// goes to the new address.
#[actix_rt::test]
async fn a_changed_address_is_unverified_until_its_link_is_followed() {
    for put in [true, false] {
        let f = Fixture::new().await;
        let (status, body) = f.write(put, NEW).await;
        assert_eq!(status, 200, "put={put}: {body}");
        let user = f.user().await;
        assert_eq!(user.email, NEW);
        assert!(user.email_verified_at.is_none(), "put={put}");
        assert_eq!(user.status, UserStatus::Active);

        let sent = f.sent();
        assert_eq!(sent.len(), 1, "put={put}");
        assert!(matches!(sent[0].mail_type, MailType::EmailVerification));
        assert_eq!(sent[0].to_address, NEW);
        assert_eq!(sent[0].user_id, f.target);
        let link = sent[0].template_context.to_string();
        let token = link
            .split("token=")
            .nth(1)
            .expect("the mail carries a link");
        let token = token.split(['&', '"', '\\']).next().unwrap();
        AppState::for_test(f.w.db.clone(), test_auth_config())
            .mail
            .email_verification_service
            .verify_email(f.w.tenant_id, token)
            .await
            .unwrap();
        assert!(f.user().await.email_verified_at.is_some());
    }
}

/// A periodic sync repeats the address it knows: it stays verified and nobody
/// is mailed.
#[actix_rt::test]
async fn a_repeated_address_stays_verified() {
    for put in [true, false] {
        let f = Fixture::new().await;
        let (status, body) = f.write(put, OLD).await;
        assert_eq!(status, 200, "put={put}: {body}");
        assert!(f.user().await.email_verified_at.is_some(), "put={put}");
        assert!(f.sent().is_empty(), "put={put}");
    }
}

/// Everywhere in AXIAM an address is compared as it is written: two accounts
/// may hold addresses that differ in letter case, and a verification link is
/// good for the exact address it was sent to. So another letter case is another
/// address, as on `PUT /api/v1/users/{id}`.
#[actix_rt::test]
async fn another_letter_case_is_another_address() {
    for put in [true, false] {
        let f = Fixture::new().await;
        let (status, _) = f.write(put, "Worker@example.com").await;
        assert_eq!(status, 200);
        assert!(f.user().await.email_verified_at.is_none(), "put={put}");
        assert_eq!(f.sent().len(), 1, "put={put}");
    }
}

/// A write that is refused, here because the account is locked (S2-R2),
/// changes nothing and mails nobody.
#[actix_rt::test]
async fn a_refused_write_keeps_the_verification() {
    for put in [true, false] {
        let f = Fixture::new().await;
        SurrealUserRepository::new(f.w.db.clone())
            .update(
                f.w.tenant_id,
                f.target,
                UpdateUser {
                    status: Some(UserStatus::Locked),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let (status, body) = f.write(put, NEW).await;
        assert_eq!(status, 409, "put={put}: {body}");
        let user = f.user().await;
        assert_eq!(user.email, OLD);
        assert!(user.email_verified_at.is_some());
        assert!(f.sent().is_empty());
    }
}

impl Fixture {
    /// A `PATCH` that replaces each `path` with its value.
    async fn patch_all(&self, values: &[(&str, Value)]) -> (u16, Value) {
        let operations: Vec<Value> = values
            .iter()
            .map(|(path, value)| json!({ "op": "replace", "path": path, "value": value }))
            .collect();
        self.send(test::TestRequest::patch().set_json(json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": operations,
        })))
        .await
    }
}

/// PWD-NOTICE: a password a connected system writes is mailed to its owner,
/// once.
#[actix_rt::test]
async fn a_password_written_by_patch_is_mailed_once() {
    let f = Fixture::new().await;
    let password = json!(generated_secret("New1"));
    let (status, body) = f.patch_all(&[("password", password)]).await;
    assert_eq!(status, 200, "{body}");

    let sent = f.sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].mail_type, MailType::PasswordChanged);
    assert_eq!(sent[0].to_address, OLD);
    assert_eq!(sent[0].user_id, f.target);
    assert_eq!(
        sent[0].template_context["changed_by"],
        "by an administrator or a connected system"
    );
}

/// `PUT` does not write the password it may carry, so it mails nobody; nor
/// does a `PATCH` of something else. An address written in the same request
/// has not been verified and is sent only the verification mail.
#[actix_rt::test]
async fn nothing_is_mailed_without_a_password_or_to_an_unverified_address() {
    let f = Fixture::new().await;
    let before = f.user().await.password_hash;
    let (status, body) = f
        .send(test::TestRequest::put().set_json(json!({
            "userName": "worker",
            "active": true,
            "password": generated_secret("New1"),
            "emails": [{ "value": OLD, "primary": true }]
        })))
        .await;
    assert_eq!(status, 200, "{body}");
    assert!(f.user().await.password_hash == before);
    let (status, body) = f.patch_all(&[("userName", json!("worker-2"))]).await;
    assert_eq!(status, 200, "{body}");
    assert!(f.sent().is_empty());

    let (status, body) = f
        .patch_all(&[
            ("emails", json!([{ "value": NEW, "primary": true }])),
            ("password", json!(generated_secret("New1"))),
        ])
        .await;
    assert_eq!(status, 200, "{body}");
    assert!(f.user().await.password_hash != before);
    let sent = f.sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].mail_type, MailType::EmailVerification);
}
