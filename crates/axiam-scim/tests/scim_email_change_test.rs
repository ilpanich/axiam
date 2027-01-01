//! H-085 — an address written through SCIM is not a verified one.
//!
//! `PUT` and `PATCH /scim/v2/Users/{id}` replaced the e-mail and kept
//! `email_verified_at`, so relying parties were told `email_verified: true` for
//! an address nobody had confirmed. A changed address is now unverified and is
//! sent the verification mail, as after `PUT /api/v1/users/{id}`. Addresses are
//! compared as they are written, as everywhere in AXIAM.
//!
//! Also PWD-NOTICE: the mails a password written through SCIM causes. And
//! SCIM-NOTICE: the previous address, if it was verified, is told of the
//! change, with the link that locks the account.

use std::sync::{Arc, Mutex};

use actix_web::{App, test, web};
use axiam_api_rest::RateLimitConfig;
use axiam_api_rest::authz::AuthzChecker;
use axiam_api_rest::extractors::scim_token::{ScimTokenPrincipal, ScimTokenResolver};
use axiam_api_rest::permissions::PERMISSION_REGISTRY;
use axiam_api_rest::state::AppState;
use axiam_auth::config::AuthConfig;
use axiam_auth::token::{AUD_USER, issue_access_token};
use axiam_authz::AuthorizationEngine;
use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::models::mail::{MailType, OutboundMailMessage};
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::role::AssignmentScope;
use axiam_core::models::scim_token::SCIM_TOKEN_PREFIX;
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

/// How the mail queue takes an email-change notice.
#[derive(Clone, Copy, Default)]
enum Notices {
    #[default]
    Queued,
    Refused,
    NeverAnswered,
    /// Neither is any other mail.
    NothingAnswered,
}

/// The mail queue: records what is published.
#[derive(Clone, Default)]
struct RecordingMail {
    sent: Arc<Mutex<Vec<OutboundMailMessage>>>,
    notices: Notices,
}

impl MailPublisher for RecordingMail {
    async fn publish(&self, msg: OutboundMailMessage) -> AxiamResult<()> {
        if matches!(self.notices, Notices::NothingAnswered) {
            return std::future::pending().await;
        }
        if msg.mail_type == MailType::EmailChangeNotice {
            match self.notices {
                Notices::Queued | Notices::NothingAnswered => {}
                Notices::Refused => return Err(AxiamError::Internal("queue down".into())),
                Notices::NeverAnswered => std::future::pending().await,
            }
        }
        self.sent.lock().unwrap().push(msg);
        Ok(())
    }
}

/// Resolves every provisioning token to one principal.
struct OneToken(ScimTokenPrincipal);

type Resolving<'a, T> = std::pin::Pin<Box<dyn Future<Output = T> + Send + 'a>>;

impl ScimTokenResolver for OneToken {
    fn resolve<'a>(&'a self, _raw: &'a str) -> Resolving<'a, Option<ScimTokenPrincipal>> {
        Box::pin(async { Some(self.0) })
    }

    fn touch<'a>(&'a self, _tenant_id: Uuid, _token_id: Uuid) -> Resolving<'a, ()> {
        Box::pin(async {})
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
            password: axiam_test_support::test_password(),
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
    give_role(w, user.id, role_name).await;
    user.id
}

async fn give_role(w: &World, user_id: Uuid, role_name: &str) {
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
        .assign_to_user(w.tenant_id, user_id, role.id, AssignmentScope::global())
        .await
        .unwrap();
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
                password: axiam_test_support::test_password(),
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
        let caller = user_with_role(&self.w, "admin").await;
        self.send_as(req, caller, None).await
    }

    /// The request as `caller`, or as the provisioning token bound to it.
    async fn send_as(
        &self,
        req: test::TestRequest,
        caller: Uuid,
        provisioning_token: Option<Uuid>,
    ) -> (u16, Value) {
        let auth = test_auth_config();
        let mut state = AppState::for_test(self.w.db.clone(), auth.clone());
        state.mail.mail_outbound_publisher = Arc::new(self.mail.clone());
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(auth.clone()))
                .app_data(web::Data::new(make_authz(&self.w.db)))
                .app_data(web::Data::new(state))
                .app_data(web::Data::new(Arc::new(OneToken(ScimTokenPrincipal {
                    token_id: provisioning_token.unwrap_or_default(),
                    user_id: caller,
                    tenant_id: self.w.tenant_id,
                }))
                    as Arc<dyn ScimTokenResolver>))
                .configure(axiam_scim::scim_routes::<TestDb>),
        )
        .await;
        let token = if provisioning_token.is_some() {
            format!("{SCIM_TOKEN_PREFIX}any")
        } else {
            self.token(caller)
        };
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

    fn token(&self, user_id: Uuid) -> String {
        issue_access_token(
            user_id,
            self.w.tenant_id,
            self.w.org_id,
            &[],
            &test_auth_config(),
            Uuid::new_v4().to_string(),
            AUD_USER,
        )
        .unwrap()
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

    fn sent_of(&self, mail_type: MailType) -> Vec<OutboundMailMessage> {
        let mut sent = self.sent();
        sent.retain(|m| m.mail_type == mail_type);
        sent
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

        let sent = f.sent_of(MailType::EmailVerification);
        assert_eq!(sent.len(), 1, "put={put}");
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
        assert_eq!(f.sent_of(MailType::EmailVerification).len(), 1, "put={put}");
        assert_eq!(notices(&f), [(OLD.into(), "Worker@example.com".into())]);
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
/// has not been verified and is sent only the verification mail; the previous
/// one is told of both by the one notice.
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
    let to = |m: &OutboundMailMessage| (m.mail_type.clone(), m.to_address.clone());
    let mut sent: Vec<_> = f.sent().iter().map(to).collect();
    sent.sort_by_key(|(_, address)| address.clone());
    assert_eq!(
        sent,
        [
            (MailType::EmailVerification, NEW.to_owned()),
            (MailType::EmailChangeNotice, OLD.to_owned()),
        ]
    );
    assert_eq!(
        f.sent_of(MailType::EmailChangeNotice)[0].template_context["password_note"],
        " The password of the account was changed in the same step."
    );
}

// ---------------------------------------------------------------------------
// SCIM-NOTICE
// ---------------------------------------------------------------------------

/// The recipient and the new address of every email-change notice so far.
fn notices(f: &Fixture) -> Vec<(String, String)> {
    let new = |m: &OutboundMailMessage| m.template_context["new_email"].as_str().unwrap().into();
    f.sent_of(MailType::EmailChangeNotice)
        .iter()
        .map(|m| (m.to_address.clone(), new(m)))
        .collect()
}

impl Fixture {
    async fn write_account(&self, update: UpdateUser) {
        SurrealUserRepository::new(self.w.db.clone())
            .update(self.w.tenant_id, self.target, update)
            .await
            .unwrap();
    }

    /// A request to `/api/v1`, as `caller` or as nobody.
    async fn api(&self, req: test::TestRequest, uri: &str, caller: Option<Uuid>) -> (u16, Value) {
        let auth = test_auth_config();
        let mut state = AppState::for_test(self.w.db.clone(), auth.clone());
        state.mail.mail_outbound_publisher = Arc::new(self.mail.clone());
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(auth))
                .app_data(web::Data::new(make_authz(&self.w.db)))
                .app_data(web::Data::new(state))
                .configure(|cfg| {
                    axiam_api_rest::register_api_v1_routes::<TestDb>(
                        cfg,
                        &RateLimitConfig::default(),
                    );
                }),
        )
        .await;
        let mut req = req.uri(uri).peer_addr("203.0.113.9:5000".parse().unwrap());
        if let Some(caller) = caller {
            req = req.insert_header(("Authorization", format!("Bearer {}", self.token(caller))));
        }
        let resp = test::call_service(&app, req.to_request()).await;
        let status = resp.status().as_u16();
        let body = test::read_body(resp).await;
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }

    /// Follow the link of the newest notice, as its page does.
    async fn report(&self) {
        let sent = self.sent_of(MailType::EmailChangeNotice);
        let link = sent.last().expect("a notice").template_context["action_url"]
            .as_str()
            .unwrap()
            .to_owned();
        let part = |name: &str| {
            let rest = link.split(&format!("{name}=")).nth(1).unwrap();
            rest.split(['&', '#']).next().unwrap().to_owned()
        };
        let body = json!({
            "tenant_id": part("tenant_id"),
            "change_id": part("change_id"),
            "token": part("token"),
        });
        let (status, body) = self
            .api(
                test::TestRequest::post().set_json(body),
                "/api/v1/auth/email-change/report",
                None,
            )
            .await;
        assert_eq!(status, 200, "{body}");
    }

    /// A reviewer resolves the open report with `outcome`.
    async fn unlock(&self, outcome: &str) {
        let reviewer = user_with_role(&self.w, "admin").await;
        let open = "/api/v1/account-lock-reports?status=open";
        let (status, reports) = self
            .api(test::TestRequest::get(), open, Some(reviewer))
            .await;
        assert_eq!(status, 200, "{reports}");
        let id = reports["items"][0]["id"].as_str().unwrap().to_owned();
        let (status, body) = self
            .api(
                test::TestRequest::post().set_json(json!({ "outcome": outcome })),
                &format!("/api/v1/account-lock-reports/{id}/unlock"),
                Some(reviewer),
            )
            .await;
        assert_eq!(status, 200, "{body}");
    }

    async fn notice_rows(&self) -> Vec<Value> {
        let mut rows = self
            .w
            .db
            .query(
                "SELECT actor_id, actor_type, metadata FROM audit_log \
                 WHERE action = 'account.email_change_notice_sent'",
            )
            .await
            .unwrap();
        rows.take(0).unwrap()
    }
}

/// The previous address is told once per change, and the audit row names the
/// account that made the request and how.
#[actix_rt::test]
async fn the_previous_address_is_told_once() {
    for put in [true, false] {
        let f = Fixture::new().await;
        let (status, body) = f.write(put, NEW).await;
        assert_eq!(status, 200, "put={put}: {body}");
        assert_eq!(notices(&f), [(OLD.into(), NEW.into())], "put={put}");
        let notice = &f.sent_of(MailType::EmailChangeNotice)[0];
        assert_eq!(notice.user_id, f.target);
        assert_eq!(notice.org_id, f.w.org_id);
        assert_eq!(notice.template_context["password_note"], "");

        // The next sync repeats the address: nothing changed.
        let (status, _) = f.write(put, NEW).await;
        assert_eq!(status, 200);
        assert_eq!(notices(&f).len(), 1, "put={put}");
        assert_eq!(f.notice_rows().await.len(), 1);
    }
}

#[actix_rt::test]
async fn the_audit_row_names_the_provisioning_token() {
    let f = Fixture::new().await;
    let provisioner = user_with_role(&f.w, "admin").await;
    let token_id = Uuid::new_v4();
    let request = || {
        test::TestRequest::put().set_json(json!({
            "userName": "worker", "active": true, "emails": [{ "value": NEW }]
        }))
    };
    let (status, body) = f.send_as(request(), provisioner, Some(token_id)).await;
    assert_eq!(status, 200, "{body}");
    let rows = f.notice_rows().await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["actor_id"], provisioner.to_string());
    assert_eq!(rows[0]["actor_type"], "User");
    assert_eq!(rows[0]["metadata"]["source"], "scim");
    assert_eq!(rows[0]["metadata"]["scim_token_id"], token_id.to_string());
    assert!(!rows[0].to_string().contains("example.com"));
}

/// An address nobody confirmed must not get a link that puts the account on it.
#[actix_rt::test]
async fn an_unverified_previous_address_is_not_told() {
    for put in [true, false] {
        let f = Fixture::new().await;
        f.write_account(UpdateUser {
            email_verified_at: Some(None),
            ..Default::default()
        })
        .await;
        assert_eq!(f.write(put, NEW).await.0, 200);
        assert_eq!(notices(&f), [], "put={put}");
        // A -> B -> C: B was never confirmed either.
        assert_eq!(f.write(put, "third@example.com").await.0, 200);
        assert_eq!(notices(&f), [], "put={put}");
    }
}

/// A notice that cannot be queued changes nothing about the write, and holds
/// the answer up for a few seconds at most.
#[actix_rt::test]
async fn the_change_stands_without_the_notice() {
    for (how, put) in [(Notices::Refused, true), (Notices::NeverAnswered, false)] {
        let mut f = Fixture::new().await;
        f.mail.notices = how;
        let started = std::time::Instant::now();
        let (status, body) = f.write(put, NEW).await;
        assert_eq!(status, 200, "{body}");
        assert!(started.elapsed() < std::time::Duration::from_secs(15));
        assert_eq!(f.user().await.email, NEW);
        assert_eq!(f.sent_of(MailType::EmailVerification).len(), 1);
        assert!(f.notice_rows().await.is_empty());
    }
}

/// Nor does the verification mail of the new address, through either door.
#[actix_rt::test]
async fn a_change_waits_for_no_mail_queue() {
    for put in [true, false] {
        let mut f = Fixture::new().await;
        f.mail.notices = Notices::NothingAnswered;
        let limit = std::time::Duration::from_secs(20);
        let (status, body) = tokio::time::timeout(limit, f.write(put, NEW))
            .await
            .expect("answered without the queue");
        assert_eq!(status, 200, "{body}");
        assert_eq!(f.user().await.email, NEW);
    }
}

/// The address first, the password in a later request: the first request told
/// the previous address, and the second has no verified address to tell.
#[actix_rt::test]
async fn an_address_and_then_a_password_tell_the_previous_address_once() {
    let f = Fixture::new().await;
    assert_eq!(f.patch(NEW).await.0, 200);
    let password = json!(generated_secret("New1"));
    assert_eq!(f.patch_all(&[("password", password)]).await.0, 200);
    assert_eq!(notices(&f), [(OLD.into(), NEW.into())]);
    assert!(f.sent_of(MailType::PasswordChanged).is_empty());
}

/// The address told is the one this write replaced. Another writer moves the
/// account while the request is on its way: the request read `OLD` and writes
/// over `elsewhere`.
#[actix_rt::test]
async fn the_address_the_write_replaced_is_told() {
    const ELSEWHERE: &str = "elsewhere@example.com";
    let f = Fixture::new().await;
    // Holds the SCIM write open, so that the other one commits first.
    f.w.db
        .query(format!(
            "DEFINE EVENT slow ON TABLE user \
             WHEN $event = 'UPDATE' AND $after.email = '{NEW}' THEN {{ sleep(500ms) }}"
        ))
        .await
        .unwrap()
        .check()
        .unwrap();
    let caller = user_with_role(&f.w, "admin").await;
    let request = test::TestRequest::patch().set_json(json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
        "Operations": [{ "op": "replace", "path": "emails", "value": [{ "value": NEW }] }]
    }));
    let ((status, body), ()) = tokio::join!(f.send_as(request, caller, None), async {
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        f.write_account(UpdateUser {
            email: Some(ELSEWHERE.into()),
            email_verified_at: Some(Some(chrono::Utc::now())),
            ..Default::default()
        })
        .await;
    });
    assert_eq!(status, 200, "{body}");
    assert_eq!(f.user().await.email, NEW);
    assert_eq!(notices(&f), [(ELSEWHERE.into(), NEW.into())]);
}

/// The link does what it does for every other change. SCIM can neither lift
/// the lock nor bring its address back while the report is open; after the
/// unlock its next sync writes it again, and that is a new change with a new
/// notice, unless the reviewer kept the new address.
#[actix_rt::test]
async fn the_link_locks_the_account_against_scim() {
    for put in [true, false] {
        for outcome in ["restore_previous", "reject_report"] {
            let f = Fixture::new().await;
            let both = [
                ("emails", json!([{ "value": NEW, "primary": true }])),
                ("password", json!(generated_secret("New1"))),
            ];
            let (status, _) = if put {
                f.put(NEW).await
            } else {
                f.patch_all(&both).await
            };
            assert_eq!(status, 200);
            let scim_wrote = f.user().await.password_hash;
            f.report().await;
            let user = f.user().await;
            assert_eq!(user.status, UserStatus::Locked);
            assert_eq!(user.email, OLD);
            assert!(user.email_verified_at.is_some());
            assert!(user.password_hash != scim_wrote, "the password is replaced");

            for write_as_put in [true, false] {
                assert_eq!(f.write(write_as_put, NEW).await.0, 409);
            }
            assert_eq!(f.patch_all(&[("active", json!(true))]).await.0, 409);
            let user = f.user().await;
            assert_eq!(
                (user.status, user.email.as_str()),
                (UserStatus::Locked, OLD)
            );
            assert_eq!(notices(&f).len(), 1, "a refused write tells nobody");

            f.unlock(outcome).await;
            assert_eq!(f.write(put, NEW).await.0, 200);
            let user = f.user().await;
            assert_eq!(
                (user.status, user.email.as_str()),
                (UserStatus::Active, NEW)
            );
            let told = if outcome == "restore_previous" { 2 } else { 1 };
            assert_eq!(notices(&f).len(), told, "{outcome}");
            assert_eq!(user.email_verified_at.is_some(), told == 1, "{outcome}");
        }
    }
}

/// TA-01 (N-047): an address written through SCIM is held to the format every
/// other address is, and a value that merely looks like another account's
/// address is refused.
#[actix_rt::test]
async fn ta_01_a_malformed_or_taken_address_is_refused() {
    for put in [true, false] {
        let f = Fixture::new().await;
        SurrealUserRepository::new(f.w.db.clone())
            .create(CreateUser {
                tenant_id: f.w.tenant_id,
                username: "victim".into(),
                email: "victim@example.com".into(),
                password: axiam_test_support::test_password(),
                metadata: None,
            })
            .await
            .unwrap();
        for (address, expected) in [
            (" victim@example.com", 400),
            ("not-an-address", 400),
            ("Victim@Example.com", 409),
        ] {
            let (status, body) = f.write(put, address).await;
            assert_eq!(status, expected, "put={put} {address:?}: {body}");
        }
        assert_eq!(f.user().await.email, OLD);
        assert!(f.sent().is_empty(), "nobody is mailed");
    }
}

/// TA-01 (M-1): the provider vouches for an address it writes into somebody's
/// account, but nobody does for one a token writes into the account it is
/// bound to: that is a change of one's own address.
#[actix_rt::test]
async fn ta_01_the_provider_vouches_for_an_address_unless_the_account_is_its_own() {
    for put in [true, false] {
        for own in [false, true] {
            let f = Fixture::new().await;
            let caller = if own {
                give_role(&f.w, f.target, "admin").await;
                f.target
            } else {
                user_with_role(&f.w, "admin").await
            };
            for _ in 0..2 {
                let req = if put {
                    test::TestRequest::put().set_json(json!({
                        "userName": "worker",
                        "active": true,
                        "emails": [{ "value": NEW, "primary": true }],
                    }))
                } else {
                    test::TestRequest::patch().set_json(json!({
                        "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                        "Operations": [{
                            "op": "replace",
                            "path": "emails",
                            "value": [{ "value": NEW, "primary": true }],
                        }],
                    }))
                };
                let (status, body) = f.send_as(req, caller, Some(Uuid::new_v4())).await;
                assert_eq!(status, 200, "put={put} own={own}: {body}");
                let user = f.user().await;
                assert_eq!(user.email, NEW);
                assert!(user.email_verified_at.is_none());
                // The second write repeats the address and changes nothing.
                assert_eq!(user.email_is_vouched_for(), !own, "put={put}");
                assert_eq!(user.email_is_unproven_claim(), own, "put={put}");
            }
        }
    }
}
