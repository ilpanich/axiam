//! F-05, M-11: a request row goes to the tenant the server proved the request
//! acts on.
//!
//! * A sign-in at tenant B that carries a token of tenant A is B's: its row, and
//!   the notification rule that watches for it. The token names nobody there.
//! * An organization principal acting on B through an **accepted**
//!   `X-Axiam-Tenant` leaves its row in B, with its home tenant in the metadata.
//!   A refused header attributes nothing, and a request about the caller's own
//!   account or the organization stays in the home tenant's log.
//!
//! The production route table, RBAC engine and resolvers, the audit middleware
//! and the notification sink as the composition root wires them, and a recorder
//! for the mail queue.

use std::sync::{Arc, Mutex};

use actix_web::http::Method;
use actix_web::{App, test, web};
use axiam_api_rest::authz::AuthzChecker;
use axiam_api_rest::permissions::PERMISSION_REGISTRY;
use axiam_api_rest::state::AppState;
use axiam_api_rest::{
    ACTIVE_TENANT_HEADER, PrincipalReachResolver, RateLimitConfig, TenantScopeResolver,
    register_api_v1_routes,
};
use axiam_audit::{AuditMiddleware, NotificationSink};
use axiam_auth::config::AuthConfig;
use axiam_auth::token::{AUD_USER, issue_access_token, issue_service_account_token};
use axiam_authz::AuthorizationEngine;
use axiam_core::error::AxiamResult;
use axiam_core::models::audit::{ActorType, AuditLogEntry, AuditOutcome};
use axiam_core::models::mail::OutboundMailMessage;
use axiam_core::models::notification_rule::{CreateNotificationRule, NotificationEventType};
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::role::AssignmentScope;
use axiam_core::models::service_account::CreateServiceAccount;
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::CreateUser;
use axiam_core::repository::{
    AuditLogFilter, AuditLogRepository, MailPublisher, NotificationRuleRepository,
    OrganizationRepository, Pagination, RoleRepository, ServiceAccountRepository, TenantRepository,
    UserRepository,
};
use axiam_db::repository::{
    SurrealAuditLogRepository, SurrealGroupRepository, SurrealOrganizationRepository,
    SurrealPermissionRepository, SurrealResourceRepository, SurrealRoleRepository,
    SurrealScopeRepository, SurrealServiceAccountRepository, SurrealTenantRepository,
    SurrealUserRepository,
};
use axiam_db::{
    SurrealNotificationRuleRepository, SurrealNotificationWindowRepository, seed_default_roles,
    seed_permissions,
};
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use uuid::Uuid;

type TestDb = surrealdb::engine::local::Db;

/// Test-only placeholder password — not a real credential.
const TEST_PASSWORD: &str = "test-only-placeholder-not-a-real-password"; // gitleaks:allow

fn test_auth_config() -> AuthConfig {
    let private_key = "\
-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEINvQFIZqeI5OX7TDEFKcYhLxO5R75FOv/nC4+o+HHPfM
-----END PRIVATE KEY-----"; // gitleaks:allow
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

fn user_token(auth: &AuthConfig, user_id: Uuid, tenant_id: Uuid, org_id: Uuid) -> String {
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

fn service_account_token(
    auth: &AuthConfig,
    account: Uuid,
    tenant_id: Uuid,
    org_id: Uuid,
) -> String {
    issue_service_account_token(
        account,
        tenant_id,
        org_id,
        Uuid::new_v4().to_string(),
        None,
        auth,
    )
    .unwrap()
}

/// Two organizations: `org` with its own reserved tenant and the ordinary
/// tenants `a` and `b`, and `other_org` with the ordinary tenant `other`.
struct World {
    db: Surreal<TestDb>,
    org: Uuid,
    home: Uuid,
    a: Uuid,
    b: Uuid,
    other_org: Uuid,
    other: Uuid,
    outbox: Outbox,
}

async fn world() -> World {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    axiam_db::run_migrations(&db).await.unwrap();
    let org = organization(&db, "org").await;
    let other_org = organization(&db, "other-org").await;
    World {
        home: organization_tenant(&db, org).await,
        a: standard_tenant(&db, org, "a").await,
        b: standard_tenant(&db, org, "b").await,
        other: standard_tenant(&db, other_org, "other").await,
        db,
        org,
        other_org,
        outbox: Outbox::default(),
    }
}

async fn organization(db: &Surreal<TestDb>, slug: &str) -> Uuid {
    SurrealOrganizationRepository::new(db.clone())
        .create(CreateOrganization {
            name: slug.into(),
            slug: slug.into(),
            metadata: None,
        })
        .await
        .unwrap()
        .id
}

/// A seeded ordinary tenant of `org_id`.
async fn standard_tenant(db: &Surreal<TestDb>, org_id: Uuid, slug: &str) -> Uuid {
    let tenant = SurrealTenantRepository::new(db.clone())
        .create(CreateTenant {
            organization_id: org_id,
            kind: TenantKind::Standard,
            name: slug.into(),
            slug: slug.into(),
            metadata: None,
        })
        .await
        .unwrap();
    seed(db, tenant.id).await;
    tenant.id
}

/// The organization's own reserved tenant, seeded.
async fn organization_tenant(db: &Surreal<TestDb>, org_id: Uuid) -> Uuid {
    let tenant = SurrealTenantRepository::new(db.clone())
        .create(CreateTenant::organization_scope(org_id))
        .await
        .unwrap();
    seed(db, tenant.id).await;
    tenant.id
}

async fn seed(db: &Surreal<TestDb>, tenant_id: Uuid) {
    seed_permissions(db, tenant_id, PERMISSION_REGISTRY)
        .await
        .unwrap();
    seed_default_roles(db, tenant_id, PERMISSION_REGISTRY)
        .await
        .unwrap();
}

async fn role_named(db: &Surreal<TestDb>, tenant_id: Uuid, name: &str) -> Uuid {
    SurrealRoleRepository::new(db.clone())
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
        .find(|r| r.name == name)
        .unwrap_or_else(|| panic!("role `{name}` not seeded"))
        .id
}

/// A service account in `tenant_id`, holding `role` globally when one is named.
async fn service_account(db: &Surreal<TestDb>, tenant_id: Uuid, role: Option<&str>) -> Uuid {
    let (account, _secret) = SurrealServiceAccountRepository::new(db.clone())
        .create(CreateServiceAccount {
            tenant_id,
            name: format!("sa-{}", Uuid::new_v4().simple()),
            description: None,
        })
        .await
        .unwrap();
    if let Some(role) = role {
        let role_id = role_named(db, tenant_id, role).await;
        SurrealRoleRepository::new(db.clone())
            .assign_to_service_account(tenant_id, account.id, role_id, AssignmentScope::global())
            .await
            .unwrap();
    }
    account.id
}

/// A user in `tenant_id`, holding `role` globally when one is named.
async fn user(db: &Surreal<TestDb>, tenant_id: Uuid, role: Option<&str>) -> Uuid {
    let name = format!("u{}", Uuid::new_v4().simple());
    let user = SurrealUserRepository::new(db.clone())
        .create(CreateUser {
            tenant_id,
            username: name.clone(),
            email: format!("{name}@example.com"),
            password: TEST_PASSWORD.into(),
            metadata: None,
        })
        .await
        .unwrap();
    if let Some(role) = role {
        let role_id = role_named(db, tenant_id, role).await;
        SurrealRoleRepository::new(db.clone())
            .assign_to_user(tenant_id, user.id, role_id, AssignmentScope::global())
            .await
            .unwrap();
    }
    user.id
}

fn engine(db: &Surreal<TestDb>) -> Arc<dyn AuthzChecker> {
    Arc::new(AuthorizationEngine::new(
        SurrealRoleRepository::new(db.clone()),
        SurrealPermissionRepository::new(db.clone()),
        SurrealResourceRepository::new(db.clone()),
        SurrealScopeRepository::new(db.clone()),
        SurrealGroupRepository::new(db.clone()),
    ))
}

#[derive(Clone, Default)]
struct Outbox(Arc<Mutex<Vec<OutboundMailMessage>>>);

impl MailPublisher for Outbox {
    async fn publish(&self, msg: OutboundMailMessage) -> AxiamResult<()> {
        self.0.lock().unwrap().push(msg);
        Ok(())
    }
}

impl World {
    /// A rule on `event` in `tenant`, mailing an address that names the tenant.
    async fn rule(&self, tenant: Uuid, event: NotificationEventType) {
        SurrealNotificationRuleRepository::new(self.db.clone())
            .create(CreateNotificationRule {
                tenant_id: tenant,
                name: event.to_string(),
                description: String::new(),
                events: vec![event],
                recipient_emails: vec![format!("soc-{tenant}@example.com")],
                window_minutes: None,
            })
            .await
            .unwrap();
    }

    async fn rows(&self, tenant: Uuid) -> Vec<AuditLogEntry> {
        SurrealAuditLogRepository::new(self.db.clone())
            .list(
                tenant,
                AuditLogFilter::default(),
                Pagination {
                    offset: 0,
                    limit: 100,
                    search: None,
                },
            )
            .await
            .unwrap()
            .items
    }

    /// The one request row for `action`, which must be in `tenant`'s log and in
    /// no other tenant's.
    async fn only_row(&self, audit: &AuditMiddleware, tenant: Uuid, action: &str) -> AuditLogEntry {
        assert!(audit.drain(std::time::Duration::from_secs(10)).await);
        let mut found = Vec::new();
        for t in [self.home, self.a, self.b, self.other] {
            for row in self.rows(t).await {
                if row.action == action {
                    found.push(row);
                }
            }
        }
        assert_eq!(found.len(), 1, "one row for `{action}`: {found:?}");
        let row = found.remove(0);
        assert_eq!(
            self.name(row.tenant_id),
            self.name(tenant),
            "`{action}` is in the wrong tenant's log"
        );
        row
    }

    fn name(&self, tenant: Uuid) -> &'static str {
        match tenant {
            t if t == self.home => "home",
            t if t == self.a => "a",
            t if t == self.b => "b",
            t if t == self.other => "other",
            _ => "none",
        }
    }

    /// The mails once `n` were enqueued, and a moment for one too many.
    async fn mails(&self, n: usize) -> Vec<(Uuid, Uuid, String)> {
        for _ in 0..200 {
            if self.outbox.0.lock().unwrap().len() >= n {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let sent = self.outbox.0.lock().unwrap();
        sent.iter()
            .map(|m| (m.tenant_id, m.org_id, m.to_address.clone()))
            .collect()
    }
}

/// The app and the audit middleware around it.
macro_rules! app {
    ($w:expr, $auth:expr) => {{
        let audit = AuditMiddleware::spawn_with_sink(
            SurrealAuditLogRepository::new($w.db.clone()),
            Some(Arc::new(NotificationSink::new(
                SurrealNotificationRuleRepository::new($w.db.clone()),
                SurrealNotificationWindowRepository::new($w.db.clone()),
                $w.outbox.clone(),
            ))),
        );
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new($auth.clone()))
                .app_data(web::Data::new(engine(&$w.db)))
                .app_data(web::Data::new(
                    Arc::new(SurrealTenantRepository::new($w.db.clone()))
                        as Arc<dyn TenantScopeResolver>,
                ))
                .app_data(web::Data::new(
                    Arc::new(SurrealRoleRepository::new($w.db.clone()))
                        as Arc<dyn PrincipalReachResolver>,
                ))
                .app_data(web::Data::new(AppState::for_test(
                    $w.db.clone(),
                    $auth.clone(),
                )))
                .wrap(audit.clone())
                .configure(|cfg| {
                    register_api_v1_routes::<TestDb>(cfg, &RateLimitConfig::default())
                }),
        )
        .await;
        (app, audit)
    }};
}

/// A bearer request, acting on `acting` when one is named.
fn request(method: Method, uri: &str, token: &str, acting: Option<Uuid>) -> test::TestRequest {
    let mut req = test::TestRequest::default()
        .method(method)
        .uri(uri)
        .peer_addr("127.0.0.1:12345".parse().unwrap())
        .insert_header(("Authorization", format!("Bearer {token}")));
    if let Some(tenant) = acting {
        req = req.insert_header((ACTIVE_TENANT_HEADER, tenant.to_string()));
    }
    req
}

fn failed_login(w: &World, tenant: Uuid, token: &str) -> test::TestRequest {
    request(Method::POST, "/api/v1/auth/login", token, None).set_json(serde_json::json!({
        "org_id": w.org,
        "tenant_id": tenant,
        "username_or_email": "nobody",
        "password": TEST_PASSWORD,
    }))
}

const LOGIN: &str = "POST /api/v1/auth/login";

/// F-05, variant 1: the sign-in is B's, whatever token came with it.
#[actix_rt::test]
async fn a_sign_in_at_b_with_a_token_of_a_is_recorded_in_b_and_fires_bs_rule() {
    let w = world().await;
    let auth = test_auth_config();
    let stranger = user(&w.db, w.a, None).await;
    w.rule(w.a, NotificationEventType::LoginFailure).await;
    w.rule(w.b, NotificationEventType::LoginFailure).await;
    let (app, audit) = app!(w, auth);

    let token = user_token(&auth, stranger, w.a, w.org);
    let res = test::call_service(&app, failed_login(&w, w.b, &token).to_request()).await;
    assert_eq!(res.status(), 401);

    let row = w.only_row(&audit, w.b, LOGIN).await;
    assert_eq!(row.outcome, AuditOutcome::Failure);
    assert_eq!(row.actor_id, Uuid::nil(), "the token's subject did not act");
    assert_eq!(row.actor_type, ActorType::System);
    assert_eq!(row.metadata["authenticated"], false);
    assert_eq!(
        row.metadata["unrelated_token"],
        serde_json::json!({ "same_organization": true, "subject_id": stranger })
    );
    assert!(
        !row.metadata.to_string().contains(&w.a.to_string()),
        "the token's tenant is not named to B: {}",
        row.metadata
    );
    assert_eq!(
        w.mails(1).await,
        [(w.b, w.org, format!("soc-{}@example.com", w.b))]
    );
}

/// The subject of a token of another organization is not shown to B: an erasure
/// there would not reach this log.
#[actix_rt::test]
async fn a_token_of_another_organization_leaves_no_id_in_bs_log() {
    let w = world().await;
    let auth = test_auth_config();
    let stranger = user(&w.db, w.other, None).await;
    let (app, audit) = app!(w, auth);

    let token = user_token(&auth, stranger, w.other, w.other_org);
    let res = test::call_service(&app, failed_login(&w, w.b, &token).to_request()).await;
    assert_eq!(res.status(), 401);

    let row = w.only_row(&audit, w.b, LOGIN).await;
    assert_eq!(row.actor_id, Uuid::nil());
    assert_eq!(
        row.metadata["unrelated_token"],
        serde_json::json!({ "same_organization": false })
    );
    let text = row.metadata.to_string();
    for id in [stranger, w.other, w.other_org] {
        assert!(!text.contains(&id.to_string()), "{id} leaked: {text}");
    }
}

/// F-05, variant 2 (M-11): an organization administrator's act on B is in B's
/// log and fires B's rule; for a service account of the organization too.
#[actix_rt::test]
async fn a_role_assignment_for_b_by_an_organization_principal_is_in_bs_log() {
    for machine in [false, true] {
        let w = world().await;
        let auth = test_auth_config();
        let (actor, token, kind) = if machine {
            let id = service_account(&w.db, w.home, Some("super-admin")).await;
            let token = service_account_token(&auth, id, w.home, w.org);
            (id, token, ActorType::ServiceAccount)
        } else {
            let id = user(&w.db, w.home, Some("super-admin")).await;
            let token = user_token(&auth, id, w.home, w.org);
            (id, token, ActorType::User)
        };
        w.rule(w.home, NotificationEventType::RoleAssigned).await;
        w.rule(w.b, NotificationEventType::RoleAssigned).await;
        let grantee = user(&w.db, w.b, None).await;
        let role = role_named(&w.db, w.b, "viewer").await;
        let (app, audit) = app!(w, auth);

        let uri = format!("/api/v1/roles/{role}/users");
        let req = request(Method::POST, &uri, &token, Some(w.b))
            .set_json(serde_json::json!({ "user_id": grantee }));
        let res = test::call_service(&app, req.to_request()).await;
        assert!(res.status().is_success(), "{}", res.status());

        let row = w.only_row(&audit, w.b, &format!("POST {uri}")).await;
        assert_eq!(row.actor_id, actor);
        assert_eq!(row.actor_type, kind);
        assert_eq!(row.metadata["authenticated"], true);
        assert_eq!(row.metadata["actor_tenant_id"], w.home.to_string());
        assert!(row.metadata.get("unrelated_token").is_none());
        assert_eq!(
            w.mails(1).await,
            [(w.b, w.org, format!("soc-{}@example.com", w.b))]
        );
    }
}

/// Only an accepted header attributes: a refused one leaves the row where the
/// caller lives, and the tenant it named sees nothing.
#[actix_rt::test]
async fn a_refused_acting_tenant_attributes_nothing() {
    let w = world().await;
    let auth = test_auth_config();
    let admin = user(&w.db, w.home, Some("super-admin")).await;
    let tenant_admin = user(&w.db, w.a, Some("admin")).await;
    let (app, audit) = app!(w, auth);

    for (caller, lives_in, named, path) in [
        // An organization principal, a tenant of another organization.
        (admin, w.home, w.other, "/api/v1/roles"),
        // A tenant's own administrator, a sibling tenant.
        (tenant_admin, w.a, w.b, "/api/v1/groups"),
    ] {
        let token = user_token(&auth, caller, lives_in, w.org);
        let req = request(Method::GET, path, &token, Some(named));
        let res = test::call_service(&app, req.to_request()).await;
        assert_eq!(res.status(), 403);
        let row = w.only_row(&audit, lives_in, &format!("GET {path}")).await;
        assert_eq!(row.actor_id, caller);
        assert!(row.metadata.get("actor_tenant_id").is_none());
    }
}

/// An act the acting tenant's RBAC refuses was still aimed at that tenant.
#[actix_rt::test]
async fn a_denied_act_on_b_is_in_bs_log() {
    let w = world().await;
    let auth = test_auth_config();
    let caller = user(&w.db, w.home, None).await;
    let (app, audit) = app!(w, auth);

    let token = user_token(&auth, caller, w.home, w.org);
    let req = request(Method::GET, "/api/v1/roles", &token, Some(w.b));
    let res = test::call_service(&app, req.to_request()).await;
    assert_eq!(res.status(), 403);
    let row = w.only_row(&audit, w.b, "GET /api/v1/roles").await;
    assert_eq!(row.outcome, AuditOutcome::Denied);
    assert_eq!(row.actor_id, caller);
}

/// The console sends the header on every request. What is about the caller's
/// own account, or about the organization, is not about the tenant it names
/// (`docs/admin/organization-scope.md`).
#[actix_rt::test]
async fn own_account_and_organization_requests_stay_in_the_home_tenant() {
    let w = world().await;
    let auth = test_auth_config();
    let admin = user(&w.db, w.home, Some("super-admin")).await;
    let other = user(&w.db, w.b, None).await;
    let (app, audit) = app!(w, auth);
    let token = user_token(&auth, admin, w.home, w.org);

    let own = admin.to_string();
    let escaped = format!("%{:02x}{}", own.as_bytes()[0], &own[1..]);
    let home = [
        "/api/v1/auth/me".to_string(),
        "/api/v1/account/consents".into(),
        "/api/v1/ciba/requests".into(),
        "/api/v1/users/me/federation-links".into(),
        format!("/api/v1/users/{own}"),
        format!("/api/v1/users/{escaped}"),
        format!("/api/v1/users/{own}/mfa-methods"),
        format!("/api/v1/users/{own}/sessions"),
        format!("/api/v1/organizations/{}", w.org),
        "/api/v1/organizations".into(),
        "/api/v1/audit-logs/system".into(),
        "/oauth2/userinfo".into(),
    ];
    for path in &home {
        let req = request(Method::GET, path, &token, Some(w.b));
        test::call_service(&app, req.to_request()).await;
        let row = w.only_row(&audit, w.home, &format!("GET {path}")).await;
        assert_eq!(row.actor_id, admin, "{path}");
    }

    let acting = [
        format!("/api/v1/users/{other}"),
        format!("/api/v1/users/{other}/mfa-methods"),
        // About the caller's id, but answered in the acting tenant.
        format!("/api/v1/users/{own}/roles"),
        "/api/v1/account-lock-reports".into(),
        "/api/v1/audit-logs".into(),
    ];
    for path in &acting {
        let req = request(Method::GET, path, &token, Some(w.b));
        test::call_service(&app, req.to_request()).await;
        let row = w.only_row(&audit, w.b, &format!("GET {path}")).await;
        assert_eq!(row.metadata["actor_tenant_id"], w.home.to_string());
    }
}

/// The two account routes whose body names the subject follow the subject.
#[actix_rt::test]
async fn an_account_request_for_somebody_else_is_in_the_acting_tenant() {
    let w = world().await;
    let auth = test_auth_config();
    let admin = user(&w.db, w.home, Some("super-admin")).await;
    let other = user(&w.db, w.b, None).await;
    let (app, audit) = app!(w, auth);
    let token = user_token(&auth, admin, w.home, w.org);

    for (path, subject, tenant) in [
        ("/api/v1/account/export", None, w.home),
        ("/api/v1/account/delete", Some(other), w.b),
    ] {
        let req = request(Method::POST, path, &token, Some(w.b))
            .set_json(serde_json::json!({ "user_id": subject }));
        test::call_service(&app, req.to_request()).await;
        w.only_row(&audit, tenant, &format!("POST {path}")).await;
    }
}
