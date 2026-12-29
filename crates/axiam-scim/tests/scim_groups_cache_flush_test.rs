//! R112-05 (#798) — SCIM `/Groups` membership writes and group delete flush
//! the authorization decision cache (D7).
//!
//! The native group routes, SCIM `/Users` and the directory mapper all flush;
//! SCIM `/Groups` did not, so an IdP's usual revocation (remove the user from
//! the group that carries the role) was served from the cache until
//! `decision_cache_ttl_secs`. Each test caches a decision through the same
//! engine the SCIM handlers flush, drives the SCIM write, and asserts the next
//! check is evaluated against the store, not served.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use actix_web::{App, test, web};
use axiam_api_rest::authz::AuthzChecker;
use axiam_api_rest::permissions::PERMISSION_REGISTRY;
use axiam_api_rest::state::AppState;
use axiam_auth::config::AuthConfig;
use axiam_auth::token::{AUD_USER, issue_access_token};
use axiam_authz::types::{AccessDecision, AccessRequest, SubjectScope};
use axiam_authz::{
    AuthorizationEngine, DecisionCache, DecisionCacheConfig, InvalidationBroadcaster,
    InvalidationEvent, RetryingBroadcaster,
};
use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::models::group::CreateGroup;
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::permission::{CreatePermission, PermissionEffect};
use axiam_core::models::role::{AssignmentScope, CreateRole};
use axiam_core::models::tenant::{CreateTenant, TenantKind};
use axiam_core::models::user::{CreateUser, UpdateUser, UserStatus};
use axiam_core::repository::{
    GroupRepository, OrganizationRepository, Pagination, PermissionRepository, RoleRepository,
    TenantRepository, UserRepository,
};
use axiam_db::repository::{
    SurrealGroupRepository, SurrealOrganizationRepository, SurrealPermissionRepository,
    SurrealResourceRepository, SurrealRoleRepository, SurrealScopeRepository,
    SurrealTenantRepository, SurrealUserRepository,
};
use axiam_db::{seed_default_roles, seed_permissions};
use serde_json::json;
use surrealdb::Surreal;
use surrealdb::engine::local::Mem;
use tokio::sync::Semaphore;
use uuid::Uuid;

type TestDb = surrealdb::engine::local::Db;
type Engine = AuthorizationEngine<
    SurrealRoleRepository<TestDb>,
    SurrealPermissionRepository<TestDb>,
    SurrealResourceRepository<TestDb>,
    SurrealScopeRepository<TestDb>,
    SurrealGroupRepository<TestDb>,
>;

/// The action the fixture role grants (or denies), on the global sentinel.
const ACTION: &str = "reports:read";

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

struct Fixture {
    db: Surreal<TestDb>,
    org_id: Uuid,
    tenant_id: Uuid,
    engine: Arc<Engine>,
    cache: Arc<DecisionCache>,
    auth: AuthConfig,
}

impl Fixture {
    async fn new() -> Self {
        Self::with_broadcaster(None).await
    }

    async fn with_broadcaster(broadcaster: Option<Arc<dyn InvalidationBroadcaster>>) -> Self {
        let db = Surreal::new::<Mem>(()).await.unwrap();
        db.use_ns("test").use_db("test").await.unwrap();
        axiam_db::run_migrations(&db).await.unwrap();
        let org = SurrealOrganizationRepository::new(db.clone())
            .create(CreateOrganization {
                name: "R112-05 Org".into(),
                slug: format!("org-{}", Uuid::new_v4().simple()),
                metadata: None,
            })
            .await
            .unwrap();
        let tenant = SurrealTenantRepository::new(db.clone())
            .create(CreateTenant {
                organization_id: org.id,
                kind: TenantKind::Standard,
                name: "R112-05 Tenant".into(),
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

        let cache = Arc::new(DecisionCache::new(DecisionCacheConfig {
            ttl: Duration::from_secs(300),
            max_entries_per_tenant: 1000,
        }));
        let engine = AuthorizationEngine::new(
            SurrealRoleRepository::new(db.clone()),
            SurrealPermissionRepository::new(db.clone()),
            SurrealResourceRepository::new(db.clone()),
            SurrealScopeRepository::new(db.clone()),
            SurrealGroupRepository::new(db.clone()),
        )
        .with_decision_cache(Arc::clone(&cache));
        let engine = Arc::new(match broadcaster {
            Some(b) => engine.with_invalidation_broadcaster(b),
            None => engine,
        });
        Self {
            db,
            org_id: org.id,
            tenant_id: tenant.id,
            engine,
            cache,
            auth: test_auth_config(),
        }
    }

    async fn active_user(&self) -> Uuid {
        let repo = SurrealUserRepository::new(self.db.clone());
        let user = repo
            .create(CreateUser {
                tenant_id: self.tenant_id,
                username: format!("u-{}", Uuid::new_v4().simple()),
                email: format!("u-{}@example.com", Uuid::new_v4().simple()),
                password: generated_secret("pw"),
                metadata: None,
            })
            .await
            .unwrap();
        repo.update(
            self.tenant_id,
            user.id,
            UpdateUser {
                status: Some(UserStatus::Active),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        user.id
    }

    /// A user holding the seeded `admin` role (which carries
    /// `scim:provision`), and a bearer token for it.
    async fn provisioner_token(&self) -> String {
        let user = self.active_user().await;
        let roles = SurrealRoleRepository::new(self.db.clone());
        let admin = roles
            .list(
                self.tenant_id,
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
            .expect("the admin role is seeded");
        roles
            .assign_to_user(self.tenant_id, user, admin.id, AssignmentScope::global())
            .await
            .unwrap();
        issue_access_token(
            user,
            self.tenant_id,
            self.org_id,
            &[],
            &self.auth,
            Uuid::new_v4().to_string(),
            AUD_USER,
        )
        .unwrap()
    }

    /// A role granting (or denying) [`ACTION`] globally.
    async fn role(&self, effect: PermissionEffect) -> Uuid {
        let roles = SurrealRoleRepository::new(self.db.clone());
        let permissions = SurrealPermissionRepository::new(self.db.clone());
        let role = roles
            .create(CreateRole {
                tenant_id: self.tenant_id,
                name: format!("role-{}", Uuid::new_v4().simple()),
                description: String::new(),
                is_global: true,
            })
            .await
            .unwrap();
        let existing = permissions
            .list(
                self.tenant_id,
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
            .find(|p| p.action == ACTION);
        let permission = match existing {
            Some(p) => p,
            None => permissions
                .create(CreatePermission {
                    tenant_id: self.tenant_id,
                    action: ACTION.into(),
                    description: String::new(),
                })
                .await
                .unwrap(),
        };
        permissions
            .grant_to_role_with_effect(self.tenant_id, role.id, permission.id, vec![], effect)
            .await
            .unwrap();
        role.id
    }

    /// A group holding `role`, with `members`.
    async fn group(&self, role: Uuid, members: &[Uuid]) -> Uuid {
        let groups = SurrealGroupRepository::new(self.db.clone());
        let group = groups
            .create(CreateGroup {
                tenant_id: self.tenant_id,
                name: format!("g-{}", Uuid::new_v4().simple()),
                description: String::new(),
                metadata: None,
            })
            .await
            .unwrap();
        SurrealRoleRepository::new(self.db.clone())
            .assign_to_group(self.tenant_id, group.id, role, AssignmentScope::global())
            .await
            .unwrap();
        for member in members {
            groups
                .add_member(self.tenant_id, *member, group.id)
                .await
                .unwrap();
        }
        group.id
    }

    fn request(&self, subject: Uuid) -> AccessRequest {
        AccessRequest {
            tenant_id: self.tenant_id,
            subject_scope: SubjectScope::Tenant,
            subject_id: subject,
            action: ACTION.into(),
            resource_id: Uuid::nil(),
            scope: None,
        }
    }

    async fn check(&self, subject: Uuid) -> AccessDecision {
        self.engine
            .check_access(&self.request(subject))
            .await
            .unwrap()
    }

    /// Run one SCIM request through the routes with this fixture's engine as
    /// the `AuthzChecker` the handlers flush.
    async fn scim(&self, req: test::TestRequest) -> u16 {
        self.scim_with(self.engine.clone(), req).await
    }

    async fn scim_with(&self, authz: Arc<dyn AuthzChecker>, req: test::TestRequest) -> u16 {
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(self.auth.clone()))
                .app_data(web::Data::new(authz))
                .app_data(web::Data::new(AppState::for_test(
                    self.db.clone(),
                    self.auth.clone(),
                )))
                .configure(axiam_scim::scim_routes::<TestDb>),
        )
        .await;
        let token = self.provisioner_token().await;
        let req = req
            .peer_addr("203.0.113.9:5000".parse().unwrap())
            .insert_header(("Authorization", format!("Bearer {token}")))
            .to_request();
        test::call_service(&app, req).await.status().as_u16()
    }
}

fn patch_op(op: serde_json::Value) -> serde_json::Value {
    json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
        "Operations": [op]
    })
}

/// The issue's case: an allow cached through the group's role, then the IdP
/// removes the member with the Okta/Entra filter shape; the next check is
/// evaluated and denied.
#[actix_rt::test]
async fn a_scim_member_removal_is_not_served_from_the_cache() {
    let f = Fixture::new().await;
    let user = f.active_user().await;
    let role = f.role(PermissionEffect::Allow).await;
    let group = f.group(role, &[user]).await;

    assert_eq!(f.check(user).await, AccessDecision::Allow);
    assert_eq!(f.cache.get(&f.request(user)), Some(AccessDecision::Allow));

    let status = f
        .scim(
            test::TestRequest::patch()
                .uri(&format!("/scim/v2/Groups/{group}"))
                .set_json(patch_op(json!({
                    "op": "remove",
                    "path": format!("members[value eq \"{user}\"]")
                }))),
        )
        .await;
    assert_eq!(status, 200);

    assert_eq!(
        f.cache.get(&f.request(user)),
        None,
        "the removed member's cached allow survived the SCIM PATCH"
    );
    assert!(matches!(f.check(user).await, AccessDecision::Deny(_)));
}

/// Under deny-override an add narrows access: a member added to a group that
/// holds a deny role must lose its cached allow.
#[actix_rt::test]
async fn a_scim_add_to_a_deny_role_group_is_not_served_from_the_cache() {
    let f = Fixture::new().await;
    let user = f.active_user().await;
    let allow = f.role(PermissionEffect::Allow).await;
    let _allowing = f.group(allow, &[user]).await;
    let deny = f.role(PermissionEffect::Deny).await;
    let denying = f.group(deny, &[]).await;

    assert_eq!(f.check(user).await, AccessDecision::Allow);

    let status = f
        .scim(
            test::TestRequest::patch()
                .uri(&format!("/scim/v2/Groups/{denying}"))
                .set_json(patch_op(json!({
                    "op": "add",
                    "path": "members",
                    "value": [{ "value": user }]
                }))),
        )
        .await;
    assert_eq!(status, 200);

    assert_eq!(f.cache.get(&f.request(user)), None);
    assert!(
        matches!(f.check(user).await, AccessDecision::DeniedByRule(_)),
        "the deny role the member now inherits overrides its allow"
    );
}

/// A `PUT` that drops a member from the full membership flushes it too.
#[actix_rt::test]
async fn a_scim_put_that_drops_a_member_is_not_served_from_the_cache() {
    let f = Fixture::new().await;
    let (user, kept) = (f.active_user().await, f.active_user().await);
    let role = f.role(PermissionEffect::Allow).await;
    let group = f.group(role, &[user, kept]).await;

    assert_eq!(f.check(user).await, AccessDecision::Allow);
    assert_eq!(f.check(kept).await, AccessDecision::Allow);

    let status = f
        .scim(
            test::TestRequest::put()
                .uri(&format!("/scim/v2/Groups/{group}"))
                .set_json(json!({
                    "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
                    "displayName": "renamed",
                    "members": [{ "value": kept }]
                })),
        )
        .await;
    assert_eq!(status, 200);

    assert!(matches!(f.check(user).await, AccessDecision::Deny(_)));
    assert_eq!(f.check(kept).await, AccessDecision::Allow);
}

/// Deleting the group drops every member's inherited roles; the tenant is
/// flushed, as the native delete does.
#[actix_rt::test]
async fn a_scim_group_delete_is_not_served_from_the_cache() {
    let f = Fixture::new().await;
    let user = f.active_user().await;
    let role = f.role(PermissionEffect::Allow).await;
    let group = f.group(role, &[user]).await;

    assert_eq!(f.check(user).await, AccessDecision::Allow);

    let status = f
        .scim(test::TestRequest::delete().uri(&format!("/scim/v2/Groups/{group}")))
        .await;
    assert_eq!(status, 204);

    assert_eq!(f.cache.tenant_len(f.tenant_id), 0);
    assert!(matches!(f.check(user).await, AccessDecision::Deny(_)));
}

/// S2 review N1: the row is written and the broadcast was not confirmed, so
/// the provider retries. The retry of a delete finds no group and the retry of
/// an addition finds the member there; both flush before they are refused.
#[actix_rt::test]
async fn a_retried_scim_group_write_flushes_before_it_is_refused() {
    let f = Fixture::new().await;
    let user = f.active_user().await;
    let groups = SurrealGroupRepository::new(f.db.clone());
    let allow = f.role(PermissionEffect::Allow).await;
    let allowing = f.group(allow, &[user]).await;
    let deny = f.role(PermissionEffect::Deny).await;
    let denying = f.group(deny, &[]).await;

    assert_eq!(f.check(user).await, AccessDecision::Allow);
    groups.add_member(f.tenant_id, user, denying).await.unwrap();
    let add = test::TestRequest::patch()
        .uri(&format!("/scim/v2/Groups/{denying}"))
        .set_json(patch_op(json!({
            "op": "add",
            "path": "members",
            "value": [{ "value": user }]
        })));
    assert_eq!(f.scim(add).await, 409);
    assert_eq!(f.cache.get(&f.request(user)), None, "the addition");

    groups.delete(f.tenant_id, denying).await.unwrap();
    assert_eq!(f.check(user).await, AccessDecision::Allow);
    groups.delete(f.tenant_id, allowing).await.unwrap();
    let delete = test::TestRequest::delete().uri(&format!("/scim/v2/Groups/{allowing}"));
    assert_eq!(f.scim(delete).await, 404);
    assert_eq!(f.cache.get(&f.request(user)), None, "the delete");
}

/// S2 review N1, #1061: "remove all members" works out what to remove, so the
/// retry of one whose broadcast was not confirmed finds nothing left. It answers
/// `200` and flushes all the same, whoever was removed.
#[actix_rt::test]
async fn a_retried_scim_removal_of_all_members_flushes_with_nothing_left_to_remove() {
    let f = Fixture::new().await;
    let allow = f.role(PermissionEffect::Allow).await;
    let gone = f.active_user().await;
    let group = f.group(allow, &[gone]).await;
    assert_eq!(f.check(gone).await, AccessDecision::Allow);
    SurrealGroupRepository::new(f.db.clone())
        .remove_member(f.tenant_id, gone, group)
        .await
        .unwrap();

    let clear = test::TestRequest::patch()
        .uri(&format!("/scim/v2/Groups/{group}"))
        .set_json(patch_op(json!({ "op": "remove", "path": "members" })));
    assert_eq!(f.scim(clear).await, 200);
    assert_eq!(f.cache.get(&f.request(gone)), None);
}

fn put(group: Uuid, members: &[Uuid]) -> test::TestRequest {
    let members: Vec<_> = members.iter().map(|id| json!({ "value": id })).collect();
    test::TestRequest::put()
        .uri(&format!("/scim/v2/Groups/{group}"))
        .set_json(json!({ "displayName": "replaced", "members": members }))
}

/// #1119: a `PUT` flushes who was added and who was removed, and nobody when it
/// changes no membership.
#[actix_rt::test]
async fn a_scim_put_flushes_only_the_members_it_changed() {
    let f = Fixture::new().await;
    let role = f.role(PermissionEffect::Allow).await;
    let (gone, kept, added) = (
        f.active_user().await,
        f.active_user().await,
        f.active_user().await,
    );
    let group = f.group(role, &[gone, kept]).await;
    f.check(gone).await;
    f.check(kept).await;
    assert!(matches!(f.check(added).await, AccessDecision::Deny(_)));

    assert_eq!(f.scim(put(group, &[kept, added])).await, 200);
    assert_eq!(f.cache.get(&f.request(gone)), None);
    assert_eq!(f.cache.get(&f.request(added)), None);
    assert_eq!(
        f.cache.get(&f.request(kept)),
        Some(AccessDecision::Allow),
        "an unchanged member lost its cached decision"
    );

    assert_eq!(f.check(added).await, AccessDecision::Allow);
    assert_eq!(f.scim(put(group, &[kept, added])).await, 200);
    for member in [kept, added] {
        assert_eq!(
            f.cache.get(&f.request(member)),
            Some(AccessDecision::Allow),
            "a PUT that changed nothing flushed"
        );
    }
}

/// A broker that is down until the test says otherwise.
#[derive(Default)]
struct Broker {
    up: AtomicBool,
    confirmed: Mutex<Vec<InvalidationEvent>>,
}

impl InvalidationBroadcaster for Broker {
    fn broadcast<'a>(
        &'a self,
        event: InvalidationEvent,
    ) -> Pin<Box<dyn Future<Output = AxiamResult<()>> + Send + 'a>> {
        Box::pin(async move {
            if !self.up.load(Ordering::SeqCst) {
                return Err(AxiamError::ServiceUnavailable("not confirmed".into()));
            }
            self.confirmed.lock().unwrap().push(event);
            Ok(())
        })
    }
}

/// The accepted course of #1119: the first `PUT` answers `503`, its retry finds
/// nothing to change and answers `200`. This replica was flushed by the first,
/// and the event for the others is still kept (#1120).
#[actix_rt::test]
async fn a_scim_put_whose_broadcast_fails_flushes_here_and_keeps_the_event() {
    let broker = Arc::new(Broker::default());
    let (retrying, retries) = RetryingBroadcaster::spawn(broker.clone());
    let f = Fixture::with_broadcaster(Some(retrying)).await;
    let role = f.role(PermissionEffect::Allow).await;
    let (gone, kept) = (f.active_user().await, f.active_user().await);
    let group = f.group(role, &[gone, kept]).await;
    f.check(gone).await;
    f.check(kept).await;

    assert_eq!(f.scim(put(group, &[kept])).await, 503);
    assert_eq!(f.cache.get(&f.request(gone)), None);
    assert_eq!(f.scim(put(group, &[kept])).await, 200);
    assert!(matches!(f.check(gone).await, AccessDecision::Deny(_)));
    assert!(f.cache.get(&f.request(kept)).is_some());

    broker.up.store(true, Ordering::SeqCst);
    assert_eq!(retries.stop(Duration::from_secs(30)).await, 0);
    assert_eq!(
        *broker.confirmed.lock().unwrap(),
        [InvalidationEvent::Subject {
            tenant_id: f.tenant_id,
            subject_id: gone
        }]
    );
}

/// The engine, whose flushes wait until the test lets them through.
struct HeldFlush {
    engine: Arc<Engine>,
    reached: Semaphore,
    go: Semaphore,
    done: Semaphore,
}

impl HeldFlush {
    async fn held<F: Future<Output = AxiamResult<()>>>(&self, flush: F) -> AxiamResult<()> {
        self.reached.add_permits(1);
        self.go.acquire().await.unwrap().forget();
        let flushed = flush.await;
        self.done.add_permits(1);
        flushed
    }
}

impl AuthzChecker for HeldFlush {
    fn check_access<'a>(
        &'a self,
        request: &'a AccessRequest,
    ) -> Pin<Box<dyn Future<Output = AxiamResult<AccessDecision>> + Send + 'a>> {
        Box::pin(self.engine.check_access(request))
    }

    fn invalidate_tenant<'a>(
        &'a self,
        tenant_id: Uuid,
    ) -> Pin<Box<dyn Future<Output = AxiamResult<()>> + Send + 'a>> {
        Box::pin(self.held(self.engine.invalidate_tenant(tenant_id)))
    }

    fn invalidate_subject<'a>(
        &'a self,
        tenant_id: Uuid,
        subject_id: Uuid,
    ) -> Pin<Box<dyn Future<Output = AxiamResult<()>> + Send + 'a>> {
        Box::pin(self.held(self.engine.invalidate_subject(tenant_id, subject_id)))
    }
}

/// The client goes away between the membership write and the flush, and actix
/// drops the handler. A retry finds nothing to change, and may be served by
/// another replica, so the flush must not depend on it.
#[actix_rt::test]
async fn a_scim_put_whose_client_goes_away_still_flushes() {
    let f = Fixture::new().await;
    let role = f.role(PermissionEffect::Allow).await;
    let gone = f.active_user().await;
    let group = f.group(role, &[gone]).await;
    f.check(gone).await;
    let authz = Arc::new(HeldFlush {
        engine: f.engine.clone(),
        reached: Semaphore::new(0),
        go: Semaphore::new(0),
        done: Semaphore::new(0),
    });

    tokio::select! {
        _ = f.scim_with(authz.clone(), put(group, &[])) => panic!("the flush is held"),
        reached = authz.reached.acquire() => reached.unwrap().forget(),
    }
    let left = SurrealGroupRepository::new(f.db.clone())
        .get_member_ids(f.tenant_id, group)
        .await
        .unwrap();
    assert!(left.is_empty(), "precondition: the write has landed");

    authz.go.add_permits(1);
    tokio::time::timeout(Duration::from_secs(10), authz.done.acquire())
        .await
        .expect("the flush was lost with the request")
        .unwrap()
        .forget();
    assert_eq!(f.cache.get(&f.request(gone)), None);
}

/// A `PUT` that fails half way flushes what landed. What the datastore reports
/// as failed may still land behind that flush, and then only the retry can
/// flush it, with an empty difference: it flushes the tenant, once.
#[actix_rt::test]
async fn a_scim_put_that_fails_half_way_leaves_no_stale_decision() {
    let f = Fixture::new().await;
    let role = f.role(PermissionEffect::Allow).await;
    let (gone, added) = (f.active_user().await, f.active_user().await);
    let group = f.group(role, &[gone]).await;
    f.check(gone).await;
    assert!(matches!(f.check(added).await, AccessDecision::Deny(_)));
    f.db.query(
        "DEFINE EVENT refuse ON TABLE member_of WHEN $event = 'DELETE' THEN { THROW 'refused' }",
    )
    .await
    .unwrap()
    .check()
    .unwrap();

    assert_eq!(f.scim(put(group, &[added])).await, 500);
    assert_eq!(f.cache.get(&f.request(added)), None, "the addition landed");
    assert_eq!(f.check(added).await, AccessDecision::Allow);
    assert_eq!(f.check(gone).await, AccessDecision::Allow);

    // The removal lands after all.
    f.db.query("REMOVE EVENT refuse ON TABLE member_of")
        .await
        .unwrap()
        .check()
        .unwrap();
    SurrealGroupRepository::new(f.db.clone())
        .remove_member(f.tenant_id, gone, group)
        .await
        .unwrap();
    assert_eq!(f.scim(put(group, &[added])).await, 200);
    assert!(matches!(f.check(gone).await, AccessDecision::Deny(_)));

    assert_eq!(f.check(added).await, AccessDecision::Allow);
    assert_eq!(f.scim(put(group, &[added])).await, 200);
    assert!(
        f.cache.get(&f.request(added)).is_some(),
        "the matter is settled, so nothing is flushed"
    );
}

/// #1061: a user's memberships go before the account does. A deletion
/// that fails in between has revoked them, so it flushes although it fails.
#[actix_rt::test]
async fn a_scim_user_deletion_that_fails_half_way_flushes_what_it_removed() {
    let f = Fixture::new().await;
    let allow = f.role(PermissionEffect::Allow).await;
    let user = f.active_user().await;
    f.group(allow, &[user]).await;
    assert_eq!(f.check(user).await, AccessDecision::Allow);
    f.db.query("REMOVE TABLE certificate")
        .await
        .unwrap()
        .check()
        .unwrap();

    let delete = test::TestRequest::delete().uri(&format!("/scim/v2/Users/{user}"));
    assert_eq!(
        f.scim(delete).await,
        500,
        "precondition: the revocation failed"
    );
    assert_eq!(f.cache.get(&f.request(user)), None);
}
