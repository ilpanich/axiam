//! S2 review N1 — the retry of a revocation whose cache broadcast failed.
//!
//! The first call removes the row, cannot confirm the broadcast and answers
//! `503`, which tells the caller to retry. The retry finds nothing to remove:
//! it must flush all the same before it answers `404` or `409`, or the other
//! replicas serve the cached decision until its TTL and nobody is told.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use actix_web::{HttpResponse, web};
use axiam_auth::config::AuthConfig;
use axiam_authz::types::{AccessDecision, AccessRequest};
use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::models::group::CreateGroup;
use axiam_core::models::network::NetworkSegmentKind;
use axiam_core::models::permission::CreatePermission;
use axiam_core::models::resource::CreateResource;
use axiam_core::models::role::{AssignmentScope, CreateRole};
use axiam_core::models::scope::CreateScope;
use axiam_core::models::service_account::CreateServiceAccount;
use axiam_core::models::user::CreateUser;
use axiam_core::repository::{
    AuditLogFilter, AuditLogRepository, GroupRepository, Pagination, PermissionRepository,
    ResourceRepository, RoleRepository, ScopeRepository, ServiceAccountRepository, UserRepository,
};
use surrealdb::Surreal;
use surrealdb::engine::local::{Db, Mem};
use uuid::Uuid;

use super::user_invalidation_test::make_admin;
use crate::authz::{AuthzChecker, AuthzData};
use crate::error::AxiamApiError;
use crate::extractors::auth::AuthenticatedPrincipal;
use crate::handlers::{
    groups, network, permissions, resources, roles, scopes, service_accounts, users,
};
use crate::state::AppState;

/// Allows every check and records every flush; the first `outage` of them
/// answer as an unconfirmed broadcast does.
#[derive(Default)]
struct FlakyBroadcast {
    outage: AtomicUsize,
    flushes: Mutex<Vec<Option<Uuid>>>,
}

impl FlakyBroadcast {
    fn flush(&self, subject: Option<Uuid>) -> AxiamResult<()> {
        self.flushes.lock().unwrap().push(subject);
        if self
            .outage
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok()
        {
            return Err(AxiamError::ServiceUnavailable("not confirmed".into()));
        }
        Ok(())
    }
}

impl AuthzChecker for FlakyBroadcast {
    fn check_access<'a>(
        &'a self,
        _request: &'a AccessRequest,
    ) -> Pin<Box<dyn Future<Output = AxiamResult<AccessDecision>> + Send + 'a>> {
        Box::pin(async { Ok(AccessDecision::Allow) })
    }

    fn invalidate_tenant<'a>(
        &'a self,
        _tenant_id: Uuid,
    ) -> Pin<Box<dyn Future<Output = AxiamResult<()>> + Send + 'a>> {
        Box::pin(async { self.flush(None) })
    }

    fn invalidate_subject<'a>(
        &'a self,
        _tenant_id: Uuid,
        subject_id: Uuid,
    ) -> Pin<Box<dyn Future<Output = AxiamResult<()>> + Send + 'a>> {
        Box::pin(async move { self.flush(Some(subject_id)) })
    }
}

struct World {
    tenant: Uuid,
    state: web::Data<AppState<Db>>,
    checker: Arc<FlakyBroadcast>,
    user: Uuid,
    service_account: Uuid,
    group: Uuid,
    role: Uuid,
}

impl World {
    async fn new() -> Self {
        let db = Surreal::new::<Mem>(()).await.unwrap();
        db.use_ns("test").use_db("test").await.unwrap();
        axiam_db::run_migrations(&db).await.unwrap();
        let state = web::Data::new(AppState::for_test(db, AuthConfig::default()));
        let tenant_id = Uuid::new_v4();
        let user = state
            .user_repo
            .create(CreateUser {
                tenant_id,
                username: "holder".into(),
                email: "holder@example.test".into(),
                password: axiam_test_support::test_password(),
                metadata: None,
            })
            .await
            .unwrap()
            .id;
        let (service_account, _) = state
            .service_account_repo
            .create(CreateServiceAccount {
                tenant_id,
                name: "machine".into(),
                description: None,
            })
            .await
            .unwrap();
        let group = state
            .group_repo
            .create(CreateGroup {
                tenant_id,
                name: "staff".into(),
                description: String::new(),
                metadata: None,
            })
            .await
            .unwrap()
            .id;
        let role = state
            .role_repo
            .create(CreateRole {
                tenant_id,
                name: "reader".into(),
                description: String::new(),
                is_global: true,
            })
            .await
            .unwrap()
            .id;
        Self {
            tenant: tenant_id,
            state,
            checker: Arc::default(),
            user,
            service_account: service_account.id,
            group,
            role,
        }
    }

    fn caller(&self) -> AuthenticatedPrincipal {
        make_admin(self.tenant).into()
    }

    fn authz(&self) -> AuthzData {
        web::Data::new(self.checker.clone() as Arc<dyn AuthzChecker>)
    }

    /// Drive `call` three times: the broadcast fails twice, then holds. The
    /// first answers `503` with the row gone, the second `503` again, the
    /// third `status`, and each one flushed `subject`.
    async fn retried<F>(&self, what: &str, subject: Option<Uuid>, status: u16, call: impl Fn() -> F)
    where
        F: Future<Output = Result<HttpResponse, AxiamApiError>>,
    {
        self.checker.flushes.lock().unwrap().clear();
        self.checker.outage.store(2, Ordering::SeqCst);
        let mut answers = Vec::new();
        for _ in 0..3 {
            answers.push(match call().await {
                Ok(response) => response.status().as_u16(),
                Err(error) => actix_web::ResponseError::status_code(&error).as_u16(),
            });
        }
        assert_eq!(answers, [503, 503, status], "{what}");
        assert_eq!(
            *self.checker.flushes.lock().unwrap(),
            [subject; 3],
            "{what}: every attempt flushes"
        );
    }
}

/// The three unassign routes, whose retry matches no assignment.
#[actix_web::test]
async fn a_retried_unassign_flushes_before_it_answers_404() {
    let w = World::new().await;
    let everywhere = AssignmentScope::global;
    let repo = &w.state.role_repo;
    repo.assign_to_user(w.tenant, w.user, w.role, everywhere())
        .await
        .unwrap();
    repo.assign_to_service_account(w.tenant, w.service_account, w.role, everywhere())
        .await
        .unwrap();
    repo.assign_to_group(w.tenant, w.group, w.role, everywhere())
        .await
        .unwrap();
    let query = || web::Query(roles::UnassignQuery { resource_id: None });

    w.retried("user", Some(w.user), 404, || {
        roles::unassign_from_user(
            w.caller(),
            w.authz(),
            w.state.clone(),
            web::Path::from(roles::RoleUserPath {
                role_id: w.role,
                user_id: w.user,
            }),
            query(),
        )
    })
    .await;
    w.retried("service account", Some(w.service_account), 404, || {
        roles::unassign_from_service_account(
            w.caller(),
            w.authz(),
            w.state.clone(),
            web::Path::from(roles::RoleServiceAccountPath {
                role_id: w.role,
                service_account_id: w.service_account,
            }),
            query(),
        )
    })
    .await;
    w.retried("group", None, 404, || {
        roles::unassign_from_group(
            w.caller(),
            w.authz(),
            w.state.clone(),
            web::Path::from(roles::RoleGroupPath {
                role_id: w.role,
                group_id: w.group,
            }),
            query(),
        )
    })
    .await;

    // What removed nothing states no removal.
    let rows = w
        .state
        .audit_repo
        .list(w.tenant, AuditLogFilter::default(), Pagination::default())
        .await
        .unwrap();
    assert_eq!(rows.total, 0, "{:?}", rows.items);
}

/// Every other write that is refused once its row is gone, or is there.
#[actix_web::test]
async fn a_retried_delete_or_membership_flushes_before_it_is_refused() {
    let w = World::new().await;
    w.retried("group member", Some(w.user), 409, || {
        groups::add_member(
            w.caller(),
            w.authz(),
            w.state.clone(),
            web::Path::from(w.group),
            web::Json(groups::AddMemberRequest { user_id: w.user }),
        )
    })
    .await;
    w.retried("group machine", Some(w.service_account), 409, || {
        groups::add_service_account_member(
            w.caller(),
            w.authz(),
            w.state.clone(),
            web::Path::from(w.group),
            web::Json(groups::AddServiceAccountMemberRequest {
                service_account_id: w.service_account,
            }),
        )
    })
    .await;
    w.retried("group delete", None, 404, || {
        groups::delete(
            w.caller(),
            w.authz(),
            w.state.clone(),
            web::Path::from(w.group),
        )
    })
    .await;
    w.retried("role delete", None, 404, || {
        roles::delete(
            w.caller(),
            w.authz(),
            w.state.clone(),
            web::Path::from(w.role),
        )
    })
    .await;

    let permission = w
        .state
        .permission_repo
        .create(CreatePermission {
            tenant_id: w.tenant,
            action: "reports:read".into(),
            description: String::new(),
        })
        .await
        .unwrap();
    w.retried("permission delete", None, 404, || {
        permissions::delete(
            w.caller(),
            w.authz(),
            w.state.clone(),
            web::Path::from(permission.id),
        )
    })
    .await;

    let resource = w
        .state
        .resource_repo
        .create(CreateResource {
            tenant_id: w.tenant,
            name: "reports".into(),
            resource_type: "folder".into(),
            parent_id: None,
            metadata: None,
        })
        .await
        .unwrap();
    let scope = w
        .state
        .scope_repo
        .create(CreateScope {
            tenant_id: w.tenant,
            resource_id: resource.id,
            name: "monthly".into(),
            description: String::new(),
        })
        .await
        .unwrap();
    w.retried("scope delete", None, 404, || {
        scopes::delete(
            w.caller(),
            w.authz(),
            w.state.clone(),
            web::Path::from(scopes::ScopePath {
                resource_id: resource.id,
                scope_id: scope.id,
            }),
        )
    })
    .await;
    w.retried("resource delete", None, 404, || {
        resources::delete(
            w.caller(),
            w.authz(),
            w.state.clone(),
            web::Path::from(resource.id),
        )
    })
    .await;
}

/// #1061: the writes that did not flush at all. A deleted machine identity
/// loses its roles, a deleted segment its place in the resource tree.
#[actix_web::test]
async fn a_deleted_service_account_or_segment_is_flushed_on_every_attempt() {
    let w = World::new().await;
    w.retried(
        "service account delete",
        Some(w.service_account),
        404,
        || {
            service_accounts::delete(
                w.caller(),
                w.authz(),
                w.state.clone(),
                web::Path::from(w.service_account),
            )
        },
    )
    .await;

    let request = || actix_web::test::TestRequest::default().to_http_request();
    let created = network::create_segment(
        make_admin(w.tenant),
        w.authz(),
        w.state.clone(),
        request(),
        web::Json(network::CreateNetworkSegmentRequest {
            kind: NetworkSegmentKind::Access,
            site_key: "default".into(),
            name: "staff".into(),
            vlan_id: 10,
            filter_ids: Vec::new(),
            rank: Some(1),
            enabled: true,
        }),
    )
    .await
    .unwrap();
    let created: serde_json::Value = serde_json::from_slice(
        &actix_web::body::to_bytes(created.into_body())
            .await
            .unwrap(),
    )
    .unwrap();
    let id: Uuid = serde_json::from_value(created["id"].clone()).unwrap();
    let version = created["version"].as_u64().unwrap();
    w.retried("segment delete", None, 404, || async {
        network::delete_segment(
            make_admin(w.tenant),
            w.authz(),
            w.state.clone(),
            request(),
            web::Path::from(id),
            web::Query(network::VersionQuery { version }),
        )
        .await
        .map_err(|error| error.0)
    })
    .await;
}

/// #1061: a user's roles go before the account does. A deletion that fails in
/// between has revoked them, so it flushes although it answers an error.
#[actix_web::test]
async fn a_user_deletion_that_fails_half_way_flushes_what_it_removed() {
    let w = World::new().await;
    w.state
        .role_repo
        .assign_to_user(w.tenant, w.user, w.role, AssignmentScope::global())
        .await
        .unwrap();
    w.state
        .db
        .current()
        .query("REMOVE TABLE certificate")
        .await
        .unwrap()
        .check()
        .unwrap();

    let deleted = users::delete(
        make_admin(w.tenant),
        w.authz(),
        w.state.clone(),
        web::Path::from(w.user),
        actix_web::test::TestRequest::default().to_http_request(),
    )
    .await;
    assert!(deleted.is_err(), "precondition: the revocation failed");
    let roles = &w.state.role_repo;
    assert!(
        roles
            .get_user_role_assignments(w.tenant, w.user)
            .await
            .unwrap()
            .is_empty(),
        "precondition: after the roles went"
    );
    assert_eq!(*w.checker.flushes.lock().unwrap(), [Some(w.user)]);
}
