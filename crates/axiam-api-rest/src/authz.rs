//! Authorization guard and type-erased checker.
//!
//! [`AuthzChecker`] wraps the generic `AuthorizationEngine` behind a
//! trait object so handlers don't carry its five type parameters.
//!
//! [`RequirePermission`] is a guard that endpoints call to enforce
//! an authorization check before proceeding.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use axiam_authz::AuthorizationEngine;
use axiam_authz::types::{AccessDecision, AccessRequest, SubjectScope};
use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::repository::{
    GroupRepository, PermissionRepository, ResourceRepository, RoleRepository, ScopeRepository,
};
use uuid::Uuid;

use crate::error::AxiamApiError;
use crate::extractors::auth::{AuthenticatedPrincipal, AuthenticatedUser};

/// What the route guard needs to know about an authenticated caller: who it
/// is, which tenant it acts on, and where its grants live.
///
/// Implemented by both extractors, so that [`RequirePermission::check`] reads
/// the same three facts from a user and from a service account and a handler
/// that switches extractor (S-9) changes its signature and nothing else.
pub trait Caller {
    /// The subject role assignments are keyed on.
    fn subject_id(&self) -> Uuid;
    /// The tenant being acted upon.
    fn acting_tenant_id(&self) -> Uuid;
    /// Where the caller's own grants live — see
    /// [`AuthenticatedUser::subject_scope`].
    fn subject_scope(&self) -> SubjectScope;
}

impl Caller for AuthenticatedUser {
    fn subject_id(&self) -> Uuid {
        self.user_id
    }
    fn acting_tenant_id(&self) -> Uuid {
        self.tenant_id
    }
    fn subject_scope(&self) -> SubjectScope {
        AuthenticatedUser::subject_scope(self)
    }
}

impl Caller for AuthenticatedPrincipal {
    fn subject_id(&self) -> Uuid {
        self.subject_id
    }
    fn acting_tenant_id(&self) -> Uuid {
        self.tenant_id
    }
    fn subject_scope(&self) -> SubjectScope {
        AuthenticatedPrincipal::subject_scope(self)
    }
}

/// Type-erased authorization checker.
///
/// Store as `web::Data<Arc<dyn AuthzChecker>>` in Actix-Web app data.
pub trait AuthzChecker: Send + Sync {
    fn check_access<'a>(
        &'a self,
        request: &'a AccessRequest,
    ) -> Pin<Box<dyn Future<Output = AxiamResult<AccessDecision>> + Send + 'a>>;

    /// Evaluate a check from the datastore, bypassing any decision cache.
    ///
    /// For the write-time gates of [`crate::network_gate`]: a decision that
    /// clears a *write* must reflect the grants as they are now, not as a
    /// replica cached them. The default is [`Self::check_access`], which is
    /// exactly right for every checker without a cache (the test doubles);
    /// the real [`AuthorizationEngine`] overrides it with its uncached
    /// evaluation.
    fn check_access_uncached<'a>(
        &'a self,
        request: &'a AccessRequest,
    ) -> Pin<Box<dyn Future<Output = AxiamResult<AccessDecision>> + Send + 'a>> {
        self.check_access(request)
    }

    /// Evaluate an ordered batch of checks, returning decisions in input order
    /// (result `i` ↔ `requests[i]`).
    ///
    /// The default implementation simply calls [`Self::check_access`] per item;
    /// the real [`AuthorizationEngine`] overrides it with a **coalesced** path
    /// that resolves the shared role-assignment / ancestor / scope lookups once
    /// per `(tenant, subject)` / `(tenant, resource)` group instead of once per
    /// item (D1). Both the REST and gRPC batch handlers route through this.
    fn check_access_batch<'a>(
        &'a self,
        requests: &'a [AccessRequest],
    ) -> Pin<Box<dyn Future<Output = AxiamResult<Vec<AccessDecision>>> + Send + 'a>> {
        Box::pin(async move {
            let mut out = Vec::with_capacity(requests.len());
            for req in requests {
                out.push(self.check_access(req).await?);
            }
            Ok(out)
        })
    }

    /// Invalidate **all** cached authorization decisions for a tenant (D7),
    /// locally and — when the cross-replica channel is enabled (§4.2) — on
    /// every other replica.
    ///
    /// The default implementation is a no-op — checkers without a decision
    /// cache (the test doubles, and the engine when the cache feature flag is
    /// off) simply ignore it. The real [`AuthorizationEngine`] forwards to its
    /// cache and its broadcaster. Mutation handlers call this after an
    /// access-*narrowing* change whose affected-subject set isn't cheaply
    /// known (grant revoke, role/permission delete or update, group-role
    /// unassignment, resource reparent/delete) so that **no revocation can
    /// leave a stale allow**.
    ///
    /// # Errors
    ///
    /// Only when the cross-replica broadcast could not be confirmed by the
    /// broker. Handlers must `?` this: the database write is durable, but the
    /// revocation did not reach the other replicas, so the caller is told the
    /// mutation did not fully take effect (503) rather than being told it
    /// succeeded. Every such mutation is idempotent in the narrowing
    /// direction, so a retry is safe, and one that finds the row already gone
    /// flushes again before it answers `404`
    /// ([`CacheFlush::after`](crate::network_gate::CacheFlush::after)). With
    /// the channel disabled (the default)
    /// this is infallible.
    fn invalidate_tenant<'a>(
        &'a self,
        _tenant_id: Uuid,
    ) -> Pin<Box<dyn Future<Output = AxiamResult<()>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    /// Invalidate cached decisions for a single subject within a tenant (D7),
    /// locally and — when enabled — on every other replica.
    ///
    /// Default no-op (see [`Self::invalidate_tenant`]). Mutation handlers call
    /// this when exactly one subject's effective permissions change (user role
    /// unassign/assign, group membership add/remove) — the targeted, cheaper
    /// alternative to a full tenant flush.
    ///
    /// # Errors
    ///
    /// As [`Self::invalidate_tenant`].
    fn invalidate_subject<'a>(
        &'a self,
        _tenant_id: Uuid,
        _subject_id: Uuid,
    ) -> Pin<Box<dyn Future<Output = AxiamResult<()>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }
}

impl<R, P, Res, S, G> AuthzChecker for AuthorizationEngine<R, P, Res, S, G>
where
    R: RoleRepository,
    P: PermissionRepository,
    Res: ResourceRepository,
    S: ScopeRepository,
    G: GroupRepository,
{
    fn check_access<'a>(
        &'a self,
        request: &'a AccessRequest,
    ) -> Pin<Box<dyn Future<Output = AxiamResult<AccessDecision>> + Send + 'a>> {
        Box::pin(AuthorizationEngine::check_access(self, request))
    }

    fn check_access_uncached<'a>(
        &'a self,
        request: &'a AccessRequest,
    ) -> Pin<Box<dyn Future<Output = AxiamResult<AccessDecision>> + Send + 'a>> {
        Box::pin(AuthorizationEngine::check_access_uncached(self, request))
    }

    fn check_access_batch<'a>(
        &'a self,
        requests: &'a [AccessRequest],
    ) -> Pin<Box<dyn Future<Output = AxiamResult<Vec<AccessDecision>>> + Send + 'a>> {
        Box::pin(AuthorizationEngine::check_access_batch(self, requests))
    }

    fn invalidate_tenant<'a>(
        &'a self,
        tenant_id: Uuid,
    ) -> Pin<Box<dyn Future<Output = AxiamResult<()>> + Send + 'a>> {
        Box::pin(AuthorizationEngine::invalidate_tenant(self, tenant_id))
    }

    fn invalidate_subject<'a>(
        &'a self,
        tenant_id: Uuid,
        subject_id: Uuid,
    ) -> Pin<Box<dyn Future<Output = AxiamResult<()>> + Send + 'a>> {
        Box::pin(AuthorizationEngine::invalidate_subject(
            self, tenant_id, subject_id,
        ))
    }
}

/// The network gate's write-time check, through the type-erased checker the
/// handlers hold (`axiam_authz::network_gate`).
impl axiam_authz::network_gate::WriteTimeAccess for dyn AuthzChecker {
    async fn check_at_write_time(&self, request: &AccessRequest) -> AxiamResult<AccessDecision> {
        self.check_access_uncached(request).await
    }
}

/// Authorization requirement that a handler can check.
///
/// A handler with a request body checks it before it reads the body
/// ([`crate::extractors::body`]).
///
/// # Example
///
/// ```ignore
/// async fn get_resource(
///     user: AuthenticatedUser,
///     authz: web::Data<Arc<dyn AuthzChecker>>,
///     path: web::Path<Uuid>,
/// ) -> Result<HttpResponse, AxiamApiError> {
///     let resource_id = path.into_inner();
///     RequirePermission::new("read", resource_id)
///         .check(&user, authz.get_ref().as_ref())
///         .await?;
///     // ... handler logic
/// }
/// ```
pub struct RequirePermission {
    pub action: String,
    pub resource_id: Uuid,
    pub scope: Option<String>,
}

impl RequirePermission {
    pub fn new(action: impl Into<String>, resource_id: Uuid) -> Self {
        Self {
            action: action.into(),
            resource_id,
            scope: None,
        }
    }

    pub fn with_scope(mut self, scope: impl Into<String>) -> Self {
        self.scope = Some(scope.into());
        self
    }

    /// Run the authorization check.
    ///
    /// Returns `Ok(())` on [`AccessDecision::Allow`], or
    /// `Err(AxiamApiError)` with HTTP 403 on deny.
    ///
    /// Either kind of caller: an [`AuthenticatedUser`] or, on the routes that
    /// admit service accounts, an [`AuthenticatedPrincipal`]. RBAC is applied
    /// identically to both — a service account's grants are the roles assigned
    /// to it, exactly as a user's are.
    pub async fn check<P: Caller + ?Sized>(
        &self,
        caller: &P,
        authz: &dyn AuthzChecker,
    ) -> Result<(), AxiamApiError> {
        // The acting tenant is what is being acted upon; the subject scope says
        // where the caller's grants are. They are the same tenant for every
        // ordinary principal, and differ only for an organization-level one
        // acting on one of its organization's tenants — which the extractor has
        // already verified. This one line is what carries organization scope
        // into all ~100 guarded endpoints without any of them changing.
        self.check_subject_from(
            caller.acting_tenant_id(),
            caller.subject_scope(),
            caller.subject_id(),
            authz,
        )
        .await
    }

    /// Same check, against an explicit `(tenant, subject)` pair.
    ///
    /// Exists so the authorization-check endpoints can guard a caller that may
    /// be a machine rather than a user (§17.2 residual 1) without every one of
    /// the ~100 [`check`](Self::check) call sites having to change. RBAC is
    /// applied **identically** to both kinds of principal — a service account's
    /// grants come from the roles assigned to it, exactly as a user's do — so
    /// there is deliberately no `is_machine` parameter here to branch on.
    pub async fn check_subject(
        &self,
        tenant_id: Uuid,
        subject_id: Uuid,
        authz: &dyn AuthzChecker,
    ) -> Result<(), AxiamApiError> {
        self.check_subject_from(tenant_id, SubjectScope::Tenant, subject_id, authz)
            .await
    }

    /// As [`check_subject`](Self::check_subject), naming the tenant the
    /// subject's grants live in.
    ///
    /// `scope` is [`SubjectScope::Tenant`] for every ordinary principal and
    /// [`SubjectScope::Organization`] for one whose grants live in the
    /// organization's reserved tenant. Never derived from request input — the
    /// extractor resolves the caller's own tenant record and checks its `kind`
    /// before claiming organization scope, because a caller that could assert
    /// its own scope could assert any tenant's grants as its own.
    pub async fn check_subject_from(
        &self,
        tenant_id: Uuid,
        scope: SubjectScope,
        subject_id: Uuid,
        authz: &dyn AuthzChecker,
    ) -> Result<(), AxiamApiError> {
        let request = AccessRequest {
            tenant_id,
            subject_scope: scope,
            subject_id,
            action: self.action.clone(),
            resource_id: self.resource_id,
            scope: self.scope.clone(),
        };

        match authz
            .check_access(&request)
            .await
            .map_err(AxiamApiError::from)?
        {
            AccessDecision::Allow => Ok(()),
            // B1: both refusal shapes are the same 403 here. The route guard's
            // job is to stop the request, and it stops it identically whether
            // nothing granted access or an explicit deny rule refused it —
            // widening the guard's behaviour on `denied_by_rule` would be a
            // change in enforcement, not in reporting. The distinction is
            // surfaced by the /authz/check endpoints, which exist to answer
            // "why", not by the guard, which exists to answer "no".
            AccessDecision::Deny(reason) | AccessDecision::DeniedByRule(reason) => {
                // SDK-Q02: surface the checked action/resource so clients can
                // parse them from the 403 body. `Uuid::nil()` is the
                // "global" (not resource-scoped) sentinel — omit it.
                let resource_id = if self.resource_id.is_nil() {
                    None
                } else {
                    Some(self.resource_id.to_string())
                };
                Err(AxiamError::AuthorizationDenied {
                    reason,
                    action: Some(self.action.clone()),
                    resource_id,
                }
                .into())
            }
        }
    }
}

/// Convenience alias for the app-data type.
pub type AuthzData = actix_web::web::Data<Arc<dyn AuthzChecker>>;

/// Check if the caller is accessing their own resource (self-service).
///
/// Returns `true` when `caller.user_id == target_user_id`, allowing
/// self-service endpoints to skip the authorization engine check.
pub fn is_own_resource(caller: &AuthenticatedUser, target_user_id: Uuid) -> bool {
    caller.user_id == target_user_id
}

/// The tenant a request **about `target_user_id`** must be scoped to.
///
/// Every user-facing repository call takes a tenant id, and for ~100 handlers
/// the only sensible one is [`AuthenticatedUser::tenant_id`] — the tenant being
/// acted upon. A handler that reads or writes the **caller's own account** is
/// the exception: that record lives in
/// [`AuthenticatedUser::principal_tenant_id`], which differs from the acting
/// tenant for exactly one kind of principal — an organization-level one that
/// has selected a child tenant in the admin UI and therefore sends
/// `X-Axiam-Tenant` on every subsequent request.
///
/// Getting this wrong does not leak anything: the lookup simply finds nothing
/// in the selected tenant and the endpoint answers 404. It is nonetheless a
/// bug that reads as a broken account — an organization administrator who had
/// switched into a tenant could not open their own profile, list their own MFA
/// methods, or enrol a passkey, and the only thing that had changed was which
/// row of the tenant switcher was highlighted.
///
/// [`crate::handlers::auth::change_password`] already reasoned this through
/// and hard-coded `principal_tenant_id`; this is the same rule, named, for the
/// endpoints whose target is the caller only *sometimes*.
///
/// ```ignore
/// // `GET /api/v1/users/{id}` — an admin reading somebody else's record acts
/// // on the selected tenant; the same call for the caller's own id does not.
/// let scope = user_scope_tenant(&caller, target_id);
/// let target = state.user_repo.get_by_id(scope, target_id).await?;
/// ```
pub fn user_scope_tenant(caller: &AuthenticatedUser, target_user_id: Uuid) -> Uuid {
    if is_own_resource(caller, target_user_id) {
        caller.principal_tenant_id
    } else {
        caller.tenant_id
    }
}

/// Marker inserted into request extensions after a successful
/// [`RequirePermission`] check.
///
/// Handlers can insert this after calling `RequirePermission::check()` to
/// signal to the outer middleware (and integration tests) that authorization
/// was explicitly performed:
///
/// ```ignore
/// req.extensions_mut().insert(AuthzChecked);
/// ```
pub struct AuthzChecked;

/// Always-allow [`AuthzChecker`] for integration tests.
///
/// Production code should never use this. Register it as
/// `web::Data::new(Arc::new(AllowAllAuthzChecker) as Arc<dyn AuthzChecker>)`
/// in test fixtures that don't exercise RBAC decisions — it lets handlers'
/// `RequirePermission::check()` calls pass without seeding role/permission
/// data in the test DB.
pub struct AllowAllAuthzChecker;

impl AuthzChecker for AllowAllAuthzChecker {
    fn check_access<'a>(
        &'a self,
        _request: &'a AccessRequest,
    ) -> Pin<Box<dyn Future<Output = AxiamResult<AccessDecision>> + Send + 'a>> {
        Box::pin(async move { Ok(AccessDecision::Allow) })
    }
}

/// Always-deny [`AuthzChecker`] for integration tests.
///
/// The mirror of [`AllowAllAuthzChecker`]: it returns
/// [`AccessDecision::Deny`] for every request, simulating a caller who
/// lacks the required permission. Register it as
/// `web::Data::new(Arc::new(DenyAllAuthzChecker) as Arc<dyn AuthzChecker>)`
/// in test fixtures that need to assert a handler's *forbidden* path
/// (e.g. a non-admin caller hitting an admin-gated endpoint) without
/// seeding role/permission data in the test DB.
pub struct DenyAllAuthzChecker;

impl AuthzChecker for DenyAllAuthzChecker {
    fn check_access<'a>(
        &'a self,
        _request: &'a AccessRequest,
    ) -> Pin<Box<dyn Future<Output = AxiamResult<AccessDecision>> + Send + 'a>> {
        Box::pin(async move {
            Ok(AccessDecision::Deny(
                "caller lacks the required permission".into(),
            ))
        })
    }
}
