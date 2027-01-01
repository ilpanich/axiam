//! The scope guard for organization-level endpoints.
//!
//! # What this exists to stop
//!
//! Organization-level handlers used to authorize on two things: the caller
//! holds the permission, and the `org_id` in the path equals the caller's own
//! `org_id`. Both are necessary; together they are not sufficient, because
//! `user.org_id` is the organization the caller's *tenant* belongs to. It is
//! therefore satisfied by **every principal in the organization**, including a
//! tenant-level administrator.
//!
//! The seeded `super-admin` role of an ordinary tenant is granted the entire
//! permission registry — organization-level actions included
//! (`ca_certificates:generate`, `ca_certificates:manage`, `tenants:create`,
//! `organizations:create`, …). So the two guards, each reasonable on its own,
//! left a tenant administrator able to:
//!
//!   * mint an organization root CA,
//!   * flag it as an **mTLS trust anchor**, which is organization-wide,
//!   * create and delete tenants,
//!   * create organizations.
//!
//! The second is the serious one. An mTLS trust anchor decides what client
//! certificates authenticate against the whole deployment, and the tenant
//! administrator holds that CA's private key — so it could mint certificates
//! authenticating as principals in **sibling tenants**. That is the isolation
//! boundary the product is built on, crossed from inside.
//!
//! Meanwhile `scripts/e2e-bootstrap.sh` describes the intended reach in its own
//! words: a tenant administrator "administers all of `default` and nothing
//! outside it."
//!
//! # Why a scope check and not a new permission
//!
//! A permission can be granted to a tenant role by exactly the route that
//! created this gap — it is a value in a registry that tenant roles are seeded
//! from. Where a principal *lives* is not: it is the tenant its own record is
//! in, and a caller cannot move itself. Gating on the scope closes the hole
//! whatever a role happens to carry.
//!
//! The permission check stays. This is an additional condition, not a
//! replacement: an organization-level principal without
//! `ca_certificates:generate` still cannot mint a CA.
//!
//! # The permission is asked again, where the act lands (C1, #929)
//!
//! A handler's own `RequirePermission` is answered in the tenant the request
//! acts on, which `X-Axiam-Tenant` chooses among the tenants the caller
//! reaches. Reach, on the other hand, is a property of the caller's *whole*
//! assignment set. The two used to be tested separately, so neither looked at
//! which grant had answered the permission: `super-admin` restricted to tenant
//! A, beside a `viewer` that reaches tenant B, passed the permission in A (header
//! A) and the reach test for B — and exported B's audit trail with a grant that
//! only ever applied in A. Beside an *unrestricted* `viewer`, the same A-only
//! grant passed for organization acts.
//!
//! So both guards take the handler's action and ask it again where the act
//! lands: in the organization's own scope for an act on the organization, and
//! in the named tenant for an act on one tenant. A `tenant_scope` assignment
//! never applies in the organization scope, and applies in a tenant only when
//! it names it, so only a grant that really reaches the target can answer.
//! The guards' `action` parameter is mandatory, and
//! `organization_scope_consistency_test.rs` checks that each handler passes the
//! same action its own `RequirePermission` names.

use axiam_authz::types::SubjectScope;
use surrealdb::Connection;
use uuid::Uuid;

use crate::authz::{AuthzChecker, RequirePermission};
use crate::error::AxiamApiError;
use crate::state::AppState;
use crate::{AuthenticatedPrincipal, AuthenticatedUser};
use axiam_core::error::AxiamError;
use axiam_core::models::role::{TenantReach, tenant_reach_of};
use axiam_core::models::tenant::Tenant;
use axiam_core::repository::{RoleRepository as _, TenantRepository as _};

/// Refuses a caller whose own record does not live in the organization's
/// reserved scope.
///
/// Resolved from the caller's `principal_tenant_id` — the tenant its record is
/// in, which is fixed by the token and never by request input. Deliberately not
/// `AuthenticatedUser::organization_level`: that flag is set only when a request
/// names *another* tenant via `X-Axiam-Tenant`, and an organization-level
/// principal acting on its own organization names none, so the flag is `false`
/// for exactly the calls this guards.
///
/// A tenant that cannot be resolved is refused rather than assumed ordinary:
/// failing closed is the only safe direction for an authorization guard, and a
/// principal whose own tenant has vanished has bigger problems.
///
/// On success it returns the caller's own tenant — the organization scope it
/// had to load anyway — so a handler that needs the caller's organization
/// reads `organization_id` from it instead of loading the same row again.
///
/// `action` is the handler's own permission. It is asked again in the
/// organization's scope — the acting tenant is the caller's own, with
/// [`SubjectScope::Tenant`] — so that only a grant that applies to the
/// organization as a whole can authorize an act on it (C1, #929). The check the
/// handler made first was answered in whatever tenant `X-Axiam-Tenant` named,
/// where an assignment restricted to that tenant applies.
pub async fn require_organization_principal<C: Connection + Clone>(
    user: &AuthenticatedUser,
    state: &AppState<C>,
    authz: &dyn AuthzChecker,
    action: &str,
) -> Result<Tenant, AxiamApiError> {
    let deny = |reason: &str| -> AxiamApiError {
        AxiamApiError(AxiamError::AuthorizationDenied {
            reason: reason.to_string(),
            action: None,
            resource_id: None,
        })
    };

    let home = state
        .tenant_repo
        .get_by_id(user.principal_tenant_id)
        .await
        .map_err(|_| deny("the caller's own tenant could not be resolved"))?;
    // H-103: the handlers compare the path's organization with the token's
    // `org_id`, so that claim has to be the caller's own organization.
    if home.organization_id != user.org_id {
        return Err(deny(
            "the token names another organization than the caller's",
        ));
    }

    if !home.is_organization_scope() {
        return Err(deny(
            "this action is organization-level; only a principal whose own record \
             lives in the organization scope may perform it",
        ));
    }

    // Living in the organization scope is necessary and, since tenant-scoped
    // assignments exist, no longer sufficient.
    //
    // An organization-level account whose roles name particular tenants was
    // created precisely so it would administer those and not the organization.
    // It lives in the organization tenant like every other organization-level
    // principal, so the residence test alone would still let it create tenants,
    // mint the organization's CA and flag mTLS trust anchors — each an act on
    // the organization as a whole, each reaching the tenants it was deliberately
    // kept out of.
    //
    // `axiam_authz` cannot close this: it refuses such a principal every
    // *tenant-scoped* action outside its reach by comparing the scope against
    // the tenant being acted on, and an organization-level action names no
    // tenant to compare against. This is the only place the comparison can be
    // made, so it is made here rather than at sixteen call sites that would
    // have to remember it.
    //
    // A handler that names a tenant of the organization — a tenant's signing CA,
    // say — wants [`require_organization_principal_for_tenant`] instead, which
    // asks whether the reach covers *that* tenant.
    if principal_tenant_reach(user, state).await?.is_restricted() {
        return Err(deny(
            "this action applies to the whole organization, and this account's \
             roles are restricted to particular tenants of it",
        ));
    }

    // C1 (#929): an unrestricted reach says that *some* assignment reaches the
    // whole organization, not that the one which granted `action` does. Ask
    // the action again in the organization's own scope, where the engine drops
    // every `tenant_scope` assignment (its step 1b): an act on the
    // organization needs a grant that applies to the organization.
    RequirePermission::new(action, Uuid::nil())
        .check_subject_from(
            user.principal_tenant_id,
            SubjectScope::Tenant,
            user.user_id,
            authz,
        )
        .await?;

    Ok(home)
}

/// Whether this caller's own record lives in the organization's reserved
/// scope — the residence half of [`require_organization_principal`], on its
/// own.
///
/// A question rather than a guard, for the handlers that do not *require* the
/// organization scope but answer differently to a principal that has it. Leaf
/// certificate issuance is the case: every principal may mint one, and only an
/// organization principal may mint one directly under the organization CA.
///
/// Deliberately not [`AuthenticatedUser::organization_level`], for the reason
/// [`require_organization_principal`] gives: that flag is set only when a
/// request names *another* tenant through `X-Axiam-Tenant`, so it is `false`
/// for an organization principal acting on its own organization — which is
/// most of them, most of the time.
///
/// A tenant that cannot be resolved answers `false`: the caller is treated as
/// an ordinary tenant principal, which is the closed direction.
///
/// # A service account is never an organization principal (S-9)
///
/// Whatever tenant it lives in, the organization's reserved one included. The
/// organization CA is the anchor every relying party of the organization
/// trusts; issuing directly beneath it is the act the tenant-CA tier exists to
/// keep narrow, and D-5 leaves every organization-level act with a human. A
/// service account therefore issues under the signing CA of the tenant it acts
/// on, or not at all — an organization-level one included, even though
/// `X-Axiam-Tenant` lets it act on its organization's tenants as a person there
/// can.
pub async fn is_organization_principal<C: Connection + Clone>(
    principal: &AuthenticatedPrincipal,
    state: &AppState<C>,
) -> bool {
    if principal.is_machine {
        return false;
    }
    state
        .tenant_repo
        .get_by_id(principal.principal_tenant_id)
        .await
        .is_ok_and(|home| home.is_organization_scope() && home.organization_id == principal.org_id)
}

/// How far across the organization's tenants this caller's grants reach.
///
/// Read from the assignments in the tenant the caller *lives in* — the same
/// tenant `axiam_authz` reads them from, and never the one being acted on, so
/// that this answer and the engine's cannot disagree about what a principal may
/// do.
///
/// An ordinary tenant principal comes back as whatever its own assignments say,
/// which is almost always [`TenantReach::Unrestricted`]. That is correct and
/// uninteresting: it has exactly one tenant it can act on and `resolve_active_tenant`
/// is what enforces that. The answer carries information only for an
/// organization-level principal.
pub async fn principal_tenant_reach<C: Connection + Clone>(
    user: &AuthenticatedUser,
    state: &AppState<C>,
) -> Result<TenantReach, AxiamApiError> {
    let assignments = state
        .role_repo
        .get_user_role_assignments(user.principal_tenant_id, user.user_id)
        .await?;
    Ok(tenant_reach_of(&assignments))
}

/// The per-tenant form of [`require_organization_principal`], for an
/// organization-level endpoint that acts on **one named tenant** rather than on
/// the organization as a whole.
///
/// The tenant's signing CAs are the case: minting one is an organization-level
/// operation — the organization's CA signs it — but what it produces belongs to
/// a single tenant. An account restricted to that tenant is exactly who should
/// be doing it, and refusing them would make a tenant-scoped organization
/// administrator unable to administer the tenant it was created for.
///
/// So the reach must *cover the named tenant*, rather than be unrestricted.
///
/// `access` says what the endpoint does to the tenant, for the one decision
/// that depends on it (SA-13, owner decision OD-13c): while the named tenant is
/// suspended, a [`TenantAction::Write`] is refused with `403 tenant_suspended`
/// and a [`TenantAction::Read`] is not. Every path-scoped endpoint under
/// `/organizations/{org_id}/tenants/{tenant_id}/…` that names a tenant passes
/// through here, so this is the one place a path-scoped write meets the
/// suspension — the header-scoped twin is `act_on_requested_tenant` in the
/// authentication extractor. The tenant update (the un-suspend) and the tenant
/// `DELETE` use the organization-wide form and are not affected.
///
/// `action` is the handler's own permission, asked again with the named tenant
/// as the acting tenant and the caller's grants read from the organization
/// scope (C1, #929): the reach test only says that *some* assignment covers the
/// tenant, and the handler's first check was answered in whichever tenant
/// `X-Axiam-Tenant` named. Asked here, only a grant that applies to this tenant
/// can authorize the act.
pub async fn require_organization_principal_for_tenant<C: Connection + Clone>(
    user: &AuthenticatedUser,
    state: &AppState<C>,
    authz: &dyn AuthzChecker,
    tenant_id: Uuid,
    action: &str,
    access: TenantAction,
) -> Result<(), AxiamApiError> {
    let deny = |reason: &str| -> AxiamApiError {
        AxiamApiError(AxiamError::AuthorizationDenied {
            reason: reason.to_string(),
            action: None,
            resource_id: None,
        })
    };

    let home = state
        .tenant_repo
        .get_by_id(user.principal_tenant_id)
        .await
        .map_err(|_| deny("the caller's own tenant could not be resolved"))?;
    if home.organization_id != user.org_id {
        return Err(deny(
            "the token names another organization than the caller's",
        ));
    }

    if !home.is_organization_scope() {
        return Err(deny(
            "this action is organization-level; only a principal whose own record \
             lives in the organization scope may perform it",
        ));
    }

    if !principal_tenant_reach(user, state)
        .await?
        .includes(tenant_id)
    {
        return Err(deny(
            "this account's roles do not reach the tenant this action names",
        ));
    }

    // C1 (#929): the reach is the union of every assignment, so it covers the
    // tenant when *any* of them names it — a read-only `viewer` will do — while
    // the permission may have come from a grant restricted to another tenant.
    // Ask it again in the tenant acted on, with the grants read from the
    // organization scope: the engine keeps only the assignments that reach
    // this tenant, and only global ones across the boundary.
    RequirePermission::new(action, Uuid::nil())
        .check_subject_from(
            tenant_id,
            SubjectScope::Organization {
                tenant_id: user.principal_tenant_id,
            },
            user.user_id,
            authz,
        )
        .await?;

    // H-102: the path's organization was checked by the handler, the tenant
    // under it is checked here — an unrestricted reach covers any id. A tenant
    // of another organization is answered as one that does not exist. Any
    // other failure to read it refuses (QR1-6).
    let not_found = || {
        AxiamApiError(AxiamError::NotFound {
            entity: "Tenant".into(),
            id: tenant_id.to_string(),
        })
    };
    let target = match state.tenant_repo.get_by_id(tenant_id).await {
        Ok(target) if target.organization_id == user.org_id => target,
        Ok(_) | Err(AxiamError::NotFound { .. }) => return Err(not_found()),
        Err(e) => return Err(AxiamApiError(e)),
    };

    // SA-13 (OD-13c): asked after the checks above, so only a caller allowed
    // to act on the tenant learns it is suspended.
    if access == TenantAction::Write
        && !axiam_core::models::tenant::tenant_accepts_principals(&target)
    {
        return Err(AxiamApiError(AxiamError::TenantSuspended));
    }

    Ok(())
}

/// What a path-scoped organization endpoint does to the tenant it names, for
/// [`require_organization_principal_for_tenant`] (SA-13, OD-13c).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TenantAction {
    /// Reads the tenant, or something of it (its record, its signing CAs, its
    /// audit trail): allowed while it is suspended.
    Read,
    /// Writes into the tenant (a signing CA, a signed CSR): refused while it
    /// is suspended.
    Write,
}
