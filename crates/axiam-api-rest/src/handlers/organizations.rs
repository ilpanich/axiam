//! Organization management endpoints.

use actix_web::{HttpResponse, web};
use axiam_core::error::AxiamError;
use axiam_core::models::audit::{ActorType, AuditOutcome, CreateAuditLogEntry};
use axiam_core::models::certificate::CertificateStatus;
use axiam_core::models::deployment::DEPLOYMENT_OPERATORS_ENV;
use axiam_core::models::organization::{CreateOrganization, Organization, UpdateOrganization};
use axiam_core::repository::{
    OrganizationRepository, PaginatedResult, Pagination, RoleRepository, TenantRepository,
};
use axiam_pki::CustodianRevocation;
use serde::Deserialize;
use surrealdb::Connection;
use uuid::Uuid;

use crate::authz::{AuthzChecker, AuthzData, RequirePermission};
use crate::error::AxiamApiError;
use crate::extractors::auth::{AuthenticatedUser, ConsoleSignIn};
use crate::extractors::body::DeferredJson;
use crate::handlers::gdpr::write_audit_with_dead_letter;
use crate::handlers::tenants::TENANT_DELETED_ACTION;
use crate::read_or_return;
use crate::state::AppState;

// -----------------------------------------------------------------------
// Request types (CQ-B25)
// -----------------------------------------------------------------------

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct CreateOrganizationRequest {
    pub name: String,
    pub slug: String,
    pub metadata: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct UpdateOrganizationRequest {
    pub name: Option<String>,
    pub slug: Option<String>,
    /// Free-form metadata (the admin UI stores `description` here).
    pub metadata: Option<serde_json::Value>,
}

/// `POST /api/v1/organizations`
///
/// Only a deployment operator may create an organization: the account created at
/// bootstrap, or an account whose user ID is listed in the server configuration
/// (`AXIAM__DEPLOYMENT_OPERATORS`). No API makes an account one. The operator
/// also needs `organizations:create` in the scope of its own organization.
///
/// It takes the session of the operator's own sign-in to AXIAM (S4-AB9). A token
/// that AXIAM issued to an OAuth2 client, and one obtained by token exchange, is
/// refused: an application the operator signs in to cannot do this in their
/// name.
#[utoipa::path(
    post,
    path = "/api/v1/organizations",
    tag = "organizations",
    request_body = CreateOrganizationRequest,
    responses(
        (status = 201, description = "Organization created", body = Organization),
        (status = 403, description = "`authorization_denied`: the caller is not a deployment \
                                      operator, lacks `organizations:create`, or is not an \
                                      organization-level principal; or the token does not come \
                                      from the operator's own sign-in to AXIAM but was issued to \
                                      an OAuth2 client or obtained by token exchange"),
    ),
    security(("bearer" = []))
)]
pub async fn create<C: Connection + Clone>(
    ConsoleSignIn(user): ConsoleSignIn,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    body: DeferredJson<CreateOrganizationRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    require_may_create_organization(&user, state.get_ref(), authz.get_ref().as_ref()).await?;

    let req = read_or_return!(body).into_inner();
    let input = CreateOrganization {
        name: req.name,
        slug: req.slug,
        metadata: req.metadata,
    };
    let org = state.org_repo.create(input).await?;
    Ok(HttpResponse::Created().json(org))
}

/// Everything it takes to create an organization.
///
/// `create` enforces it, and `list` asks it to decide who sees every
/// organization (#1116), so the two cannot drift apart. A refusal is
/// `AuthorizationDenied`; any other error means the answer is not known.
async fn require_may_create_organization<C: Connection + Clone>(
    user: &AuthenticatedUser,
    state: &AppState<C>,
    authz: &dyn AuthzChecker,
) -> Result<(), AxiamApiError> {
    user.require_console_sign_in()?;
    RequirePermission::new("organizations:create", Uuid::nil())
        .check(user, authz)
        .await?;
    // Organization-level action: the caller must live in the organization
    // scope, not merely belong to the organization. See `handlers::org_scope`.
    crate::handlers::org_scope::require_organization_principal(
        user,
        state,
        authz,
        "organizations:create",
    )
    .await?;
    require_deployment_operator(state, user).await
}

/// H-105: refuses a caller that is not a deployment operator.
///
/// The checks before this one all speak for the caller's own organization, and
/// every organization has a `super-admin`; an organization is created in the
/// deployment. So the answer comes from outside the API's reach: the server
/// configuration, or the record the bootstrap wrote.
///
/// The account is read again, because a session alone does not say that it is
/// still usable. A temporary sign-in lockout does not count: it keeps a guesser
/// out, not the person who has signed in.
async fn require_deployment_operator<C: Connection + Clone>(
    state: &AppState<C>,
    user: &AuthenticatedUser,
) -> Result<(), AxiamApiError> {
    use axiam_db::deployment_operator::{BootstrapAccount, bootstrap_account, operator_obstacle};

    let db = state.db.current();
    let named = state.deployment_operators.contains(user.user_id)
        || bootstrap_account(&db).await.map_err(AxiamError::from)?
            == BootstrapAccount::Recorded(user.user_id);
    if named
        && operator_obstacle(&db, user.user_id)
            .await
            .map_err(AxiamError::from)?
            .is_none()
    {
        return Ok(());
    }
    Err(AxiamError::AuthorizationDenied {
        reason: format!(
            "only a deployment operator may create an organization: the account created at \
             bootstrap, or an account whose user ID is listed in {DEPLOYMENT_OPERATORS_ENV} \
             (this account: {})",
            user.user_id
        ),
        action: None,
        resource_id: None,
    }
    .into())
}

/// Whether the caller holds the `super-admin` role.
///
/// Read from the tenant the caller **lives in**, never the one it is acting on.
/// The two differ only for an organization-level principal that has selected a
/// child tenant with `X-Axiam-Tenant`, and its grants live in the organization's
/// reserved scope — so looking them up in the selected tenant returned nothing
/// and refused an organization administrator the very operations organization
/// scope exists to give it. Same rule as
/// `axiam_authz::types::AccessRequest::assignment_tenant_id`.
async fn caller_is_super_admin<C: Connection + Clone>(
    state: &AppState<C>,
    user: &AuthenticatedUser,
) -> Result<bool, AxiamApiError> {
    let roles = state
        .role_repo
        .get_user_roles(user.principal_tenant_id, user.user_id)
        .await?;
    Ok(roles.iter().any(|r| r.name == "super-admin"))
}

/// `GET /api/v1/organizations`
///
/// Lists the caller's own organization. A caller that may create one (a
/// deployment operator signed in to AXIAM itself, as `POST` requires) is listed
/// every organization. It is a list only: another organization cannot be opened
/// or changed. `search` narrows either list by name, slug or ID.
#[utoipa::path(
    get,
    path = "/api/v1/organizations",
    tag = "organizations",
    params(Pagination),
    responses(
        (status = 200, description = "The caller's own organization; every organization for a \
                                      deployment operator's own sign-in to AXIAM. `search` \
                                      matches name, slug or ID, and `total` counts matches",
         body = inline(PaginatedResult<Organization>)),
        (status = 403, description = "`authorization_denied`: the caller lacks \
                                      `organizations:list` or is not a super-admin"),
    ),
    security(("bearer" = []))
)]
pub async fn list<C: Connection + Clone>(
    user: AuthenticatedUser,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    query: web::Query<Pagination>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("organizations:list", Uuid::nil())
        .check(&user, authz.get_ref().as_ref())
        .await?;

    // Restrict organization listing to super-admin only.
    if !caller_is_super_admin(&state, &user).await? {
        return Err(AxiamApiError(
            axiam_core::error::AxiamError::AuthorizationDenied {
                reason: "organization listing is restricted to super-admin".into(),
                action: None,
                resource_id: None,
            },
        ));
    }

    // Every organization only for a caller that may create one. A `super-admin`
    // role alone is seeded per tenant, so it must never widen this: one
    // customer's administrator would enumerate the others.
    let operator =
        match require_may_create_organization(&user, state.get_ref(), authz.get_ref().as_ref())
            .await
        {
            Ok(()) => true,
            Err(AxiamApiError(AxiamError::AuthorizationDenied { .. })) => false,
            // Unknown is never a yes: fail the request.
            Err(error) => return Err(error),
        };
    let pagination = query.into_inner();
    let page = if operator {
        state.org_repo.list(pagination).await?
    } else {
        own_organization_page(state.get_ref(), user.org_id, pagination).await
    };
    Ok(HttpResponse::Ok().json(page))
}

/// The list as everyone but an operator sees it: their own organization, if
/// `search` matches it.
async fn own_organization_page<C: Connection + Clone>(
    state: &AppState<C>,
    org_id: Uuid,
    pagination: Pagination,
) -> PaginatedResult<Organization> {
    let term = pagination.search_term();
    let matches = |org: &Organization| {
        term.as_deref().is_none_or(|term| {
            org.name.to_lowercase().contains(term)
                || org.slug.to_lowercase().contains(term)
                || org.id.to_string().contains(term)
        })
    };
    let mut items: Vec<Organization> = state
        .org_repo
        .get_by_id(org_id)
        .await
        .into_iter()
        .filter(matches)
        .collect();
    let total = items.len() as u64;
    // The one organization is on the first page. A client that pages until it
    // gets an empty page has to get one.
    if pagination.offset > 0 {
        items.clear();
    }
    PaginatedResult {
        items,
        total,
        offset: pagination.offset,
        limit: pagination.limit,
    }
}

/// `GET /api/v1/organizations/{org_id}`
#[utoipa::path(
    get,
    path = "/api/v1/organizations/{org_id}",
    tag = "organizations",
    params(("org_id" = Uuid, Path, description = "Organization ID")),
    responses(
        (status = 200, description = "Organization found", body = Organization),
        (status = 404, description = "Organization not found"),
    ),
    security(("bearer" = []))
)]
pub async fn get<C: Connection + Clone>(
    user: AuthenticatedUser,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("organizations:get", Uuid::nil())
        .check(&user, authz.get_ref().as_ref())
        .await?;
    let org_id = path.into_inner();

    // Authorization: only allow access to the caller's own organization.
    super::common::require_own_organization(&user, org_id, super::common::OTHER_ORGANIZATION)?;

    let org = state.org_repo.get_by_id(org_id).await?;
    Ok(HttpResponse::Ok().json(org))
}

/// `PUT /api/v1/organizations/{org_id}`
#[utoipa::path(
    put,
    path = "/api/v1/organizations/{org_id}",
    tag = "organizations",
    params(("org_id" = Uuid, Path, description = "Organization ID")),
    request_body = UpdateOrganizationRequest,
    responses(
        (status = 200, description = "Organization updated", body = Organization),
        (status = 404, description = "Organization not found"),
    ),
    security(("bearer" = []))
)]
pub async fn update<C: Connection + Clone>(
    user: AuthenticatedUser,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
    body: DeferredJson<UpdateOrganizationRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("organizations:update", Uuid::nil())
        .check(&user, authz.get_ref().as_ref())
        .await?;
    // Organization-level action: the caller must live in the organization
    // scope, not merely belong to the organization. See `handlers::org_scope`.
    crate::handlers::org_scope::require_organization_principal(
        &user,
        state.get_ref(),
        authz.get_ref().as_ref(),
        "organizations:update",
    )
    .await?;

    let org_id = path.into_inner();

    // Authorization: only allow updates on the caller's own organization.
    super::common::require_own_organization(&user, org_id, super::common::OTHER_ORGANIZATION)?;

    let req = read_or_return!(body).into_inner();
    let input = UpdateOrganization {
        name: req.name,
        slug: req.slug,
        metadata: req.metadata,
    };
    let org = state.org_repo.update(org_id, input).await?;
    Ok(HttpResponse::Ok().json(org))
}

/// `DELETE /api/v1/organizations/{org_id}`
#[utoipa::path(
    delete,
    path = "/api/v1/organizations/{org_id}",
    tag = "organizations",
    params(("org_id" = Uuid, Path, description = "Organization ID")),
    responses(
        (status = 204, description = "Organization deleted: its own scope is ended as a \
                                      deleted tenant is (its principals' sessions, refresh \
                                      tokens and certificates), and its CAs are revoked and \
                                      removed, so they leave the mTLS trust store"),
        (status = 404, description = "Organization not found"),
        (status = 409, description = "The organization still has a tenant; delete its \
                                      tenants first"),
    ),
    security(("bearer" = []))
)]
pub async fn delete<C: Connection + Clone>(
    // N-042: it ends the caller's own account too (CONTRACT 34.11(a)), and is
    // as weighty as creating an organization.
    ConsoleSignIn(user): ConsoleSignIn,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("organizations:delete", Uuid::nil())
        .check(&user, authz.get_ref().as_ref())
        .await?;
    // Organization-level action: the caller must live in the organization
    // scope, not merely belong to the organization. See `handlers::org_scope`.
    crate::handlers::org_scope::require_organization_principal(
        &user,
        state.get_ref(),
        authz.get_ref().as_ref(),
        "organizations:delete",
    )
    .await?;

    let org_id = path.into_inner();

    // Authorization: only allow deletion of the caller's own organization.
    super::common::require_own_organization(&user, org_id, super::common::OTHER_ORGANIZATION)?;

    // SB-13 (N2, D-2): refused while any tenant of the organization is live.
    // Checked here, before anything is revoked, so a refusal changes nothing;
    // the repository decides it again inside the delete's own transaction.
    // The organization's own scope does not count: it is ended below.
    if has_live_tenant(state.get_ref(), org_id).await? {
        return Err(AxiamError::Conflict {
            reason: axiam_db::repository::ORGANIZATION_HAS_TENANTS.into(),
        }
        .into());
    }
    // 404 before anything is revoked, rather than from the transaction.
    state.org_repo.get_by_id(org_id).await?;

    // Wave-4 review (L1): the organization is marked as being deleted before
    // anything is revoked, in a transaction that decides the refusal again;
    // from then on no tenant is created in it. A delete that fails below
    // clears the mark; one that succeeds removes the row.
    state.org_repo.begin_delete(org_id).await?;
    // L2: the active trust anchors of the organization, every CA of it
    // (tenant signing CAs included), compared after the delete.
    let anchors_before =
        crate::handlers::ca_certificates::organization_anchor_ids(state.get_ref(), org_id).await;
    // H-139: a mark nothing stamps for an hour is taken for a crashed delete's,
    // so a long one stamps it while it runs.
    let ending = while_beating(
        axiam_db::repository::DELETE_MARK_REFRESH_EVERY,
        end_organization(state.get_ref(), org_id),
        || async {
            if let Err(error) = state.org_repo.keep_delete_mark(org_id).await {
                tracing::warn!(
                    organization_id = %org_id,
                    %error,
                    "could not refresh the delete mark"
                );
            }
        },
    );
    let ended = match ending.await {
        Ok(ended) => ended,
        Err(error) => {
            if let Err(clear) = state.org_repo.abort_delete(org_id).await {
                tracing::error!(
                    organization_id = %org_id,
                    error = %clear,
                    "organization delete failed and its mark could not be cleared; no tenant \
                     can be created in it until the delete is retried"
                );
            }
            return Err(error);
        }
    };
    let (scope, ended, cas) = ended;

    if let Some(scope) = &scope {
        state.tenant_org_cache.invalidate(scope.id);
        if let Some(cache) = state.session_repo.validation_cache() {
            cache.invalidate_tenant(scope.id);
        }
    }
    // The listener serving this request stops trusting the organization's CAs
    // at once. Not fatal: the rows are gone, so the next start, and every
    // reload, builds the anchor set without them.
    crate::handlers::ca_certificates::reload_anchors_if_changed(
        state.get_ref(),
        org_id,
        anchors_before,
        "organization deleted",
    )
    .await;

    // The scope's deletion record, in the system log, as `tenants::delete`
    // writes one. It names no audit export, so the purge deletes none of the
    // scope's audit rows: the retention sweep does (R1W1-04).
    if let Some(scope) = scope {
        let (certificates, signing_cas) = ended.unwrap_or_default();
        write_audit_with_dead_letter(
            &state.audit_repo,
            CreateAuditLogEntry {
                tenant_id: Uuid::nil(),
                actor_id: user.user_id,
                actor_type: ActorType::User,
                action: TENANT_DELETED_ACTION.to_string(),
                resource_id: Some(scope.id),
                outcome: AuditOutcome::Success,
                ip_address: None,
                metadata: Some(serde_json::json!({
                    "organization_id": org_id,
                    "tenant_slug": scope.slug,
                    "reason": "organization deleted",
                    "certificates_revoked": certificates.revoked,
                    "vault_revocations_pending": certificates.vault_pending,
                    "signing_cas_revoked": signing_cas.revoked,
                    "signing_ca_vault_revocations_pending": signing_cas.vault_pending,
                    "organization_cas_revoked": cas.revoked,
                    "organization_ca_vault_revocations_pending": cas.vault_pending,
                })),
                organization_id: Some(org_id),
            },
        )
        .await;
    }

    Ok(HttpResponse::NoContent().finish())
}

/// Run `work` to its end, calling `beat` every `every` while it runs.
async fn while_beating<T, B: Future<Output = ()>>(
    every: std::time::Duration,
    work: impl Future<Output = T>,
    mut beat: impl FnMut() -> B,
) -> T {
    let mut work = std::pin::pin!(work);
    let mut ticks = tokio::time::interval_at(tokio::time::Instant::now() + every, every);
    loop {
        tokio::select! {
            out = &mut work => return out,
            _ = ticks.tick() => beat().await,
        }
    }
}

/// What [`end_organization`] revoked, for the scope's deletion record.
type EndedOrganization = (
    Option<axiam_core::models::tenant::Tenant>,
    Option<(
        axiam_pki::TenantCertificatesRevoked,
        axiam_pki::TenantCasRevoked,
    )>,
    OrganizationCasRevoked,
);

/// The revocations and the delete's transaction (SB-13): everything between
/// the mark and the record. An error leaves the organization in place for a
/// retry; the caller clears the mark.
async fn end_organization<C: Connection + Clone>(
    state: &AppState<C>,
    org_id: Uuid,
) -> Result<EndedOrganization, AxiamApiError> {
    // The organization's own scope holds every organization principal. It is
    // ended as `tenants::delete` ends a tenant, first through the repositories
    // that publish to the revocation feed, drop the validity cache, forward to
    // Vault and release keys; the transaction then revokes once more and
    // tombstones it atomically with the organization row's removal.
    let scope = match state.tenant_repo.get_organization_tenant(org_id).await {
        Ok(scope) => Some(scope),
        Err(AxiamError::NotFound { .. }) => None,
        Err(other) => return Err(other.into()),
    };
    let mut ended = None;
    if let Some(scope) = &scope {
        state
            .session_repo
            .invalidate_tenant_sessions(scope.id)
            .await?;
        state
            .refresh_token_repo
            .revoke_all_for_tenant(scope.id)
            .await?;
        let certificates = state.pki.cert_service.revoke_tenant(scope.id).await?;
        let signing_cas = state
            .pki
            .ca_service
            .revoke_tenant_cas(org_id, scope.id)
            .await?;
        ended = Some((certificates, signing_cas));
    }
    // Plan §5.6: the organization's CAs leave the mTLS trust store with it.
    // Each is revoked through the CA service, which releases its key at its
    // custodian and puts a subordinate on its parent's list in Vault; the
    // transaction then deletes the rows.
    let cas = revoke_organization_cas(state, org_id).await?;

    state.org_repo.delete(org_id).await?;
    Ok((scope, ended, cas))
}

/// Whether a tenant of `org_id` other than its own scope is live (not
/// tombstoned).
async fn has_live_tenant<C: Connection + Clone>(
    state: &AppState<C>,
    org_id: Uuid,
) -> Result<bool, AxiamApiError> {
    // At most one tenant is the scope, so two live tenants always include an
    // ordinary one.
    let page = state
        .tenant_repo
        .list_by_organization(
            org_id,
            Pagination {
                offset: 0,
                limit: 2,
                search: None,
            },
        )
        .await?;
    Ok(page.items.iter().any(|t| !t.is_organization_scope()))
}

/// What [`revoke_organization_cas`] did.
#[derive(Debug, Default)]
struct OrganizationCasRevoked {
    revoked: usize,
    vault_pending: usize,
}

/// Revoke every active organization-level CA of `org_id` (no `tenant_id`)
/// through the CA service, subordinates before their issuers, so a
/// subordinate's revocation reaches its parent's list in Vault while the
/// parent is still there to take it (#612). A tenant's signing CAs are not
/// touched here: the tenants are gone, and their CAs were revoked with them.
async fn revoke_organization_cas<C: Connection + Clone>(
    state: &AppState<C>,
    org_id: Uuid,
) -> Result<OrganizationCasRevoked, AxiamApiError> {
    const PAGE: u64 = 100;
    let mut cas = Vec::new();
    let mut offset = 0;
    loop {
        let page = state
            .pki
            .ca_service
            .list(
                org_id,
                Pagination {
                    offset,
                    limit: PAGE,
                    search: None,
                },
            )
            .await?;
        let read = page.items.len() as u64;
        cas.extend(page.items.into_iter().filter(|ca| ca.tenant_id.is_none()));
        offset += read;
        if read < PAGE || offset >= page.total {
            break;
        }
    }
    let mut done = OrganizationCasRevoked::default();
    let mut active: Vec<_> = cas
        .into_iter()
        .filter(|ca| ca.status == CertificateStatus::Active)
        .collect();
    // Leaves of the remaining issuance tree first: a CA no remaining CA names
    // as its parent.
    while !active.is_empty() {
        let parents: std::collections::HashSet<Uuid> =
            active.iter().filter_map(|ca| ca.parent_ca_id).collect();
        let (leaves, rest): (Vec<_>, Vec<_>) =
            active.into_iter().partition(|ca| !parents.contains(&ca.id));
        // A cycle cannot be issued; should rows say otherwise, revoke the rest
        // in one round rather than loop.
        let (round, next) = if leaves.is_empty() {
            (rest, Vec::new())
        } else {
            (leaves, rest)
        };
        for ca in round {
            if let CustodianRevocation::Pending { .. } =
                state.pki.ca_service.revoke(org_id, ca.id).await?
            {
                done.vault_pending += 1;
            }
            done.revoked += 1;
        }
        active = next;
    }
    Ok(done)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::Duration;

    #[tokio::test(start_paused = true)]
    async fn a_long_delete_keeps_beating_and_returns_its_result() {
        let beats = AtomicU32::new(0);
        let out = super::while_beating(
            Duration::from_secs(300),
            async {
                tokio::time::sleep(Duration::from_secs(1000)).await;
                7
            },
            || async {
                beats.fetch_add(1, Ordering::Relaxed);
            },
        )
        .await;
        assert_eq!((out, beats.load(Ordering::Relaxed)), (7, 3));
    }
}
