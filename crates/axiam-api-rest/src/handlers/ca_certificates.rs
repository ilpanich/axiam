//! CA certificate management endpoints.

use actix_web::{HttpRequest, HttpResponse, web};
use axiam_core::models::audit::{ActorType, AuditOutcome, CreateAuditLogEntry};
use axiam_core::models::certificate::{
    CaCertificate, CreateCaCertificate, CreateIntermediateCa, GeneratedCaCertificate,
    ImportCaCertificate, KeyAlgorithm, SignIntermediateCsr,
};
use axiam_core::repository::{AuditLogRepository, PaginatedResult, Pagination};
use serde::Deserialize;
use surrealdb::Connection;
use uuid::Uuid;

use crate::AuthenticatedUser;
use crate::authz::{AuthzData, RequirePermission};
use crate::error::AxiamApiError;
use crate::extractors::client_info::client_ip;
use crate::state::AppState;
use axiam_pki::CustodianRevocation;

// -----------------------------------------------------------------------
// Request types (CQ-B25)
// -----------------------------------------------------------------------

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct CreateCaCertificateRequest {
    /// The CA's common name, e.g. `ACME Corp Root CA`.
    ///
    /// A **common name**, not a distinguished name. A single `CN=` prefix is
    /// accepted and stripped; anything else containing `=` — `O=Acme,
    /// CN=ACME Corp Root CA` — is refused with `400`, as is a name of more than
    /// 64 characters (RFC 5280 `ub-common-name`) or one holding a control
    /// character, a tab or line break, an invisible or bidirectional formatting
    /// character, or two spaces in a row.
    pub subject: String,
    pub key_algorithm: KeyAlgorithm,
    /// Validity duration in days.
    pub validity_days: u32,
    /// Common name for the signing intermediate — `vault_pki` custody only.
    ///
    /// Under that custodian Vault generates a root and an intermediate beneath
    /// it, and this names the second. Defaults to the root's subject with
    /// `Intermediate Authority` appended. Ignored by every other custodian,
    /// which produces one self-signed CA and has no second certificate to name.
    #[serde(default)]
    pub intermediate_subject: Option<String>,
    /// Validity of the signing intermediate, in days. Defaults to the root's.
    #[serde(default)]
    pub intermediate_validity_days: Option<u32>,
    /// Issue leaves straight from the generated root instead of creating an
    /// intermediate. `vault_pki` custody only, and off by default.
    ///
    /// The default is the safer one: a root that signs only an intermediate can
    /// have that intermediate revoked and replaced without redistributing the
    /// trust anchor, and a root that signs leaves cannot.
    #[serde(default)]
    pub issue_from_root: bool,
}

/// `POST /api/v1/organizations/{org_id}/ca-certificates`
///
/// Generate a CA. What that means depends on the configured key custodian, and
/// deliberately not on the request:
///
/// * Under `database` or `vault` custody, AXIAM generates a self-signed root
///   and returns its private key once, in `private_key_pem`: an unencrypted
///   PKCS#8 `PRIVATE KEY` block, which for Ed25519 is RFC 8410 version 1 (the
///   seed alone, no public-key attribute) so that OpenSSL 3.0 can read it.
/// * Under `vault_pki` custody, Vault generates a root and a signing
///   intermediate beneath it, and the response has **no** `private_key_pem`
///   because the key never existed outside Vault. The root's certificate comes
///   back in `chain_pem`, which is the only copy anything outside Vault will
///   see.
#[utoipa::path(
    post,
    path = "/api/v1/organizations/{org_id}/ca-certificates",
    tag = "ca-certificates",
    params(("org_id" = Uuid, Path, description = "Organization ID")),
    request_body = CreateCaCertificateRequest,
    responses(
        (status = 409, description = "`already_exists`: a certificate with this issuer and serial number is already stored"),
        (status = 503, description = "`service_unavailable`: no crypto permit was free within the bounded wait; nothing was written. Retry later; the answer carries no `reason_code`"),
        (status = 201, description = "CA certificate generated",
         body = GeneratedCaCertificate),
    ),
    security(("bearer" = []))
)]
pub async fn generate<C: Connection + Clone>(
    user: AuthenticatedUser,
    authz: AuthzData,
    path: web::Path<Uuid>,
    state: web::Data<AppState<C>>,
    body: web::Json<CreateCaCertificateRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("ca_certificates:generate", Uuid::nil())
        .check(&user, authz.get_ref().as_ref())
        .await?;
    // Organization-level action: the caller must live in the organization
    // scope, not merely belong to the organization. See `handlers::org_scope`.
    crate::handlers::org_scope::require_organization_principal(
        &user,
        state.get_ref(),
        authz.get_ref().as_ref(),
        "ca_certificates:generate",
    )
    .await?;

    let org_id = path.into_inner();

    // Authorization: only allow access to certificates in the caller's own org.
    require_own_org(&user, org_id)?;

    let req = body.into_inner();
    let input = CreateCaCertificate {
        organization_id: org_id,
        subject: req.subject,
        key_algorithm: req.key_algorithm,
        validity_days: req.validity_days,
        // An empty string is not a subject; it would produce an intermediate
        // with a blank CN rather than the documented default.
        intermediate_subject: req.intermediate_subject.filter(|s| !s.trim().is_empty()),
        intermediate_validity_days: req.intermediate_validity_days,
        issue_from_root: req.issue_from_root,
    };
    let result = state.pki.ca_service.generate(input).await?;
    Ok(HttpResponse::Created().json(result))
}

/// Body of `POST /api/v1/organizations/{org_id}/ca-certificates/import`.
///
/// Deliberately carries no subject, validity window or key algorithm: all
/// three are read out of the certificate itself. A caller that could name them
/// separately could name a subject the certificate does not have, and AXIAM
/// would enforce the claim while every relying party read the certificate.
#[derive(Deserialize, utoipa::ToSchema)]
pub struct ImportCaCertificateRequest {
    /// PEM-encoded CA certificate: exactly one. A second PEM block is refused,
    /// and AXIAM stores the certificate alone, without any text around it.
    pub public_cert_pem: String,
    /// PEM-encoded private key, if AXIAM is to take custody of it.
    ///
    /// Omit it to register the certificate as a trust anchor only. Write-only:
    /// it goes to the configured custodian on the way in and no endpoint
    /// returns it.
    #[serde(default)]
    pub private_key_pem: Option<String>,
}

/// Manual `Debug` (SECHRD-09 / D-06): actix's error and tracing paths format
/// extractor payloads, and `#[serde(skip_serializing)]` governs `Serialize`
/// only.
impl std::fmt::Debug for ImportCaCertificateRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImportCaCertificateRequest")
            .field("public_cert_pem", &self.public_cert_pem)
            .field(
                "private_key_pem",
                &self.private_key_pem.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// `POST /api/v1/organizations/{org_id}/ca-certificates/import`
///
/// Register a CA an organization already has, instead of generating one.
///
/// The case this exists for: an organization whose root lives offline, in an
/// HSM, or in an existing internal PKI, and which wants AXIAM in the chain
/// rather than at the top of it. Without it, the only CA AXIAM could use was
/// one it generated, which means every AXIAM-issued certificate chains to a
/// root nothing else in the estate trusts.
///
/// With a private key, AXIAM takes custody of it and can issue against the CA.
/// Where it goes is the configured custodian's business: sealed into the row,
/// written to Vault's KV engine, or — under `vault_pki` — imported into Vault's
/// PKI engine as an issuer, after which AXIAM signs through Vault and holds
/// nothing. That last one is the BYOK counterpart to generating in Vault: the
/// key does pass through AXIAM's memory on the way in, because AXIAM is what
/// received the request, but it is never stored here and every later use of it
/// is Vault's.
///
/// Without a private key, the certificate is a trust anchor and
/// `/api/v1/certificates` says so rather than failing at the point of use.
///
/// Gated on `ca_certificates:generate`: importing a CA is the same act as
/// generating one from every relying party's point of view — it decides what
/// this organization's certificates chain to.
#[utoipa::path(
    post,
    path = "/api/v1/organizations/{org_id}/ca-certificates/import",
    tag = "ca-certificates",
    params(("org_id" = Uuid, Path, description = "Organization ID")),
    request_body = ImportCaCertificateRequest,
    responses(
        (status = 409, description = "`already_exists`: a certificate with this issuer and serial number is already stored"),
        (status = 201, description = "CA certificate imported", body = CaCertificate),
        (status = 400, description = "Not exactly one PEM certificate, not a CA certificate, \
                                      not usable as a trust anchor, already expired, or the \
                                      supplied key does not match it"),
    ),
    security(("bearer" = []))
)]
pub async fn import<C: Connection + Clone>(
    user: AuthenticatedUser,
    authz: AuthzData,
    path: web::Path<Uuid>,
    state: web::Data<AppState<C>>,
    body: web::Json<ImportCaCertificateRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("ca_certificates:generate", Uuid::nil())
        .check(&user, authz.get_ref().as_ref())
        .await?;
    // Organization-level action: the caller must live in the organization
    // scope, not merely belong to the organization. See `handlers::org_scope`.
    crate::handlers::org_scope::require_organization_principal(
        &user,
        state.get_ref(),
        authz.get_ref().as_ref(),
        "ca_certificates:generate",
    )
    .await?;

    let org_id = path.into_inner();

    require_own_org(&user, org_id)?;

    let req = body.into_inner();
    let certificate = state
        .pki
        .ca_service
        .import(ImportCaCertificate {
            organization_id: org_id,
            public_cert_pem: req.public_cert_pem,
            // An empty string is not a key; treating it as one would send the
            // custodian something to store and produce a CA that lists as
            // issuable and fails at the first signature.
            private_key_pem: req.private_key_pem.filter(|k| !k.trim().is_empty()),
        })
        .await?;

    Ok(HttpResponse::Created().json(certificate))
}

/// `GET /api/v1/organizations/{org_id}/ca-certificates`
#[utoipa::path(
    get,
    path = "/api/v1/organizations/{org_id}/ca-certificates",
    tag = "ca-certificates",
    params(
        ("org_id" = Uuid, Path, description = "Organization ID"),
        Pagination,
    ),
    responses(
        (status = 200, description = "List of CA certificates",
         body = inline(PaginatedResult<CaCertificate>)),
    ),
    security(("bearer" = []))
)]
pub async fn list<C: Connection + Clone>(
    user: AuthenticatedUser,
    authz: AuthzData,
    path: web::Path<Uuid>,
    state: web::Data<AppState<C>>,
    pagination: web::Query<Pagination>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("ca_certificates:list", Uuid::nil())
        .check(&user, authz.get_ref().as_ref())
        .await?;
    let org_id = path.into_inner();

    // Authorization: only allow access to certificates in the caller's own org.
    require_own_org(&user, org_id)?;

    // C2 (#930): `org_id == user.org_id` is passed by every principal of the
    // organization, a tenant viewer included, and this list used to return
    // every tenant's signing CAs. The caller sees the organization's CAs and
    // the signing CAs of the tenants it reaches — the S-5 rule of
    // `list_intermediates`, applied to the organization-wide route.
    let visibility = CaVisibility::of(
        &user,
        state.get_ref(),
        authz.get_ref().as_ref(),
        "ca_certificates:list",
    )
    .await?;
    let result = match visibility {
        CaVisibility::All => {
            state
                .pki
                .ca_service
                .list(org_id, pagination.into_inner())
                .await?
        }
        CaVisibility::Tenants(tenants) => {
            state
                .pki
                .ca_service
                .list_visible_to(org_id, &tenants, pagination.into_inner())
                .await?
        }
    };
    Ok(HttpResponse::Ok().json(result))
}

/// Which CAs of the caller's organization it may see on the organization-wide
/// routes (C2, #930).
///
/// The organization's own CAs (no `tenant_id`) are visible to every principal
/// of the organization: they are the trust anchors a tenant validates against.
/// A tenant's signing CA is visible only to a caller holding the route's own
/// permission through a grant that reaches that tenant — an ordinary tenant
/// principal's is its own tenant.
enum CaVisibility {
    /// An organization principal holding the action through a grant that
    /// applies to the whole organization: every CA of the organization.
    All,
    /// The organization's CAs plus the signing CAs of these tenants.
    Tenants(Vec<Uuid>),
}

impl CaVisibility {
    /// What `user` may see, given that it holds `action` (`ca_certificates:list`
    /// or `:get`) in the tenant its request acts in.
    ///
    /// SB-02 review: the visibility follows the grant that holds `action`, not
    /// the union reach of every assignment. The handler's own check was
    /// answered in whichever tenant `X-Axiam-Tenant` named, so a `super-admin`
    /// restricted to tenant A passes it with header A; beside it, a role that
    /// grants nothing but is unscoped (or scoped to B) would widen the union
    /// reach to B. The action is asked again as SB-01's guards ask it
    /// (`org_scope`): in the organization's own scope, where only a grant that
    /// applies to the whole organization answers, for [`Self::All`]; otherwise
    /// in each tenant an assignment names, with the grants read from the
    /// organization scope, so only a grant that reaches that tenant answers.
    async fn of<C: Connection + Clone>(
        user: &AuthenticatedUser,
        state: &AppState<C>,
        authz: &dyn crate::authz::AuthzChecker,
        action: &str,
    ) -> Result<Self, AxiamApiError> {
        use axiam_authz::types::SubjectScope;
        use axiam_core::repository::{RoleRepository as _, TenantRepository as _};

        // An organization principal is told by where its own record lives; an
        // unresolvable tenant answers as an ordinary principal, the closed
        // direction (as `is_organization_principal` does).
        let is_org_principal = state
            .tenant_repo
            .get_by_id(user.principal_tenant_id)
            .await
            .is_ok_and(|home| home.is_organization_scope());
        if !is_org_principal {
            return Ok(Self::Tenants(vec![user.principal_tenant_id]));
        }

        // A refusal answers "not here"; any other failure is the request's.
        let holds = |decision: Result<(), AxiamApiError>| match decision {
            Ok(()) => Ok(true),
            Err(AxiamApiError(axiam_core::error::AxiamError::AuthorizationDenied { .. })) => {
                Ok(false)
            }
            Err(other) => Err(other),
        };
        let permission = RequirePermission::new(action, Uuid::nil());

        if holds(
            permission
                .check_subject_from(
                    user.principal_tenant_id,
                    SubjectScope::Tenant,
                    user.user_id,
                    authz,
                )
                .await,
        )? {
            return Ok(Self::All);
        }

        // No grant that applies to the whole organization holds the action, so
        // only an assignment that names a tenant can: those tenants are the
        // candidates, each asked on its own.
        let assignments = state
            .role_repo
            .get_user_role_assignments(user.principal_tenant_id, user.user_id)
            .await?;
        let named: std::collections::BTreeSet<Uuid> = assignments
            .iter()
            .filter_map(|a| a.tenant_scope.as_deref())
            .flatten()
            .copied()
            .collect();
        let mut tenants = Vec::with_capacity(named.len());
        for tenant_id in named {
            if holds(
                permission
                    .check_subject_from(
                        tenant_id,
                        SubjectScope::Organization {
                            tenant_id: user.principal_tenant_id,
                        },
                        user.user_id,
                        authz,
                    )
                    .await,
            )? {
                tenants.push(tenant_id);
            }
        }
        Ok(Self::Tenants(tenants))
    }

    /// Whether a CA whose `tenant_id` is `tenant_id` may be shown.
    fn shows(&self, tenant_id: Option<Uuid>) -> bool {
        match (self, tenant_id) {
            (Self::All, _) | (_, None) => true,
            (Self::Tenants(tenants), Some(t)) => tenants.contains(&t),
        }
    }
}

/// `GET /api/v1/organizations/{org_id}/ca-certificates/{id}`
#[utoipa::path(
    get,
    path = "/api/v1/organizations/{org_id}/ca-certificates/{id}",
    tag = "ca-certificates",
    params(
        ("org_id" = Uuid, Path, description = "Organization ID"),
        ("id" = Uuid, Path, description = "CA certificate ID"),
    ),
    responses(
        (status = 200, description = "CA certificate found", body = CaCertificate),
    ),
    security(("bearer" = []))
)]
pub async fn get<C: Connection + Clone>(
    user: AuthenticatedUser,
    authz: AuthzData,
    path: web::Path<(Uuid, Uuid)>,
    state: web::Data<AppState<C>>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("ca_certificates:get", Uuid::nil())
        .check(&user, authz.get_ref().as_ref())
        .await?;
    let (org_id, id) = path.into_inner();

    // Authorization: only allow access to certificates in the caller's own org.
    require_own_org(&user, org_id)?;

    let result = state.pki.ca_service.get(org_id, id).await?;
    // C2 (#930): the same rule as the list. A CA the caller may not see is
    // answered as one that does not exist, so its id is not an oracle.
    if !CaVisibility::of(
        &user,
        state.get_ref(),
        authz.get_ref().as_ref(),
        "ca_certificates:get",
    )
    .await?
    .shows(result.tenant_id)
    {
        return Err(axiam_core::error::AxiamError::NotFound {
            entity: "CaCertificate".into(),
            id: id.to_string(),
        }
        .into());
    }
    Ok(HttpResponse::Ok().json(result))
}

/// Audit action: a CA certificate was revoked in AXIAM, but the parent whose
/// key Vault's PKI engine holds could not be told, so Vault's list for the
/// parent does not name it yet; the cleanup job retries (#612). The CA's
/// counterpart of `certificate.vault_revocation_pending`.
pub const AUDIT_CA_VAULT_REVOCATION_PENDING: &str = "ca_certificate.vault_revocation_pending";

/// `POST /api/v1/organizations/{org_id}/ca-certificates/{id}/revoke`
///
/// A subordinate CA its parent signed through Vault's PKI engine is revoked on
/// the parent's list in Vault as well (#612). A Vault that refuses or cannot be
/// reached does not undo or fail the revocation: it is recorded
/// (`ca_certificate.vault_revocation_pending`, in the organization's own audit
/// log) and retried by the cleanup job.
#[utoipa::path(
    post,
    path = "/api/v1/organizations/{org_id}/ca-certificates/{id}/revoke",
    tag = "ca-certificates",
    params(
        ("org_id" = Uuid, Path, description = "Organization ID"),
        ("id" = Uuid, Path, description = "CA certificate ID"),
    ),
    responses(
        (status = 200, description = "CA certificate revoked"),
    ),
    security(("bearer" = []))
)]
pub async fn revoke<C: Connection + Clone>(
    user: AuthenticatedUser,
    authz: AuthzData,
    path: web::Path<(Uuid, Uuid)>,
    http_req: HttpRequest,
    state: web::Data<AppState<C>>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("ca_certificates:revoke", Uuid::nil())
        .check(&user, authz.get_ref().as_ref())
        .await?;
    // Organization-level action: the caller must live in the organization
    // scope, not merely belong to the organization. See `handlers::org_scope`.
    crate::handlers::org_scope::require_organization_principal(
        &user,
        state.get_ref(),
        authz.get_ref().as_ref(),
        "ca_certificates:revoke",
    )
    .await?;

    let (org_id, id) = path.into_inner();

    // Authorization: only allow revoking certificates in the caller's own org.
    require_own_org(&user, org_id)?;

    // Wave-4 review of SB-13 (L2): a revoked trust anchor leaves the live
    // listener at once, as flagging it off does.
    let anchors_before = organization_anchor_ids(state.get_ref(), org_id).await;
    let custodian = state.pki.ca_service.revoke(org_id, id).await?;
    reload_anchors_if_changed(state.get_ref(), org_id, anchors_before, "CA revoked").await;
    // The organization's own tenant, where the caller's record lives, rather
    // than the CA's: a tenant signing CA's tenant may be deleted and purged
    // while the forward is still pending.
    if let CustodianRevocation::Pending { reason } = custodian
        && let Err(error) = state
            .audit_repo
            .append(CreateAuditLogEntry {
                tenant_id: user.principal_tenant_id,
                actor_id: user.user_id,
                actor_type: ActorType::User,
                action: AUDIT_CA_VAULT_REVOCATION_PENDING.to_string(),
                resource_id: Some(id),
                outcome: AuditOutcome::Failure,
                ip_address: client_ip(&http_req),
                metadata: Some(serde_json::json!({
                    "organization_id": org_id,
                    "ca_certificate_id": id,
                    "reason": axiam_pki::vault_forward::sanitise_reason(&reason),
                })),
                organization_id: None,
            })
            .await
    {
        tracing::error!(
            organization_id = %org_id,
            ca_certificate_id = %id,
            %error,
            "a pending Vault revocation of a CA could not be audited"
        );
    }
    Ok(HttpResponse::Ok().json(serde_json::json!({"status": "revoked"})))
}

/// The ids of `org_id`'s active mTLS trust anchors, every CA of the
/// organization included (tenant signing CAs too), in the order the anchor
/// set is built; `None` when they could not be read (logged).
///
/// Taken before a CA revocation, a tenant delete or an organization delete,
/// and compared afterwards by [`reload_anchors_if_changed`] (wave-4 review of
/// SB-13, L2).
pub(crate) async fn organization_anchor_ids<C: Connection + Clone>(
    state: &AppState<C>,
    org_id: Uuid,
) -> Option<Vec<Uuid>> {
    use axiam_core::repository::CaCertificateRepository as _;
    state.pki.trust_anchor_reloader.as_ref()?;
    match state.pki.ca_cert_repo.list_mtls_trust_anchors().await {
        Ok(anchors) => Some(
            anchors
                .into_iter()
                .filter(|ca| ca.organization_id == org_id)
                .map(|ca| ca.id)
                .collect(),
        ),
        Err(error) => {
            tracing::warn!(
                organization_id = %org_id,
                %error,
                "could not read the mTLS trust anchors; the listener is reloaded anyway"
            );
            None
        }
    }
}

/// Reload the live listener's trust anchors when `org_id`'s active anchors
/// are no longer `before` ([`organization_anchor_ids`]): a revoked or deleted
/// anchor leaves the listener serving this request at once rather than at the
/// next start. A read that failed on either side counts as a change. Not
/// fatal: the rows are the source of truth every reload and start reads, so a
/// failure is logged. A deployment with no reloader has nothing to do.
pub(crate) async fn reload_anchors_if_changed<C: Connection + Clone>(
    state: &AppState<C>,
    org_id: Uuid,
    before: Option<Vec<Uuid>>,
    context: &'static str,
) {
    let Some(reloader) = state.pki.trust_anchor_reloader.as_ref() else {
        return;
    };
    let after = organization_anchor_ids(state, org_id).await;
    if matches!((&before, &after), (Some(b), Some(a)) if b == a) {
        return;
    }
    if let Err(error) = reloader.reload().await {
        tracing::error!(
            organization_id = %org_id,
            %error,
            context,
            "the mTLS trust store could not be reloaded; the listener keeps a revoked or \
             deleted anchor until the reload, which is tried again, succeeds"
        );
    }
}

// ---------------------------------------------------------------------------
// Key custody migration
// ---------------------------------------------------------------------------

/// What a custody migration did.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct MigrateCustodyResponse {
    /// The CA whose key moved.
    pub ca_certificate_id: Uuid,
    /// Where the key was.
    #[schema(example = "database")]
    pub previous_custody: String,
    /// Where it is now.
    #[schema(example = "vault")]
    pub key_custody: String,
    /// Where the new custodian filed it, when the custodian has a path.
    pub key_locator: Option<String>,
}

/// `POST /api/v1/organizations/{org_id}/ca-certificates/{id}/migrate-custody`
///
/// Move this CA's signing key to the custodian the deployment is configured for.
///
/// Custody is recorded per CA rather than read from configuration, so adopting
/// Vault does not move the CAs that already exist — their keys stay sealed in
/// their rows until something moves them. This is that something, and without
/// it the only route out of database custody is to generate a new CA and
/// re-issue every leaf beneath it, which for a trust anchor means touching every
/// relying party.
///
/// Takes effect immediately; no restart. The row is the authority on where a key
/// lives, and the signing path reads it per request.
#[utoipa::path(
    post,
    path = "/api/v1/organizations/{org_id}/ca-certificates/{id}/migrate-custody",
    tag = "ca-certificates",
    params(
        ("org_id" = Uuid, Path, description = "Organization ID"),
        ("id" = Uuid, Path, description = "CA certificate ID"),
    ),
    responses(
        (status = 200, description = "Key moved to the configured custodian",
         body = MigrateCustodyResponse),
        (status = 400, description = "Already there, nothing to move, or a custodian \
                                      that will not hand its key over"),
        (status = 403, description = "Different organization"),
        (status = 404, description = "CA certificate not found"),
        (status = 409, description = "`conflict`: the CA is revoked, expired or not yet \
                                      valid, or another migration of its key is under way; \
                                      nothing was moved"),
    ),
    security(("bearer" = []))
)]
pub async fn migrate_custody<C: Connection + Clone>(
    user: AuthenticatedUser,
    authz: AuthzData,
    path: web::Path<(Uuid, Uuid)>,
    state: web::Data<AppState<C>>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("ca_certificates:manage", Uuid::nil())
        .check(&user, authz.get_ref().as_ref())
        .await?;
    // Organization-level action: the caller must live in the organization
    // scope, not merely belong to the organization. See `handlers::org_scope`.
    crate::handlers::org_scope::require_organization_principal(
        &user,
        state.get_ref(),
        authz.get_ref().as_ref(),
        "ca_certificates:manage",
    )
    .await?;

    let (org_id, id) = path.into_inner();

    require_own_org(&user, org_id)?;

    // Read the previous custody before the move, so the response can say what
    // actually changed rather than only where the key ended up.
    let before = state.pki.ca_service.get(org_id, id).await?;
    let updated = state.pki.ca_service.migrate_key_custody(org_id, id).await?;

    Ok(HttpResponse::Ok().json(MigrateCustodyResponse {
        ca_certificate_id: updated.id,
        previous_custody: before.key_custody.to_string(),
        key_custody: updated.key_custody.to_string(),
        key_locator: updated.key_locator.clone(),
    }))
}

// ---------------------------------------------------------------------------
// mTLS trust anchor
// ---------------------------------------------------------------------------

/// Body for `PUT .../ca-certificates/{id}/mtls-trust-anchor`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct SetMtlsTrustAnchor {
    /// Whether this CA should be trusted for client-certificate authentication.
    pub enabled: bool,
}

/// The acknowledgement, which is mostly about the restart.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct MtlsTrustAnchorResponse {
    /// The CA this is about.
    pub ca_certificate_id: Uuid,
    /// The flag as now stored.
    pub mtls_trust_anchor: bool,
    /// Whether the change still needs a restart to take effect.
    ///
    /// `false` when the live listener was reloaded — the ordinary case on a
    /// TLS deployment. `true` when there was no listener to reload into
    /// (plaintext), where the flag is stored and applies at the next start, or
    /// when the reload failed, which the server tries again by itself.
    pub restart_required: bool,
    /// How many CAs the listener now trusts for client authentication, when it
    /// was reloaded: those of the operator's own bundle where it reads one.
    /// `None` when nothing was reloaded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trusted_anchors: Option<usize>,
    /// A sentence an operator can act on, rather than a bare boolean.
    pub message: String,
}

/// `PUT /api/v1/organizations/{org_id}/ca-certificates/{id}/mtls-trust-anchor`
///
/// Offer this CA — or stop offering it — as a trust anchor for mutual TLS.
///
/// When enabled, this CA's **public** certificate is exported into the
/// client-CA bundle and client-certificate verification is turned on in
/// `optional` mode, unless the operator has configured
/// `AXIAM__SERVER__TLS__CLIENT_AUTH` / `CLIENT_CA_PATH` themselves, which is
/// never overridden. The signing key is not copied and stays with its custodian.
///
/// Where the operator configured `CLIENT_CA_PATH`, the flag is stored and the
/// listener reads that bundle again: a CA is trusted there if the bundle holds
/// it, flagged or not. `message` says so.
///
/// With `CLIENT_AUTH=required`, un-flagging the last CA leaves the listener
/// refusing every client, and the server does not start again until a CA is
/// flagged or `CLIENT_AUTH` is changed.
///
/// The change applies to the **running listener**. rustls consults its client
/// certificate verifier per handshake rather than only at construction, so a
/// verifier that delegates to a swappable anchor set can be updated in place;
/// see `axiam_server::tls::ReloadableClientCertVerifier`. Connections already
/// established keep the verifier they handshook with, which is correct — a
/// certificate accepted a moment ago does not become invalid mid-connection.
/// Every other replica follows: it is told over AMQP to read the flagged CAs
/// again, and does so by itself every minute (`AXIAM__SERVER__TLS__TRUST_ANCHOR_RELOAD_INTERVAL_SECS`).
///
/// `restart_required` is therefore `false` on a TLS deployment, and `true` only
/// when there is no listener to reload into or the reload failed.
#[utoipa::path(
    put,
    path = "/api/v1/organizations/{org_id}/ca-certificates/{id}/mtls-trust-anchor",
    tag = "ca-certificates",
    request_body = SetMtlsTrustAnchor,
    params(
        ("org_id" = Uuid, Path, description = "Organization ID"),
        ("id" = Uuid, Path, description = "CA certificate ID"),
    ),
    responses(
        (status = 200, description = "Flag updated. `message` says what that changed: \
            nothing on a listener whose trust bundle the operator configured \
            (`AXIAM__SERVER__TLS__CLIENT_CA_PATH`)",
         body = MtlsTrustAnchorResponse),
        (status = 403, description = "Different organization"),
        (status = 404, description = "CA certificate not found"),
    ),
    security(("bearer" = []))
)]
pub async fn set_mtls_trust_anchor<C: Connection + Clone>(
    user: AuthenticatedUser,
    authz: AuthzData,
    path: web::Path<(Uuid, Uuid)>,
    state: web::Data<AppState<C>>,
    body: web::Json<SetMtlsTrustAnchor>,
) -> Result<HttpResponse, AxiamApiError> {
    // Gated on `ca_certificates:manage` rather than `:read`: this changes what
    // the deployment's TLS listener will trust, which is a stronger act than
    // reading a CA and a different one from issuing under it.
    RequirePermission::new("ca_certificates:manage", Uuid::nil())
        .check(&user, authz.get_ref().as_ref())
        .await?;
    // Organization-level action: the caller must live in the organization
    // scope, not merely belong to the organization. See `handlers::org_scope`.
    crate::handlers::org_scope::require_organization_principal(
        &user,
        state.get_ref(),
        authz.get_ref().as_ref(),
        "ca_certificates:manage",
    )
    .await?;

    let (org_id, id) = path.into_inner();

    require_own_org(&user, org_id)?;

    let enabled = body.into_inner().enabled;
    use axiam_core::repository::CaCertificateRepository as _;
    let updated = state
        .pki
        .ca_cert_repo
        .set_mtls_trust_anchor(org_id, id, enabled)
        .await?;

    // Apply it to the listener that is serving this very request.
    //
    // Deliberately after the row is written and deliberately fallible-but-not-
    // fatal: the stored flag is the source of truth that the next boot reads,
    // so a reload failure must not roll it back. What it must do is *say so*,
    // rather than reporting success for a change that did not take effect —
    // that is the difference between "restart to apply" and "applied".
    let reload = match state.pki.trust_anchor_reloader.as_ref() {
        Some(reloader) => reloader.reload().await,
        None => Ok(None),
    };

    enum Applied {
        Now,
        NoListener,
        Failed,
    }
    let (restart_required, trusted_anchors, outcome) = match reload {
        Ok(Some(count)) => (false, Some(count), Applied::Now),
        Ok(None) => (true, None, Applied::NoListener),
        Err(e) => {
            // The anchor set on the listener is unchanged — the replacement is
            // built completely before anything is swapped — so the deployment
            // is still verifying clients exactly as it was a moment ago.
            tracing::error!(
                ca_certificate_id = %updated.id,
                error = %e,
                "trust anchor flag saved but the live reload failed; the listener \
                 is unchanged and the reload is tried again"
            );
            (true, None, Applied::Failed)
        }
    };

    let operator_bundle = state
        .pki
        .trust_anchor_reloader
        .as_ref()
        .is_some_and(|reloader| reloader.reads_operator_bundle());
    let trusted = trusted_anchors.unwrap_or_default();
    let message = match (updated.mtls_trust_anchor, outcome) {
        // H-142: the flag decides nothing for a listener that reads the
        // operator's own bundle, whether or not the re-read succeeded.
        (true, _) if operator_bundle => {
            "The flag is saved, but it does not change what this server's HTTPS listener \
             trusts: the listener reads the bundle configured in \
             AXIAM__SERVER__TLS__CLIENT_CA_PATH. Certificates this CA issued are \
             accepted there only if that bundle holds the CA."
                .to_string()
        }
        (false, _) if operator_bundle => {
            "The flag is removed, but it does not change what this server's HTTPS \
             listener trusts: the listener reads the bundle configured in \
             AXIAM__SERVER__TLS__CLIENT_CA_PATH. If that bundle holds this CA, \
             certificates it issued are still accepted until you take it out of the \
             bundle and change a flag or restart."
                .to_string()
        }
        (true, Applied::Now) => format!(
            "This CA is now in the mTLS client trust store. Clients presenting a \
             certificate it issued are verified by TLS itself, on connections \
             opened from now on; other replicas follow shortly. {trusted} CA(s) are \
             trusted."
        ),
        (false, Applied::Now) => format!(
            "This CA is no longer in the mTLS client trust store. Certificates it \
             issued no longer authenticate a client on connections opened from \
             now on; other replicas follow shortly, and established connections keep \
             the verifier they handshook with. {trusted} CA(s) remain trusted."
        ),
        (_, Applied::Failed) => "The change is saved, but it could not be applied to the running \
             listener, which keeps the CAs it trusted before. The server tries again by \
             itself; its log says why it failed."
            .to_string(),
        (true, Applied::NoListener) => "This CA will be added to the mTLS client trust store when \
             the server next starts with a listener that verifies clients. Clients \
             presenting a certificate it issued will then be verified by TLS itself."
            .to_string(),
        (false, Applied::NoListener) => "This CA will be removed from the mTLS client trust store \
             when the server next starts. Certificates it issued will no longer \
             authenticate a client."
            .to_string(),
    };

    Ok(HttpResponse::Ok().json(MtlsTrustAnchorResponse {
        ca_certificate_id: updated.id,
        mtls_trust_anchor: updated.mtls_trust_anchor,
        restart_required,
        trusted_anchors,
        message,
    }))
}

// ---------------------------------------------------------------------------
// Tenant signing CAs
// ---------------------------------------------------------------------------
//
// An organization CA is a trust anchor: long-lived, widely distributed, and
// painful to replace. Issuing every tenant's leaves straight from it means one
// tenant's compromised issuance is the whole estate's problem, and rotating it
// is a co-ordinated change at every relying party.
//
// A tenant signing CA is the intermediate that fixes that. It is created
// beneath an organization CA, constrained to a path length of zero, and is what
// `POST /api/v1/certificates` names as its `issuer_ca_id` for that tenant's
// users, services and devices. Revoking it revokes exactly one tenant's
// issuance and touches nothing else.
//
// Two ways to get one, and they differ in where the private key is:
//
// * **Generate** — AXIAM (or, under `vault_pki`, Vault) makes the key. It goes
//   to the configured custodian: Vault's PKI engine, Vault's KV engine, or
//   encrypted into the row. The key is returned once, if there is one to
//   return, and AXIAM can issue against the CA thereafter.
// * **Sign a CSR** — the tenant makes the key elsewhere and sends only a
//   PKCS#10 request. Nothing is returned once, because nothing was generated
//   here, and the row records custody `External`: AXIAM has issued a
//   certificate and holds no means of using it.

/// Body of `POST .../tenants/{tenant_id}/signing-cas`.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct CreateIntermediateCaRequest {
    /// The organization CA that signs it.
    pub parent_ca_id: Uuid,
    /// The signing CA's common name, e.g. `ACME R&D Signing CA`.
    ///
    /// A **common name**, not a distinguished name. A single `CN=` prefix is
    /// accepted and stripped; anything else containing `=` is refused with
    /// `400`.
    pub subject: String,
    pub key_algorithm: KeyAlgorithm,
    /// Validity duration in days, capped to the parent's own expiry.
    pub validity_days: u32,
}

/// Body of `POST .../tenants/{tenant_id}/signing-cas/sign-csr`.
///
/// Deliberately carries no key algorithm: it is the CSR's, read out of the
/// request, because a caller who could state it separately could state one the
/// key does not have.
#[derive(Deserialize, utoipa::ToSchema)]
pub struct SignIntermediateCsrRequest {
    /// The organization CA that signs it.
    pub parent_ca_id: Uuid,
    /// PEM-encoded PKCS#10 certificate signing request.
    pub csr_pem: String,
    /// Validity duration in days, capped to the parent's own expiry.
    pub validity_days: u32,
}

/// A CSR discloses nothing secret, but it is bulky enough to bury a tracing
/// span; elided rather than printed.
impl std::fmt::Debug for SignIntermediateCsrRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignIntermediateCsrRequest")
            .field("parent_ca_id", &self.parent_ca_id)
            .field("csr_pem", &format_args!("[{} bytes]", self.csr_pem.len()))
            .field("validity_days", &self.validity_days)
            .finish()
    }
}

/// `POST /api/v1/organizations/{org_id}/tenants/{tenant_id}/signing-cas`
///
/// Create a tenant signing CA beneath one of the organization's CAs, with the
/// key generated by whoever the deployment's custodian is. The private key is
/// returned exactly once — and not at all under `vault_pki`, where it was born
/// inside Vault and no API exports it.
#[utoipa::path(
    post,
    path = "/api/v1/organizations/{org_id}/tenants/{tenant_id}/signing-cas",
    tag = "ca-certificates",
    params(
        ("org_id" = Uuid, Path, description = "Organization ID"),
        ("tenant_id" = Uuid, Path, description = "Tenant ID"),
    ),
    request_body = CreateIntermediateCaRequest,
    responses(
        (status = 409, description = "`already_exists`: a certificate with this issuer and serial number is already stored"),
        (status = 503, description = "`service_unavailable`: no crypto permit was free within the bounded wait; nothing was written. Retry later; the answer carries no `reason_code`"),
        (status = 201, description = "Tenant signing CA created",
         body = GeneratedCaCertificate),
        (status = 400, description = "The parent CA is revoked, expired, holds no key, \
                                      or is itself a tenant signing CA"),
        (status = 404, description = "The organization has no such tenant, or no such parent CA"),
    ),
    security(("bearer" = []))
)]
pub async fn generate_intermediate<C: Connection + Clone>(
    user: AuthenticatedUser,
    authz: AuthzData,
    path: web::Path<(Uuid, Uuid)>,
    state: web::Data<AppState<C>>,
    body: web::Json<CreateIntermediateCaRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("ca_certificates:generate", Uuid::nil())
        .check(&user, authz.get_ref().as_ref())
        .await?;
    let (org_id, tenant_id) = path.into_inner();
    require_own_org(&user, org_id)?;
    // Organization-level action: the caller must live in the organization
    // scope, not merely belong to the organization. See `handlers::org_scope`.
    //
    // The per-TENANT form, because this one names a tenant. The organization's
    // CA does the signing, but what comes out belongs to `tenant_id` alone — so
    // an organization-level account restricted to that tenant is exactly who
    // should be able to do it, and the unrestricted form would refuse the
    // administrator the tenant was given one for.
    crate::handlers::org_scope::require_organization_principal_for_tenant(
        &user,
        state.get_ref(),
        authz.get_ref().as_ref(),
        tenant_id,
        "ca_certificates:generate",
        // SA-13 (OD-13c): it writes into the tenant — refused while suspended.
        crate::handlers::org_scope::TenantAction::Write,
    )
    .await?;

    let req = body.into_inner();
    let result = state
        .pki
        .ca_service
        .generate_intermediate(CreateIntermediateCa {
            organization_id: org_id,
            tenant_id,
            parent_ca_id: req.parent_ca_id,
            subject: req.subject,
            key_algorithm: req.key_algorithm,
            validity_days: req.validity_days,
        })
        .await?;
    Ok(HttpResponse::Created().json(result))
}

/// `POST /api/v1/organizations/{org_id}/tenants/{tenant_id}/signing-cas/sign-csr`
///
/// Sign a certificate signing request the tenant produced elsewhere. The
/// response has no `private_key_pem` because the key never reached AXIAM: it is
/// wherever the CSR was made, and that is the point of this endpoint rather
/// than a shortcoming of it.
#[utoipa::path(
    post,
    path = "/api/v1/organizations/{org_id}/tenants/{tenant_id}/signing-cas/sign-csr",
    tag = "ca-certificates",
    params(
        ("org_id" = Uuid, Path, description = "Organization ID"),
        ("tenant_id" = Uuid, Path, description = "Tenant ID"),
    ),
    request_body = SignIntermediateCsrRequest,
    responses(
        (status = 409, description = "`already_exists`: a certificate with this issuer and serial number is already stored"),
        (status = 503, description = "`service_unavailable`: no crypto permit was free within the bounded wait; nothing was written. Retry later; the answer carries no `reason_code`"),
        (status = 201, description = "CSR signed as a tenant signing CA", body = CaCertificate),
        (status = 400, description = "The request is not a valid PKCS#10 CSR, its signature \
                                      does not verify, its key is outside AXIAM's policy \
                                      (Ed25519, ECDSA P-384 or P-521, or RSA with a modulus of \
                                      at least 4096 bits), its common name contains `=`, under \
                                      a `vault_pki` parent it states a `C` that is not one \
                                      two-letter code in capitals, an `O` other than the \
                                      organization's name, an `OU` other than the tenant's \
                                      name, or either of them starting with `system:` (under \
                                      other parents those are dropped), or the parent CA cannot sign"),
        (status = 404, description = "The organization has no such tenant, or no such parent CA"),
    ),
    security(("bearer" = []))
)]
pub async fn sign_intermediate_csr<C: Connection + Clone>(
    user: AuthenticatedUser,
    authz: AuthzData,
    path: web::Path<(Uuid, Uuid)>,
    state: web::Data<AppState<C>>,
    body: web::Json<SignIntermediateCsrRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("ca_certificates:generate", Uuid::nil())
        .check(&user, authz.get_ref().as_ref())
        .await?;
    let (org_id, tenant_id) = path.into_inner();
    require_own_org(&user, org_id)?;
    // Organization-level action: the caller must live in the organization
    // scope, not merely belong to the organization. See `handlers::org_scope`.
    //
    // The per-TENANT form, because this one names a tenant. The organization's
    // CA does the signing, but what comes out belongs to `tenant_id` alone — so
    // an organization-level account restricted to that tenant is exactly who
    // should be able to do it, and the unrestricted form would refuse the
    // administrator the tenant was given one for.
    crate::handlers::org_scope::require_organization_principal_for_tenant(
        &user,
        state.get_ref(),
        authz.get_ref().as_ref(),
        tenant_id,
        "ca_certificates:generate",
        // SA-13 (OD-13c): it writes into the tenant — refused while suspended.
        crate::handlers::org_scope::TenantAction::Write,
    )
    .await?;

    let req = body.into_inner();
    let names =
        crate::handlers::certificates::subject_names(state.get_ref(), org_id, tenant_id).await?;
    let certificate = state
        .pki
        .ca_service
        .sign_intermediate_csr(
            SignIntermediateCsr {
                organization_id: org_id,
                tenant_id,
                parent_ca_id: req.parent_ca_id,
                csr_pem: req.csr_pem,
                validity_days: req.validity_days,
            },
            &names,
        )
        .await?;
    Ok(HttpResponse::Created().json(certificate))
}

/// `GET /api/v1/organizations/{org_id}/tenants/{tenant_id}/signing-cas`
#[utoipa::path(
    get,
    path = "/api/v1/organizations/{org_id}/tenants/{tenant_id}/signing-cas",
    tag = "ca-certificates",
    params(
        ("org_id" = Uuid, Path, description = "Organization ID"),
        ("tenant_id" = Uuid, Path, description = "Tenant ID"),
        Pagination,
    ),
    responses(
        (status = 200, description = "List of tenant signing CAs",
         body = inline(PaginatedResult<CaCertificate>)),
        (status = 403, description = "The path names another organization, or a tenant other \
                                      than the caller's own that the caller, an \
                                      organization-level principal, does not reach"),
        (status = 404, description = "The organization has no such tenant"),
    ),
    security(("bearer" = []))
)]
pub async fn list_intermediates<C: Connection + Clone>(
    user: AuthenticatedUser,
    authz: AuthzData,
    path: web::Path<(Uuid, Uuid)>,
    state: web::Data<AppState<C>>,
    pagination: web::Query<Pagination>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("ca_certificates:list", Uuid::nil())
        .check(&user, authz.get_ref().as_ref())
        .await?;
    let (org_id, tenant_id) = path.into_inner();
    require_own_org(&user, org_id)?;
    // SA-02 (N9 sibling, review S-5): `org_id == user.org_id` is passed by
    // every principal of the organization, so the path tenant must be bound
    // too. A principal's own tenant is listed as before — a Standard tenant
    // needs its signing CAs' ids to issue under them, and has no other route
    // to them. Any other tenant takes the guard its siblings
    // (`generate_intermediate`, `sign_intermediate_csr`, `tenants::get`) take:
    // an organization principal whose reach covers the tenant.
    if tenant_id != user.principal_tenant_id {
        crate::handlers::org_scope::require_organization_principal_for_tenant(
            &user,
            state.get_ref(),
            authz.get_ref().as_ref(),
            tenant_id,
            "ca_certificates:list",
            crate::handlers::org_scope::TenantAction::Read,
        )
        .await?;
    }

    let result = state
        .pki
        .ca_service
        .list_by_tenant(org_id, tenant_id, pagination.into_inner())
        .await?;
    Ok(HttpResponse::Ok().json(result))
}

/// Refuse a path that names an organization other than the caller's own.
///
/// Every handler in this module applies it, through this one function: this is
/// the whole of the tenancy boundary on these routes, and a copy that drifted
/// would be a copy that let one organization read another's CAs.
fn require_own_org(user: &AuthenticatedUser, org_id: Uuid) -> Result<(), AxiamApiError> {
    super::common::require_own_organization(user, org_id, super::common::OTHER_ORGANIZATION)
}
