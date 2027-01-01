//! Tenant certificate management endpoints.

use actix_web::{HttpRequest, HttpResponse, web};
use axiam_core::error::AxiamError;
use axiam_core::models::audit::{AuditOutcome, CreateAuditLogEntry};
use axiam_core::models::certificate::{
    BindCertificate, Certificate, CertificateStatus, CertificateType, CreateCertificate,
    GeneratedCertificate, KeyAlgorithm, SignCertificateCsr, SubjectAltName,
};
use axiam_core::models::tenant::TenantKind;
use axiam_core::models::tenant_settings::bounded_validity_days;
use axiam_core::repository::{
    AuditLogRepository, CertificateRepository, OrganizationRepository as _, PaginatedResult,
    Pagination, TenantRepository,
};
use axiam_pki::cert::DEFAULT_LEAF_CERT_VALIDITY_DAYS;
use serde::Deserialize;
use surrealdb::Connection;
use uuid::Uuid;

use crate::AuthenticatedPrincipal;
use crate::authz::{AuthzData, RequirePermission};
use crate::error::AxiamApiError;
use crate::extractors::body::DeferredJson;
use crate::extractors::client_info::client_ip;
use crate::handlers::org_scope::is_organization_principal;
use crate::read_or_return;
use crate::state::AppState;
use axiam_pki::{CustodianRevocation, IssuingScope, SubjectNames};

// -----------------------------------------------------------------------
// Request / response types (CQ-B25)
// -----------------------------------------------------------------------

fn default_key_algorithm() -> KeyAlgorithm {
    KeyAlgorithm::EcdsaP384
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct CreateCertificateRequest {
    pub issuer_ca_id: Uuid,
    /// The certificate's common name, e.g. `device-001`: a bare name or one
    /// `CN=` component, at most 64 characters (RFC 5280 `ub-common-name`),
    /// printable — a control character, tab or line break, an invisible or
    /// bidirectional formatting character, or two spaces in a row is refused
    /// with `400`. A name that is to be written into another system's
    /// configuration (a FreeRADIUS table, an ACL) should match
    /// `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`.
    pub subject: String,
    pub cert_type: CertificateType,
    /// `EcdsaP384` when omitted. `Ed25519` can still be chosen, but NIST
    /// disallows it for new signatures after 2027-12-31.
    #[serde(default = "default_key_algorithm")]
    pub key_algorithm: KeyAlgorithm,
    /// Validity duration in days, at most the tenant's cap. Without it the
    /// tenant's `default_cert_validity_days` applies, held to that cap.
    #[serde(default)]
    pub validity_days: Option<u32>,
    pub metadata: Option<serde_json::Value>,
    /// The names a `Server` certificate is issued for, as
    /// `[{"dns": "api.lakeside.internal"}, {"ip": "10.0.0.5"}]`. Required for
    /// `cert_type: Server` and refused for every other type. Each name, and
    /// the common name, must be admitted by the tenant's effective
    /// `server_cert_allowed_names`, which is empty — refusing every `Server`
    /// request — until an organization administrator lists names.
    #[serde(default)]
    pub subject_alt_names: Option<Vec<SubjectAltName>>,
    /// The user account a `User` certificate is issued for (#533), returned as
    /// the certificate's `user_id`. Optional; accepted only for
    /// `cert_type: User`, and it must name a user of this tenant that has not
    /// been deleted or erased. A `metadata.user_id` in the same request must
    /// agree with it. Revoking the account's certificates — directory linking,
    /// deletion, erasure — matches on it.
    #[serde(default)]
    pub user_id: Option<Uuid>,
}

/// #533 — the half of a leaf's user binding that needs the tenant's users:
/// `user_id`, when given, names an account of the tenant being acted on that
/// still exists. Refused as a validation error (`400`) rather than `404`, which
/// on these routes already means "no such issuing CA within reach".
///
/// Run after [`axiam_pki::cert::check_user_binding`] has had its say, so a
/// `user_id` on the wrong type is refused for that reason without a read.
async fn check_bound_user<C: Connection + Clone>(
    cert_type: &CertificateType,
    user_id: Option<Uuid>,
    metadata: Option<&serde_json::Value>,
    principal: &AuthenticatedPrincipal,
    state: &AppState<C>,
) -> Result<(), AxiamApiError> {
    axiam_pki::cert::check_user_binding(cert_type, user_id, metadata)?;
    let Some(user_id) = user_id else {
        return Ok(());
    };
    if bound_user_is_live(state, principal.tenant_id, user_id).await? {
        Ok(())
    } else {
        Err(unbound_user_refused())
    }
}

/// The refusal of a `user_id` that names no live account of the tenant.
fn unbound_user_refused() -> AxiamApiError {
    AxiamApiError(AxiamError::Validation {
        message: "user_id does not name a user of this tenant".into(),
    })
}

/// Whether `user_id` names an account of `tenant_id` that is neither deleted
/// nor erased (#533). A read that fails for any reason but "no such user" is
/// an error, never an answer.
async fn bound_user_is_live<C: Connection + Clone>(
    state: &AppState<C>,
    tenant_id: Uuid,
    user_id: Uuid,
) -> Result<bool, AxiamError> {
    use axiam_core::models::user::UserStatus;
    use axiam_core::repository::UserRepository as _;
    match state.user_repo.get_by_id(tenant_id, user_id).await {
        Ok(user) => Ok(!matches!(
            user.status,
            UserStatus::Deleted | UserStatus::Anonymized
        )),
        Err(AxiamError::NotFound { .. }) => Ok(false),
        Err(error) => Err(error),
    }
}

/// R101W1-09 (b) — the half of the user binding that runs after the
/// certificate exists.
///
/// [`check_bound_user`] reads the account before the certificate is made, and
/// an administrator's deletion can land between that read and the row being
/// stored: the deletion's revocation then ran before there was a row to
/// revoke, and the new certificate would stay active, bound to a deleted
/// account. So the account is read again once the row exists. When it is gone,
/// or cannot be read, the new certificate is revoked — dated, on its issuer's
/// list, and forwarded to Vault as any revocation is — and the request answers
/// what the first check would have: the `400` for an account that is gone, the
/// read's own error otherwise. Nothing of the issuance reaches the caller: a
/// generated private key is not returned for a certificate that was revoked
/// before anyone held it.
///
/// With the deletion's second revocation by binding, after its tombstone
/// (`handlers::users::delete`), this closes the window: a row stored before
/// that pass is revoked by it, and a row stored after it reads the account
/// back as deleted here.
async fn revoke_unless_bound_user_lives<C: Connection + Clone>(
    bound_user: Option<Uuid>,
    certificate_id: Uuid,
    principal: &AuthenticatedPrincipal,
    state: &AppState<C>,
    http_req: &HttpRequest,
) -> Result<(), AxiamApiError> {
    let Some(user_id) = bound_user else {
        return Ok(());
    };
    let refusal = match bound_user_is_live(state, principal.tenant_id, user_id).await {
        Ok(true) => return Ok(()),
        Ok(false) => unbound_user_refused(),
        Err(error) => error.into(),
    };
    match state
        .pki
        .cert_service
        .revoke(principal.tenant_id, certificate_id)
        .await
    {
        Ok(custodian) => {
            tracing::warn!(
                tenant_id = %principal.tenant_id,
                certificate_id = %certificate_id,
                user_id = %user_id,
                "the account a certificate was issued for was deleted during the issuance; \
                 the certificate is revoked and not returned"
            );
            audit_pending_vault_revocation(
                state,
                principal,
                certificate_id,
                custodian,
                client_ip(http_req),
            )
            .await;
            Err(refusal)
        }
        Err(error) => {
            tracing::error!(
                tenant_id = %principal.tenant_id,
                certificate_id = %certificate_id,
                user_id = %user_id,
                %error,
                "a certificate issued for an account deleted during the issuance could not be \
                 revoked; revoke it by id"
            );
            Err(error.into())
        }
    }
}

/// The acting tenant's effective `server_cert_allowed_names` — read only for a
/// `Server` request, so every other request makes exactly the calls it made
/// before S-7 (I1). A failed read is an error, never an empty list read as
/// "nothing is allowed" or a missing one read as "anything is": the fence has
/// to be answered from the stored policy or not at all.
async fn server_names_for<C: Connection + Clone>(
    cert_type: &CertificateType,
    principal: &AuthenticatedPrincipal,
    state: &AppState<C>,
) -> Result<Vec<String>, AxiamApiError> {
    if *cert_type != CertificateType::Server {
        return Ok(Vec::new());
    }
    let settings = axiam_core::repository::SettingsRepository::get_effective_settings(
        &state.settings_repo,
        principal.org_id,
        principal.tenant_id,
    )
    .await?;
    Ok(settings.certificate.server_cert_allowed_names)
}

/// The issuing scope this caller acts with on both leaf paths.
///
/// [`IssuingScope::Organization`] only for a human principal whose own record
/// lives in the organization's reserved scope; everyone else — every service
/// account included — is [`IssuingScope::Tenant`] and is confined to the
/// signing CA of the tenant being acted on. The tenant being acted on is
/// `principal.tenant_id`, which is the caller's own tenant unless it named
/// another through `X-Axiam-Tenant` and was allowed to — which only an
/// organization-level principal, person or machine, can be.
async fn issuing_scope<C: Connection + Clone>(
    principal: &AuthenticatedPrincipal,
    state: &AppState<C>,
) -> IssuingScope {
    if is_organization_principal(principal, state).await {
        IssuingScope::Organization
    } else {
        IssuingScope::Tenant
    }
}

/// What a leaf issuance (`generate` or `sign_csr`) establishes before it
/// asks the certificate service.
struct Preflight {
    /// The server names a `Server` certificate may carry (empty otherwise).
    server_names: Vec<String>,
    /// The longest validity this tenant may issue: the deployment's cap (the
    /// `max_certificate_validity_days` metadata key, 365 days without one),
    /// lowered by the `max_cert_validity_days` setting.
    max_validity: Option<u32>,
    /// What a request naming no `validity_days` gets: the
    /// `default_cert_validity_days` setting, held to the cap.
    default_validity: u32,
    /// Which CAs of the organization this call can reach.
    scope: IssuingScope,
}

/// The checks shared by `generate` and `sign_csr`, in their order: the bound
/// user (see [`check_bound_user`]), the permitted server names, the tenant's
/// validity cap, then the issuing scope.
///
/// The scope is the caller's own tenant's signing CA always, the organization
/// CA only for a principal that lives in the organization scope — resolved from
/// the caller's own record, never from the body (DF-017).
async fn preflight<C: Connection + Clone>(
    cert_type: &CertificateType,
    user_id: Option<Uuid>,
    metadata: Option<&serde_json::Value>,
    principal: &AuthenticatedPrincipal,
    state: &AppState<C>,
) -> Result<Preflight, AxiamApiError> {
    check_bound_user(cert_type, user_id, metadata, principal, state).await?;
    let server_names = server_names_for(cert_type, principal, state).await?;

    // Read tenant-level max_certificate_validity_days from metadata
    let tenant = state.tenant_repo.get_by_id(principal.tenant_id).await?;
    let metadata_cap = tenant
        .metadata
        .get("max_certificate_validity_days")
        .and_then(|v| v.as_u64())
        .map_or(DEFAULT_LEAF_CERT_VALIDITY_DAYS, |v| v as u32);
    // #1166: the settings only ever lower it. A failed read refuses the
    // request rather than issue for longer than the tenant allows.
    let certificate = axiam_core::repository::SettingsRepository::get_effective_settings(
        &state.settings_repo,
        principal.org_id,
        principal.tenant_id,
    )
    .await?
    .certificate;
    let cap = bounded_validity_days(certificate.max_cert_validity_days, metadata_cap);
    let default_validity = bounded_validity_days(certificate.default_cert_validity_days, cap);

    let scope = issuing_scope(principal, state).await;
    Ok(Preflight {
        server_names,
        max_validity: Some(cap),
        default_validity,
        scope,
    })
}

/// `POST /api/v1/certificates`
#[utoipa::path(
    post,
    path = "/api/v1/certificates",
    tag = "certificates",
    request_body = CreateCertificateRequest,
    responses(
        (status = 409, description = "`already_exists`: a certificate with this issuer and serial number is already stored"),
        (status = 503, description = "`service_unavailable`: no crypto permit was free within the bounded wait; nothing was written. Retry later; the answer carries no `reason_code`"),
        (status = 201, description = "Certificate generated",
         body = GeneratedCertificate),
        (status = 400, description = "Invalid request: the subject is not a common name, the \
                                      validity exceeds a cap, or the names are refused — \
                                      `subject_alt_names` on a type other than `Server`, a \
                                      `Server` request with none, or a SAN or common name not \
                                      admitted by the tenant's `server_cert_allowed_names` \
                                      (empty by default, which refuses every `Server` request), \
                                      or `user_id` is refused — on a type other than `User`, \
                                      naming no user of this tenant (or a deleted one), or \
                                      disagreeing with `metadata.user_id`"),
        (status = 404, description = "No such issuing CA within this caller's reach: it \
                                      belongs to another organization, to another tenant, \
                                      or is the organization CA and the caller is not an \
                                      organization principal"),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn generate<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    body: DeferredJson<CreateCertificateRequest>,
    http_req: HttpRequest,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("certificates:generate", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let req = read_or_return!(body).into_inner();
    let requested_validity = req.validity_days;
    let input = CreateCertificate {
        tenant_id: principal.tenant_id,
        issuer_ca_id: req.issuer_ca_id,
        subject: req.subject,
        cert_type: req.cert_type,
        key_algorithm: req.key_algorithm,
        // Filled in once the tenant's default is known.
        validity_days: 0,
        metadata: req.metadata,
        subject_alt_names: req.subject_alt_names.unwrap_or_default(),
        user_id: req.user_id,
    };
    let Preflight {
        server_names,
        max_validity,
        default_validity,
        scope,
    } = preflight(
        &input.cert_type,
        input.user_id,
        input.metadata.as_ref(),
        &principal,
        state.get_ref(),
    )
    .await?;

    let input = CreateCertificate {
        validity_days: requested_validity.unwrap_or(default_validity),
        ..input
    };
    let bound_user = input.user_id;
    let result = state
        .pki
        .cert_service
        .generate(principal.org_id, scope, input, max_validity, &server_names)
        .await?;
    // R101W1-09 (b): the account may have been deleted since the check; the
    // key goes nowhere if it was.
    revoke_unless_bound_user_lives(
        bound_user,
        result.certificate.id,
        &principal,
        state.get_ref(),
        &http_req,
    )
    .await?;
    Ok(HttpResponse::Created().json(result))
}

/// Body of `POST /api/v1/certificates/sign-csr`.
///
/// No `subject` and no `key_algorithm`: both are read out of the CSR, which is
/// the only place they can be stated without the row and the certificate being
/// able to disagree. No key is returned, so there is no key field anywhere on
/// this exchange. The CSR's common name meets the rules of `subject` on
/// `POST /api/v1/certificates` (printable, at most 64 characters) and is
/// refused, not rewritten, when it does not. So does the value of every other
/// attribute of the CSR's subject, and a subject with more than one common
/// name is refused.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct SignCertificateCsrRequest {
    pub issuer_ca_id: Uuid,
    /// PEM-encoded PKCS#10 request — a `BEGIN CERTIFICATE REQUEST` block. The
    /// legacy OpenSSL `BEGIN NEW CERTIFICATE REQUEST` header is not accepted.
    pub csr_pem: String,
    pub cert_type: CertificateType,
    /// See [`CreateCertificateRequest::validity_days`].
    #[serde(default)]
    pub validity_days: Option<u32>,
    pub metadata: Option<serde_json::Value>,
    /// See [`CreateCertificateRequest::subject_alt_names`]. Stated here and
    /// never in the CSR, which is still refused if it requests a
    /// `subjectAltName`. Under a CA whose key is held by `vault_pki` a `Server`
    /// request on this path is refused; use `POST /api/v1/certificates`.
    #[serde(default)]
    pub subject_alt_names: Option<Vec<SubjectAltName>>,
    /// See [`CreateCertificateRequest::user_id`].
    #[serde(default)]
    pub user_id: Option<Uuid>,
}

/// The names a CSR's `O` and `OU` are held to for a certificate of `tenant_id`
/// (H-056). The organization's own scope is no tenant, so it admits no `OU`.
pub(crate) async fn subject_names<C: Connection + Clone>(
    state: &AppState<C>,
    org_id: Uuid,
    tenant_id: Uuid,
) -> Result<SubjectNames, AxiamApiError> {
    let organization = state.org_repo.get_by_id(org_id).await?;
    let tenant = state.tenant_repo.get_by_id(tenant_id).await?;
    Ok(SubjectNames {
        organization: Some(organization.name),
        tenant: (tenant.organization_id == org_id && tenant.kind == TenantKind::Standard)
            .then_some(tenant.name),
    })
}

/// `POST /api/v1/certificates/sign-csr`
///
/// Issue an end-entity certificate for a key AXIAM never sees. The subscriber's
/// private key is generated by whoever made the CSR — an offline ceremony, an
/// HSM, a device's secure element — and crosses the wire in neither direction.
///
/// `certificates:generate`, and not a permission of its own: a caller allowed
/// to mint a certificate under a CA is allowed to mint one for a key they
/// already hold, and this path is strictly the less powerful of the two
/// because no key material is produced or returned. The signing-CA twin,
/// `signing-cas/sign-csr`, sets the same precedent with
/// `ca_certificates:generate`.
///
/// Responds `201` with a [`Certificate`] — not a `GeneratedCertificate`, whose
/// `private_key_pem` would be a field that is always absent.
#[utoipa::path(
    post,
    path = "/api/v1/certificates/sign-csr",
    tag = "certificates",
    request_body = SignCertificateCsrRequest,
    responses(
        (status = 409, description = "`already_exists`: a certificate with this issuer and serial number is already stored"),
        (status = 503, description = "`service_unavailable`: no crypto permit was free within the bounded wait; nothing was written. Retry later; the answer carries no `reason_code`"),
        (status = 201, description = "Certificate issued from the request. Carries no \
                                      private key: there is none, which is the point.",
         body = Certificate),
        (status = 400, description = "The request is not a PEM PKCS#10 CSR, its signature \
                                      does not verify against the public key it carries, its \
                                      key is outside AXIAM's policy (Ed25519, ECDSA P-384 or \
                                      P-521, or RSA with a modulus of at least 4096 bits), its \
                                      subject has no common name, more than one, or a value \
                                      that is not acceptable text, its common name contains \
                                      `=`, under a `vault_pki` CA it states a `C` that is not \
                                      one two-letter code in capitals, an `O` other than the \
                                      organization's name, an `OU` other than the tenant's \
                                      name, either of them starting with `system:`, or any \
                                      attribute but these, `L`, `ST` and `street` \
                                      (`serialNumber`, `UID`, `emailAddress`, `DC`, ...; under \
                                      other CAs all of those are dropped), it requests any \
                                      extension \
                                      other than `basicConstraints` and a \
                                      `subjectKeyIdentifier` naming its own key, the validity \
                                      exceeds the tenant cap, the \
                                      825-day hard cap, or the issuer's own expiry, or the \
                                      names are refused (see `POST /api/v1/certificates`; a \
                                      `Server` request is also refused under a `vault_pki` CA), \
                                      or `user_id` is refused (as on \
                                      `POST /api/v1/certificates`)"),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Forbidden — `certificates:generate` required"),
        (status = 404, description = "No such issuing CA within this caller's reach: it \
                                      belongs to another organization, to another tenant, \
                                      or is the organization CA and the caller is not an \
                                      organization principal"),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn sign_csr<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    body: DeferredJson<SignCertificateCsrRequest>,
    http_req: HttpRequest,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("certificates:generate", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let req = read_or_return!(body).into_inner();
    let requested_validity = req.validity_days;
    let input = SignCertificateCsr {
        // From the authenticated context, never from the body (T-98).
        tenant_id: principal.tenant_id,
        issuer_ca_id: req.issuer_ca_id,
        csr_pem: req.csr_pem,
        cert_type: req.cert_type,
        // Filled in once the tenant's default is known.
        validity_days: 0,
        metadata: req.metadata,
        subject_alt_names: req.subject_alt_names.unwrap_or_default(),
        user_id: req.user_id,
    };
    // The same checks, tenant cap and issuing scope `generate` uses.
    let Preflight {
        server_names,
        max_validity,
        default_validity,
        scope,
    } = preflight(
        &input.cert_type,
        input.user_id,
        input.metadata.as_ref(),
        &principal,
        state.get_ref(),
    )
    .await?;

    let input = SignCertificateCsr {
        validity_days: requested_validity.unwrap_or(default_validity),
        ..input
    };
    let bound_user = input.user_id;
    let names = subject_names(state.get_ref(), principal.org_id, principal.tenant_id).await?;
    let certificate = state
        .pki
        .cert_service
        .sign_csr(
            principal.org_id,
            scope,
            input,
            max_validity,
            &server_names,
            &names,
        )
        .await?;
    // R101W1-09 (b), as for `generate`.
    revoke_unless_bound_user_lives(
        bound_user,
        certificate.id,
        &principal,
        state.get_ref(),
        &http_req,
    )
    .await?;
    Ok(HttpResponse::Created().json(certificate))
}

/// `GET /api/v1/certificates`
/// A certificate plus the service account it authenticates, if any.
///
/// The binding is a `cert_bound_to` graph edge, so it appeared on neither the
/// certificate row nor the service account row and the admin UI had nothing to
/// render — which is why it was "almost impossible to understand if a
/// certificate was bound to the service account or not". You could perform the
/// binding and then find no trace of it anywhere in the product.
///
/// A response wrapper rather than a field on
/// [`axiam_core::models::certificate::Certificate`]: the domain type describes
/// what a certificate *is*, and what it happens to be attached to is a fact
/// about the graph. Flattened on the wire, so a client that already parses a
/// certificate keeps working and simply gains a field.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct CertificateWithBinding {
    #[serde(flatten)]
    pub certificate: Certificate,
    /// The service account this certificate authenticates, or `null`.
    pub bound_service_account_id: Option<Uuid>,
}

impl CertificateWithBinding {
    fn attach(
        certificates: Vec<Certificate>,
        bindings: &std::collections::HashMap<Uuid, Uuid>,
    ) -> Vec<Self> {
        certificates
            .into_iter()
            .map(|certificate| Self {
                bound_service_account_id: bindings.get(&certificate.id).copied(),
                certificate,
            })
            .collect()
    }
}

#[utoipa::path(
    get,
    path = "/api/v1/certificates",
    tag = "certificates",
    params(Pagination),
    responses(
        (status = 200, description = "List of certificates",
         body = inline(PaginatedResult<CertificateWithBinding>)),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn list<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    pagination: web::Query<Pagination>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("certificates:list", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let result = state
        .pki
        .cert_service
        .list(principal.tenant_id, pagination.into_inner())
        .await?;

    // One extra query for the whole page, not one per row — see
    // `CertificateRepository::bound_service_accounts` for why the per-row form
    // is what kept this off the page in the first place.
    let ids: Vec<Uuid> = result.items.iter().map(|c| c.id).collect();
    let bindings = {
        use axiam_core::repository::CertificateRepository as _;
        state.pki.cert_repo.bound_service_accounts(&ids).await?
    };

    Ok(HttpResponse::Ok().json(PaginatedResult {
        items: CertificateWithBinding::attach(result.items, &bindings),
        total: result.total,
        offset: result.offset,
        limit: result.limit,
    }))
}

/// `GET /api/v1/certificates/{id}`
#[utoipa::path(
    get,
    path = "/api/v1/certificates/{id}",
    tag = "certificates",
    params(("id" = Uuid, Path, description = "Certificate ID")),
    responses(
        (status = 200, description = "Certificate found", body = Certificate),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn get<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    path: web::Path<Uuid>,
    state: web::Data<AppState<C>>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("certificates:get", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let id = path.into_inner();
    let result = state.pki.cert_service.get(principal.tenant_id, id).await?;
    Ok(HttpResponse::Ok().json(result))
}

/// Audit action: a certificate was revoked in AXIAM, but the Vault PKI engine
/// that signed it (`vault_pki` custody) could not be told, so Vault's list
/// does not name it yet; the cleanup job retries (T-470).
pub const AUDIT_VAULT_REVOCATION_PENDING: &str = "certificate.vault_revocation_pending";

/// `POST /api/v1/certificates/{id}/revoke`
///
/// Under a CA whose key Vault's PKI engine holds, the certificate is revoked in
/// Vault as well, so Vault's own revocation list names it (T-470). A Vault that
/// refuses or cannot be reached does not undo or fail the revocation: it is
/// recorded (`certificate.vault_revocation_pending`) and retried by the cleanup
/// job.
#[utoipa::path(
    post,
    path = "/api/v1/certificates/{id}/revoke",
    tag = "certificates",
    params(("id" = Uuid, Path, description = "Certificate ID")),
    responses(
        (status = 200, description = "Certificate revoked"),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn revoke<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    path: web::Path<Uuid>,
    http_req: HttpRequest,
    state: web::Data<AppState<C>>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("certificates:revoke", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let id = path.into_inner();
    let custodian = state
        .pki
        .cert_service
        .revoke(principal.tenant_id, id)
        .await?;
    audit_pending_vault_revocation(
        state.get_ref(),
        &principal,
        id,
        custodian,
        client_ip(&http_req),
    )
    .await;
    Ok(HttpResponse::Ok().json(serde_json::json!({"status": "revoked"})))
}

/// A revocation Vault did not take ([`CustodianRevocation::Pending`]) is
/// recorded as [`AUDIT_VAULT_REVOCATION_PENDING`] in the caller's tenant, with
/// the sanitised reason; the cleanup job's sweep retries the forward. A failed
/// append is logged, never the request's failure: the revocation stands.
async fn audit_pending_vault_revocation<C: Connection + Clone>(
    state: &AppState<C>,
    principal: &AuthenticatedPrincipal,
    id: Uuid,
    custodian: CustodianRevocation,
    ip_address: Option<String>,
) {
    let CustodianRevocation::Pending { reason } = custodian else {
        return;
    };
    if let Err(error) = state
        .audit_repo
        .append(CreateAuditLogEntry {
            tenant_id: principal.tenant_id,
            actor_id: principal.subject_id,
            actor_type: principal.actor_type(),
            action: AUDIT_VAULT_REVOCATION_PENDING.to_string(),
            resource_id: Some(id),
            outcome: AuditOutcome::Failure,
            ip_address,
            metadata: Some(serde_json::json!({
                "certificate_id": id,
                "reason": axiam_pki::vault_forward::sanitise_reason(&reason),
            })),
            organization_id: None,
        })
        .await
    {
        tracing::error!(
            tenant_id = %principal.tenant_id,
            certificate_id = %id,
            %error,
            "a pending Vault revocation could not be audited"
        );
    }
}

/// `POST /api/v1/service-accounts/{sa_id}/bind-certificate`
#[utoipa::path(
    post,
    path = "/api/v1/service-accounts/{sa_id}/bind-certificate",
    tag = "certificates",
    request_body = BindCertificate,
    params(("sa_id" = Uuid, Path, description = "Service account ID")),
    responses(
        (status = 200, description = "Certificate bound to service account"),
        (status = 400, description = "The certificate cannot authenticate anything: it is not \
                                      Active, it has expired, or it is a `Server` certificate"),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn bind<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    path: web::Path<Uuid>,
    state: web::Data<AppState<C>>,
    body: DeferredJson<BindCertificate>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("certificates:bind", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let sa_id = path.into_inner();
    let input = read_or_return!(body).into_inner();

    // Verify the certificate belongs to the same tenant.
    let cert = state
        .pki
        .cert_repo
        .get_by_id(principal.tenant_id, input.certificate_id)
        .await?;

    // S-7 — a server certificate authenticates nobody, and binding one would
    // make a certificate for a *host name* the credential of a principal. The
    // device-login path refuses it as well; this is the refusal an operator
    // sees, at the moment the mistake is made.
    //
    // An exhaustive match, not `== Server`: the next certificate type that
    // authenticates nobody must be a compile error here rather than a type
    // this door silently accepts (G-2 added `SamlSigning` and found the
    // deny-list shape).
    match cert.cert_type {
        CertificateType::Server => {
            return Err(AxiamApiError(AxiamError::Validation {
                message: "a Server certificate cannot be bound to a service account: it \
                          identifies a host, carries serverAuth only, and cannot authenticate \
                          a client"
                    .into(),
            }));
        }
        CertificateType::SamlSigning => {
            return Err(AxiamApiError(AxiamError::Validation {
                message: "a SamlSigning certificate cannot be bound to a service account: it \
                          signs SAML assertions for the tenant's identity provider and cannot \
                          authenticate a client"
                    .into(),
            }));
        }
        CertificateType::User | CertificateType::Service | CertificateType::Device => {}
    }

    // And that it can actually authenticate anything. A revoked or expired
    // certificate binds happily and then fails every handshake, so the operator
    // sees a service account that is configured for mTLS and cannot connect,
    // with nothing on either record saying why. The admin UI already filters
    // its picker to Active certificates; this is the same rule where it is
    // enforceable, for the API clients that do not go through that picker.
    if cert.status != CertificateStatus::Active {
        return Err(AxiamApiError(AxiamError::Validation {
            message: format!(
                "certificate is {:?} and cannot authenticate a service account",
                cert.status
            ),
        }));
    }
    if cert.not_after <= chrono::Utc::now() {
        return Err(AxiamApiError(AxiamError::Validation {
            message: format!(
                "certificate expired on {} and cannot authenticate a service account",
                cert.not_after.format("%Y-%m-%d")
            ),
        }));
    }

    // Verify the service account belongs to the same tenant.
    use axiam_core::repository::ServiceAccountRepository;
    state
        .service_account_repo
        .get_by_id(principal.tenant_id, sa_id)
        .await?;

    // §5.3 (correction R101W6-03) and H6: placement is the pair (the
    // account's joins, the binding), so binding to an account that holds a
    // `network:join` allow needs `network:grant` at every such node; and no
    // service account binds a certificate to itself.
    let write = axiam_authz::network_gate::NetworkWrite::CertificateBind {
        certificate_id: cert.id,
        service_account_id: sa_id,
    };
    let cleared =
        crate::network_gate::authorize(&principal, authz.get_ref().as_ref(), &state, write).await?;

    // R111W4-02: the binding and its row run as one task, which a client that
    // goes away does not cancel.
    let repo = state.pki.cert_repo.clone();
    let tenant_id = principal.tenant_id;
    let certificate_id = cert.id;
    crate::network_gate::write_and_record(
        &state,
        authz.get_ref(),
        &crate::network_gate::GateActor::principal(&principal),
        write,
        &cleared,
        crate::network_gate::CacheFlush::None,
        async move {
            repo.bind_to_service_account(tenant_id, certificate_id, sa_id)
                .await
        },
    )
    .await?;

    Ok(HttpResponse::Ok().json(serde_json::json!({
        "certificate_id": cert.id,
        "service_account_id": sa_id,
        "status": "bound"
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// P-11 — a new certificate is not Ed25519 unless the caller says so.
    #[test]
    fn the_default_algorithm_outlives_2027() {
        let omitted: CreateCertificateRequest = serde_json::from_value(serde_json::json!({
            "issuer_ca_id": Uuid::nil(), "subject": "d", "cert_type": "Device", "validity_days": 1,
        }))
        .unwrap();
        assert_eq!(omitted.key_algorithm, KeyAlgorithm::EcdsaP384);
    }
}
