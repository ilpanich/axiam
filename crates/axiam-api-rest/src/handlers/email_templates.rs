//! Admin endpoints for the mail templates of organizations and tenants
//! (#1110).
//!
//! Guarded as the mail configuration is
//! ([`super::email_config`]): `email_config:read` for the reads,
//! `email_config:write` for the writes, an organization-level principal of the
//! path's organization, or a caller of the path's tenant. No permission of its
//! own: whoever can set the mail server at a level already sees every mail sent
//! through it.
//!
//! Every read answers with the *effective* texts of a kind, with where they
//! come from: the tenant's own, else the organization's, else the built-in.
//! A save is checked by [`axiam_email::template_check`]; its refusals name the
//! field and the rule and never repeat the submitted text.

use actix_web::{HttpResponse, web};
use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::models::email_template::{EmailTemplate, SetEmailTemplate, TemplateKind};
use axiam_core::repository::EmailTemplateRepository;
use axiam_db::SurrealEmailTemplateRepository;
use axiam_email::template::builtin_template;
use axiam_email::template_check::{
    MAX_BODY_BYTES, check_template, placeholders, required_placeholders,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use surrealdb::Connection;
use uuid::Uuid;

use super::common::{SerdeDetail, require_own_organization, require_own_tenant};
use crate::authz::{AuthzData, RequirePermission};
use crate::error::AxiamApiError;
use crate::extractors::auth::AuthenticatedUser;
use crate::extractors::body::DeferredJson;
use crate::read_or_return;
use crate::state::AppState;

const READ_OTHER_ORGANIZATION: &str = "cannot read email templates for a different organization";
const MODIFY_OTHER_ORGANIZATION: &str =
    "cannot modify email templates for a different organization";
const DELETE_OTHER_ORGANIZATION: &str =
    "cannot delete email templates for a different organization";
const READ_OTHER_TENANT: &str = "cannot read email templates for a different tenant";
const MODIFY_OTHER_TENANT: &str = "cannot modify email templates for a different tenant";
const DELETE_OTHER_TENANT: &str = "cannot delete email templates for a different tenant";

/// The extractor configuration of a save: room for two bodies of the largest
/// size after JSON escaping, and no word of the body in a refusal.
pub fn json_config() -> web::JsonConfig {
    super::common::json_config(4 * MAX_BODY_BYTES, "email template", SerdeDetail::Omitted)
}

/// Where the effective texts of a kind come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum TemplateSource {
    Tenant,
    Organization,
    Builtin,
}

/// The effective mail template of one kind, at one level.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct EmailTemplateView {
    pub kind: TemplateKind,
    pub source: TemplateSource,
    pub subject: String,
    pub html_body: String,
    pub text_body: String,
    /// The `{{name}}` placeholders this mail is given.
    pub placeholders: Vec<String>,
    /// The placeholders a replacement must keep in both bodies.
    pub required_placeholders: Vec<String>,
    /// When the stored texts were last saved; absent for the built-in.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<DateTime<Utc>>,
}

/// The texts of a replacement template.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct SetEmailTemplateRequest {
    pub subject: String,
    pub html_body: String,
    pub text_body: String,
}

/// The level a request addresses.
#[derive(Clone, Copy)]
enum Level {
    Organization(Uuid),
    Tenant { tenant_id: Uuid, org_id: Uuid },
}

fn repository<C: Connection + Clone>(state: &AppState<C>) -> SurrealEmailTemplateRepository<C> {
    SurrealEmailTemplateRepository::new(state.db.clone())
}

fn view(kind: TemplateKind, source: TemplateSource, t: EmailTemplate) -> EmailTemplateView {
    let names = |list: Vec<&str>| list.into_iter().map(str::to_owned).collect();
    EmailTemplateView {
        kind,
        source,
        updated_at: (source != TemplateSource::Builtin).then_some(t.updated_at),
        subject: t.subject,
        html_body: t.html_body,
        text_body: t.text_body,
        placeholders: names(placeholders(kind)),
        required_placeholders: names(required_placeholders(kind)),
    }
}

/// The effective template of `kind` out of the stored rows of both levels, by
/// the order the mail consumer resolves them in.
fn effective(
    kind: TemplateKind,
    tenant: &[EmailTemplate],
    organization: &[EmailTemplate],
) -> EmailTemplateView {
    let of_kind = |rows: &[EmailTemplate]| rows.iter().find(|t| t.kind == kind).cloned();
    if let Some(t) = of_kind(tenant) {
        view(kind, TemplateSource::Tenant, t)
    } else if let Some(t) = of_kind(organization) {
        view(kind, TemplateSource::Organization, t)
    } else {
        view(kind, TemplateSource::Builtin, builtin_template(kind))
    }
}

/// The stored rows that can apply at `level`: the tenant's, then the
/// organization's.
async fn stored<C: Connection + Clone>(
    state: &AppState<C>,
    level: Level,
) -> AxiamResult<(Vec<EmailTemplate>, Vec<EmailTemplate>)> {
    let repo = repository(state);
    Ok(match level {
        Level::Organization(org_id) => (Vec::new(), repo.list_org_templates(org_id).await?),
        Level::Tenant { tenant_id, org_id } => (
            repo.list_tenant_templates(tenant_id).await?,
            repo.list_org_templates(org_id).await?,
        ),
    })
}

async fn list<C: Connection + Clone>(
    state: &AppState<C>,
    level: Level,
) -> Result<HttpResponse, AxiamApiError> {
    let (tenant, organization) = stored(state, level).await?;
    let views: Vec<EmailTemplateView> = TemplateKind::ALL
        .iter()
        .map(|&kind| effective(kind, &tenant, &organization))
        .collect();
    Ok(HttpResponse::Ok().json(views))
}

async fn get<C: Connection + Clone>(
    state: &AppState<C>,
    level: Level,
    kind: TemplateKind,
) -> Result<HttpResponse, AxiamApiError> {
    let (tenant, organization) = stored(state, level).await?;
    Ok(HttpResponse::Ok().json(effective(kind, &tenant, &organization)))
}

async fn set<C: Connection + Clone>(
    state: &AppState<C>,
    level: Level,
    kind: TemplateKind,
    body: SetEmailTemplateRequest,
) -> Result<HttpResponse, AxiamApiError> {
    check_template(kind, &body.subject, &body.html_body, &body.text_body).map_err(
        |violations| AxiamError::Validation {
            message: format!("Invalid email template: {}", violations.join("; ")),
        },
    )?;
    let input = SetEmailTemplate {
        kind,
        subject: body.subject,
        html_body: body.html_body,
        text_body: body.text_body,
    };
    let repo = repository(state);
    let (source, saved) = match level {
        Level::Organization(org_id) => (
            TemplateSource::Organization,
            repo.set_org_template(org_id, input).await?,
        ),
        Level::Tenant { tenant_id, .. } => (
            TemplateSource::Tenant,
            repo.set_tenant_template(tenant_id, input).await?,
        ),
    };
    Ok(HttpResponse::Ok().json(view(kind, source, saved)))
}

async fn delete<C: Connection + Clone>(
    state: &AppState<C>,
    level: Level,
    kind: TemplateKind,
) -> Result<HttpResponse, AxiamApiError> {
    let repo = repository(state);
    match level {
        Level::Organization(org_id) => repo.delete_org_template(org_id, kind).await?,
        Level::Tenant { tenant_id, .. } => repo.delete_tenant_template(tenant_id, kind).await?,
    }
    Ok(HttpResponse::NoContent().finish())
}

// ---------------------------------------------------------------------------
// Organization scope
// ---------------------------------------------------------------------------

/// `GET /api/v1/organizations/{org_id}/email-templates`
#[utoipa::path(
    get,
    path = "/api/v1/organizations/{org_id}/email-templates",
    tag = "email-templates",
    params(("org_id" = Uuid, Path, description = "Organization ID")),
    responses(
        (status = 200, description = "The effective template of every kind",
         body = [EmailTemplateView]),
        (status = 403, description = "The caller is not an organization-level principal of this \
                                      organization with an unrestricted reach, or lacks \
                                      `email_config:read`"),
    ),
    security(("bearer" = []))
)]
pub async fn list_org_email_templates<C: Connection + Clone>(
    user: AuthenticatedUser,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("email_config:read", Uuid::nil())
        .check(&user, authz.get_ref().as_ref())
        .await?;
    crate::handlers::org_scope::require_organization_principal(
        &user,
        state.get_ref(),
        authz.get_ref().as_ref(),
        "email_config:read",
    )
    .await?;
    let org_id = path.into_inner();
    require_own_organization(&user, org_id, READ_OTHER_ORGANIZATION)?;
    list(&state, Level::Organization(org_id)).await
}

/// `GET /api/v1/organizations/{org_id}/email-templates/{kind}`
#[utoipa::path(
    get,
    path = "/api/v1/organizations/{org_id}/email-templates/{kind}",
    tag = "email-templates",
    params(
        ("org_id" = Uuid, Path, description = "Organization ID"),
        ("kind" = TemplateKind, Path, description = "Template kind"),
    ),
    responses(
        (status = 200, description = "The effective template", body = EmailTemplateView),
        (status = 403, description = "The caller is not an organization-level principal of this \
                                      organization with an unrestricted reach, or lacks \
                                      `email_config:read`"),
        (status = 404, description = "No such template kind"),
    ),
    security(("bearer" = []))
)]
pub async fn get_org_email_template<C: Connection + Clone>(
    user: AuthenticatedUser,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<(Uuid, TemplateKind)>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("email_config:read", Uuid::nil())
        .check(&user, authz.get_ref().as_ref())
        .await?;
    crate::handlers::org_scope::require_organization_principal(
        &user,
        state.get_ref(),
        authz.get_ref().as_ref(),
        "email_config:read",
    )
    .await?;
    let (org_id, kind) = path.into_inner();
    require_own_organization(&user, org_id, READ_OTHER_ORGANIZATION)?;
    get(&state, Level::Organization(org_id), kind).await
}

/// `PUT /api/v1/organizations/{org_id}/email-templates/{kind}`
#[utoipa::path(
    put,
    path = "/api/v1/organizations/{org_id}/email-templates/{kind}",
    tag = "email-templates",
    params(
        ("org_id" = Uuid, Path, description = "Organization ID"),
        ("kind" = TemplateKind, Path, description = "Template kind"),
    ),
    request_body = SetEmailTemplateRequest,
    responses(
        (status = 200, description = "The template was saved", body = EmailTemplateView),
        (status = 400, description = "The texts are refused; the message names each field and \
                                      rule"),
        (status = 403, description = "The caller is not an organization-level principal of this \
                                      organization with an unrestricted reach, or lacks \
                                      `email_config:write`"),
        (status = 404, description = "No such template kind"),
    ),
    security(("bearer" = []))
)]
pub async fn set_org_email_template<C: Connection + Clone>(
    user: AuthenticatedUser,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<(Uuid, TemplateKind)>,
    body: DeferredJson<SetEmailTemplateRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("email_config:write", Uuid::nil())
        .check(&user, authz.get_ref().as_ref())
        .await?;
    crate::handlers::org_scope::require_organization_principal(
        &user,
        state.get_ref(),
        authz.get_ref().as_ref(),
        "email_config:write",
    )
    .await?;
    let (org_id, kind) = path.into_inner();
    require_own_organization(&user, org_id, MODIFY_OTHER_ORGANIZATION)?;
    let body = read_or_return!(body);
    set(&state, Level::Organization(org_id), kind, body.into_inner()).await
}

/// `DELETE /api/v1/organizations/{org_id}/email-templates/{kind}`
#[utoipa::path(
    delete,
    path = "/api/v1/organizations/{org_id}/email-templates/{kind}",
    tag = "email-templates",
    params(
        ("org_id" = Uuid, Path, description = "Organization ID"),
        ("kind" = TemplateKind, Path, description = "Template kind"),
    ),
    responses(
        (status = 204, description = "The inherited texts apply again"),
        (status = 403, description = "The caller is not an organization-level principal of this \
                                      organization with an unrestricted reach, or lacks \
                                      `email_config:write`"),
        (status = 404, description = "No such template kind"),
    ),
    security(("bearer" = []))
)]
pub async fn delete_org_email_template<C: Connection + Clone>(
    user: AuthenticatedUser,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<(Uuid, TemplateKind)>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("email_config:write", Uuid::nil())
        .check(&user, authz.get_ref().as_ref())
        .await?;
    crate::handlers::org_scope::require_organization_principal(
        &user,
        state.get_ref(),
        authz.get_ref().as_ref(),
        "email_config:write",
    )
    .await?;
    let (org_id, kind) = path.into_inner();
    require_own_organization(&user, org_id, DELETE_OTHER_ORGANIZATION)?;
    delete(&state, Level::Organization(org_id), kind).await
}

// ---------------------------------------------------------------------------
// Tenant scope
// ---------------------------------------------------------------------------

/// `GET /api/v1/tenants/{tenant_id}/email-templates`
#[utoipa::path(
    get,
    path = "/api/v1/tenants/{tenant_id}/email-templates",
    tag = "email-templates",
    params(("tenant_id" = Uuid, Path, description = "Tenant ID")),
    responses(
        (status = 200, description = "The effective template of every kind",
         body = [EmailTemplateView]),
        (status = 403, description = "Another tenant, or `email_config:read` is missing"),
    ),
    security(("bearer" = []))
)]
pub async fn list_tenant_email_templates<C: Connection + Clone>(
    user: AuthenticatedUser,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("email_config:read", Uuid::nil())
        .check(&user, authz.get_ref().as_ref())
        .await?;
    let tenant_id = path.into_inner();
    require_own_tenant(&user, tenant_id, READ_OTHER_TENANT)?;
    let org_id = user.org_id;
    list(&state, Level::Tenant { tenant_id, org_id }).await
}

/// `GET /api/v1/tenants/{tenant_id}/email-templates/{kind}`
#[utoipa::path(
    get,
    path = "/api/v1/tenants/{tenant_id}/email-templates/{kind}",
    tag = "email-templates",
    params(
        ("tenant_id" = Uuid, Path, description = "Tenant ID"),
        ("kind" = TemplateKind, Path, description = "Template kind"),
    ),
    responses(
        (status = 200, description = "The effective template", body = EmailTemplateView),
        (status = 403, description = "Another tenant, or `email_config:read` is missing"),
        (status = 404, description = "No such template kind"),
    ),
    security(("bearer" = []))
)]
pub async fn get_tenant_email_template<C: Connection + Clone>(
    user: AuthenticatedUser,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<(Uuid, TemplateKind)>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("email_config:read", Uuid::nil())
        .check(&user, authz.get_ref().as_ref())
        .await?;
    let (tenant_id, kind) = path.into_inner();
    require_own_tenant(&user, tenant_id, READ_OTHER_TENANT)?;
    let org_id = user.org_id;
    get(&state, Level::Tenant { tenant_id, org_id }, kind).await
}

/// `PUT /api/v1/tenants/{tenant_id}/email-templates/{kind}`
#[utoipa::path(
    put,
    path = "/api/v1/tenants/{tenant_id}/email-templates/{kind}",
    tag = "email-templates",
    params(
        ("tenant_id" = Uuid, Path, description = "Tenant ID"),
        ("kind" = TemplateKind, Path, description = "Template kind"),
    ),
    request_body = SetEmailTemplateRequest,
    responses(
        (status = 200, description = "The template was saved", body = EmailTemplateView),
        (status = 400, description = "The texts are refused; the message names each field and \
                                      rule"),
        (status = 403, description = "Another tenant, or `email_config:write` is missing"),
        (status = 404, description = "No such template kind"),
    ),
    security(("bearer" = []))
)]
pub async fn set_tenant_email_template<C: Connection + Clone>(
    user: AuthenticatedUser,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<(Uuid, TemplateKind)>,
    body: DeferredJson<SetEmailTemplateRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("email_config:write", Uuid::nil())
        .check(&user, authz.get_ref().as_ref())
        .await?;
    let (tenant_id, kind) = path.into_inner();
    require_own_tenant(&user, tenant_id, MODIFY_OTHER_TENANT)?;
    let org_id = user.org_id;
    let body = read_or_return!(body);
    set(
        &state,
        Level::Tenant { tenant_id, org_id },
        kind,
        body.into_inner(),
    )
    .await
}

/// `DELETE /api/v1/tenants/{tenant_id}/email-templates/{kind}`
#[utoipa::path(
    delete,
    path = "/api/v1/tenants/{tenant_id}/email-templates/{kind}",
    tag = "email-templates",
    params(
        ("tenant_id" = Uuid, Path, description = "Tenant ID"),
        ("kind" = TemplateKind, Path, description = "Template kind"),
    ),
    responses(
        (status = 204, description = "The inherited texts apply again"),
        (status = 403, description = "Another tenant, or `email_config:write` is missing"),
        (status = 404, description = "No such template kind"),
    ),
    security(("bearer" = []))
)]
pub async fn delete_tenant_email_template<C: Connection + Clone>(
    user: AuthenticatedUser,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<(Uuid, TemplateKind)>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("email_config:write", Uuid::nil())
        .check(&user, authz.get_ref().as_ref())
        .await?;
    let (tenant_id, kind) = path.into_inner();
    require_own_tenant(&user, tenant_id, DELETE_OTHER_TENANT)?;
    let org_id = user.org_id;
    delete(&state, Level::Tenant { tenant_id, org_id }, kind).await
}
