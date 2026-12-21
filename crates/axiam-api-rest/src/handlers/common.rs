//! Guards and helpers shared by several handler modules.
//!
//! Each of these was spelled out inline, identically, at many call sites. A
//! copy of a tenancy check that drifted would be a copy that let one
//! organization or tenant reach another's data, so the checks live here once.
//!
//! What stays in each handler, deliberately: its `RequirePermission::new(…)`
//! check, its `org_scope::require_organization_principal*` guard and its
//! `network_gate::authorize` call. The source scans in
//! `tests/organization_scope_consistency_test.rs` and
//! `tests/network_gate_enumeration_test.rs` read those calls in the handler's
//! own body, so a helper here that made them on a handler's behalf would hide
//! the handler from both checks.

use actix_web::error::JsonPayloadError;
use actix_web::{HttpRequest, web};
use surrealdb::Connection;
use uuid::Uuid;

use crate::AuthenticatedUser;
use crate::error::AxiamApiError;
use crate::extractors::client_info::client_ip;
use crate::state::AppState;
use axiam_core::error::AxiamError;
use axiam_core::models::audit::{ActorType, AuditOutcome, CreateAuditLogEntry};
use axiam_core::repository::{AuditLogRepository as _, PaginatedResult};

/// The reason most organization-scoped handlers give for refusing a path that
/// names another organization.
pub const OTHER_ORGANIZATION: &str = "cannot access a different organization";

/// The `403 AuthorizationDenied` every tenancy guard below answers with.
fn denied(reason: String) -> AxiamApiError {
    AxiamApiError(AxiamError::AuthorizationDenied {
        reason,
        action: None,
        resource_id: None,
    })
}

/// Refuses a path `org_id` that is not the caller's own organization, with
/// `reason` as the denial's reason.
///
/// This is the whole of the cross-organization boundary on the routes that
/// call it (together with the permission and, where required,
/// [`require_organization_principal`](super::org_scope::require_organization_principal)).
pub fn require_own_organization(
    user: &AuthenticatedUser,
    org_id: Uuid,
    reason: &str,
) -> Result<(), AxiamApiError> {
    if org_id != user.org_id {
        return Err(denied(reason.into()));
    }
    Ok(())
}

/// Refuses a path `tenant_id` that is not the caller's tenant, with `reason`
/// as the denial's reason.
pub fn require_own_tenant(
    user: &AuthenticatedUser,
    tenant_id: Uuid,
    reason: &str,
) -> Result<(), AxiamApiError> {
    if tenant_id != user.tenant_id {
        return Err(denied(reason.into()));
    }
    Ok(())
}

/// How much of serde's own message a `400` for an unreadable JSON body keeps.
#[derive(Clone, Copy)]
pub enum SerdeDetail {
    /// All of it: nothing the routes accept is secret, and the message names
    /// the offending key.
    Raw,
    /// All of it minus every quoted value
    /// ([`super::directory::scrub_serde_message`]): the body may hold a secret.
    Scrubbed,
    /// None: the body is described by `what` alone.
    Omitted,
}

/// The `400 validation_error` for a JSON body that cannot be read, naming
/// `what` the body should have been and keeping `detail` of serde's message.
pub fn json_body_error(err: &JsonPayloadError, what: &str, detail: SerdeDetail) -> AxiamApiError {
    let message = match (err, detail) {
        (JsonPayloadError::Deserialize(inner), SerdeDetail::Raw) => {
            format!("the request body is not a valid {what}: {inner}")
        }
        (JsonPayloadError::Deserialize(inner), SerdeDetail::Scrubbed) => format!(
            "the request body is not a valid {what}: {}",
            super::directory::scrub_serde_message(&inner.to_string())
        ),
        (JsonPayloadError::Deserialize(_), SerdeDetail::Omitted) => {
            format!("the request body is not a valid {what}")
        }
        (JsonPayloadError::ContentType, _) => {
            "the request body must be application/json".to_string()
        }
        (JsonPayloadError::Overflow { .. } | JsonPayloadError::OverflowKnownLength { .. }, _) => {
            "the request body is too large".to_string()
        }
        _ => "the request body could not be read".to_string(),
    };
    AxiamApiError(AxiamError::Validation { message })
}

/// A JSON extractor configuration with a `limit`-byte body and
/// [`json_body_error`] (keeping `detail` of serde's message) for a body that
/// cannot be read.
pub fn json_config(limit: usize, what: &'static str, detail: SerdeDetail) -> web::JsonConfig {
    web::JsonConfig::default().limit(limit).error_handler(
        move |err: JsonPayloadError, _req: &HttpRequest| json_body_error(&err, what, detail).into(),
    )
}

/// Append the audit row of a write made by `user`, an administrator acting on
/// `tenant_id` from the request `http_req`.
///
/// Returns the store's error rather than logging it: each caller logs under its
/// own `tracing` target (a target must be a constant), and none fails the
/// request over it — the write the row describes has been done, or refused,
/// already.
#[allow(clippy::too_many_arguments)] // an audit row is this wide
pub async fn append_user_audit<C: Connection + Clone>(
    state: &AppState<C>,
    http_req: &HttpRequest,
    user: &AuthenticatedUser,
    tenant_id: Uuid,
    action: &str,
    resource_id: Option<Uuid>,
    outcome: AuditOutcome,
    metadata: serde_json::Value,
) -> Result<(), AxiamError> {
    state
        .audit_repo
        .append(CreateAuditLogEntry {
            tenant_id,
            actor_id: user.user_id,
            actor_type: ActorType::User,
            action: action.to_string(),
            resource_id,
            outcome,
            ip_address: client_ip(http_req),
            metadata: Some(metadata),
            organization_id: None,
        })
        .await
        .map(|_| ())
}

/// How a module logs a user audit row that could not be written: the tenant,
/// the action and the store's error. A function of the caller's module, since a
/// `tracing` target must be a constant at the call site.
pub type AuditFailureLog = fn(Uuid, &str, &AxiamError);

/// [`append_user_audit`], never failing the request: a store error is handed to
/// `log`, the caller's own logging of it, and the request goes on — the write
/// the row describes has been done, or refused, already.
#[allow(clippy::too_many_arguments)] // an audit row is this wide, and the logger
pub async fn append_user_audit_or_log<C: Connection + Clone>(
    state: &AppState<C>,
    http_req: &HttpRequest,
    user: &AuthenticatedUser,
    tenant_id: Uuid,
    action: &str,
    resource_id: Option<Uuid>,
    outcome: AuditOutcome,
    metadata: serde_json::Value,
    log: AuditFailureLog,
) {
    if let Err(error) = append_user_audit(
        state,
        http_req,
        user,
        tenant_id,
        action,
        resource_id,
        outcome,
        metadata,
    )
    .await
    {
        log(tenant_id, action, &error);
    }
}

/// `page` with each item converted by `convert`, its paging fields kept.
pub fn map_page<T, U>(page: PaginatedResult<T>, convert: impl FnMut(T) -> U) -> PaginatedResult<U> {
    PaginatedResult {
        items: page.items.into_iter().map(convert).collect(),
        total: page.total,
        offset: page.offset,
        limit: page.limit,
    }
}
