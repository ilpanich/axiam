//! Webhook management endpoints.

use std::net::IpAddr;

use actix_web::{HttpMessage, HttpRequest, HttpResponse, web};
use axiam_audit::AuditRequestMetadata;
use axiam_core::error::AxiamError;
use axiam_core::id::new_id;
use axiam_core::models::webhook::{CreateWebhook, RetryPolicy, UpdateWebhook, Webhook};
use axiam_core::repository::{PaginatedResult, Pagination, WebhookRepository};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use surrealdb::Connection;
use uuid::Uuid;

use crate::AuthenticatedPrincipal;
use crate::authz::{AuthzData, RequirePermission};
use crate::error::AxiamApiError;
use crate::extractors::body::DeferredJson;
use crate::read_or_return;
use crate::state::AppState;

// ---------------------------------------------------------------------------
// Request / response DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct CreateWebhookRequest {
    /// The HTTPS URL to deliver events to.
    pub url: String,
    /// Event types to subscribe to (e.g. `["user.created", "auth.login"]`).
    pub events: Vec<String>,
    /// Shared secret deliveries are signed with (HMAC-SHA256 for `v1`,
    /// HMAC-SHA-512 for `v2`).
    pub secret: String,
    /// Optional retry policy override.
    pub retry_policy: Option<RetryPolicy>,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct UpdateWebhookRequest {
    pub url: Option<String>,
    pub events: Option<Vec<String>>,
    pub enabled: Option<bool>,
    pub retry_policy: Option<RetryPolicy>,
    /// New shared secret (D-02 secret rotation). Encrypted server-side with
    /// AES-256-GCM before storage; omit to leave the existing secret
    /// untouched. The replaced secret keeps signing beside the new one for
    /// `secret_grace_secs`. Sending the current secret again changes nothing,
    /// except that with a `secret_grace_secs` of `0` it ends an open window.
    pub secret: Option<String>,
    /// How long the replaced secret keeps signing, in seconds: 0 to 604800
    /// (seven days), 86400 (a day) when left out. `0` ends it at once, for a
    /// receiver that is no longer trusted; with the current secret, `0` ends the
    /// window an earlier change opened, and changes no secret. Only together
    /// with `secret`.
    #[schema(minimum = 0, maximum = 604800, default = 86400)]
    pub secret_grace_secs: Option<u32>,
}

/// How long a replaced webhook secret keeps signing unless the request says
/// otherwise (CA-08).
const DEFAULT_SECRET_GRACE_SECS: u32 = 86_400;
/// The longest a request may ask for: seven days.
const MAX_SECRET_GRACE_SECS: u32 = 604_800;
/// How often one request compares its secret with the stored one again because
/// another request changed that in between.
const MAX_SECRET_CHANGE_ATTEMPTS: u32 = 5;

/// Webhook response — omits the shared secret.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct WebhookResponse {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub url: String,
    pub events: Vec<String>,
    pub enabled: bool,
    pub retry_policy: RetryPolicy,
    /// Until when the secret that was replaced last keeps signing deliveries
    /// beside the current one; `null` when none does.
    pub previous_secret_expires_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<Webhook> for WebhookResponse {
    fn from(w: Webhook) -> Self {
        let previous_secret_expires_at =
            w.active_previous_secret(Utc::now()).map(|(_, until)| until);
        Self {
            id: w.id,
            tenant_id: w.tenant_id,
            url: w.url,
            events: w.events,
            enabled: w.enabled,
            retry_policy: w.retry_policy,
            previous_secret_expires_at,
            created_at: w.created_at,
            updated_at: w.updated_at,
        }
    }
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// `POST /api/v1/webhooks`
#[utoipa::path(
    post,
    path = "/api/v1/webhooks",
    tag = "webhooks",
    request_body = CreateWebhookRequest,
    responses(
        (status = 201, description = "Webhook created",
         body = WebhookResponse),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn create<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    body: DeferredJson<CreateWebhookRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("webhooks:create", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let req = read_or_return!(body).into_inner();

    validate_webhook_url(&req.url)?;
    validate_webhook_events(&req.events)?;
    if req.secret.is_empty() {
        return Err(validation_err("secret must not be empty"));
    }
    if let Some(ref rp) = req.retry_policy {
        validate_retry_policy(rp)?;
    }

    // D-01/D-02: encrypt before persisting — fails closed with a 503 when
    // no encryption key is configured, rather than ever storing the
    // plaintext secret.
    let id = new_id();
    let encrypted_secret =
        state
            .events
            .webhook_delivery
            .encrypt_secret(principal.tenant_id, id, &req.secret)?;

    let webhook = state
        .events
        .webhook_repo
        .create(CreateWebhook {
            id: Some(id),
            tenant_id: principal.tenant_id,
            url: req.url,
            events: req.events,
            secret: encrypted_secret,
            retry_policy: req.retry_policy,
        })
        .await?;
    Ok(HttpResponse::Created().json(WebhookResponse::from(webhook)))
}

/// `GET /api/v1/webhooks`
#[utoipa::path(
    get,
    path = "/api/v1/webhooks",
    tag = "webhooks",
    params(Pagination),
    responses(
        (status = 200, description = "List of webhooks",
         body = inline(PaginatedResult<WebhookResponse>)),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn list<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    pagination: web::Query<Pagination>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("webhooks:list", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let result = state
        .events
        .webhook_repo
        .list(principal.tenant_id, pagination.into_inner())
        .await?;
    let response = super::common::map_page(result, WebhookResponse::from);
    Ok(HttpResponse::Ok().json(response))
}

/// `GET /api/v1/webhooks/{id}`
#[utoipa::path(
    get,
    path = "/api/v1/webhooks/{id}",
    tag = "webhooks",
    params(("id" = Uuid, Path, description = "Webhook ID")),
    responses(
        (status = 200, description = "Webhook found",
         body = WebhookResponse),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn get<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    path: web::Path<Uuid>,
    state: web::Data<AppState<C>>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("webhooks:get", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let id = path.into_inner();
    let webhook = state
        .events
        .webhook_repo
        .get_by_id(principal.tenant_id, id)
        .await?;
    Ok(HttpResponse::Ok().json(WebhookResponse::from(webhook)))
}

/// `PUT /api/v1/webhooks/{id}`
#[utoipa::path(
    put,
    path = "/api/v1/webhooks/{id}",
    tag = "webhooks",
    params(("id" = Uuid, Path, description = "Webhook ID")),
    request_body = UpdateWebhookRequest,
    responses(
        (status = 200, description = "Webhook updated",
         body = WebhookResponse),
        (status = 400, description = "An invalid value; `secret_grace_secs` \
         without `secret`, or above 604800"),
        (status = 409, description = "The secret was changed by other requests \
         at the same time"),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn update<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    path: web::Path<Uuid>,
    state: web::Data<AppState<C>>,
    http_req: HttpRequest,
    body: DeferredJson<UpdateWebhookRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("webhooks:update", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let id = path.into_inner();
    let req = read_or_return!(body).into_inner();
    if let Some(ref url) = req.url {
        validate_webhook_url(url)?;
    }
    if let Some(ref events) = req.events {
        validate_webhook_events(events)?;
    }
    if let Some(ref rp) = req.retry_policy {
        validate_retry_policy(rp)?;
    }
    let grace_secs = match (&req.secret, req.secret_grace_secs) {
        (None, Some(_)) => {
            return Err(validation_err(
                "secret_grace_secs is only valid together with secret",
            ));
        }
        (_, Some(secs)) if secs > MAX_SECRET_GRACE_SECS => {
            return Err(validation_err(format!(
                "secret_grace_secs must be at most {MAX_SECRET_GRACE_SECS} (seven days)"
            )));
        }
        (_, secs) => secs.unwrap_or(DEFAULT_SECRET_GRACE_SECS),
    };
    let input = UpdateWebhook {
        url: req.url,
        events: req.events,
        enabled: req.enabled,
        retry_policy: req.retry_policy,
        ..UpdateWebhook::default()
    };
    let webhook = match req.secret {
        Some(s) if s.is_empty() => {
            return Err(validation_err("secret must not be empty"));
        }
        Some(secret) => {
            let (webhook, change) =
                update_with_secret(&state, principal.tenant_id, id, input, &secret, grace_secs)
                    .await?;
            // CA-08: the request row says `PUT /api/v1/webhooks/{id}` for
            // every change; this one changed what signs.
            let mut members = serde_json::Map::new();
            match change {
                SecretChange::None => {}
                SecretChange::Rotated => {
                    members.insert("secret_rotated".into(), true.into());
                    members.insert("grace_secs".into(), grace_secs.into());
                }
                SecretChange::GraceEnded => {
                    members.insert("previous_secret_ended".into(), true.into());
                }
            }
            if !members.is_empty() {
                http_req
                    .extensions_mut()
                    .insert(AuditRequestMetadata(members));
            }
            webhook
        }
        None => {
            state
                .events
                .webhook_repo
                .update(principal.tenant_id, id, input)
                .await?
        }
    };
    Ok(HttpResponse::Ok().json(WebhookResponse::from(webhook)))
}

/// What a request that names a secret changed about what signs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SecretChange {
    /// Nothing: it named the current secret.
    None,
    /// It named another secret, which is the current one now.
    Rotated,
    /// It named the current secret and ended the window of the previous one.
    GraceEnded,
}

/// Apply `input` and make `secret` the webhook's secret (D-02, CA-08); says
/// what that changed.
///
/// The stored secret is ciphertext under a random nonce, so only this layer can
/// see that `secret` is already the current one, in which case no secret column
/// changes: a client that repeats its request must not push the secret it
/// replaced out of the grace window. With a grace of 0 it ends that window (B4):
/// the caller proves nothing new, and only says that the replaced secret must
/// not sign any longer. The comparison holds only for the secret
/// it was made with, so the write names that one, and a request that lost to
/// another compares again.
async fn update_with_secret<C: Connection + Clone>(
    state: &AppState<C>,
    tenant_id: Uuid,
    id: Uuid,
    input: UpdateWebhook,
    secret: &str,
    grace_secs: u32,
) -> Result<(Webhook, SecretChange), AxiamApiError> {
    let repo = &state.events.webhook_repo;
    // Fail-closed: nothing is written without an encryption key.
    let encrypted = state
        .events
        .webhook_delivery
        .encrypt_secret(tenant_id, id, secret)?;
    let mut attempt = 1;
    loop {
        let stored = repo.get_by_id(tenant_id, id).await?;
        let unchanged = state
            .events
            .webhook_delivery
            .is_stored_secret(&stored, secret);
        let (what, change) = if !unchanged {
            let change = UpdateWebhook {
                secret: Some(encrypted.clone()),
                secret_grace_secs: grace_secs,
                expected_secret: Some(stored.secret),
                ..input.clone()
            };
            (SecretChange::Rotated, change)
        } else if grace_secs == 0 && stored.active_previous_secret(Utc::now()).is_some() {
            let change = UpdateWebhook {
                end_secret_grace: true,
                expected_secret: Some(stored.secret),
                ..input.clone()
            };
            (SecretChange::GraceEnded, change)
        } else {
            (SecretChange::None, input.clone())
        };
        match repo.update(tenant_id, id, change).await {
            Ok(webhook) => return Ok((webhook, what)),
            Err(AxiamError::Conflict { .. }) if attempt < MAX_SECRET_CHANGE_ATTEMPTS => {
                attempt += 1;
            }
            Err(e) => return Err(e.into()),
        }
    }
}

/// `DELETE /api/v1/webhooks/{id}`
#[utoipa::path(
    delete,
    path = "/api/v1/webhooks/{id}",
    tag = "webhooks",
    params(("id" = Uuid, Path, description = "Webhook ID")),
    responses(
        (status = 204, description = "Webhook deleted"),
    ),
    security(("bearer" = []), ("service_account" = []))
)]
pub async fn delete<C: Connection + Clone>(
    principal: AuthenticatedPrincipal,
    authz: AuthzData,
    path: web::Path<Uuid>,
    state: web::Data<AppState<C>>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("webhooks:delete", Uuid::nil())
        .check(&principal, authz.get_ref().as_ref())
        .await?;
    let id = path.into_inner();
    state
        .events
        .webhook_repo
        .delete(principal.tenant_id, id)
        .await?;
    Ok(HttpResponse::NoContent().finish())
}

// ---------------------------------------------------------------------------
// Validation helpers
// ---------------------------------------------------------------------------

fn validation_err(msg: impl Into<String>) -> AxiamApiError {
    axiam_core::error::AxiamError::Validation {
        message: msg.into(),
    }
    .into()
}

/// Validate a webhook URL: must be a valid HTTPS URL pointing to a public host.
fn validate_webhook_url(url: &str) -> Result<(), AxiamApiError> {
    let parsed: url::Url = url
        .parse()
        .map_err(|_| validation_err("url is not a valid URL"))?;

    if parsed.scheme() != "https" {
        return Err(validation_err("url must use the https scheme"));
    }

    let host = parsed
        .host_str()
        .ok_or_else(|| validation_err("url must contain a host"))?;

    // Block private/internal IP ranges (SSRF protection).
    if let Ok(ip) = host.parse::<IpAddr>()
        && !is_global_ip(ip)
    {
        return Err(validation_err(
            "url must not point to a private or loopback address",
        ));
    }

    // Block common internal hostnames.
    let lower = host.to_lowercase();
    if lower == "localhost" || lower.ends_with(".local") || lower.ends_with(".internal") {
        return Err(validation_err(
            "url must not point to a local or internal host",
        ));
    }

    Ok(())
}

/// Validate that the events list is non-empty.
fn validate_webhook_events(events: &[String]) -> Result<(), AxiamApiError> {
    if events.is_empty() {
        return Err(validation_err("events must not be empty"));
    }
    Ok(())
}

/// Validate retry policy bounds to prevent panics and abuse.
fn validate_retry_policy(rp: &RetryPolicy) -> Result<(), AxiamApiError> {
    if rp.max_retries > 10 {
        return Err(validation_err("max_retries must be at most 10"));
    }
    if rp.initial_delay_secs < 1 || rp.initial_delay_secs > 3600 {
        return Err(validation_err(
            "initial_delay_secs must be between 1 and 3600",
        ));
    }
    if !(0.0..=10.0).contains(&rp.backoff_multiplier) {
        return Err(validation_err(
            "backoff_multiplier must be between 0.0 and 10.0",
        ));
    }
    Ok(())
}

/// Returns `true` if the IP address is globally routable (not private,
/// loopback, link-local, or other reserved range).
fn is_global_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_unspecified()
                // 100.64.0.0/10 (Carrier-grade NAT)
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 64))
        }
        IpAddr::V6(v6) => {
            // Check IPv4-mapped IPv6 addresses (::ffff:x.x.x.x)
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_global_ip(IpAddr::V4(mapped));
            }
            !v6.is_loopback()
                && !v6.is_unspecified()
                // Unique local (fc00::/7)
                && (v6.segments()[0] & 0xFE00) != 0xFC00
                // Link-local (fe80::/10)
                && (v6.segments()[0] & 0xFFC0) != 0xFE80
        }
    }
}
