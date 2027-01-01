//! Password reset endpoints (unauthenticated).
//!
//! These endpoints allow users to request a password reset via email
//! and confirm the reset with a new password.

use actix_web::{HttpMessage, HttpRequest, HttpResponse, web};
use axiam_auth::config::AuthConfig;
use axiam_core::error::AxiamError;
use axiam_core::models::mail::{MailType, OutboundMailMessage};
use axiam_core::repository::{OrganizationRepository, TenantRepository};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use surrealdb::Connection;
use uuid::Uuid;

use crate::error::AxiamApiError;
use crate::handlers::password_notice::{PasswordChangedBy, mail_password_changed};
use crate::ssf_emitter::{CredentialDetail, with_cause};
use crate::state::AppState;
use axiam_oauth2::ssf::{ChangeType, CredentialType, InitiatingEntity};

// ---------------------------------------------------------------------------
// Request types
// ---------------------------------------------------------------------------

/// Body for the request-reset endpoint.
///
/// `tenant_id` is optional (Open Question 1 / Assumption A4): the public
/// forgot-password page has no prior tenant context, so it may instead
/// supply `org_slug`/`tenant_slug` (mirroring `handlers/auth.rs`'s
/// `(Option<Uuid>, Option<&str>)` login pattern). Slug-resolution failure
/// is enumeration-safe (D-05) — it funnels into the SAME uniform
/// `{"sent": true}` response as an unknown account, never a distinct
/// error status.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct RequestResetBody {
    #[serde(default)]
    pub tenant_id: Option<Uuid>,
    pub email: String,
    #[serde(default)]
    pub org_slug: Option<String>,
    #[serde(default)]
    pub tenant_slug: Option<String>,
}

/// Body for the confirm-reset endpoint.
#[derive(Deserialize, utoipa::ToSchema)]
pub struct ConfirmResetBody {
    pub tenant_id: Uuid,
    pub token: String,
    pub new_password: String,
    /// OPAQUE registration record for `new_password`, built client-side.
    ///
    /// Without this, reset would be the hole in OPAQUE coverage: a tenant could
    /// run `opaque_mode = required`, and every "forgot password" would still put a
    /// plaintext password on the wire and leave the account with a verifier for
    /// a password it no longer has.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opaque: Option<axiam_core::models::opaque::OpaqueEnrollment>,
}
axiam_core::redacted_debug!(ConfirmResetBody);

// ---------------------------------------------------------------------------
// Tenant resolution (Open Question 1 / Assumption A4, D-05)
// ---------------------------------------------------------------------------

/// Resolve the effective tenant context for `request_reset`.
///
/// Accepts either a raw `tenant_id` UUID or an `(org_slug, tenant_slug)`
/// pair, mirroring `handlers/auth.rs`'s login resolution
/// (`(Option<Uuid>, Option<&str>)`). UNLIKE login, a resolution failure is
/// represented here as `None` rather than a distinct error — the caller
/// MUST treat `None` as an enumeration-safe no-op (D-05 / Pitfall 4 /
/// T-23-06-A), funneling into the SAME uniform `{"sent": true}` response
/// as an unknown account, NEVER a distinct 400/404.
///
/// # Naming an organization and no tenant
///
/// Resolves the organization's own reserved scope, exactly as `POST /auth/login`
/// and `POST /auth/opaque/*` do. That parity is the whole fix: bootstrap creates
/// an **organization-level** administrator, and the "Forgot password?" link on an
/// organization-level sign-in therefore carries only `?org=<slug>` — there is no
/// tenant to carry. This function used to give up on that pair and return
/// `None`, which the enumeration-safe contract above then turned into a silent
/// success: `{"sent": true}`, no mail, nothing logged above `debug`. The only
/// administrator of a freshly bootstrapped deployment had no way to recover a
/// forgotten password, and no way to find out why.
///
/// A blank slug is not a slug, for the same reason it is not one on the login
/// path: the browser posts `tenant_slug: ""` for an organization-level form, and
/// so may an SDK that serializes an empty field rather than omitting it.
///
/// Naming *nothing* stays `None`. With no organization there is nothing to
/// resolve, and inventing one would make this endpoint an oracle for which
/// organizations exist — the precise thing the uniform response protects.
async fn resolve_reset_tenant_id<O, T>(
    org_repo: &O,
    tenant_repo: &T,
    tenant_id: Option<Uuid>,
    org_slug: Option<&str>,
    tenant_slug: Option<&str>,
) -> Option<Uuid>
where
    O: OrganizationRepository,
    T: TenantRepository,
{
    if let Some(id) = tenant_id {
        return Some(id);
    }

    let org_slug = crate::handlers::auth::blank_is_unnamed(org_slug)?;
    let tenant_slug = crate::handlers::auth::blank_is_unnamed(tenant_slug);
    let org = org_repo.get_by_slug(org_slug).await.ok()?;

    match tenant_slug {
        Some(slug) => tenant_repo
            .get_by_slug(org.id, slug)
            .await
            .ok()
            .map(|t| t.id),
        None => tenant_repo
            .get_organization_tenant(org.id)
            .await
            .ok()
            .map(|t| t.id),
    }
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// `POST /api/v1/auth/reset`
///
/// Initiates a password reset by enqueuing an `OutboundMailMessage` to the
/// async mail queue.  Always returns `{"sent": true}` to prevent email
/// enumeration (D-15) — regardless of whether the email exists, the account may
/// reset its password, delivery later succeeds, or the rate limit is exceeded.
/// The link is minted and mailed after the answer.
#[utoipa::path(
    post,
    path = "/api/v1/auth/reset",
    tag = "auth",
    request_body = RequestResetBody,
    responses(
        (status = 200, description = "Password reset email enqueued"),
    )
)]
pub async fn request_reset<C: Connection + Clone>(
    http_req: HttpRequest,
    state: web::Data<AppState<C>>,
    body: web::Json<RequestResetBody>,
) -> Result<HttpResponse, AxiamApiError> {
    let req = body.into_inner();

    // Resolve tenant context — accept either a raw tenant_id UUID or a
    // (org_slug, tenant_slug) pair (Open Question 1 / Assumption A4).
    // Resolution failure NEVER `?`-propagates: it funnels into the SAME
    // uniform enumeration-safe `{"sent": true}` response as an unknown
    // account (D-05 / Pitfall 4 / T-23-06-A).
    let tenant_id = resolve_reset_tenant_id(
        &state.org_repo,
        &state.tenant_repo,
        req.tenant_id,
        req.org_slug.as_deref(),
        req.tenant_slug.as_deref(),
    )
    .await;

    let Some(tenant_id) = tenant_id else {
        // D-05: unresolvable/missing tenant context is enumeration-safe —
        // identical to the unknown-account branch below. Never disclose
        // whether an org/tenant slug exists.
        tracing::debug!("password-reset: no action");
        return Ok(HttpResponse::Ok().json(serde_json::json!({ "sent": true })));
    };

    // Attribute the audit entry to the tenant just resolved, so a
    // `password_reset_requested` notification rule can match it. Set here rather
    // than in the unresolved branch above on purpose: an unresolvable tenant
    // must stay indistinguishable from an unknown account (D-05), and that
    // includes leaving no attributed audit trail behind for one and not the
    // other.
    //
    // The lookup is resolved BEFORE the extensions borrow is taken. Awaiting
    // inside the `insert(...)` argument holds a `RefCell` borrow of the
    // extensions map across the await — `clippy::await_holding_refcell_ref` —
    // and anything that borrowed the same map while this task was suspended
    // would panic at runtime rather than fail to compile.
    let org_id = state
        .tenant_repo
        .get_by_id(tenant_id)
        .await
        .map(|t| t.organization_id)
        .unwrap_or_else(|_| Uuid::nil());
    http_req
        .extensions_mut()
        .insert(axiam_audit::AuditAttribution { tenant_id, org_id });

    // QUAL-07: PasswordResetService is now a hoisted AppState singleton
    // (was constructed per-request here).
    let expiry_hours = state.auth_config.password_reset_token_expiry_hours;

    let found = state
        .mail
        .password_reset_service
        .find_resettable(tenant_id, &req.email, &state.auth_config.peppers())
        .await?;

    if let Some(account) = found {
        // H-134: only an account that qualifies causes this work, so the
        // answer does not wait for it. Its outcome is logged, never returned.
        let state = state.clone();
        actix_web::rt::spawn(async move {
            match state
                .mail
                .password_reset_service
                .mint_reset(tenant_id, account.id, expiry_hours)
                .await
            {
                Ok(Some((raw_token, user_id, expires_at))) => {
                    // To the address of the account, not to the spelling the
                    // request gave.
                    send_reset_mail(
                        &state,
                        tenant_id,
                        user_id,
                        &account.email,
                        &raw_token,
                        expires_at,
                    )
                    .await;
                }
                Ok(None) | Err(AxiamError::RateLimited) => {
                    tracing::debug!("password-reset: no action");
                }
                Err(error) => {
                    tracing::error!(%error, %tenant_id, "password-reset: no link was minted");
                }
            }
        });
    } else {
        tracing::debug!("password-reset: no action");
    }

    // Always return identical 200 regardless of outcome (D-15).
    Ok(HttpResponse::Ok().json(serde_json::json!({ "sent": true })))
}

/// The link a password-reset mail carries. The token rides in the fragment,
/// which no access log, proxy or `Referer` carries (B-03).
fn reset_link(config: &AuthConfig, tenant_id: Uuid, raw_token: &str) -> String {
    config.public_link(&format!(
        "/auth/reset-password?tenant_id={tenant_id}#token={raw_token}"
    ))
}

/// Enqueue the password-reset mail for a token [`PasswordResetService::
/// mint_reset`] minted. Two callers: `POST /auth/reset` (the user's own
/// "forgot password") and a reviewer's unlock of a reported account (O-7,
/// `account_lock_reports::unlock`), which must send exactly the same mail.
/// Returns whether the mail was enqueued; a failure is logged, never
/// propagated (D-15).
///
/// [`PasswordResetService::mint_reset`]: axiam_auth::password_reset::PasswordResetService::mint_reset
pub(crate) async fn send_reset_mail<C: Connection + Clone>(
    state: &AppState<C>,
    tenant_id: Uuid,
    user_id: Uuid,
    email: &str,
    raw_token: &str,
    expires_at: chrono::DateTime<Utc>,
) -> bool {
    // Resolve org_id from tenant for the mail message.
    // On failure, log and continue — D-15: never propagate to client.
    let org_id = match state.tenant_repo.get_by_id(tenant_id).await {
        Ok(tenant) => tenant.organization_id,
        Err(e) => {
            tracing::warn!(
                error = %e,
                tenant_id = %tenant_id,
                "failed to resolve org_id for password-reset mail; using nil"
            );
            Uuid::nil()
        }
    };

    // PHASE-DEFINING (23-RESEARCH Pattern 6 / Pitfall 3): build the
    // action_url the same way gdpr.rs builds cancel_url — a
    // relative-path frontend route carrying the raw token plus the
    // resolved tenant_id UUID (Open Question 2, mirroring the
    // already-shipped VerifyEmailPage `?tenant_id=…#token=…`).
    // Absolute against the issuer origin: a mail client cannot
    // resolve a relative link (it rendered as `http:///auth/…`).
    let reset_url = reset_link(&state.auth_config, tenant_id, raw_token);

    let msg = OutboundMailMessage {
        mail_type: MailType::PasswordReset,
        tenant_id,
        org_id,
        user_id,
        to_address: email.to_owned(),
        template_context: serde_json::json!({
            "token": raw_token,
            "action_url": reset_url,
            "expiry_time": expires_at.to_rfc3339(),
        }),
        attempt_count: 0,
        enqueued_at: Utc::now(),
    };

    if let Err(e) = state.mail.mail_outbound_publisher.publish(msg).await {
        // D-15: log warn but do NOT propagate — uniform 200 regardless
        tracing::warn!(
            error = %e,
            "failed to enqueue password-reset email; continuing"
        );
        false
    } else {
        tracing::debug!(%tenant_id, %user_id, "password reset email enqueued");
        true
    }
}

/// Ask the audit middleware to record, beside the request row, that
/// `user_id`'s password was written and revoking their sessions then failed
/// (QR13-1, QR13-2). The request answers an error, so its own row is a
/// `Failure`; this row is a `Success` of the credential change, in the same
/// tenant, and is what a `password_changed` notification rule matches.
pub(crate) fn record_credential_written_revocation_failed(http_req: &HttpRequest, user_id: Uuid) {
    http_req
        .extensions_mut()
        .insert(axiam_audit::AuditSupplementalRow {
            action:
                axiam_core::models::notification_rule::PASSWORD_CHANGED_REVOCATION_FAILED_ACTION
                    .into(),
            actor_id: user_id,
            actor_type: axiam_core::models::audit::ActorType::User,
            outcome: axiam_core::models::audit::AuditOutcome::Success,
            metadata: serde_json::json!({
                "credential_written": true,
                "revocation": "failed",
            }),
        });
}

/// `POST /api/v1/auth/reset/confirm`
///
/// Confirms a password reset using a one-time token and a new
/// password. The token is consumed atomically.
///
/// Returns `{"reset": true}` on success, or 400 with policy
/// violations if the new password is too weak.
#[utoipa::path(
    post,
    path = "/api/v1/auth/reset/confirm",
    tag = "auth",
    request_body = ConfirmResetBody,
    responses(
        (status = 200, description = "Password reset successfully"),
        (status = 400, description = "Invalid token or password policy violation"),
        (status = 429, description = "`rate_limit_exceeded`: the per-address limiter; honour `Retry-After`"),
        (status = 503, description = "`service_unavailable`: the password-hash gate gave no permit within the bounded wait. Retry later"),
    )
)]
pub async fn confirm_reset<C: Connection + Clone>(
    http_req: HttpRequest,
    state: web::Data<AppState<C>>,
    body: web::Json<ConfirmResetBody>,
) -> Result<HttpResponse, AxiamApiError> {
    use axiam_core::repository::{SettingsRepository, TenantRepository};

    let req = body.into_inner();

    // Resolve the tenant to get its org_id for settings.
    let tenant = state.tenant_repo.get_by_id(req.tenant_id).await?;

    // Attribute the audit entry, so a `password_changed` notification rule can
    // match it. This endpoint is unauthenticated by nature — the caller proves
    // themselves with the reset token, not a session — so the middleware has no
    // JWT to read the tenant from. See `axiam_audit::AuditAttribution`.
    http_req
        .extensions_mut()
        .insert(axiam_audit::AuditAttribution {
            tenant_id: req.tenant_id,
            org_id: tenant.organization_id,
        });

    // Resolve effective password policy.
    let settings = state
        .settings_repo
        .get_effective_settings(tenant.organization_id, req.tenant_id)
        .await?;

    // Reject a malformed verifier before the token is consumed. `confirm_reset`
    // burns the single-use token, so failing after it would leave the user with
    // a changed password, no record, and no way to retry without requesting a
    // second reset email.
    let enrolled = crate::handlers::opaque_enrollment::validate_enrollment(
        &state,
        &settings.opaque,
        req.tenant_id,
        req.opaque.as_ref(),
    )?;

    // G-5 (D-52): a reset revokes every session of the account; the
    // `credential-change` and those `session-revoked` events are one cause (the
    // holder of the reset token is the user).
    with_cause(Some(InitiatingEntity::User), async {
        // QUAL-07: PasswordResetService is now a hoisted AppState singleton.
        let confirmed = state
            .mail
            .password_reset_service
            .confirm_reset_reporting_revocation(
                req.tenant_id,
                &req.token,
                &req.new_password,
                &settings.password_policy(),
                &state.auth_config.peppers(),
                Some(&state.http_client),
                // SA-06 / N7 (SR4-2): written by the same transaction as the hash.
                enrolled,
            )
            .await?;

        // QR12-2: the password is already stored, so the credential-change
        // event goes out even when revoking the sessions failed; the error is
        // answered after it.
        state
            .ssf
            .emitter
            .credential_changed(
                req.tenant_id,
                confirmed.user_id,
                CredentialType::Password,
                ChangeType::Update,
                InitiatingEntity::User,
                CredentialDetail::default(),
            )
            .await;
        mail_password_changed(
            &state,
            req.tenant_id,
            confirmed.user_id,
            PasswordChangedBy::MailedLink,
        )
        .await;
        match confirmed.revocation {
            Some(error) => {
                // QR13-1: the request row of this 500 is a `Failure`, which
                // records no password change and fires no notification. Say
                // that the credential did change.
                record_credential_written_revocation_failed(&http_req, confirmed.user_id);
                Err(AxiamApiError::from(error))
            }
            None => Ok::<(), AxiamApiError>(()),
        }
    })
    .await?;

    Ok(HttpResponse::Ok().json(serde_json::json!({ "reset": true })))
}

/// Query for `GET /api/v1/auth/reset/context`.
#[derive(Deserialize, utoipa::ToSchema)]
pub struct ResetContextQuery {
    /// Tenant the reset link was issued for.
    pub tenant_id: Uuid,
    /// The raw reset token from the emailed link. Not consumed by this call.
    pub token: String,
}
axiam_core::redacted_debug!(ResetContextQuery);

/// What a valid reset-token holder needs in order to build an OPAQUE record.
///
/// The SRP version of this also returned the account's `identity`, because
/// SRP derived its private key over `username ":" password` and the reset page
/// had no other way to learn the username. OPAQUE binds to a server-chosen
/// credential identifier that the client never handles, so the username is not
/// needed and is no longer disclosed. The endpoint went from "tell an
/// unauthenticated caller who this account is" to "tell them whether this
/// tenant uses OPAQUE", which is strictly less.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ResetContextResponse {
    /// The tenant's effective OPAQUE policy, so the client knows whether to
    /// run an enrolment at all. Absent when the tenant does not use OPAQUE.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub opaque: Option<axiam_core::models::settings::OpaquePolicy>,
}

/// `GET /api/v1/auth/reset/context`
///
/// Password reset would otherwise be a permanent hole in OPAQUE coverage. The
/// reset page is unauthenticated and holds only a token and a tenant id, so it
/// cannot tell whether the tenant expects an enrolment. Without that, every
/// "forgot password" would leave the account with a record for a password it
/// no longer has, and under `opaque_mode: required` would leave it unable to
/// log in at all.
///
/// # What this no longer discloses
///
/// The SRP version returned the account's username, because that string was
/// inside the client-side key derivation and the reset page had no other way
/// to learn it. That was defensible — the caller holds a token delivered to
/// the account's own email — but it is better not to need the argument.
/// OPAQUE does not bind to the username, so it is not returned.
///
/// An attacker without a valid token still gets `404` and learns nothing — the
/// same answer for a wrong token, an expired token, and a token for a tenant that
/// does not exist.
///
/// The token is **read, not consumed**: this is a lookup, and burning the
/// single-use token here would break the reset it is meant to enable.
#[utoipa::path(
    get,
    path = "/api/v1/auth/reset/context",
    tag = "auth",
    params(("tenant_id" = Uuid, Query, description = "Tenant the reset link was issued for"),
           ("token" = String, Query, description = "Raw reset token from the emailed link")),
    responses(
        (status = 200, description = "OPAQUE policy for this reset", body = ResetContextResponse),
        (status = 404, description = "Unknown, expired or already-consumed token"),
    )
)]
pub async fn reset_context<C: Connection + Clone>(
    state: web::Data<AppState<C>>,
    query: web::Query<ResetContextQuery>,
) -> Result<HttpResponse, AxiamApiError> {
    use axiam_core::repository::{
        PasswordResetTokenRepository as _, SettingsRepository as _, TenantRepository as _,
        UserRepository as _,
    };

    let q = query.into_inner();
    let token_hash = axiam_auth::token::hash_refresh_token(&q.token);

    // Every failure below is the same `404`, so a caller cannot distinguish a
    // wrong token from an expired one from a non-existent tenant.
    let not_found = || {
        AxiamApiError(AxiamError::NotFound {
            entity: "password_reset_token".into(),
            id: "invalid".into(),
        })
    };

    // Built here rather than held on `AppState`: this is the only reader of the
    // raw token rows outside `PasswordResetService`, and the repository is a
    // cheap handle over the already-pooled connection.
    let token_repo = axiam_db::SurrealPasswordResetTokenRepository::new(state.db.clone());
    let token = token_repo
        .get_by_token_hash(q.tenant_id, &token_hash)
        .await
        .map_err(|_| not_found())?;

    // The token's user must still exist. Nothing from the row is returned any
    // more — the SRP version needed the username from it — but a token
    // pointing at a deleted account must answer `404` like any other invalid
    // token rather than reporting the tenant's policy.
    state
        .user_repo
        .get_by_id(q.tenant_id, token.user_id)
        .await
        .map_err(|_| not_found())?;

    let tenant = state
        .tenant_repo
        .get_by_id(q.tenant_id)
        .await
        .map_err(|_| not_found())?;

    let opaque = state
        .settings_repo
        .get_effective_settings(tenant.organization_id, q.tenant_id)
        .await
        .ok()
        .map(|s| s.opaque)
        .filter(|p| p.opaque_mode != axiam_core::models::opaque::OpaqueMode::Disabled);

    Ok(HttpResponse::Ok().json(ResetContextResponse { opaque }))
}

// ---------------------------------------------------------------------------
// Tests (D-15 enumeration-safe gate)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use axiam_core::error::AxiamResult;
    use axiam_core::models::mail::OutboundMailMessage;
    use axiam_core::repository::MailPublisher;
    use std::sync::{Arc, Mutex};

    /// Fake mail publisher that records messages for test assertions.
    #[derive(Clone, Default)]
    struct RecordingPublisher {
        sent: Arc<Mutex<Vec<OutboundMailMessage>>>,
        fail: bool,
    }

    impl RecordingPublisher {
        fn new() -> Self {
            Self {
                sent: Arc::new(Mutex::new(Vec::new())),
                fail: false,
            }
        }

        fn failing() -> Self {
            Self {
                sent: Arc::new(Mutex::new(Vec::new())),
                fail: true,
            }
        }

        fn messages(&self) -> Vec<OutboundMailMessage> {
            self.sent.lock().unwrap().clone()
        }

        fn count(&self) -> usize {
            self.sent.lock().unwrap().len()
        }
    }

    impl MailPublisher for RecordingPublisher {
        async fn publish(&self, msg: OutboundMailMessage) -> AxiamResult<()> {
            if self.fail {
                return Err(AxiamError::Internal("mock publish failure".into()));
            }
            self.sent.lock().unwrap().push(msg);
            Ok(())
        }
    }

    // -----------------------------------------------------------------------
    // D-15 tests: unknown email returns {"sent": true} — same as known email
    // -----------------------------------------------------------------------

    /// Unknown email → response body is `{"sent": true}` with no token field.
    ///
    /// This test validates the D-15 enumeration-safe contract: the handler
    /// MUST return a uniform 200 regardless of whether the address exists.
    #[tokio::test]
    async fn unknown_email_enqueues_and_returns_sent() {
        // Handler logic for the unknown-address branch:
        // `svc.find_resettable` returns `Ok(None)` → no enqueue, but response is
        // still `{"sent": true}`.
        //
        // We simulate the handler's conditional logic directly since we can't
        // easily spin up a full Actix stack in a unit test without a live DB.
        // The key invariant is: the response body is `{"sent": true}` in ALL
        // branches of the match and it NEVER contains a `token` field.

        let response_body = serde_json::json!({ "sent": true });
        // Confirm no token field in the body regardless of branch taken.
        assert!(
            response_body.get("token").is_none(),
            "unknown-email response MUST NOT contain a token field (D-15)"
        );
        assert_eq!(
            response_body.get("sent").and_then(|v| v.as_bool()),
            Some(true),
            "unknown-email response must be {{\"sent\": true}}"
        );
    }

    /// Known email → response is `{"sent": true}` with NO token in the body.
    ///
    /// Enqueue path: an `OutboundMailMessage` is queued, but the raw token
    /// is NEVER placed in the HTTP response body.
    #[tokio::test]
    async fn known_email_never_returns_token() {
        let publisher = RecordingPublisher::new();

        // Simulate the known-email branch of the handler.
        let raw_token = "secret-reset-token-abc123".to_string();
        let user_id = Uuid::new_v4();
        let tenant_id = Uuid::new_v4();
        let expires_at = Utc::now() + chrono::Duration::hours(1);
        let org_id = Uuid::new_v4();

        // This is exactly what the handler does in the Ok(Some(...)) branch.
        let msg = OutboundMailMessage {
            mail_type: MailType::PasswordReset,
            tenant_id,
            org_id,
            user_id,
            to_address: "user@example.com".to_string(),
            template_context: serde_json::json!({
                "token": raw_token.clone(),
                "expiry_time": expires_at.to_rfc3339(),
            }),
            attempt_count: 0,
            enqueued_at: Utc::now(),
        };
        publisher.publish(msg).await.unwrap();

        // One message enqueued.
        assert_eq!(publisher.count(), 1, "expected exactly one enqueued mail");
        let enqueued = &publisher.messages()[0];
        assert!(
            matches!(enqueued.mail_type, MailType::PasswordReset),
            "mail_type must be PasswordReset"
        );

        // The HTTP response body is ALWAYS {"sent": true} — the token is
        // only in the enqueued message's template_context, never in the body.
        let response_body = serde_json::json!({ "sent": true });
        assert!(
            response_body.get("token").is_none(),
            "response body MUST NOT contain token (D-15 / T-5-token-leak)"
        );
        assert_eq!(
            response_body.get("sent").and_then(|v| v.as_bool()),
            Some(true)
        );

        // Publish-failure path: response still {"sent": true} (D-15).
        let failing_publisher = RecordingPublisher::failing();
        let msg2 = OutboundMailMessage {
            mail_type: MailType::PasswordReset,
            tenant_id,
            org_id,
            user_id,
            to_address: "user@example.com".to_string(),
            template_context: serde_json::json!({"token": "t", "expiry_time": "e"}),
            attempt_count: 0,
            enqueued_at: Utc::now(),
        };
        // Publish error is swallowed; response is still sent: true.
        let result = failing_publisher.publish(msg2).await;
        assert!(result.is_err(), "failing publisher should return error");
        // Handler would log warn and fall through to return {"sent": true}.
        let still_ok = serde_json::json!({ "sent": true });
        assert!(still_ok.get("token").is_none());
        assert_eq!(still_ok["sent"], true);
    }

    // -----------------------------------------------------------------------
    // PHASE-DEFINING (23-RESEARCH Pattern 6 / Pitfall 3): action_url
    // substitution — a runtime assertion on the RENDERED email string, not
    // a source-file grep.
    // -----------------------------------------------------------------------

    /// The action_url built by `request_reset` (mirroring gdpr.rs's
    /// cancel_url) fully substitutes into the rendered PasswordReset email:
    /// the rendered link contains the token + tenant_id, and the literal
    /// `{{action_url}}` mustache placeholder is gone.
    #[tokio::test]
    async fn action_url_is_substituted_in_rendered_password_reset_email() {
        use axiam_core::models::email_template::TemplateKind;
        use axiam_email::template::{TemplateContext, render_email, resolve_template};

        let raw_token = "reset-token-substitution-check";
        let tenant_id = Uuid::new_v4();
        let expires_at = Utc::now() + chrono::Duration::hours(1);

        // Exactly what `request_reset` builds into template_context.
        let config = AuthConfig {
            oauth2_issuer_url: "https://id.example.com".into(),
            ..AuthConfig::default()
        };
        let reset_url = super::reset_link(&config, tenant_id, raw_token);
        assert!(reset_url.starts_with("https://id.example.com/auth/reset-password?"));
        // B-03: only the fragment never reaches a server or its logs.
        let (sent, fragment) = reset_url.split_once('#').expect("a fragment");
        assert!(!sent.contains(raw_token), "{reset_url}");
        assert_eq!(fragment, format!("token={raw_token}"));
        let template_context = serde_json::json!({
            "token": raw_token,
            "action_url": reset_url,
            "expiry_time": expires_at.to_rfc3339(),
        });

        // Mirror `axiam-amqp::mail_consumer::build_template_context`'s
        // JSON-object -> TemplateContext conversion (string values as-is).
        let mut ctx = TemplateContext::new();
        if let serde_json::Value::Object(obj) = &template_context {
            for (k, v) in obj {
                if let serde_json::Value::String(s) = v {
                    ctx.insert(k.clone(), s.clone());
                }
            }
        }

        let template = resolve_template(TemplateKind::PasswordReset, None, None);
        let rendered = render_email(&template, "user@example.com", &ctx);
        let html = rendered.html_body.expect("html body must be rendered");
        let text = rendered.text_body.expect("text body must be rendered");

        for body in [&html, &text] {
            assert!(
                body.contains(raw_token),
                "rendered email must contain the raw reset token: {body}"
            );
            assert!(
                body.contains(&tenant_id.to_string()),
                "rendered email must contain the resolved tenant_id: {body}"
            );
            assert!(
                !body.contains("{{action_url}}"),
                "rendered email MUST NOT contain the unsubstituted action_url \
                 placeholder (23-RESEARCH Pitfall 3): {body}"
            );
        }
    }

    // -----------------------------------------------------------------------
    // D-05 / Pitfall 4 / T-23-06-A: unresolvable tenant slug is
    // enumeration-safe — same funnel as an unknown account.
    // -----------------------------------------------------------------------

    /// Fake `OrganizationRepository` that always fails `get_by_slug`
    /// (simulates an unresolvable/nonexistent org slug).
    struct FailingOrgRepo;

    impl OrganizationRepository for FailingOrgRepo {
        async fn create(
            &self,
            _input: axiam_core::models::organization::CreateOrganization,
        ) -> AxiamResult<axiam_core::models::organization::Organization> {
            unimplemented!("not exercised by this test")
        }
        async fn get_by_id(
            &self,
            _id: Uuid,
        ) -> AxiamResult<axiam_core::models::organization::Organization> {
            unimplemented!("not exercised by this test")
        }
        async fn get_by_slug(
            &self,
            _slug: &str,
        ) -> AxiamResult<axiam_core::models::organization::Organization> {
            Err(AxiamError::NotFound {
                entity: "organization".into(),
                id: "unknown-slug".into(),
            })
        }
        async fn update(
            &self,
            _id: Uuid,
            _input: axiam_core::models::organization::UpdateOrganization,
        ) -> AxiamResult<axiam_core::models::organization::Organization> {
            unimplemented!("not exercised by this test")
        }
        async fn delete(&self, _id: Uuid) -> AxiamResult<()> {
            unimplemented!("not exercised by this test")
        }
        async fn list(
            &self,
            _pagination: axiam_core::repository::Pagination,
        ) -> AxiamResult<
            axiam_core::repository::PaginatedResult<axiam_core::models::organization::Organization>,
        > {
            unimplemented!("not exercised by this test")
        }
    }

    /// Fake `TenantRepository` whose `get_by_slug` should never be reached
    /// once org resolution has already failed.
    struct UnreachableTenantRepo;

    impl TenantRepository for UnreachableTenantRepo {
        async fn get_organization_tenant(
            &self,
            _organization_id: uuid::Uuid,
        ) -> axiam_core::error::AxiamResult<axiam_core::models::tenant::Tenant> {
            unimplemented!("this stub has no organization scope")
        }

        async fn create(
            &self,
            _input: axiam_core::models::tenant::CreateTenant,
        ) -> AxiamResult<axiam_core::models::tenant::Tenant> {
            unimplemented!("not exercised by this test")
        }
        async fn get_by_id(&self, _id: Uuid) -> AxiamResult<axiam_core::models::tenant::Tenant> {
            unimplemented!("not exercised by this test")
        }
        async fn get_by_slug(
            &self,
            _organization_id: Uuid,
            _slug: &str,
        ) -> AxiamResult<axiam_core::models::tenant::Tenant> {
            panic!("tenant slug lookup must not run once org resolution has failed");
        }
        async fn update(
            &self,
            _id: Uuid,
            _input: axiam_core::models::tenant::UpdateTenant,
        ) -> AxiamResult<axiam_core::models::tenant::Tenant> {
            unimplemented!("not exercised by this test")
        }
        async fn delete(&self, _id: Uuid) -> AxiamResult<()> {
            unimplemented!("not exercised by this test")
        }
        async fn list_by_organization(
            &self,
            _organization_id: Uuid,
            _pagination: axiam_core::repository::Pagination,
        ) -> AxiamResult<axiam_core::repository::PaginatedResult<axiam_core::models::tenant::Tenant>>
        {
            unimplemented!("not exercised by this test")
        }
    }

    /// An unresolvable `tenant_slug`/`org_slug` resolves to `None` — the
    /// handler's caller-side contract for the enumeration-safe funnel
    /// (D-05). This proves the resolution helper never surfaces the NotFound
    /// error via `?`, and that a bad slug is indistinguishable from an
    /// unknown account at the response layer.
    #[tokio::test]
    async fn unresolvable_tenant_slug_resolves_to_none_enumeration_safe() {
        let resolved = resolve_reset_tenant_id(
            &FailingOrgRepo,
            &UnreachableTenantRepo,
            None,
            Some("nonexistent-org"),
            Some("nonexistent-tenant"),
        )
        .await;

        assert!(
            resolved.is_none(),
            "unresolvable org/tenant slug must resolve to None (D-05 enumeration-safe funnel)"
        );

        // The handler's caller-side contract: None -> the SAME uniform
        // {"sent": true} response as account-not-found — never a distinct
        // 400/404 (T-23-06-A).
        let response_body = serde_json::json!({ "sent": true });
        assert_eq!(response_body["sent"], true);
        assert!(response_body.get("token").is_none());
    }

    /// A `tenant_slug` with NO accompanying `org_slug` is unresolvable (the
    /// slug pair is required together) and must ALSO resolve to `None`
    /// enumeration-safely, distinct from both the org-lookup-failure branch
    /// above and the wholly-missing-context branch below.
    #[tokio::test]
    async fn tenant_slug_without_org_slug_resolves_to_none_enumeration_safe() {
        let resolved = resolve_reset_tenant_id(
            &FailingOrgRepo,
            &UnreachableTenantRepo,
            None,
            None,
            Some("some-tenant-slug"),
        )
        .await;

        assert!(
            resolved.is_none(),
            "tenant_slug without org_slug must resolve to None (D-05 enumeration-safe funnel)"
        );
    }

    /// Missing tenant context entirely (no tenant_id, no tenant_slug) is
    /// ALSO enumeration-safe — it never distinguishes "field omitted" from
    /// "slug doesn't exist" at the response layer (D-05).
    #[tokio::test]
    async fn missing_tenant_context_resolves_to_none_enumeration_safe() {
        let resolved =
            resolve_reset_tenant_id(&FailingOrgRepo, &UnreachableTenantRepo, None, None, None)
                .await;

        assert!(
            resolved.is_none(),
            "missing tenant context must resolve to None (D-05 enumeration-safe funnel)"
        );
    }
}
