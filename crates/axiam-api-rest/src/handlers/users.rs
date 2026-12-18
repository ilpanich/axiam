//! User management endpoints (tenant-scoped via JWT).

use actix_web::{HttpRequest, HttpResponse, web};
use axiam_auth::policy::check_complexity;
use axiam_core::error::AxiamError;
use axiam_core::models::settings::PasswordPolicy;
use axiam_core::models::user::{CreateUser, UpdateUser, User, UserStatus};
use axiam_core::repository::{PaginatedResult, Pagination, ScimTokenRepository, UserRepository};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use surrealdb::Connection;
use uuid::Uuid;

use crate::authz::{AuthzData, RequirePermission, is_own_resource, user_scope_tenant};
use crate::error::AxiamApiError;
use crate::extractors::auth::AuthenticatedUser;
use crate::extractors::client_info::{client_ip, user_agent};
use crate::ssf_emitter::{CredentialDetail, with_cause};
use crate::state::AppState;
use axiam_oauth2::ssf::{ChangeType, CredentialType, InitiatingEntity, SsfSubject};

// -----------------------------------------------------------------------
// Input validation helpers (CQ-B26)
// -----------------------------------------------------------------------

/// Validate email format: must contain exactly one '@' with non-empty local
/// and domain parts, and the domain must contain at least one '.'.
fn validate_email_format(email: &str) -> Result<(), AxiamError> {
    let mut parts = email.splitn(2, '@');
    let local = parts.next().unwrap_or("");
    let domain = parts.next().unwrap_or("");
    if local.is_empty() || domain.is_empty() || !domain.contains('.') {
        return Err(AxiamError::Validation {
            message: "email must be a valid email address".into(),
        });
    }
    Ok(())
}

/// Minimum password policy applied at user-create time (CQ-B26).
///
/// The tenant's full policy (HIBP, history) is enforced by AuthService
/// at login.  This guard ensures obviously weak passwords are rejected
/// at the API boundary without requiring the full policy infrastructure.
const MINIMUM_PASSWORD_POLICY: PasswordPolicy = PasswordPolicy {
    min_length: 8,
    require_uppercase: false,
    require_lowercase: false,
    require_digits: false,
    require_symbols: false,
    password_history_count: 0,
    hibp_check_enabled: false,
};

// -----------------------------------------------------------------------
// Request / response types
// -----------------------------------------------------------------------

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct CreateUserRequest {
    pub username: String,
    pub email: String,
    pub password: String,
    pub metadata: Option<serde_json::Value>,
    /// OPAQUE registration record for `password`, built client-side.
    ///
    /// The server cannot derive this — the envelope is sealed under a key only
    /// the client can compute — so it has to arrive with the request or not at
    /// all. Required under `opaque_mode = required`, where a user created
    /// without one could never authenticate.
    ///
    /// Obtained by calling `POST /api/v1/auth/opaque/register/start` first and
    /// carrying its `opaque_session` through, which is the one structural
    /// difference from the SRP verifier this replaces: a verifier could be
    /// computed offline from a self-chosen salt, whereas a record needs the
    /// server's OPRF evaluation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opaque: Option<axiam_core::models::opaque::OpaqueEnrollment>,
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct UpdateUserRequest {
    pub username: Option<String>,
    pub email: Option<String>,
    pub status: Option<UserStatus>,
    pub metadata: Option<serde_json::Value>,
    /// The caller's current password. Required when a user changes their OWN
    /// email address — the address a password reset is mailed to — as
    /// `POST /api/v1/auth/password/change` requires it (SB-08). Ignored on
    /// every other update, and on an administrator's update of another user.
    #[serde(default)]
    pub current_password: Option<String>,
}

impl std::fmt::Debug for UpdateUserRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpdateUserRequest")
            .field("username", &self.username)
            .field("email", &self.email)
            .field("status", &self.status)
            .field("metadata", &self.metadata)
            .field(
                "current_password",
                &self.current_password.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Public-safe user representation (no password_hash, no mfa_secret).
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct UserResponse {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub username: String,
    pub email: String,
    pub status: UserStatus,
    pub mfa_enabled: bool,
    /// True when the user's email address has been verified
    /// (`email_verified_at` is set). Exposed for the admin UI / profile.
    pub email_verified: bool,
    pub metadata: serde_json::Value,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// Number of consecutive failed login attempts.
    pub failed_login_attempts: u32,
    /// Timestamp until which the account is locked, if any.
    pub locked_until: Option<DateTime<Utc>>,
    /// Whether the account is currently locked (locked_until is in the future).
    pub is_locked: bool,
}

impl From<User> for UserResponse {
    fn from(u: User) -> Self {
        let is_locked = u
            .locked_until
            .map(|t| t > chrono::Utc::now())
            .unwrap_or(false);
        Self {
            id: u.id,
            tenant_id: u.tenant_id,
            username: u.username,
            email: u.email,
            status: u.status,
            mfa_enabled: u.mfa_enabled,
            email_verified: u.email_verified_at.is_some(),
            metadata: u.metadata,
            created_at: u.created_at,
            updated_at: u.updated_at,
            failed_login_attempts: u.failed_login_attempts,
            locked_until: u.locked_until,
            is_locked,
        }
    }
}

// -----------------------------------------------------------------------
// Handlers
// -----------------------------------------------------------------------

/// `POST /api/v1/users`
///
/// Creates a user and atomically records a `terms_of_service` consent row
/// (REQ-8 / Art. 7 proof of consent).  IP address and User-Agent are
/// captured for the consent record.
#[utoipa::path(
    post,
    path = "/api/v1/users",
    tag = "users",
    request_body = CreateUserRequest,
    responses(
        (status = 201, description = "User created", body = UserResponse),
    ),
    security(("bearer" = []))
)]
pub async fn create<C: Connection + Clone>(
    http_req: HttpRequest,
    user: AuthenticatedUser,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    body: web::Json<CreateUserRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("users:create", Uuid::nil())
        .check(&user, authz.get_ref().as_ref())
        .await?;
    let mut req = body.into_inner();

    // CQ-B26: validate email format and password complexity before insert.
    validate_email_format(&req.email)?;
    let pw_violations = check_complexity(&req.password, &MINIMUM_PASSWORD_POLICY);
    if !pw_violations.is_empty() {
        let details: Vec<String> = pw_violations.iter().map(|v| v.to_string()).collect();
        return Err(AxiamApiError(AxiamError::PasswordPolicy {
            message: details.join("; "),
        }));
    }

    use axiam_core::repository::{SettingsRepository as _, TenantRepository as _};

    // Resolve the tenant's OPAQUE policy and reject a malformed record before
    // the user row is written. Validating afterwards would leave a created
    // user with no record under `required` — an account that exists and cannot
    // log in — which is exactly the state this check prevents.
    let opaque_enrollment = req.opaque.take();
    let tenant = state.tenant_repo.get_by_id(user.tenant_id).await?;
    let opaque_policy = state
        .settings_repo
        .get_effective_settings(tenant.organization_id, user.tenant_id)
        .await?
        .opaque;
    let enrolled = crate::handlers::opaque_enrollment::validate_enrollment(
        &state,
        &opaque_policy,
        user.tenant_id,
        opaque_enrollment.as_ref(),
    )?;

    let mut input = CreateUser {
        tenant_id: user.tenant_id,
        username: req.username,
        email: req.email,
        password: req.password,
        metadata: req.metadata,
    };

    // X1 `user.pre_create` — after the caller's permission and the format
    // checks, before the write. Placed after validation so a reactor is never
    // asked about an email that is not an email; placed before the transaction
    // so a veto costs nothing to roll back and a normalization is what gets
    // stored rather than a second write.
    crate::reactor_hooks::user_pre_create(&state.events.reactor_gate, user.tenant_id, &mut input)
        .await?;

    // Capture IP and User-Agent for the Art. 7 proof-of-consent record.
    let ip_address = client_ip(&http_req);
    let user_agent = user_agent(&http_req);

    // The user and its terms_of_service consent are written in one transaction:
    // a consent failure rolls back user creation, so a user can never exist
    // without proof-of-consent (REQ-8, threat T-5-consent-gap).
    let created = state
        .user_repo
        .create_with_consent(input, "terms_of_service", "current", ip_address, user_agent)
        .await?;

    // Note that nothing here depends on `created.username`. The SRP version
    // had to bind the verifier to the post-reactor-normalization username, and
    // getting that wrong produced a verifier no login could ever satisfy. An
    // OPAQUE record binds to a server-chosen credential identifier instead, so
    // a `user.pre_create` reactor renaming the user cannot break it.
    let opaque_registered = enrolled.is_some();
    crate::handlers::opaque_enrollment::store_credential(
        &state,
        created.tenant_id,
        created.id,
        enrolled,
    )
    .await?;
    // G-5 (D-52): an OPAQUE registration is a password credential, created by
    // the administrator who made the account.
    if opaque_registered {
        state
            .ssf
            .emitter
            .credential_changed(
                created.tenant_id,
                created.id,
                CredentialType::Password,
                ChangeType::Create,
                InitiatingEntity::Admin,
                CredentialDetail::default(),
            )
            .await;
    }

    // The account is written as `PendingVerification`, so without this the user
    // has no way to activate it: nothing told them it exists, and the only path
    // to a token was an administrator knowing to call
    // `POST /auth/resend-verification` by hand. Creating an account and sending
    // its activation link are one act from the operator's point of view, and
    // this is where they are joined.
    //
    // Best-effort, deliberately: the user row and its consent record are already
    // committed. A mail queue outage must not turn a successful creation into a
    // 500 the caller retries — that would try to create the user a second time
    // and fail on the unique index. The account stays activatable through
    // `resend-verification`, which mints a fresh token.
    crate::handlers::email_verification::enqueue_verification_email(
        &state,
        created.tenant_id,
        created.id,
        &created.email,
    )
    .await;

    // CQ-B22: dispatch the domain event to subscribed webhooks (best-effort;
    // never blocks or fails the response).
    state
        .emit_webhook(
            created.tenant_id,
            "user.created",
            serde_json::json!({ "id": created.id, "username": created.username }),
        )
        .await;

    Ok(HttpResponse::Created().json(UserResponse::from(created)))
}

/// `GET /api/v1/users`
#[utoipa::path(
    get,
    path = "/api/v1/users",
    tag = "users",
    params(Pagination),
    responses(
        (status = 200, description = "List of users", body = inline(PaginatedResult<UserResponse>)),
    ),
    security(("bearer" = []))
)]
pub async fn list<C: Connection + Clone>(
    user: AuthenticatedUser,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    query: web::Query<Pagination>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("users:list", Uuid::nil())
        .check(&user, authz.get_ref().as_ref())
        .await?;
    let result = state
        .user_repo
        .list(user.tenant_id, query.into_inner())
        .await?;
    let items: Vec<UserResponse> = result.items.into_iter().map(UserResponse::from).collect();
    Ok(HttpResponse::Ok().json(PaginatedResult {
        items,
        total: result.total,
        offset: result.offset,
        limit: result.limit,
    }))
}

/// `GET /api/v1/users/{user_id}`
#[utoipa::path(
    get,
    path = "/api/v1/users/{user_id}",
    tag = "users",
    params(("user_id" = Uuid, Path, description = "User ID")),
    responses(
        (status = 200, description = "User found", body = UserResponse),
        (status = 404, description = "User not found"),
    ),
    security(("bearer" = []))
)]
pub async fn get<C: Connection + Clone>(
    user: AuthenticatedUser,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
) -> Result<HttpResponse, AxiamApiError> {
    let target_id = path.into_inner();
    if !is_own_resource(&user, target_id) {
        RequirePermission::new("users:get", Uuid::nil())
            .check(&user, authz.get_ref().as_ref())
            .await?;
    }
    // The caller's own record lives in the tenant the caller belongs to, which
    // is not the tenant an organization-level principal has selected. Reading
    // the acting tenant here made "open my profile" a 404 for exactly that
    // principal — see [`user_scope_tenant`].
    let scope = user_scope_tenant(&user, target_id);
    let target = state.user_repo.get_by_id(scope, target_id).await?;
    Ok(HttpResponse::Ok().json(UserResponse::from(target)))
}

/// `PUT /api/v1/users/{user_id}`
#[utoipa::path(
    put,
    path = "/api/v1/users/{user_id}",
    tag = "users",
    params(("user_id" = Uuid, Path, description = "User ID")),
    request_body = UpdateUserRequest,
    responses(
        (status = 200, description = "User updated. When the email changes (by the user or by an administrator) the new address is sent the verification mail and stays unverified (and receives no password reset) until its link is followed; the previous, verified address is sent an email-change notice", body = UserResponse),
        (status = 400, description = "`validation_error`, including a self-service email change without `current_password`"),
        (status = 401, description = "A self-service email change with a wrong `current_password`"),
        (status = 403, description = "Missing `users:update` on another user, or `authorization_denied`: a console sign-in is required and the caller is updating their own account with a token minted for an OAuth2 client"),
        (status = 404, description = "User not found"),
        (status = 409, description = "`conflict`: `status: Active` was sent for an account with an open account-lock report; resolve the report instead"),
    ),
    security(("bearer" = []))
)]
pub async fn update<C: Connection + Clone>(
    http_req: HttpRequest,
    user: AuthenticatedUser,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
    body: web::Json<UpdateUserRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    let target_id = path.into_inner();
    let self_update = is_own_resource(&user, target_id);
    if !self_update {
        RequirePermission::new("users:update", Uuid::nil())
            .check(&user, authz.get_ref().as_ref())
            .await?;
    } else {
        // SR5-1 "Guard all self-updates": the e-mail is the address a password
        // reset mails to and the username is a sign-in identifier, so changing
        // either is the person's own act. A token minted for an OAuth2 client
        // is refused before anything is read or written, for any field. An
        // administrator updating another user (the arm above) is not affected.
        user.require_console_sign_in()?;
    }
    // Same rule as `get` above, and it matters more here: writing a
    // self-update into the *selected* tenant would not find the row to update
    // at all. See [`user_scope_tenant`].
    let scope = user_scope_tenant(&user, target_id);
    let req = body.into_inner();

    // SEC-050: Self-update guards:
    // 1. Strip `status` — a user cannot change their own account status.
    // 2. Gate email change — if the new email differs from the stored one,
    //    mark the address unverified so it cannot be used until re-verified.
    let effective_status = if self_update { None } else { req.status };

    // Load the current email to detect email changes on self-update.
    let email_changed_for_self = if self_update {
        if let Some(ref new_email) = req.email {
            let current = state.user_repo.get_by_id(scope, target_id).await?;
            new_email != &current.email
        } else {
            false
        }
    } else {
        false
    };

    // SB-08 (audit lead N1; maintainer decision D-1): the email is the address
    // a password reset is mailed to, so changing one's own is a change to how
    // the account is recovered. It needs the current password, as a password
    // change does — a session alone must not be able to point recovery at a
    // mailbox it controls. Checked before anything is written.
    if email_changed_for_self {
        crate::handlers::auth::require_step_up(
            &state,
            &user,
            req.current_password.as_deref(),
            "change the email address of your own account",
        )
        .await?;
    }

    let mut input = UpdateUser {
        username: req.username,
        email: req.email,
        status: effective_status,
        metadata: req.metadata,
        // SEC-050: on email change by self, clear email_verified_at so the
        // new address must be re-verified before it is considered valid.
        email_verified_at: if email_changed_for_self {
            Some(None) // explicitly set to None (requires the Option<Option<T>> pattern)
        } else {
            None // no change
        },
        ..Default::default()
    };

    // X1 `user.pre_update` — after the SEC-050 self-update guards, so a
    // reactor cannot re-open what they closed. In particular it runs after
    // `effective_status` has already stripped a self-service status change, and
    // `status` is not in the event's allow-list, so neither the caller nor the
    // reactor can set it here.
    crate::reactor_hooks::user_pre_update(&state.events.reactor_gate, scope, target_id, &mut input)
        .await?;

    // G-5 (D-52): a status written by an administrator can disable or enable
    // the account, which is a RISC event. What it was is read before the write.
    //
    // O-7: so is the address, when the write carries one — read AFTER the
    // reactor hook above, which may itself have set `email`. The previous
    // address is told of the change (see `account_lock_reports`).
    let before = if input.status.is_some() || input.email.is_some() {
        state.user_repo.get_by_id(scope, target_id).await.ok()
    } else {
        None
    };

    // O-7b (D-a): while an account-lock report is open, only the report's own
    // unlock reactivates the account (it completes the credential wipe and the
    // reviewer chooses where the reset goes).
    if input.status == Some(UserStatus::Active) {
        crate::handlers::account_lock_reports::refuse_if_open_report(&state, scope, target_id)
            .await?;
    }

    // O-7b (D-c): ANY write that changes the address clears its verification,
    // an administrator's as well as the user's own (SEC-050 above). An
    // administrator's word is not proof that the new mailbox is the person's:
    // the new address is sent the first-verification mail below, as on a self
    // change. A writer that sets the verification itself keeps its value.
    let email_changed = match (&input.email, &before) {
        (Some(new_email), Some(before)) => new_email != &before.email,
        (Some(_), None) => true,
        _ => false,
    };
    if email_changed && input.email_verified_at.is_none() {
        input.email_verified_at = Some(None);
    }
    let status_before = match input.status {
        Some(_) => before.as_ref().map(|u| u.status.clone()),
        None => None,
    };

    let updated = state.user_repo.update(scope, target_id, input).await?;

    if let Some(before) = status_before {
        match (before, updated.status.clone()) {
            (previous, UserStatus::Inactive) if previous != UserStatus::Inactive => {
                state
                    .ssf
                    .emitter
                    .account_disabled(updated.tenant_id, &updated)
                    .await;
            }
            (UserStatus::Inactive, UserStatus::Active) => {
                state
                    .ssf
                    .emitter
                    .account_enabled(updated.tenant_id, &updated)
                    .await;
            }
            _ => {}
        }
    }

    // A rename used to need work here: SRP derived `x` over
    // `username ":" password`, so this handler had to read the pre-update
    // username, detect a change, and drop the verifier — otherwise the user
    // saw "invalid credentials" for an entirely correct password. OPAQUE binds
    // to a random server-chosen credential identifier with no relationship to
    // any name, so a rename is free and both the extra read and the deletion
    // are gone rather than ported.

    // D7 (REVOCATION — security critical): an update can NARROW access, most
    // directly by setting `status` to a non-Active value. Nothing on the
    // session-authenticated request path re-reads user status (`is_session_active`
    // checks only the session row's `expires_at`), so a cached `Allow` for this
    // subject would otherwise outlive the change by up to the cache TTL on every
    // replica. Invalidate unconditionally rather than only on a status change:
    // the flush is a single targeted per-subject removal, and gating it on which
    // field moved is exactly the kind of reasoning that goes stale as the update
    // surface grows.
    authz
        .get_ref()
        .as_ref()
        .invalidate_subject(scope, target_id)
        .await?;

    // CQ-B22: dispatch the domain event to subscribed webhooks (best-effort).
    state
        .emit_webhook(
            updated.tenant_id,
            "user.updated",
            serde_json::json!({ "id": updated.id, "username": updated.username }),
        )
        .await;

    // SB-08 (D-1): the new address is verified through the same flow as the
    // account's first address — a token bound to it, mailed to it, redeemed at
    // `POST /auth/verify-email`. Until then `email_verified_at` stays unset
    // (above) and no password reset is mailed to it. Best-effort, as at user
    // creation: the update is committed, and `resend-verification` mints a
    // fresh link if this one is lost.
    if (email_changed_for_self || email_changed) && updated.email_verified_at.is_none() {
        crate::handlers::email_verification::enqueue_verification_email(
            &state,
            updated.tenant_id,
            updated.id,
            &updated.email,
        )
        .await;
    }

    // O-7 (SB-08 review L2): the address the account had before the change is
    // told, with a link that locks the account if its owner did not make the
    // change. Self-service and administrator changes alike: an administrator's
    // session can be stolen too, and the person whose recovery address moved
    // is the one who can tell whether they asked for it. Only a verified
    // previous address is told (see `notify_previous_address`).
    if let Some(before) = before.as_ref() {
        crate::handlers::account_lock_reports::notify_previous_address(
            &state,
            before,
            &updated,
            user.user_id,
            &http_req,
        )
        .await;
    }

    Ok(HttpResponse::Ok().json(UserResponse::from(updated)))
}

/// Audit action: deleting a user revoked the `User` certificates issued for
/// them (#533). One summary row per deletion, with the count, as directory
/// linking records its own (`directory.account_linked`); written only when
/// something was revoked.
pub const AUDIT_USER_CERTIFICATES_REVOKED: &str = "user.certificates_revoked";

/// `DELETE /api/v1/users/{user_id}`
///
/// Revokes the account's sessions and its still-active `User` certificates —
/// those issued for it (`user_id`), and, for a certificate issued without that
/// binding, those its `metadata.user_id` or subject common name ties to it —
/// before the account is tombstoned. A revoked certificate goes on its
/// issuer's revocation list, and on Vault's for a `vault_pki` issuer through
/// the cleanup job's sweep (#533).
#[utoipa::path(
    delete,
    path = "/api/v1/users/{user_id}",
    tag = "users",
    params(("user_id" = Uuid, Path, description = "User ID")),
    responses(
        (status = 204, description = "User deleted; their sessions and `User` certificates \
                                      revoked"),
        (status = 403, description = "A token minted for an OAuth2 client deleting the \
                                      caller's own account (SR6-1: a first-party sign-in is \
                                      required), or the caller lacks `users:delete`"),
        (status = 404, description = "User not found"),
    ),
    security(("bearer" = []))
)]
pub async fn delete<C: Connection + Clone>(
    user: AuthenticatedUser,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
    http_req: HttpRequest,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("users:delete", Uuid::nil())
        .check(&user, authz.get_ref().as_ref())
        .await?;
    let target_id = path.into_inner();
    // SR6-1 "Own-account guard": deleting one's own account is the person's own
    // act (`POST /account/delete` takes a console sign-in), so a token minted
    // for an OAuth2 client is refused `403` before anything is read or written.
    // An administrator deleting ANOTHER user is unaffected.
    if is_own_resource(&user, target_id) {
        user.require_console_sign_in()?;
    }

    // Kill every live session BEFORE the row is tombstoned.
    //
    // `check_user_status` runs at login, and only at login: an already-issued
    // access token keeps working on its own claims until it expires. Deleting
    // the row without this left a "deleted" administrator holding a valid
    // session for the rest of the token's lifetime — the single most important
    // thing a delete is supposed to stop.
    //
    // Before the tombstone, because a failure here must abort the delete rather
    // than leave a removed account with live sessions. `revoke_all_sessions`
    // covers session-flow refresh tokens and OAuth2 refresh tokens alike.
    // G-5 (D-52): the subject of an `account-purged` is captured **before** the
    // write — afterwards the row is a tombstone with no address — and the
    // revocations and the purge are one cause.
    //
    // #533: the account is also what the certificate revocation below matches
    // the 1.0.0 name convention against, so a read that failed for any reason
    // but "no such user" fails the delete rather than revoking by id alone.
    let target = match state.user_repo.get_by_id(user.tenant_id, target_id).await {
        Ok(target) => Some(target),
        Err(AxiamError::NotFound { .. }) => None,
        Err(error) => return Err(error.into()),
    };
    let purged_subject = target.as_ref().map(SsfSubject::from_user);
    let certificates_revoked = with_cause(Some(InitiatingEntity::Admin), async {
        state
            .auth_service
            .revoke_all_sessions(user.tenant_id, target_id)
            .await?;

        // #533: the account's `User` certificates, by their binding and — for
        // a certificate issued without one — by the older convention, which
        // reads the account's username and email. So this runs before the
        // tombstone overwrites them, and a failure aborts the delete as the
        // session revocation's does: retried after the tombstone, the
        // convention would have nothing left to match. R101W1-01: the
        // convention matches only certificates issued since the account's
        // `created_at`, under a name no other account holds — so deleting
        // `Alice` leaves `alice`'s certificate alone.
        //
        // R101W1-09 (c): an account that does not exist revokes nothing — the
        // delete below answers 404, and a `404` must not have revoked the
        // certificates whose `metadata.user_id` happens to name the id.
        use axiam_core::repository::CertificateRepository as _;
        let mut certificates_revoked = match target.as_ref() {
            Some(t) => {
                state
                    .pki
                    .cert_repo
                    .revoke_user_certificates(
                        user.tenant_id,
                        target_id,
                        &t.username,
                        &t.email,
                        t.created_at,
                    )
                    .await?
            }
            None => 0,
        };

        state.user_repo.delete(user.tenant_id, target_id).await?;

        // R101W1-09 (b): an issuance bound to this account that read it alive
        // before the tombstone may have stored its certificate after the
        // revocation above ran. Once more, now that the tombstone is written,
        // by the binding and `metadata.user_id` only (the names are gone):
        // an issuance that stores its row after this pass reads the account
        // back afterwards, finds it deleted and revokes the row itself
        // (`handlers::certificates`). Best effort — the account is deleted
        // either way, and the window this closes is one request wide.
        if let Some(t) = target.as_ref() {
            match state
                .pki
                .cert_repo
                .revoke_user_certificates(user.tenant_id, target_id, "", "", t.created_at)
                .await
            {
                Ok(late) => certificates_revoked += late,
                Err(error) => tracing::error!(
                    tenant_id = %user.tenant_id,
                    user_id = %target_id,
                    %error,
                    "a certificate issued while the account was being deleted could not be \
                     revoked; revoke the account's certificates by id"
                ),
            }
        }

        if let Some(subject) = purged_subject {
            state
                .ssf
                .emitter
                .account_purged(user.tenant_id, subject)
                .await;
        }
        Ok::<u64, AxiamApiError>(certificates_revoked)
    })
    .await?;

    // One row for the certificates the deletion revoked (#533). They are on
    // their issuers' lists already; a `vault_pki` issuer's list in Vault is
    // the cleanup job's `vault_revocation` sweep's to update, as it is for
    // directory linking's bulk revocation.
    if certificates_revoked > 0 {
        use axiam_core::models::audit::{AuditOutcome, CreateAuditLogEntry};
        use axiam_core::repository::AuditLogRepository as _;
        if let Err(error) = state
            .audit_repo
            .append(CreateAuditLogEntry {
                tenant_id: user.tenant_id,
                actor_id: user.user_id,
                actor_type: axiam_core::models::audit::ActorType::User,
                action: AUDIT_USER_CERTIFICATES_REVOKED.to_string(),
                resource_id: Some(target_id),
                outcome: AuditOutcome::Success,
                ip_address: client_ip(&http_req),
                metadata: Some(serde_json::json!({
                    "user_id": target_id,
                    "certificates_revoked": certificates_revoked,
                    "cause": "user_deleted",
                })),
                organization_id: None,
            })
            .await
        {
            tracing::error!(
                tenant_id = %user.tenant_id,
                user_id = %target_id,
                %error,
                "the certificates a user deletion revoked could not be audited"
            );
        }
    }

    // Erase the personal data held OUTSIDE the user row.
    //
    // The row itself is anonymised by `user_repo.delete` above, but a user's
    // personal data is not all in one table. A passkey is a registered
    // authenticator bound to a person; a federation link is their identifier at
    // an external provider; password history is a chain of hashes of secrets
    // they chose. Leaving any of those behind means the account is "deleted"
    // and the data is not, which is the distinction erasure is entirely about.
    //
    // These are the same tables `axiam-server`'s Art. 17 purge clears, and
    // deliberately so: an administrator's Delete and a data subject's erasure
    // request must not leave different residue.
    //
    // Best-effort with a warning each, like the graph cleanup below: the account
    // can no longer authenticate by this point, so a row that outlives it grants
    // nothing and is a cleanup task rather than an open door. Failing the
    // response instead would invite a retry that 404s on the already-erased row.
    {
        use axiam_core::repository::{
            FederationLinkRepository as _, PasswordHistoryRepository as _,
            WebauthnCredentialRepository as _,
        };

        match state
            .webauthn
            .webauthn_credential_repo
            .list_by_user(user.tenant_id, target_id)
            .await
        {
            Ok(creds) => {
                for cred in creds {
                    if let Err(e) = state
                        .webauthn
                        .webauthn_credential_repo
                        .delete(user.tenant_id, cred.id)
                        .await
                    {
                        tracing::warn!(
                            error = %e, user_id = %target_id, credential_id = %cred.id,
                            "could not delete a deleted user's passkey"
                        );
                    }
                }
            }
            Err(e) => tracing::warn!(
                error = %e, user_id = %target_id,
                "could not list a deleted user's passkeys"
            ),
        }

        match state
            .federation
            .federation_link_repo
            .get_by_user_id(user.tenant_id, target_id)
            .await
        {
            Ok(links) => {
                for link in links {
                    if let Err(e) = state
                        .federation
                        .federation_link_repo
                        .delete(user.tenant_id, link.id)
                        .await
                    {
                        tracing::warn!(
                            error = %e, user_id = %target_id, link_id = %link.id,
                            "could not delete a deleted user's federation link"
                        );
                    }
                }
            }
            Err(e) => tracing::warn!(
                error = %e, user_id = %target_id,
                "could not list a deleted user's federation links"
            ),
        }

        // `keep_count = 0` prunes the whole chain.
        if let Err(e) = state
            .password_history_repo
            .prune(user.tenant_id, target_id, 0)
            .await
        {
            tracing::warn!(
                error = %e, user_id = %target_id,
                "could not prune a deleted user's password history"
            );
        }
    }

    // Strip the authorization graph: group memberships first, then the direct
    // role assignments that remain once inherited ones have gone with the
    // membership. A tombstone still reachable through `member_of` would keep
    // appearing in group-member listings and, worse, keep contributing live
    // authorization paths.
    //
    // Best-effort, unlike the session revocation above: the account can no
    // longer authenticate at all by this point, so a leftover edge grants
    // nothing. Reporting a completed delete as a failure would invite a retry
    // that 404s on the already-tombstoned row.
    use axiam_core::repository::{GroupRepository as _, RoleRepository as _};
    match state
        .group_repo
        .get_user_groups(user.tenant_id, target_id)
        .await
    {
        Ok(groups) => {
            for group in groups {
                if let Err(e) = state
                    .group_repo
                    .remove_member(user.tenant_id, target_id, group.id)
                    .await
                {
                    tracing::warn!(
                        error = %e,
                        tenant_id = %user.tenant_id,
                        user_id = %target_id,
                        group_id = %group.id,
                        "could not remove a deleted user from a group"
                    );
                }
            }
        }
        Err(e) => tracing::warn!(
            error = %e,
            user_id = %target_id,
            "could not list the deleted user's groups"
        ),
    }
    match state
        .role_repo
        .get_user_role_assignments(user.tenant_id, target_id)
        .await
    {
        Ok(assignments) => {
            for a in assignments {
                if let Err(e) = state
                    .role_repo
                    .unassign_from_user(user.tenant_id, target_id, a.role.id, a.resource_id)
                    .await
                {
                    tracing::warn!(
                        error = %e,
                        tenant_id = %user.tenant_id,
                        user_id = %target_id,
                        role_id = %a.role.id,
                        "could not unassign a role from a deleted user"
                    );
                }
            }
        }
        Err(e) => tracing::warn!(
            error = %e,
            user_id = %target_id,
            "could not list the deleted user's role assignments"
        ),
    }

    // A SCIM provisioning token authenticates *as* this user, so deleting them
    // without clearing their tokens would leave a year-long credential naming a
    // principal that no longer exists. The resolver would refuse it on the
    // bound-user check, but relying on that would make the credential's
    // liveness depend on a lookup rather than on the row being gone.
    // Best-effort: a delete that already succeeded must not be reported as a
    // failure because the cleanup did not.
    if let Err(e) = state
        .scim_token_repo
        .delete_for_user(user.tenant_id, target_id)
        .await
    {
        tracing::warn!(
            target: "axiam::audit",
            event = "scim.token_cleanup_failed",
            tenant_id = %user.tenant_id,
            user_id = %target_id,
            error = %e,
            "could not remove SCIM provisioning tokens for a deleted user"
        );
    }

    // D7 (REVOCATION — security critical): the subject no longer exists, so every
    // cached `Allow` naming it is now a decision about a deleted principal. Flush
    // this subject before returning; without it the deleted user's cached allows
    // survive until the TTL expires.
    authz
        .get_ref()
        .as_ref()
        .invalidate_subject(user.tenant_id, target_id)
        .await?;

    // CQ-B22: dispatch the domain event to subscribed webhooks (best-effort).
    state
        .emit_webhook(
            user.tenant_id,
            "user.deleted",
            serde_json::json!({ "id": target_id }),
        )
        .await;

    Ok(HttpResponse::NoContent().finish())
}

/// `POST /api/v1/users/{user_id}/unlock`
///
/// Resets a locked user account: clears `locked_until`, resets
/// `failed_login_attempts` to 0, and sets status back to `Active`.
///
/// Refused (`409`) while the account has an open account-lock report (O-7b,
/// D-a): that lock is lifted only by the report's own unlock.
#[utoipa::path(
    post,
    path = "/api/v1/users/{user_id}/unlock",
    tag = "users",
    params(("user_id" = Uuid, Path, description = "User ID")),
    responses(
        (status = 200, description = "User unlocked", body = UserResponse),
        (status = 404, description = "User not found"),
        (status = 409, description = "`conflict`: the account has an open account-lock report; resolve it with `POST /api/v1/account-lock-reports/{id}/unlock`"),
    ),
    security(("bearer" = []))
)]
pub async fn unlock<C: Connection + Clone>(
    auth_user: AuthenticatedUser,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("users:admin", Uuid::nil())
        .check(&auth_user, authz.get_ref().as_ref())
        .await?;
    let user_id = path.into_inner();
    let tenant_id = auth_user.tenant_id;
    crate::handlers::account_lock_reports::refuse_if_open_report(&state, tenant_id, user_id)
        .await?;

    let update = UpdateUser {
        failed_login_attempts: Some(0),
        locked_until: Some(None),
        last_failed_login_at: Some(None),
        status: Some(UserStatus::Active),
        ..Default::default()
    };

    let user = state.user_repo.update(tenant_id, user_id, update).await?;
    Ok(HttpResponse::Ok().json(UserResponse::from(user)))
}

// ---------------------------------------------------------------------------
// Tests — consent at registration (REQ-8)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod consent_tests {
    use axiam_core::repository::ConsentRepository;
    use axiam_db::{SurrealConsentRepository, SurrealUserRepository};
    use surrealdb::Surreal;
    use surrealdb::engine::local::Mem;
    use uuid::Uuid;

    async fn setup_db() -> Surreal<surrealdb::engine::local::Db> {
        let db = Surreal::new::<Mem>(()).await.unwrap();
        db.use_ns("test").use_db("test").await.unwrap();
        axiam_db::run_migrations(&db).await.unwrap();
        db
    }

    /// The atomic registration path commits exactly one terms_of_service
    /// consent row alongside the new user (threat T-5-consent-gap).
    #[tokio::test]
    async fn registration_creates_consent_row() {
        let db = setup_db().await;
        let user_repo = SurrealUserRepository::new(db.clone());
        let consent_repo = SurrealConsentRepository::new(db.clone());
        let tenant_id = Uuid::new_v4();

        // Atomic user + consent creation — the handler's real path.
        let user = user_repo
            .create_with_consent(
                axiam_core::models::user::CreateUser {
                    tenant_id,
                    username: "testuser".to_string(),
                    email: "test@example.com".to_string(),
                    password: "Test1234!".to_string(),
                    metadata: None,
                },
                "terms_of_service",
                "current",
                Some("127.0.0.1".to_string()),
                Some("test-agent/1.0".to_string()),
            )
            .await
            .unwrap();

        // The consent row must be committed with user_id == the new user's id.
        let consents = consent_repo.list_by_user(tenant_id, user.id).await.unwrap();
        assert_eq!(consents.len(), 1, "expected exactly one consent row");
        assert_eq!(consents[0].consent_type, "terms_of_service");
        assert_eq!(consents[0].version, "current");
        assert_eq!(consents[0].user_id, user.id);
        assert_eq!(consents[0].tenant_id, tenant_id);
        assert_eq!(consents[0].ip_address.as_deref(), Some("127.0.0.1"));
        assert_eq!(consents[0].user_agent.as_deref(), Some("test-agent/1.0"));
    }
}
