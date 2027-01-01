//! User management endpoints (tenant-scoped via JWT).

use actix_web::{HttpRequest, HttpResponse, web};
use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::models::email_address::{EmailSource, fold_email, validate_email_format};
use axiam_core::models::user::{
    CreateUser, UpdateUser, User, UserStatus, drop_provisioned_metadata,
};
use axiam_core::repository::{PaginatedResult, Pagination, UserRepository};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use surrealdb::Connection;
use uuid::Uuid;

use crate::authz::{AuthzData, RequirePermission, is_own_resource, user_scope_tenant};
use crate::error::AxiamApiError;
use crate::extractors::auth::AuthenticatedUser;
use crate::extractors::body::DeferredJson;
use crate::extractors::client_info::{client_ip, user_agent};
use crate::read_or_return;
use crate::ssf_emitter::{CredentialDetail, with_cause};
use crate::state::AppState;
use axiam_oauth2::ssf::{ChangeType, CredentialType, InitiatingEntity, SsfSubject};

// -----------------------------------------------------------------------
// Input validation helpers (CQ-B26)
// -----------------------------------------------------------------------

/// The tenant's rules for a password that someone writes for an account
/// (N-046), as for one the person chooses: length, complexity, history and the
/// breach list. `user_id` is `None` for an account not yet created, which has no
/// history. Refused as [`AxiamError::PasswordPolicy`].
pub async fn check_new_password<C: Connection + Clone>(
    state: &AppState<C>,
    tenant_id: Uuid,
    user_id: Option<Uuid>,
    password: &str,
) -> AxiamResult<()> {
    use axiam_core::repository::{SettingsRepository as _, TenantRepository as _};

    let tenant = state.tenant_repo.get_by_id(tenant_id).await?;
    let mut policy = state
        .settings_repo
        .get_effective_settings(tenant.organization_id, tenant_id)
        .await?
        .password_policy();
    if user_id.is_none() {
        policy.password_history_count = 0;
    }
    let result = axiam_auth::policy::evaluate_password(
        password,
        &state.auth_config.peppers(),
        &policy,
        tenant_id,
        user_id.unwrap_or_else(Uuid::nil),
        &state.password_history_repo,
        Some(&state.http_client),
        state.hash_gate(),
    )
    .await?;
    if result.is_ok() {
        return Ok(());
    }
    Err(AxiamError::PasswordPolicy {
        message: result.error_message(),
    })
}

// -----------------------------------------------------------------------
// Request / response types
// -----------------------------------------------------------------------

#[derive(Deserialize, utoipa::ToSchema)]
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
axiam_core::redacted_debug!(CreateUserRequest);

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

/// TA-64 (R-09): `409` when another account of the tenant than `account` holds
/// one of `names`, as its username or its address, ignoring case. A username
/// that is another person's address would take their sign-in by it: usernames
/// are looked up first.
///
/// Ask only about what a write changes, so that accounts that collided before
/// keep working.
pub async fn refuse_taken_names<C: Connection + Clone>(
    state: &AppState<C>,
    tenant_id: Uuid,
    names: &[String],
    account: Option<Uuid>,
) -> Result<(), AxiamError> {
    let users = &state.user_repo;
    let collision = match account {
        Some(id) => {
            users
                .find_identity_collision_excluding(tenant_id, names, id)
                .await?
        }
        None => users.find_identity_collision(tenant_id, names).await?,
    };
    match collision {
        Some(_) => Err(AxiamError::AlreadyExists {
            entity: "user".into(),
        }),
        None => Ok(()),
    }
}

/// The values of `writes` (new, current) that differ from the current ones in
/// more than letter case.
#[must_use]
pub fn changed_names(writes: [(Option<&String>, &str); 2]) -> Vec<String> {
    writes
        .into_iter()
        .filter_map(|(new, current)| new.filter(|n| fold_email(n) != fold_email(current)))
        .cloned()
        .collect()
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
        (status = 409, description = "`conflict`: `username` or `email` is another account's username or address"),
        (status = 503, description = "`service_unavailable`: the password-hash gate gave no permit within the bounded wait. Retry later"),
    ),
    security(("bearer" = []))
)]
pub async fn create<C: Connection + Clone>(
    http_req: HttpRequest,
    user: AuthenticatedUser,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    body: DeferredJson<CreateUserRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    RequirePermission::new("users:create", Uuid::nil())
        .check(&user, authz.get_ref().as_ref())
        .await?;
    let mut req = read_or_return!(body).into_inner();

    // CQ-B26: validate email format and the password before insert.
    validate_email_format(&req.email)?;
    check_new_password(&state, user.tenant_id, None, &req.password).await?;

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
    // Again: a reactor may have put another address there.
    validate_email_format(&input.email)?;

    // TA-64: after the reactor, which may have changed either.
    refuse_taken_names(
        &state,
        user.tenant_id,
        &[input.username.clone(), input.email.clone()],
        None,
    )
    .await?;

    // Capture IP and User-Agent for the Art. 7 proof-of-consent record.
    let ip_address = client_ip(&http_req);
    let user_agent = user_agent(&http_req);

    // The user and its terms_of_service consent are written in one transaction:
    // a consent failure rolls back user creation, so a user can never exist
    // without proof-of-consent (REQ-8, threat T-5-consent-gap).
    let created = state
        .user_repo
        .create_with_consent(
            input,
            EmailSource::Administrator,
            "terms_of_service",
            "current",
            ip_address,
            user_agent,
        )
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
    Ok(HttpResponse::Ok().json(super::common::map_page(result, UserResponse::from)))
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
///
/// `metadata` is merged into the stored object (RFC 7386): an absent key keeps
/// its value, `null` removes it. On the own account the keys a provisioning
/// source writes (`scim`, `oidc`, `federation_config_id`, `external_subject`,
/// `provisioned_by`) are ignored, and `username` cannot be changed once SCIM or
/// a directory serves the tenant.
#[utoipa::path(
    put,
    path = "/api/v1/users/{user_id}",
    tag = "users",
    params(("user_id" = Uuid, Path, description = "User ID")),
    request_body = UpdateUserRequest,
    responses(
        (status = 200, description = "User updated. When the email changes (by the user or by an administrator) the new address is sent the verification mail and stays unverified (and receives no password reset) until its link is followed; the previous, verified address is sent an email-change notice", body = UserResponse),
        (status = 400, description = "`validation_error`, including a self-service email change without `current_password`, a change of one's own `username` in a tenant served by SCIM or a directory, a `metadata` that is no object, and `status: Deleted` or `status: Anonymized`, which only a deletion or an erasure sets"),
        (status = 401, description = "A self-service email change with a wrong `current_password`"),
        (status = 403, description = "Missing `users:update` on another user, or missing `users:admin` to change the status of a `Locked` account to another one, or `authorization_denied`: a console sign-in is required and the caller is updating their own account with a token minted for an OAuth2 client"),
        (status = 404, description = "User not found"),
        (status = 409, description = "`conflict`: the new `username` or `email` is another account's username or address; `status: Active` or `PendingVerification` was sent for an account with an open account-lock report (resolve the report instead), or the account was deleted or anonymized, which no write changes or reactivates"),
    ),
    security(("bearer" = []))
)]
pub async fn update<C: Connection + Clone>(
    http_req: HttpRequest,
    user: AuthenticatedUser,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
    body: DeferredJson<UpdateUserRequest>,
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
    let req = read_or_return!(body).into_inner();

    // Both statuses say that the account was erased, and are final. Written
    // here nothing would be erased, on `users:update` alone.
    if matches!(
        req.status,
        Some(UserStatus::Deleted | UserStatus::Anonymized)
    ) {
        return Err(AxiamError::Validation {
            message: "status: `Deleted` and `Anonymized` cannot be set by an update; delete the \
                      user instead"
                .into(),
        }
        .into());
    }

    // SEC-050: Self-update guards:
    // 1. Strip `status` — a user cannot change their own account status.
    // 2. Gate email change — if the new email differs from the stored one,
    //    mark the address unverified so it cannot be used until re-verified.
    let effective_status = if self_update { None } else { req.status };

    // Load the current row to detect email and username changes on
    // self-update. The write comes later, so an address somebody else changes in
    // between can be written back without the password (S4-AB12). It then ends
    // unverified and gets no reset mail, so nobody gains the account by it.
    let own = if self_update && (req.email.is_some() || req.username.is_some()) {
        Some(state.user_repo.get_by_id(scope, target_id).await?)
    } else {
        None
    };
    let email_changed_for_self = own
        .as_ref()
        .zip(req.email.as_ref())
        .is_some_and(|(current, new)| *new != current.email);

    // TA-02 (V-07): SCIM and a directory match people by `username`, so once
    // either serves the tenant nobody chooses the own. Refused, not ignored: a
    // rename is deliberate, and a client that repeats the name it read changes
    // nothing.
    if own
        .as_ref()
        .zip(req.username.as_ref())
        .is_some_and(|(current, new)| *new != current.username)
        && state.user_repo.is_provisioned_tenant(scope).await?
    {
        return Err(AxiamError::Validation {
            message: "username: this tenant's accounts are provisioned by SCIM or a \
                      directory, so you cannot change your own username; ask an administrator"
                .into(),
        }
        .into());
    }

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

    // TA-02 (V-07): on the own account the keys a provisioning source writes
    // stay as stored. Dropped, not refused: a client may send back the whole
    // object it read.
    let mut metadata = req.metadata;
    if self_update && let Some(patch) = metadata.as_mut() {
        drop_provisioned_metadata(patch);
    }

    let mut input = UpdateUser {
        username: req.username,
        email: req.email,
        status: effective_status,
        metadata,
        // SEC-050: on email change by self, clear email_verified_at so the
        // new address must be re-verified before it is considered valid.
        email_verified_at: if email_changed_for_self {
            Some(None) // explicitly set to None (requires the Option<Option<T>> pattern)
        } else {
            None // no change
        },
        // O-7b (D-c): ANY write that changes the address clears its
        // verification, an administrator's as well as the user's own (SEC-050
        // above). An administrator's word is not proof that the new mailbox is
        // the person's: the new address is sent the first-verification mail
        // below, as on a self change. Decided inside the write: the address
        // read here may have changed by then (S3 re-check, N1). A writer that
        // sets the verification itself keeps its value.
        unverify_changed_email: true,
        // M-1: an administrator vouches for an address they write into another
        // account. Nobody vouches for one written into one's own, whatever the
        // caller may do to others and whoever changed the request (below).
        email_vouched_by: (!self_update).then_some(EmailSource::Administrator),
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
    // So is the address, when the write carries one — read AFTER the reactor
    // hook above, which may itself have set `email`: the new address may need
    // the verification mail (below).
    let before = if input.username.is_some() || input.email.is_some() || input.status.is_some() {
        // Not `.ok()`: the checks below must not be skipped.
        Some(state.user_repo.get_by_id(scope, target_id).await?)
    } else {
        None
    };

    // N-049: lifting a lock is what `/unlock` does, and asks what it asks. Any
    // other status lifts it: `Inactive` would only be a step to `Active`.
    if input
        .status
        .as_ref()
        .is_some_and(|s| *s != UserStatus::Locked)
        && before
            .as_ref()
            .is_some_and(|b| b.status == UserStatus::Locked)
    {
        RequirePermission::new("users:admin", Uuid::nil())
            .check(&user, authz.get_ref().as_ref())
            .await?;
    }

    // N-047: an address is held to the format a creation demands, a reactor's
    // too. One the account already has is not: a client repeats it.
    if let Some(address) = &input.email
        && before.as_ref().is_none_or(|b| b.email != *address)
    {
        validate_email_format(address)?;
    }

    // TA-64: a name or address this write changes is nobody else's.
    if let Some(current) = &before {
        let names = changed_names([
            (input.username.as_ref(), &current.username),
            (input.email.as_ref(), &current.email),
        ]);
        refuse_taken_names(&state, scope, &names, Some(target_id)).await?;
    }

    // O-7b (D-a): while an account-lock report is open, only the report's own
    // unlock reactivates the account (it completes the credential wipe and the
    // reviewer chooses where the reset goes). `PendingVerification` is such a
    // status too: the account may sign in under it.
    if input.status.as_ref().is_some_and(|s| !s.shuts_out()) {
        crate::handlers::account_lock_reports::refuse_if_open_report(&state, scope, target_id)
            .await?;
    }

    let writes_email = input.email.is_some();
    let status_before = match input.status {
        Some(_) => before.as_ref().map(|u| u.status.clone()),
        None => None,
    };

    // H-025: asked of the status being written, not of a transition, so that
    // repeating the request retries a revocation that failed.
    let shuts_out = input.status.as_ref().is_some_and(UserStatus::shuts_out);

    let (updated, replaced_address) = state
        .user_repo
        .update_with_replaced_address(scope, target_id, input)
        .await?;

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
    //
    // The update is committed, so from here every step is attempted and the
    // first failure is answered last (S1 gate B): a retry sees no change, and
    // would never announce this one.
    let mut failed: Option<AxiamApiError> = authz
        .get_ref()
        .as_ref()
        .invalidate_subject(scope, target_id)
        .await
        .err()
        .map(Into::into);

    // H-025: a disabled or locked account keeps nothing it is signed in with,
    // as after SCIM `active: false` and `DELETE`: sessions and both kinds of
    // refresh token. G-5 (D-52): the change and the revocations are one cause.
    with_cause(Some(InitiatingEntity::Admin), async {
        if shuts_out
            && let Err(e) = state
                .auth_service
                .revoke_all_sessions(scope, target_id)
                .await
        {
            failed.get_or_insert(e.into());
        }
        if let Some(before) = status_before {
            match (before, updated.status.clone()) {
                (previous, UserStatus::Inactive) if previous != UserStatus::Inactive => {
                    state
                        .ssf
                        .emitter
                        .account_disabled(updated.tenant_id, &updated)
                        .await;
                }
                // Also an account a lock report announced as disabled (#1111).
                (previous, UserStatus::Active) => {
                    crate::handlers::account_lock_reports::announce_enabled(
                        &state,
                        &updated,
                        previous == UserStatus::Inactive,
                    )
                    .await;
                }
                _ => {}
            }
        }
    })
    .await;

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
    // fresh link if this one is lost. An address equal to the one read above
    // can have lost its verification too, if it was written over another.
    if writes_email
        && updated.email_verified_at.is_none()
        && before
            .as_ref()
            .is_none_or(|b| b.email != updated.email || b.email_verified_at.is_some())
    {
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
    crate::handlers::account_lock_reports::notify_previous_address(
        &state,
        replaced_address.as_ref(),
        &updated,
        false,
        crate::handlers::account_lock_reports::AddressChangedBy {
            actor_id: user.user_id,
            actor_type: axiam_core::models::audit::ActorType::User,
            ip_address: client_ip(&http_req),
            source: serde_json::Value::Null,
        },
    )
    .await;

    // The same request again retries what failed: the flush always runs, and
    // the revocation follows the status written.
    match failed {
        Some(e) => Err(e),
        None => Ok(HttpResponse::Ok().json(UserResponse::from(updated))),
    }
}

/// Audit action: deleting a user revoked the `User` certificates issued for
/// them (#533). One summary row per deletion, with the count, as directory
/// linking records its own (`directory.account_linked`); written only when
/// something was revoked.
pub const AUDIT_USER_CERTIFICATES_REVOKED: &str = "user.certificates_revoked";

/// `DELETE /api/v1/users/{user_id}`
///
/// Ends every credential of the account before it is tombstoned (SB-14):
/// sessions and refresh tokens, federation links, passkeys, password history,
/// the OPAQUE record, SCIM provisioning tokens, group memberships and role
/// assignments, and its still-active `User` certificates — those issued for it
/// (`user_id`), and, for a certificate issued without that binding, those its
/// `metadata.user_id` or subject common name ties to it. A revoked certificate goes on its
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
        // SB-14 (audit lead N12): every credential of the account ends here,
        // through the routine the SCIM delete and the Art. 17 purge also run
        // (`axiam_core::subject_credentials`): sessions and refresh tokens,
        // federation links, passkeys, password history, the OPAQUE record
        // (a password equivalent this delete used to leave), SCIM
        // provisioning tokens, group memberships and role assignments, and
        // the account's `User` certificates (#533) — by their binding and,
        // for a certificate issued without one, by the account's names. These
        // are the same stores an erasure clears, deliberately so: an
        // administrator's Delete and a data subject's erasure must not leave
        // different residue.
        //
        // BEFORE the tombstone, and fail-closed: the certificate convention
        // reads the names the tombstone overwrites, and a failure aborts the
        // delete — retried on a row that is still there — rather than leaving
        // a deleted account with a live credential. R101W1-01: the convention
        // matches only certificates issued since the account's `created_at`,
        // under a name no other account holds.
        //
        // R101W1-09 (c): an account that does not exist ends nothing — the
        // delete below answers 404, and a `404` must not have revoked the
        // certificates whose `metadata.user_id` happens to name the id.
        let mut certificates_revoked = match target.as_ref() {
            Some(t) => {
                crate::subject_credentials::end_account_credentials(&state, t)
                    .await?
                    .certificates_revoked
            }
            None => 0,
        };

        state.user_repo.delete(user.tenant_id, target_id).await?;

        // R101W1-09 (b): a certificate an issuance stored after the pass
        // above; an issuance that stores its row after this one reads the
        // account back afterwards, finds it deleted and revokes the row
        // itself (`handlers::certificates`).
        if let Some(t) = target.as_ref() {
            certificates_revoked +=
                crate::subject_credentials::revoke_late_certificates(&state, t).await;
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
    .await;

    // D7 (REVOCATION — security critical): the subject no longer exists, so every
    // cached `Allow` naming it is now a decision about a deleted principal. Flush
    // this subject before returning; without it the deleted user's cached allows
    // survive until the TTL expires. A deletion that failed part-way flushes too:
    // the memberships and roles may have gone before the step that failed.
    let flushed = authz
        .get_ref()
        .as_ref()
        .invalidate_subject(user.tenant_id, target_id)
        .await;
    let certificates_revoked = certificates_revoked?;

    // One row for the certificates the deletion revoked (#533). They are on
    // their issuers' lists already; a `vault_pki` issuer's list in Vault is
    // the cleanup job's `vault_revocation` sweep's to update, as it is for
    // directory linking's bulk revocation.
    crate::subject_credentials::audit_certificates_revoked(
        &state,
        user.tenant_id,
        user.user_id,
        client_ip(&http_req),
        target_id,
        certificates_revoked,
        "user_deleted",
    )
    .await;

    flushed?;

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
/// `failed_login_attempts` to 0, and sets status back to `Active`. A locked
/// directory account that its directory has disabled or no longer has becomes
/// `Inactive` instead; the response carries the status.
///
/// Refused (`409`) while the account has an open account-lock report (O-7b,
/// D-a): that lock is lifted only by the report's own unlock.
///
/// Refused (`409`) for a deleted or anonymized account too (SB-14, audit lead
/// N12): the repository refuses to write a status over a tombstone.
#[utoipa::path(
    post,
    path = "/api/v1/users/{user_id}/unlock",
    tag = "users",
    params(("user_id" = Uuid, Path, description = "User ID")),
    responses(
        (status = 200, description = "User unlocked; a password disabled by 100 failed attempts in a row is accepted again. `status` is `Active`, or `Inactive` for a locked directory account that its directory has disabled or no longer has", body = UserResponse),
        (status = 404, description = "User not found"),
        (status = 409, description = "`conflict`: the account has an open account-lock report (resolve it with `POST /api/v1/account-lock-reports/{id}/unlock`), or the account was deleted or anonymized and cannot be reactivated"),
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
        reenable_password: true,
        ..Default::default()
    };

    let user = state.user_repo.update(tenant_id, user_id, update).await?;
    // D7: a check reads the account's status (#1113), so the refusals cached
    // while it was locked end here.
    authz.invalidate_subject(tenant_id, user_id).await?;
    // #1111: only what a lock report owes; this route announces nothing else.
    with_cause(Some(InitiatingEntity::Admin), async {
        crate::handlers::account_lock_reports::announce_enabled(&state, &user, false).await;
    })
    .await;
    Ok(HttpResponse::Ok().json(UserResponse::from(user)))
}

// ---------------------------------------------------------------------------
// Tests — consent at registration (REQ-8)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod consent_tests {
    use axiam_core::models::email_address::EmailSource;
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
                EmailSource::Administrator,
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
