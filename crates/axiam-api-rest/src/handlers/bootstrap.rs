//! Admin bootstrap endpoint — first-run setup.
//!
//! On a brand-new deployment the database is empty: there are no organizations,
//! tenants or users. This endpoint performs the entire first-run provisioning
//! in one call — it creates the **organization**, the **default tenant**, seeds
//! the permission set and default roles, and creates the initial **admin user**
//! bound to the super-admin role. Org/tenant creation is get-or-create by slug
//! so a retry after a transient failure reuses them.
//!
//! It is a one-shot operation. First-super-admin creation is atomic (SECHRD-04
//! / SEC-049 / D-03c): a uniqueness-invariant `bootstrap_lock:global` CREATE
//! inside the same transaction that creates the admin user means two concurrent
//! first-run requests can create AT MOST ONE super-admin — the loser gets
//! `AxiamError::AlreadyExists` (409) and its whole transaction rolls back.
//! Once the deployment is bootstrapped, every later call is refused 403 by the
//! gate, with the same reason as every other gate refusal (SA-01); 409 goes
//! only to the loser of such a race. Additional organizations/tenants are
//! created afterwards through the authenticated admin API.
//!
//! The endpoint is also gated (D-03a, SA-01): a request is refused (fail-closed,
//! no admin created) unless it carries a valid, unconsumed one-time setup token
//! (server-minted at first boot, logged once, consumed once — D-03b) and the
//! deployment has not been bootstrapped yet. The token is always required.
//! `AXIAM_BOOTSTRAP_ADMIN_EMAIL`, when set, is an additional restriction (the
//! request email must also match it), never a substitute for the token.

use actix_web::{HttpResponse, web};
use axiam_core::error::AxiamError;
use axiam_core::id::new_id;
use axiam_core::models::opaque::{OpaqueKsf, OpaqueKsfParams, OpaqueMode, OpaqueSuite};
use axiam_core::models::organization::CreateOrganization;
use axiam_core::models::settings::OpaquePolicy;
use axiam_core::models::tenant::CreateTenant;
use axiam_core::repository::{OrganizationRepository, TenantRepository};
use axiam_db::{seed_default_roles, seed_permissions};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use surrealdb::types::SurrealValue;
use surrealdb::{Connection, Surreal};
use uuid::Uuid;

use crate::error::AxiamApiError;
use crate::permissions::PERMISSION_REGISTRY;
use crate::state::AppState;

// -----------------------------------------------------------------------
// Request / response types
// -----------------------------------------------------------------------

#[derive(Deserialize, utoipa::ToSchema)]
pub struct BootstrapRequest {
    /// Display name of the organization to create (required). On a fresh
    /// deployment nothing exists yet, so bootstrap provisions the organization
    /// and its own reserved scope itself rather than requiring pre-existing IDs.
    pub organization_name: String,
    /// URL-safe slug for the organization. Derived from `organization_name`
    /// when omitted or blank.
    #[serde(default)]
    pub organization_slug: Option<String>,
    /// **Deprecated and ignored.** Bootstrap no longer creates an ordinary
    /// tenant.
    ///
    /// The super-admin it provisions is organization-level, so it administers
    /// every tenant the organization has — including ones created long
    /// afterwards. Creating a tenant here is what produced the opposite: the
    /// super-admin's grants were rows in one tenant, and every tenant created
    /// later was unreachable by everyone.
    ///
    /// Still accepted so an older client's request succeeds rather than failing
    /// on an unknown field. Create tenants through
    /// `POST /api/v1/organizations/{org_id}/tenants` once you are signed in.
    #[serde(default)]
    #[deprecated(note = "bootstrap no longer creates a tenant; this value is ignored")]
    pub tenant_name: Option<String>,
    /// **Deprecated and ignored.** See [`Self::tenant_name`].
    #[serde(default)]
    #[deprecated(note = "bootstrap no longer creates a tenant; this value is ignored")]
    pub tenant_slug: Option<String>,
    /// Admin email address.
    pub email: String,
    /// Admin username.
    pub username: String,
    /// Admin password (hashed with Argon2id before storage).
    pub password: String,
    /// One-time first-run setup token (D-03a/D-03b), logged once at first
    /// boot. Always required, including when `AXIAM_BOOTSTRAP_ADMIN_EMAIL` is
    /// set (that variable only adds an email restriction).
    #[serde(default)]
    pub setup_token: Option<String>,
    /// OPAQUE policy to seed as the new organization's baseline. Omitted means
    /// `disabled`, which is what an operator who has not thought about OPAQUE
    /// should get.
    ///
    /// Settable here — rather than only through `PUT /api/v1/settings/org`
    /// afterwards — because the alternative is a window in which the only
    /// account on the deployment exists without a registration record. Turning
    /// `required` on later would then lock the sole administrator out of their
    /// own system, with no second admin to undo it.
    ///
    /// # Why bootstrap carries no client-built record
    ///
    /// Every other enrolment path takes an `opaque` object holding a record the
    /// client built, because the server must never see the plaintext. Bootstrap
    /// is the one place where that is not true and never was: it takes
    /// `password` and hashes it with Argon2id server-side, so the plaintext is
    /// in the request body by construction. The SRP version still asked the
    /// client for a verifier, but that bought nothing — the password was in the
    /// same request.
    ///
    /// So bootstrap runs the client half of the registration itself, from the
    /// password it already holds, and stores the resulting record. The record
    /// is indistinguishable from a client-built one and the admin can log in
    /// through `/auth/opaque/*` immediately. It also keeps bootstrap a single
    /// call: an OPAQUE registration needs a server round trip for the OPRF, and
    /// a client-built record would have required either a second endpoint that
    /// creates the organization before bootstrap does, or a three-call
    /// first-run flow.
    ///
    /// An operator who wants a record the server provably never had material
    /// for changes the admin password once after bootstrap, through
    /// `/auth/password/change`, which is client-built like every other path.
    #[serde(default)]
    #[schema(value_type = Option<String>, example = "disabled")]
    pub opaque_mode: Option<OpaqueMode>,
    /// RFC 9807 ciphersuite for the seeded baseline. Defaults to
    /// `ristretto255_sha512`.
    #[serde(default)]
    #[schema(value_type = Option<String>, example = "ristretto255_sha512")]
    pub opaque_suite: Option<OpaqueSuite>,
    /// Client key-stretching function for the seeded baseline. Defaults to
    /// `argon2id`.
    #[serde(default)]
    #[schema(value_type = Option<String>, example = "argon2id")]
    pub opaque_ksf: Option<OpaqueKsf>,
}
axiam_core::redacted_debug!(BootstrapRequest);

/// Convert an arbitrary display name into a URL-safe slug: ASCII alphanumerics
/// are lower-cased, every other run of characters collapses to a single `-`,
/// and leading/trailing dashes are trimmed.
fn slugify(input: &str) -> String {
    let mut slug = String::with_capacity(input.len());
    for ch in input.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
        } else if !slug.ends_with('-') && !slug.is_empty() {
            slug.push('-');
        }
    }
    while slug.ends_with('-') {
        slug.pop();
    }
    slug
}

// -----------------------------------------------------------------------
// Setup-token validation
// -----------------------------------------------------------------------

#[derive(Debug, SurrealValue)]
struct SetupTokenRow {
    #[allow(dead_code)]
    created_at: DateTime<Utc>,
}

#[derive(Debug, SurrealValue)]
struct ConsumedTokenRow {
    #[allow(dead_code)]
    consumed_at: DateTime<Utc>,
}

#[derive(Debug, SurrealValue)]
struct BootstrapLockRow {
    #[allow(dead_code)]
    locked_at: DateTime<Utc>,
}

/// sha256 hex hash of `token`.
fn hash_setup_token(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hex::encode(hasher.finalize())
}

/// Returns `Ok(true)` iff `token`'s hash exists in `bootstrap_setup_token`,
/// has NOT already been consumed, and the deployment has not been
/// bootstrapped (`bootstrap_lock:global` absent).
///
/// The last condition is what makes a call after bootstrap a gate refusal
/// (403) in every case (SA-01 review QR2-1): a deployment first bootstrapped
/// through the pre-SA-01 email-only gate still holds a minted token that was
/// never consumed, and without it that token would pass here and reach the
/// lock pre-check's 409. A race loser that passed this check before the
/// winner committed still gets its 409 from the pre-check or the transaction.
///
/// This is a fast-fail pre-check only —
/// the authoritative single-use guarantee is the `bootstrap_setup_token_consumed`
/// CREATE inside the same atomic transaction that creates the admin user
/// (Task 3): a replayed token still loses to a UNIQUE-index violation even
/// if two requests race past this pre-check simultaneously.
async fn setup_token_is_valid<C: Connection + Clone>(
    db: &Surreal<C>,
    token_hash: &str,
) -> Result<bool, AxiamApiError> {
    let minted: Vec<SetupTokenRow> = db
        .query("SELECT created_at FROM type::record('bootstrap_setup_token', $hash)")
        .bind(("hash", token_hash.to_string()))
        .await
        .map_err(|e| AxiamApiError(AxiamError::Internal(e.to_string())))?
        .take(0)
        .map_err(|e| AxiamApiError(AxiamError::Internal(e.to_string())))?;
    if minted.is_empty() {
        return Ok(false);
    }

    let consumed: Vec<ConsumedTokenRow> = db
        .query("SELECT consumed_at FROM type::record('bootstrap_setup_token_consumed', $hash)")
        .bind(("hash", token_hash.to_string()))
        .await
        .map_err(|e| AxiamApiError(AxiamError::Internal(e.to_string())))?
        .take(0)
        .map_err(|e| AxiamApiError(AxiamError::Internal(e.to_string())))?;
    if !consumed.is_empty() {
        return Ok(false);
    }

    let bootstrapped: Vec<BootstrapLockRow> = db
        .query("SELECT locked_at FROM type::record('bootstrap_lock', 'global')")
        .await
        .map_err(|e| AxiamApiError(AxiamError::Internal(e.to_string())))?
        .take(0)
        .map_err(|e| AxiamApiError(AxiamError::Internal(e.to_string())))?;

    Ok(bootstrapped.is_empty())
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct BootstrapResponse {
    pub message: String,
    pub organization_id: Uuid,
    pub organization_slug: String,
    pub tenant_id: Uuid,
    pub tenant_slug: String,
    pub user_id: Uuid,
}

// -----------------------------------------------------------------------
// Handler
// -----------------------------------------------------------------------

/// The one refusal every unsatisfied bootstrap gate answers (SA-01, Q-6/S-4).
///
/// One reason for a missing token, an unknown or consumed token and an email
/// that does not match `AXIAM_BOOTSTRAP_ADMIN_EMAIL`: the reason is echoed to
/// the client, and distinct texts would tell an unauthenticated caller whether
/// the email restriction is set and whether a guessed address is the one
/// configured.
fn gate_refused() -> AxiamApiError {
    AxiamApiError(AxiamError::AuthorizationDenied {
        reason: "bootstrap gate not satisfied: a valid, unconsumed setup_token (the \
                 one-time token logged at first boot) is required, and the email must \
                 match AXIAM_BOOTSTRAP_ADMIN_EMAIL if that is set"
            .into(),
        action: None,
        resource_id: None,
    })
}

/// Serialises [`bootstrap`] within one process (step 2b).
static BOOTSTRAP_SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The system-default password policy, which the first administrator's password
/// will live under: nothing enforces MFA yet, so M-14's minimum applies. There
/// is no account and no history; an unreachable breach list does not block.
async fn check_baseline_password<C: Connection + Clone>(
    state: &AppState<C>,
    password: &str,
) -> Result<(), AxiamApiError> {
    let baseline = axiam_core::models::settings::system_defaults();
    let result = axiam_auth::policy::evaluate_password(
        password,
        &state.auth_config.peppers(),
        &axiam_core::models::settings::PasswordPolicy {
            min_length: baseline
                .min_length
                .max(axiam_core::models::settings::MIN_PASSWORD_LENGTH_WITHOUT_MFA),
            require_uppercase: baseline.require_uppercase,
            require_lowercase: baseline.require_lowercase,
            require_digits: baseline.require_digits,
            require_symbols: baseline.require_symbols,
            password_history_count: 0,
            hibp_check_enabled: baseline.hibp_check_enabled,
        },
        Uuid::nil(),
        Uuid::nil(),
        &state.password_history_repo,
        Some(&state.http_client),
        state.hash_gate(),
    )
    .await?;
    if result.is_ok() {
        return Ok(());
    }
    Err(AxiamApiError(AxiamError::Validation {
        message: result.error_message(),
    }))
}

/// `POST /api/v1/admin/bootstrap` — first-run admin setup.
///
/// Creates the initial admin user with the super-admin role and seeds the
/// default permission set. First-super-admin creation is atomic (SECHRD-04
/// / D-03c): a uniqueness-invariant `bootstrap_lock` CREATE inside the same
/// transaction means at most one admin is ever created; no partial admin or
/// orphan role RELATE can result. No token is issued — the user must
/// authenticate via `/api/v1/auth/login` (D-11).
///
/// Mandatory gate (D-03a, SA-01): ALWAYS requires a valid, unconsumed
/// `setup_token`. When `AXIAM_BOOTSTRAP_ADMIN_EMAIL` is set it is an additional
/// restriction: the request email must match it. The email is not a
/// credential and never replaces the token. The token is checked first, and
/// every gate refusal is the same 403 with the same reason, so a caller
/// without the token learns neither whether the email restriction is set nor
/// whether a guessed address matches it.
///
/// A call after a successful bootstrap is refused 403 by the gate — the first
/// call consumed the token, and the gate also refuses any token once
/// `bootstrap_lock:global` exists; 409 is answered only to the loser of two
/// calls racing with the same still-unconsumed token.
#[utoipa::path(
    post,
    path = "/api/v1/admin/bootstrap",
    tag = "admin",
    request_body = BootstrapRequest,
    responses(
        (status = 201, description = "Organization, tenant and admin user created", body = BootstrapResponse),
        (status = 400, description = "Invalid request (missing required fields, or a password the \
                                      default password policy refuses)"),
        (status = 403, description = "Bootstrap gate not satisfied: missing, invalid or consumed setup token, or email mismatch (one undifferentiated reason). Also the answer to any call after a successful bootstrap"),
        (status = 409, description = "A concurrent bootstrap with the same setup token won the race"),
        (status = 429, description = "`rate_limit_exceeded`: the per-address limiter; honour `Retry-After`"),
        (status = 503, description = "`service_unavailable`: the password-hash gate gave no permit within the bounded wait. Retry later"),
    )
)]
pub async fn bootstrap<C: Connection + Clone>(
    state: web::Data<AppState<C>>,
    body: web::Json<BootstrapRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    let req = body.into_inner();

    // 1. Mandatory fail-closed gate (SECHRD-04 / D-03a, SA-01 / C1).
    //
    //    The one-time setup token is ALWAYS required. `AXIAM_BOOTSTRAP_ADMIN_EMAIL`
    //    is a non-secret address, so it is never a credential: when set it is an
    //    ADDITIONAL restriction (the request email must also match). Before SA-01
    //    a matching email alone skipped the token, which made the setting
    //    strictly weaken the gate.
    //
    //    The token is checked FIRST, and every refusal below is the same 403
    //    with the same reason (`gate_refused`). The reason is echoed to the
    //    client, so distinct texts — or an email check ahead of the token —
    //    would let an unauthenticated caller learn whether the restriction is
    //    set and confirm a guess at the first administrator's address.
    let token_hash = req
        .setup_token
        .as_deref()
        .filter(|t| !t.is_empty())
        .map(hash_setup_token)
        .ok_or_else(gate_refused)?;
    if !setup_token_is_valid(&state.db.current(), &token_hash).await? {
        return Err(gate_refused());
    }
    // `.ok().filter(|s| !s.trim().is_empty())`, not a bare `var()`: Docker
    // Compose sets a variable to the EMPTY STRING for `FOO: "${FOO:-}"`, and
    // `Ok("")` taken as "restriction set" would compare the request email
    // against nothing and answer 403 for everyone. An empty value is no
    // restriction.
    if let Some(expected) = std::env::var("AXIAM_BOOTSTRAP_ADMIN_EMAIL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        && req.email != expected
    {
        return Err(gate_refused());
    }
    let consumed_token_hash = token_hash;

    // 2. Validate required fields and derive slugs.
    if req.organization_name.trim().is_empty()
        || req.email.trim().is_empty()
        || req.username.trim().is_empty()
        || req.password.is_empty()
    {
        return Err(AxiamApiError(AxiamError::Validation {
            message: "organization_name, email, username and password are required".into(),
        }));
    }
    // H-005: the baseline written below (`system_defaults`) is what this
    // password will live under.
    check_baseline_password(&state, &req.password).await?;
    let org_slug = req
        .organization_slug
        .as_deref()
        .map(slugify)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| slugify(&req.organization_name));
    if org_slug.is_empty() {
        return Err(AxiamApiError(AxiamError::Validation {
            message: "organization_name must contain at least one alphanumeric character".into(),
        }));
    }
    // 2b. One bootstrap at a time in this process. Two concurrent first-run
    //     requests used to both pass step 3 and seed the same tenant's
    //     permissions and role grants side by side; once the permission
    //     registry grew enough (Phase 23 W4), the loser's grant writes kept
    //     losing write conflicts to the winner's until their retries ran out,
    //     and it answered 500 instead of reaching `bootstrap_lock:global` and
    //     its 409. Serialised, the second request waits, finds the committed
    //     lock in step 3 and answers 409 without seeding anything. The lock is
    //     held to the end of the handler. Across replicas the
    //     `bootstrap_lock:global` CREATE below stays the single-admin
    //     guarantee; this only keeps one process from racing itself. Taken
    //     after the gate and validation, so a refused request never waits.
    let _serial = BOOTSTRAP_SERIAL.lock().await;

    // 3. Fast-fail one-shot gate: if the global bootstrap lock already exists
    //    the system has been initialized. A call arriving after that is
    //    refused by the gate (step 1) with 403; only a request that passed the
    //    gate before a concurrent winner committed gets here and answers 409.
    //    The authoritative guard is the `bootstrap_lock:global` CREATE inside
    //    the atomic transaction below; this pre-check just avoids creating a
    //    duplicate org on a call that is going to be refused anyway.
    let existing_lock: Vec<BootstrapLockRow> = state
        .db
        .current()
        .query("SELECT locked_at FROM type::record('bootstrap_lock', 'global')")
        .await
        .map_err(|e| AxiamApiError(AxiamError::Internal(e.to_string())))?
        .take(0)
        .map_err(|e| AxiamApiError(AxiamError::Internal(e.to_string())))?;
    if !existing_lock.is_empty() {
        return Err(AxiamApiError(AxiamError::AlreadyExists {
            entity: "bootstrap".into(),
        }));
    }

    // Apply the server-configured password pepper (REQ-14 AC-1) — the same
    // pepper the user repository uses at login-time verification. Previously
    // this hashed with `None`, so a deployment that set AXIAM__AUTH__PEPPER
    // could never authenticate the bootstrap admin (login verifies WITH the
    // pepper, but this stored a hash computed WITHOUT it → "invalid credentials").
    //
    // R-01: before anything is written, so that a busy hash gate (503) leaves
    // the deployment untouched.
    let password_hash = state
        .hash_gate()
        .hash(state.auth_config.peppers(), &req.password)
        .await?;

    // 4. Provision the organization and default tenant. Get-or-create by slug
    //    so a retry after a transient mid-flight failure reuses the same
    //    org/tenant instead of leaking duplicates (the `bootstrap_lock:global`
    //    invariant below still guarantees exactly one successful bootstrap).
    // 3b. Resolve and validate the OPAQUE baseline BEFORE anything is written.
    //
    // Placement is the point: a refusal here must leave the deployment
    // completely untouched. Validating after the organization exists would
    // turn a bad request into a half-initialised system that the next
    // bootstrap attempt then collides with.
    let opaque_policy = OpaquePolicy {
        opaque_mode: req.opaque_mode.unwrap_or_default(),
        opaque_suite: req.opaque_suite.unwrap_or_default(),
        opaque_ksf: req.opaque_ksf.unwrap_or_default(),
    };

    // Refuse the one combination that produces an unrecoverable deployment:
    // OPAQUE required, and no engine configured to enrol the sole
    // administrator with. There is no second admin to fix it and no password
    // path to fall back to.
    if opaque_policy.opaque_mode != OpaqueMode::Disabled && state.opaque_server.is_none() {
        return Err(AxiamApiError(AxiamError::Validation {
            message: "opaque_mode is set but AXIAM__AUTH__OPAQUE_SESSION_KEY and \
                      AXIAM__AUTH__OPAQUE_SETUP_KEY are not configured: bootstrapping \
                      this way would produce a deployment whose only administrator \
                      cannot authenticate"
                .into(),
        }));
    }

    // Get-or-create, then get again if the create lost. Two concurrent
    // first-run requests both read "absent" and both try to create; exactly one
    // wins the slug's uniqueness invariant and the loser must fall back to the
    // row the winner just wrote, not fail. Reporting the loser's create error
    // would surface a 500 for a race the deployment recovers from perfectly —
    // the single-admin guarantee is `bootstrap_lock:global` below, not this.
    let org = match state.org_repo.get_by_slug(&org_slug).await {
        Ok(o) => o,
        Err(_) => {
            let created = state
                .org_repo
                .create(CreateOrganization {
                    name: req.organization_name.trim().to_string(),
                    slug: org_slug.clone(),
                    metadata: None,
                })
                .await;
            match created {
                Ok(o) => o,
                Err(create_err) => state.org_repo.get_by_slug(&org_slug).await.map_err(|_| {
                    AxiamApiError(AxiamError::Internal(format!(
                        "create organization: {create_err}"
                    )))
                })?,
            }
        }
    };
    // Bootstrap provisions the organization's **own scope**, not an ordinary
    // tenant. The super-admin created below lives here, which is what makes it
    // an administrator of every tenant the organization ever has — including
    // the ones created months later — rather than of one tenant chosen on the
    // first screen of a first-run wizard.
    //
    // That first-screen choice is precisely what left new tenants unreachable:
    // the super-admin's grants were rows in the tenant bootstrap happened to
    // create, and the authorization engine filters every lookup by tenant. See
    // `claude_dev/organization-scope-design.md`.
    //
    // `tenant_name` / `tenant_slug` are still accepted and now ignored, so an
    // older client's request still succeeds rather than failing on an unknown
    // field. Nothing reads them — which is what `#[deprecated]` on the fields
    // enforces under CI's `-D warnings`, and why the locals that used to
    // normalise them are gone rather than bound to `_`.
    //
    // Same get-create-get shape as the organization above: the organization
    // scope is unique per organization (`organization_scope:<org_id>`), so a
    // concurrent racer's create loses and must read the winner's row.
    let tenant = match state.tenant_repo.get_organization_tenant(org.id).await {
        Ok(t) => t,
        Err(_) => {
            let created = state
                .tenant_repo
                .create(CreateTenant::organization_scope(org.id))
                .await;
            match created {
                Ok(t) => t,
                Err(create_err) => state
                    .tenant_repo
                    .get_organization_tenant(org.id)
                    .await
                    .map_err(|_| {
                        AxiamApiError(AxiamError::Internal(format!(
                            "create organization tenant: {create_err}"
                        )))
                    })?,
            }
        }
    };
    let tenant_id = tenant.id;
    // The organization tenant's own slug, reported so a client knows where the
    // administrator it just created lives. Read off the row rather than from
    // the request, which no longer carries one.
    let tenant_slug = tenant.slug.clone();

    // 4b. Seed the organization's security baseline, including the OPAQUE
    // policy validated above. Written before the admin transaction so the
    // record is stored under the policy it was checked against.
    {
        use axiam_core::repository::SettingsRepository as _;

        // TA-67: the deployment's values, not the built-in ones, which would
        // shorten what the operator raised.
        let mut baseline = state.settings_repo.deployment_defaults().clone();
        baseline.opaque_mode = opaque_policy.opaque_mode;
        baseline.opaque_suite = opaque_policy.opaque_suite;
        baseline.opaque_ksf = opaque_policy.opaque_ksf;
        state
            .settings_repo
            .set_org_settings(org.id, baseline)
            .await?;
    }

    // 5. Seed permissions (idempotent).
    seed_permissions(&state.db.current(), tenant_id, PERMISSION_REGISTRY)
        .await
        .map_err(|e| AxiamApiError(AxiamError::Internal(e.to_string())))?;

    // 6. Seed default roles and get their IDs.
    let seed_result = seed_default_roles(&state.db.current(), tenant_id, PERMISSION_REGISTRY)
        .await
        .map_err(|e| AxiamApiError(AxiamError::Internal(e.to_string())))?;

    // 5+6. SECHRD-04 / D-03c: create the admin user and assign the
    // super-admin role atomically, keyed on a uniqueness invariant instead
    // of the old SELECT-then-branch TOCTOU check.
    //
    // `CREATE type::record('bootstrap_lock', $tenant_id)` is the uniqueness
    // invariant: a concurrent OR sequential second request racing/retrying
    // on the SAME tenant_id hits a UNIQUE-index violation on this CREATE
    // (the record ID itself IS the constraint) and its WHOLE transaction
    // rolls back — no partial admin, no orphan role RELATE. When a setup
    // token was used, its hash is consumed in the SAME transaction
    // (`bootstrap_setup_token_consumed`), so a replay of the same token
    // also loses to the same violation. The admin's initial password hash
    // is seeded into `password_history` in the same transaction too
    // (Pitfall 5 — bootstrap bypasses `create_with_consent`).
    //
    // SurrealDB v3 quirk: BEGIN TRANSACTION occupies result slot 0;
    // the first statement result is at .take(1). (See MEMORY.md)
    let user_id = new_id();
    let user_id_str = user_id.to_string();
    let role_id_str = seed_result.super_admin_role_id.to_string();
    let tenant_id_str = tenant_id.to_string();
    let ph_id_str = new_id().to_string();

    // 6b. Enrol the admin in OPAQUE, running both halves of the registration
    // here. See `BootstrapRequest::opaque_mode` for why the server doing the
    // client's half is sound at this one endpoint and nowhere else: bootstrap
    // already receives the plaintext password, because it has to hash it.
    let opaque_enrolment = match opaque_policy.opaque_mode {
        OpaqueMode::Disabled => None,
        OpaqueMode::Optional | OpaqueMode::Required => {
            let opaque = crate::handlers::opaque::opaque_server(&state)?;
            let setup = crate::handlers::opaque::server_setup(
                &state,
                tenant_id,
                opaque_policy.opaque_suite,
            )
            .await?;
            let ksf_params = OpaqueKsfParams::defaults_for(opaque_policy.opaque_ksf);

            let (client_state, request) =
                axiam_opaque::ClientRegistrationState::start(&req.password)
                    .map_err(|e| AxiamApiError(AxiamError::Internal(e.to_string())))?;
            let started = opaque
                .register_start(&setup, ksf_params, &request)
                .map_err(AxiamError::from)?;
            let ksf = ksf_from(ksf_params)?;
            let password = zeroize::Zeroizing::new(req.password.clone());
            let response = started.registration_response.clone();
            let outcome = state
                .hash_gate()
                .run(move || client_state.finish(&password, &response, &ksf))
                .await?
                .map_err(|e| AxiamApiError(AxiamError::Internal(e.to_string())))?;
            let enrolled = opaque
                .register_finish(&started.opaque_session, &outcome.record)
                .map_err(AxiamError::from)?;
            Some(enrolled)
        }
    };

    // The RELATE uses backtick record IDs (required when type::record() is not
    // supported inside RELATE per SurrealDB v3 quirk).
    // The `bootstrap_lock:global` CREATE is the global one-shot invariant: a
    // concurrent OR sequential second bootstrap hits a UNIQUE record-ID
    // violation here and its whole transaction rolls back — no partial admin,
    // no duplicate super-admin.
    let mut txn_stmts = vec![
        "BEGIN TRANSACTION".to_string(),
        // H-105: the account created below is a deployment operator, and this is
        // the one record of it (`axiam_db::deployment_operator`).
        "CREATE type::record('bootstrap_lock', 'global') \
         SET locked_at = time::now(), admin_user_id = $user_id"
            .to_string(),
        "CREATE type::record('user', $user_id) SET \
           tenant_id = $tenant_id, \
           username = $username, email = $email, \
           password_hash = $password_hash, \
           status = 'Active', \
           mfa_enabled = false, \
           failed_login_attempts = 0, \
           last_failed_login_at = NONE, \
           locked_until = NONE, \
           email_verified_at = NONE, \
           email_provenance = { source: 'administrator', at: time::now(), address: $email }, \
           metadata = {}"
            .to_string(),
        format!(
            "RELATE user:`{user_id_str}` -> has_role -> role:`{role_id_str}` \
             SET resource_id = NONE"
        ),
        "CREATE type::record('password_history', $ph_id) SET \
           tenant_id = $tenant_id, user_id = $user_id, password_hash = $password_hash"
            .to_string(),
    ];
    // The record goes in the SAME transaction as the admin user, not after it.
    // A failure between the two would leave an administrator with no record on
    // a deployment seeded as `required` — precisely the unrecoverable state the
    // validation above exists to prevent, reachable instead by a mid-write
    // crash.
    if opaque_enrolment.is_some() {
        txn_stmts.push(
            "CREATE type::record('opaque_credential', $opaque_id) SET \
               tenant_id = $tenant_id, \
               user_id = $user_id, \
               credential_identifier = $opaque_cred_id, \
               suite = $opaque_suite, \
               ksf = $opaque_ksf, \
               ksf_memory_kib = $opaque_memory_kib, \
               ksf_iterations = $opaque_iterations, \
               ksf_parallelism = $opaque_parallelism, \
               ksf_log_n = $opaque_log_n, \
               ksf_r = $opaque_r, \
               ksf_p = $opaque_p, \
               record = $opaque_record"
                .to_string(),
        );
    }
    txn_stmts.push(
        "CREATE type::record('bootstrap_setup_token_consumed', $token_hash) \
         SET consumed_at = time::now()"
            .to_string(),
    );
    txn_stmts.push("COMMIT TRANSACTION".to_string());
    let txn_query = txn_stmts.join("; ");

    // The builder is re-bound below, so it outlives this statement — hold the
    // resolved handle in a named local rather than a temporary.
    let db = state.db.current();
    let mut query = db
        .query(txn_query)
        .bind(("tenant_id", tenant_id_str))
        .bind(("user_id", user_id_str.clone()))
        .bind(("username", req.username))
        .bind(("email", req.email))
        .bind(("password_hash", password_hash))
        .bind(("ph_id", ph_id_str));
    query = query.bind(("token_hash", consumed_token_hash));
    if let Some(enrolled) = opaque_enrolment {
        let (memory_kib, iterations, parallelism, log_n, r, p) = match enrolled.ksf_params {
            OpaqueKsfParams::Argon2id {
                memory_kib,
                iterations,
                parallelism,
            } => (
                Some(memory_kib),
                Some(iterations),
                Some(parallelism),
                None,
                None,
                None,
            ),
            OpaqueKsfParams::Scrypt { log_n, r, p } => {
                (None, None, None, Some(log_n), Some(r), Some(p))
            }
        };
        query = query
            .bind(("opaque_id", new_id().to_string()))
            .bind(("opaque_cred_id", enrolled.credential_identifier))
            .bind(("opaque_suite", enrolled.suite.to_string()))
            .bind(("opaque_ksf", enrolled.ksf_params.ksf().to_string()))
            .bind(("opaque_memory_kib", memory_kib))
            .bind(("opaque_iterations", iterations))
            .bind(("opaque_parallelism", parallelism))
            .bind(("opaque_log_n", log_n))
            .bind(("opaque_r", r))
            .bind(("opaque_p", p))
            .bind(("opaque_record", enrolled.record));
    }

    let result = query
        .await
        .map_err(|e| AxiamApiError(AxiamError::Internal(e.to_string())))?;

    result.check().map_err(|e| {
        let msg = e.to_string();
        // A UNIQUE violation here is `bootstrap_lock`'s implicit record-ID
        // constraint: somebody else won the race to initialise this
        // deployment, and the loser must get a 409 rather than a second admin.
        //
        // What counts as a UNIQUE violation is decided in exactly one place
        // (D-09) -- `axiam_db::helpers::is_unique_violation`. This site calls
        // the predicate rather than a whole classifier so it can keep the
        // "bootstrap transaction:" prefix on the non-conflict branch, which is
        // what makes a failure here findable in the server log.
        if axiam_db::helpers::is_unique_violation(&msg) {
            AxiamApiError(AxiamError::AlreadyExists {
                entity: "bootstrap".into(),
            })
        } else {
            AxiamApiError(AxiamError::Internal(format!(
                "bootstrap transaction: {msg}"
            )))
        }
    })?;

    // 7. Return 201 — no token (user must login via /api/v1/auth/login, per D-11).
    Ok(HttpResponse::Created().json(BootstrapResponse {
        message: "Organization and organization-level admin user created. Login \
                  via /api/v1/auth/login with no tenant."
            .into(),
        organization_id: org.id,
        organization_slug: org_slug,
        tenant_id,
        tenant_slug,
        user_id,
    }))
}

/// Translate stored KSF parameters into the client-side stretching function.
///
/// Only bootstrap needs this, because it is the only place the server runs the
/// client half. Every other path receives a record a real client already built.
fn ksf_from(params: OpaqueKsfParams) -> Result<axiam_opaque::AxiamKsf, AxiamApiError> {
    let ksf = match params {
        OpaqueKsfParams::Argon2id {
            memory_kib,
            iterations,
            parallelism,
        } => axiam_opaque::AxiamKsf::argon2id(memory_kib, iterations, parallelism),
        OpaqueKsfParams::Scrypt { log_n, r, p } => axiam_opaque::AxiamKsf::scrypt(log_n, r, p),
    };
    ksf.map_err(|e| AxiamApiError(AxiamError::Internal(e.to_string())))
}

/// This file and the registry agree (CA-05).
#[cfg(test)]
mod crypto_policy_tests {
    use super::*;
    use axiam_core::crypto_policy::{Alg, find};

    /// The digest the registry names for `id`.
    fn digest(id: &str, input: &[u8]) -> Vec<u8> {
        match find(id).unwrap().current {
            Alg::Sha256 => Sha256::digest(input).to_vec(),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn the_registry_names_the_stored_digest() {
        assert_eq!(
            hash_setup_token("value"),
            hex::encode(digest("stored-token-digest", b"value"))
        );
    }
}
