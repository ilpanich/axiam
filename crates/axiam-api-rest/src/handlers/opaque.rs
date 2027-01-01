//! OPAQUE endpoints — `POST /api/v1/auth/opaque/register/start`,
//! `POST /api/v1/auth/opaque/login/start` and
//! `POST /api/v1/auth/opaque/login/finish`.
//!
//! The login pair is a *sibling* of `POST /api/v1/auth/login`, not a
//! replacement. They establish the same fact — this principal knows the
//! password — by a route that never puts the password on the wire, and then
//! hand off to the exact same post-credential path
//! ([`axiam_auth::AuthService::complete_authenticated_login`]), so MFA policy,
//! account status, the `login.post_auth` reactor hook, lockout accounting and
//! session issuance are identical on both. That shared tail is the point: two
//! parallel implementations of "what happens after a successful login" is how
//! a deployment ends up with MFA enforced on one path and not the other.
//!
//! # Why there is no `register/finish` endpoint
//!
//! A registration record can only be built at a moment when the plaintext
//! password legitimately exists on the client, and every one of those moments
//! — user creation, an authenticated password change, reset completion,
//! first-run bootstrap — is already an endpoint that takes a password. Each of
//! those grew an `opaque` field carrying the finished record, exactly where
//! the SRP implementation carried an `srp` verifier. A free-standing finish
//! would be an endpoint whose only job is to attach a credential to an
//! account, which is a thing worth not having.
//!
//! # Enumeration
//!
//! `/auth/opaque/login/start` answers `200` for every syntactically valid
//! request, including one naming a user who does not exist, a user in another
//! tenant, or a user with no record. The decoy exchange is described in
//! [`axiam_auth::opaque`]. Anything else here would make this endpoint a
//! faster account-enumeration oracle than the rest of the API, which is
//! exactly the kind of regression that "we added a security feature" is
//! supposed to preclude. The answers have the same members and the same size,
//! and take the same database calls (OPAQUE-LEN, L3).
//!
//! An account serving a lockout is answered the same way, with a fake record
//! (N5, SB-10): a real `KE2` lets the client test a password with no further
//! help from the server, so serving one during a lockout would make the lock
//! no brake at all. For the same reason every `login/start` against a real
//! record is charged as a failed attempt and refunded by a valid `KE3`; see
//! `charge_login_start`.
//!
//! The one case that is *not* disguised is `opaque_mode = disabled`, which
//! returns `404`: that is a property of the tenant, not of any user, so
//! revealing it leaks nothing about who exists.

use actix_web::{HttpRequest, HttpResponse, web};
use axiam_auth::LoginResult;
use axiam_core::error::AxiamError;
use axiam_core::models::opaque::{
    OpaqueKsfParams, OpaqueLoginFinishRequest, OpaqueLoginStartRequest, OpaqueMode,
    OpaqueRegisterStartRequest,
};
use axiam_core::repository::{
    OpaqueCredentialRepository, OpaqueServerSetupRepository, OrganizationRepository,
    SettingsRepository, TenantRepository, UserRepository,
};
use surrealdb::Connection;
use uuid::Uuid;

use crate::error::AxiamApiError;
use crate::extractors::client_info::{client_ip, user_agent};
use crate::handlers::auth::{
    MfaRequiredResponse, MfaSetupRequiredResponse, blank_is_unnamed, cookie_response_from_output,
};
use crate::state::AppState;

// -----------------------------------------------------------------------
// Handlers
// -----------------------------------------------------------------------

/// `POST /api/v1/auth/opaque/register/start`
#[utoipa::path(
    post,
    path = "/api/v1/auth/opaque/register/start",
    tag = "auth",
    request_body = OpaqueRegisterStartRequest,
    responses(
        (status = 200, description = "OPRF evaluation and the KSF parameters to stretch with", body = axiam_core::models::opaque::OpaqueRegisterStartResponse),
        (status = 400, description = "Malformed registration request or no organization named"),
        (status = 404, description = "OPAQUE is not enabled for this tenant"),
        (status = 503, description = "OPAQUE is enabled but the server has no keys configured"),
    )
)]
pub async fn opaque_register_start<C: Connection + Clone>(
    state: web::Data<AppState<C>>,
    body: web::Json<OpaqueRegisterStartRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    let b = body.into_inner();
    let (org_id, tenant_id) = resolve_workspace(
        &state,
        b.org_id,
        b.org_slug.as_deref(),
        b.tenant_id,
        b.tenant_slug.as_deref(),
    )
    .await?;

    let (settings, opaque, setup) = enabled_opaque(&state, org_id, tenant_id).await?;
    let policy = &settings.opaque;

    let response = opaque
        .register_start(
            &setup,
            OpaqueKsfParams::defaults_for(policy.opaque_ksf),
            &b.registration_request,
        )
        .map_err(AxiamError::from)?;

    Ok(HttpResponse::Ok().json(response))
}

/// `POST /api/v1/auth/opaque/login/start`
#[utoipa::path(
    post,
    path = "/api/v1/auth/opaque/login/start",
    tag = "auth",
    request_body = OpaqueLoginStartRequest,
    responses(
        (status = 200, description = "KE2 (identical shape for unknown identities)", body = axiam_core::models::opaque::OpaqueLoginStartResponse),
        (status = 400, description = "Malformed KE1 or no organization named"),
        (status = 404, description = "OPAQUE is not enabled for this tenant"),
        (status = 503, description = "OPAQUE is enabled but the server has no keys configured"),
    )
)]
pub async fn opaque_login_start<C: Connection + Clone>(
    req: HttpRequest,
    state: web::Data<AppState<C>>,
    body: web::Json<OpaqueLoginStartRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    let b = body.into_inner();
    let (org_id, tenant_id) = resolve_workspace(
        &state,
        b.org_id,
        b.org_slug.as_deref(),
        b.tenant_id,
        b.tenant_slug.as_deref(),
    )
    .await?;
    crate::handlers::auth::attribute_sign_in(&req, tenant_id, org_id);

    let (settings, opaque, setup) = enabled_opaque(&state, org_id, tenant_id).await?;
    let policy = &settings.opaque;

    // Look up the user; a miss at any step falls through to the decoy branch
    // rather than returning an error, so all four outcomes — unknown name,
    // wrong tenant, known user without a record, known user with one — are
    // indistinguishable from outside.
    //
    // A directory account (G-3) is answered from the decoy branch too, whatever
    // the table holds: its password belongs to the directory, OPAQUE login is
    // refused for it, and taking the decoy branch is what keeps "this is a
    // directory account" as invisible here as "this account exists".
    //
    // SA-06 (SR3-1): the user row is read **before** the record, and its
    // credential version travels with the record into the sealed exchange. A
    // reset that commits between the two reads leaves a version older than the
    // user's by the time `login/finish` compares them, so the exchange is
    // refused; reading in the other order would pair the old record with the
    // new version.
    let credential = find_credential(
        &state.user_repo,
        &state.opaque_credential_repo,
        tenant_id,
        &b.username_or_email,
    )
    .await;

    let mut started = match credential {
        // N5 (SB-10): this is where a guess is decided — the client opens its
        // envelope from KE2 alone and never needs `login/finish` — so this is
        // where lockout meters. See `charge_login_start`.
        Some((cred, user)) => {
            match charge_login_start(&state.user_repo, tenant_id, Some(&user), &settings.lockout)
                .await
            {
                Some(charged) => opaque
                    .login_start(
                        &setup,
                        &cred,
                        org_id,
                        &b.ke1,
                        user.credential_version,
                        Some(charged),
                    )
                    .map_err(AxiamError::from)?,
                None => opaque
                    .login_start_withheld(&setup, &cred, org_id, &b.ke1)
                    .map_err(AxiamError::from)?,
            }
        }
        None => {
            // Wave-3 review L3: the same counter write and re-read the real
            // branch makes, against a row that does not exist, so "exists and
            // unlocked" costs no extra database round trip. The answer is
            // always `None` here; it is discarded.
            let _ = charge_login_start(&state.user_repo, tenant_id, None, &settings.lockout).await;
            opaque
                .login_start_decoy(
                    &setup,
                    OpaqueKsfParams::defaults_for(policy.opaque_ksf),
                    &b.username_or_email,
                    tenant_id,
                    org_id,
                    &b.ke1,
                )
                .map_err(AxiamError::from)?
        }
    };

    // Stamped here rather than in `axiam-auth`, which holds no settings. It is
    // the same value for both branches above — a property of the tenant, not
    // of whether this particular identity has a record — so it cannot be used
    // to tell the decoy exchange from a real one.
    started.mode = policy.opaque_mode;

    Ok(HttpResponse::Ok().json(started))
}

/// `POST /api/v1/auth/opaque/login/finish`
///
/// Returns the same three outcomes as `POST /api/v1/auth/login` — `200` with
/// session cookies, `202` for an MFA challenge, `403` for MFA setup — so a
/// client can share one result handler across both login paths.
///
/// Note what this response does *not* carry, where the SRP one did: a server
/// proof. Under SRP the client had to verify `M2` itself or it would have
/// authenticated to a server that never knew the verifier. RFC 9807's AKE
/// authenticates the server as part of the handshake — a client that
/// successfully opens `KE2` has already proved the server holds the record —
/// so there is nothing left for the client to check afterwards, and an SDK
/// cannot forget to.
#[utoipa::path(
    post,
    path = "/api/v1/auth/opaque/login/finish",
    tag = "auth",
    request_body = OpaqueLoginFinishRequest,
    responses(
        (status = 200, description = "Login successful; tokens arrive as cookies"),
        (status = 202, description = "MFA challenge required", body = MfaRequiredResponse),
        (status = 403, description = "MFA setup required", body = MfaSetupRequiredResponse),
        (status = 401, description = "Invalid credentials, expired session, or unknown identity"),
    )
)]
pub async fn opaque_login_finish<C: Connection + Clone>(
    req: HttpRequest,
    state: web::Data<AppState<C>>,
    body: web::Json<OpaqueLoginFinishRequest>,
) -> Result<HttpResponse, AxiamApiError> {
    let b = body.into_inner();
    let opaque = opaque_server(&state)?;

    let verified = match opaque.login_finish(&b.opaque_session, &b.ke3) {
        Ok(verified) => verified,
        Err(rejection) => {
            // A failed KE3 is a wrong password: it must move the lockout
            // counter exactly as a failed Argon2id verify on `/auth/login`
            // does. Without this, enabling OPAQUE would quietly remove
            // brute-force protection from the accounts that adopted it.
            //
            // N5 (SB-10): an exchange `login/start` already charged is not
            // charged again — one exchange is one guess. Only an exchange
            // sealed before metering at the start existed is counted here.
            // The session is the server's own seal, so its tenant is proven.
            // Read for a decoy exchange too: both must take the same path.
            let tenant = match rejection {
                axiam_auth::OpaqueRejection::BadCredentials { tenant_id, .. } => {
                    state.tenant_repo.get_by_id(tenant_id).await.ok()
                }
                axiam_auth::OpaqueRejection::Unusable => None,
            };
            if let Some(tenant) = &tenant {
                crate::handlers::auth::attribute_sign_in(&req, tenant.id, tenant.organization_id);
            }
            if let axiam_auth::OpaqueRejection::BadCredentials {
                tenant_id,
                user_id: Some(user_id),
                charged_at_start: false,
            } = rejection
            {
                // Meter against the tenant's own threshold, the same one
                // `/auth/login` uses — otherwise the accounts that adopted
                // OPAQUE would lock on a different (and higher, deployment
                // default) count than the administrator configured.
                //
                // Resolving it needs the organization, which the tenant read
                // above supplies. A lookup failure falls through to `None`,
                // which meters against the deployment default rather than not
                // metering at all.
                let lockout_policy = match &tenant {
                    Some(tenant) => state
                        .settings_repo
                        .get_effective_settings(tenant.organization_id, tenant_id)
                        .await
                        .ok()
                        .map(|s| s.lockout),
                    None => None,
                };

                // Best-effort: a bookkeeping failure must not turn a 401 into
                // a 500 and hand the caller a way to tell the two apart.
                if let Err(e) = state
                    .auth_service
                    .record_failed_opaque_attempt(tenant_id, user_id, lockout_policy.as_ref())
                    .await
                {
                    tracing::warn!(
                        target: "axiam::auth",
                        tenant_id = %tenant_id,
                        user_id = %user_id,
                        error = %e,
                        "failed to record an OPAQUE lockout attempt"
                    );
                }
            }
            // Every rejection reason collapses to one 401 here; the variants
            // exist for the accounting above, never for the caller.
            return Err(AxiamApiError(AxiamError::AuthenticationFailed {
                reason: "invalid credentials".into(),
            }));
        }
    };

    crate::handlers::auth::attribute_sign_in(&req, verified.tenant_id, verified.org_id);

    let mut user = state
        .user_repo
        .get_by_id(verified.tenant_id, verified.user_id)
        .await
        .map_err(|_| AxiamError::AuthenticationFailed {
            reason: "invalid credentials".into(),
        })?;

    // G-3 (T23.3.2): OPAQUE never authenticates a directory account. Marking
    // an account deletes its record and `login/start` serves it the decoy, so
    // reaching here would take a record written behind both; refused with the
    // same 401 as every other failure here, and not counted.
    if user.is_directory_account() {
        return Err(AxiamApiError(AxiamError::AuthenticationFailed {
            reason: "invalid credentials".into(),
        }));
    }

    // SA-06 (S-1): `login/start` sealed KE2 state built from the record as it
    // then was, and `login/finish` never reloads it. When the credential has
    // changed since — a reset, a change, an OPAQUE record written or deleted —
    // the exchange was built from a verifier that no longer stands, and
    // finishing it would mint a session the change never saw. Refused with the
    // same 401 as every other failure here, and not counted: the KE3 was valid.
    // SR3-1 / QR21-1: a sealed login that carries a credential version is
    // judged by it alone (no ordering of two clocks); one without it (sealed by
    // a release that predates the counter) by the timestamp, ties refused.
    if user.credential_superseded_at(verified.issued_at, verified.credential_version) {
        return Err(AxiamApiError(AxiamError::AuthenticationFailed {
            reason: "invalid credentials".into(),
        }));
    }

    // N5 (SB-10): `login/start` charged this exchange as a failed attempt
    // before anyone knew how it would end. The KE3 is valid, so it was no wrong
    // guess: take the charge back, so that a right password costs nothing, as
    // on `/auth/login`. Without this the exchange that reaches the threshold
    // would lock the account against its own right password, and every
    // sign-in after a lockout expired would re-lock it the same way.
    //
    // The refund applies only while that charge is still the last failure
    // recorded (see `UserRepository::refund_failed_login`): one recorded since
    // is another guess, and its lock stands. So an exchange sent again takes
    // nothing back a second time (H-148).
    // The account's MFA (SA-43) is untouched: the counter returns to what it
    // was before the exchange, it is not cleared.
    if let Some(axiam_auth::opaque::LoginStartCharge {
        failures: charged,
        at: Some(charged_at),
    }) = verified.charge
    {
        match state
            .user_repo
            .refund_failed_login(verified.tenant_id, user.id, charged, charged_at)
            .await
        {
            Ok(true) => {
                user.failed_login_attempts = charged - 1;
                user.locked_until = None;
                user.password_failures = user.password_failures.saturating_sub(1);
            }
            Ok(false) => {}
            Err(e) => tracing::warn!(
                target: "axiam::auth",
                tenant_id = %verified.tenant_id,
                user_id = %user.id,
                error = %e,
                "failed to refund an OPAQUE login/start charge"
            ),
        }
    }

    // A lock in force is still honoured here. `login/start` withholds the real
    // record from an account that is locked when it asks, so reaching here
    // locked means a lock that landed while this exchange was in flight —
    // somebody else's failures, which the refund above did not take back.
    if axiam_auth::lockout::is_locked_out(&user) {
        return Err(AxiamApiError(AxiamError::AuthenticationFailed {
            reason: "invalid credentials".into(),
        }));
    }

    let mfa_policy = Some(
        state
            .settings_repo
            .get_effective_settings(verified.org_id, verified.tenant_id)
            .await
            .map(|s| s.mfa)?,
    );

    let result = state
        .auth_service
        .complete_authenticated_login_on(
            "opaque",
            user,
            verified.tenant_id,
            verified.org_id,
            client_ip(&req),
            user_agent(&req),
            mfa_policy,
        )
        .await?;

    match result {
        LoginResult::Success(out) => {
            // The same builder the password path uses, so the cookie set, the
            // CSRF header and the body shape cannot drift between the two.
            cookie_response_from_output(
                &out,
                &state.auth_config,
                &state.user_repo,
                &state.tenant_repo,
                &state.org_repo,
            )
            .await
        }
        LoginResult::MfaRequired(mut challenge) => {
            if let Ok((user_id, tenant_id, _org_id)) = state
                .auth_service
                .decode_mfa_challenge_ids(&challenge.challenge_token)
                .await
                && let Ok(types) = state
                    .mfa_method_service
                    .available_method_types(tenant_id, user_id)
                    .await
            {
                challenge.available_methods = types;
            }
            Ok(HttpResponse::Accepted().json(serde_json::json!({
                "mfa_required": true,
                "challenge_token": challenge.challenge_token,
                "available_methods": challenge.available_methods,
            })))
        }
        LoginResult::MfaSetupRequired(setup) => {
            Ok(HttpResponse::Forbidden().json(serde_json::json!({
                "mfa_setup_required": true,
                "setup_token": setup.setup_token,
            })))
        }
    }
}

// -----------------------------------------------------------------------
// Helpers
// -----------------------------------------------------------------------

/// The first steps of both OPAQUE start endpoints, in their order: the
/// tenant's effective settings, `404 opaque` when their OPAQUE policy is
/// disabled, then the server ([`opaque_server`]) and the tenant's server setup
/// ([`server_setup`]) to run the exchange with.
///
/// The whole effective settings are returned, not only the OPAQUE policy:
/// `login/start` meters lockout (SB-10, N5) against the same read's
/// `lockout` policy.
async fn enabled_opaque<C: Connection + Clone>(
    state: &AppState<C>,
    org_id: Uuid,
    tenant_id: Uuid,
) -> Result<
    (
        axiam_core::models::settings::SecuritySettings,
        &axiam_auth::OpaqueServer,
        axiam_core::models::opaque::OpaqueServerSetup,
    ),
    AxiamApiError,
> {
    let settings = state
        .settings_repo
        .get_effective_settings(org_id, tenant_id)
        .await?;
    let policy = &settings.opaque;

    if policy.opaque_mode == OpaqueMode::Disabled {
        return Err(AxiamApiError(AxiamError::NotFound {
            entity: "opaque".into(),
            id: "disabled".into(),
        }));
    }

    let opaque = opaque_server(state)?;
    let setup = server_setup(state, tenant_id, policy.opaque_suite).await?;
    Ok((settings, opaque, setup))
}

/// Fetch the configured OPAQUE server, or fail loudly.
///
/// A configured policy with no keys is a misconfiguration, and it must look
/// like one. Falling through to "no OPAQUE available" would let an operator
/// believe a control is on while every client silently uses password login.
pub(crate) fn opaque_server<C: Connection + Clone>(
    state: &AppState<C>,
) -> Result<&axiam_auth::OpaqueServer, AxiamApiError> {
    state.opaque_server.as_ref().ok_or_else(|| {
        AxiamApiError(AxiamError::Internal(
            "OPAQUE is enabled but AXIAM__AUTH__OPAQUE_SESSION_KEY / \
             AXIAM__AUTH__OPAQUE_SETUP_KEY are not configured"
                .into(),
        ))
    })
}

/// Fetch a tenant's OPAQUE key material, minting it on first use.
///
/// The mint-on-first-use is why this is a helper rather than an inline read:
/// `get_or_create` must be the only way key material comes into existence, so
/// that two concurrent first logins cannot end up writing two different OPRF
/// seeds for one tenant. A tenant with two seeds has records that only
/// sometimes open, which presents as an intermittent wrong password.
pub(crate) async fn server_setup<C: Connection + Clone>(
    state: &AppState<C>,
    tenant_id: Uuid,
    suite: axiam_core::models::opaque::OpaqueSuite,
) -> Result<axiam_core::models::opaque::OpaqueServerSetup, AxiamApiError> {
    let opaque = opaque_server(state)?;
    let fresh = opaque
        .create_server_setup(tenant_id, suite)
        .map_err(AxiamError::from)?;
    Ok(state.opaque_setup_repo.get_or_create(fresh).await?)
}

/// Resolve `(org_id, tenant_id)` from UUIDs or slugs and prove the tenant
/// belongs to the organization.
///
/// The binding check is the same one `POST /auth/login` performs (NEW-1): a
/// client passing raw UUIDs could otherwise bind their own tenant to a foreign
/// `org_id` and get a token scoped to that organization. Every failure maps to
/// an enumeration-safe `Validation`/`NotFound` that says nothing about which
/// part was wrong.
///
/// Naming no tenant resolves the organization's own scope, exactly as
/// `POST /auth/login` does. That parity is not a nicety: bootstrap creates an
/// **organization-level** administrator and sends the browser to
/// `/login?org=<slug>` with no tenant, and the browser probes OPAQUE before it
/// tries the password endpoint. While this function demanded a tenant, that
/// probe answered `401` instead of the `404` that means "OPAQUE is not offered
/// here", the client had no fallback to take, and the only administrator of a
/// freshly bootstrapped deployment could not sign in — whatever OPAQUE mode
/// had been chosen, `disabled` included, because the tenant is resolved before
/// the policy is ever read.
async fn resolve_workspace<C: Connection + Clone>(
    state: &AppState<C>,
    org_id: Option<Uuid>,
    org_slug: Option<&str>,
    tenant_id: Option<Uuid>,
    tenant_slug: Option<&str>,
) -> Result<(Uuid, Uuid), AxiamApiError> {
    // A blank slug is not a slug. The browser posts `tenant_slug: ""` for an
    // organization-level sign-in, and so may an SDK that serializes an empty
    // form field rather than omitting it.
    let (org_slug, tenant_slug) = (blank_is_unnamed(org_slug), blank_is_unnamed(tenant_slug));

    let org_id = match (org_id, org_slug, tenant_id) {
        (Some(id), _, _) => id,
        (None, Some(slug), _) => {
            state
                .org_repo
                .get_by_slug(slug)
                .await
                .map_err(|_| AxiamError::AuthenticationFailed {
                    reason: "invalid credentials".into(),
                })?
                .id
        }
        // A tenant row names its own organization, so a caller holding a tenant
        // id needs nothing else — and some callers hold nothing else. The
        // emailed password-reset link carries `?tenant_id=…#token=…` and no
        // organization; the page opening it has no session to learn one from.
        // Demanding one made enrolment impossible from the one flow that must
        // work under `opaque_mode = required`, so a reset wrote a password and
        // no registration record, and the account it "recovered" could not sign
        // in afterwards.
        (None, None, Some(tenant_id)) => {
            state
                .tenant_repo
                .get_by_id(tenant_id)
                .await
                .map_err(|_| AxiamError::AuthenticationFailed {
                    reason: "invalid credentials".into(),
                })?
                .organization_id
        }
        (None, None, None) => {
            return Err(AxiamApiError(AxiamError::Validation {
                message: "must provide org_id, org_slug or tenant_id".into(),
            }));
        }
    };

    // No tenant named: the organization's own scope. Same rule, same helper
    // and the same enumeration-safe failure as `POST /auth/login`.
    let tenant = super::auth::resolve_login_tenant(state, org_id, tenant_id, tenant_slug).await?;

    Ok((tenant.organization_id, tenant.id))
}

/// Find the account `username_or_email` names and its OPAQUE record. `None` for
/// everything `login/start` answers with a decoy: no such account, no record, a
/// directory account.
///
/// Deliberately swallows every error into `None`: surfacing "no such user" here
/// would defeat the decoy.
///
/// Every name costs the same three reads (OPAQUE-LEN), whichever of them finds
/// something. Were each made only when the one before asks for it, their number
/// would tell a user name, an e-mail address and an unknown name apart.
async fn find_credential<U: UserRepository, O: OpaqueCredentialRepository>(
    user_repo: &U,
    credential_repo: &O,
    tenant_id: Uuid,
    username_or_email: &str,
) -> Option<(
    axiam_core::models::opaque::OpaqueCredential,
    axiam_core::models::user::User,
)> {
    let by_username = user_repo
        .get_by_username(tenant_id, username_or_email)
        .await;
    let by_email = user_repo.get_by_email(tenant_id, username_or_email).await;
    let user = by_username
        .or(by_email)
        .ok()
        .filter(|user| !user.is_directory_account());
    let credential = credential_repo
        .get_by_user(
            tenant_id,
            user.as_ref().map_or_else(Uuid::new_v4, |user| user.id),
        )
        .await;
    credential.ok().zip(user)
}

/// Charge one OPAQUE `login/start` against a real record as a failed login
/// attempt, and decide whether the real record may be served (N5, SB-10).
///
/// Returns the account's failed-attempt state after the charge — sealed into
/// the exchange so `login/finish` can refund it — or `None` when the record
/// must be withheld and a fake one served instead
/// ([`axiam_auth::OpaqueServer::login_start_withheld`]).
///
/// # Why the start, and not the finish, is metered
///
/// In OPAQUE the client decides a guess from `KE2` alone: its envelope opens
/// only under the right password. A guesser never sends `KE3`, so accounting
/// that lives on the `KE3` path meters nothing it does. Each real `KE2` is
/// therefore charged *before* its outcome is known; a valid `KE3` takes the
/// charge back (`UserRepository::refund_failed_login`), and a bad one is not
/// charged a second time. Net effect: a wrong or abandoned exchange costs one
/// attempt, a right one costs nothing — the arithmetic of `/auth/login`.
///
/// # Why this hands attackers no lockout lever they did not already have
///
/// It reuses the account's own counter and the tenant's own lockout policy,
/// so an attacker needs exactly as many requests to lock an account here as
/// on `/auth/login`, and with no metering at the start, one `login/start`
/// followed by junk `KE3`s already locked it as fast. What changes is only
/// that guesses which never reach `login/finish` now count too. The cost is
/// one documented trade-off: under `opaque_mode = optional` a client that
/// falls back to `/auth/login` after a failed exchange (the browser does,
/// because it cannot tell a decoy from a wrong password) is charged once for
/// the exchange and once for the password attempt, so a typo costs that user
/// two attempts. Any cheaper accounting would let one charge cover two
/// independent guesses: `KE1` is blinded, so the server cannot see whether the
/// password that follows is the one the exchange was made for (H-148). Only a
/// client that reveals its blind with the password could show it.
///
/// # The decision
///
/// - **Locked before the charge** → withheld, and not charged: nobody can
///   evaluate a guess against a fake record, and counting it would let anyone
///   extend a lock indefinitely by asking.
/// - **Not locked** → charged through the same helper and policy as
///   `/auth/login`. If the charge reached the threshold, the lock it set is
///   this exchange's own and the record is still served — the attempt that
///   trips a lockout is evaluated, as on `/auth/login` — unless another
///   failure landed between the read and the charge (a burst sent in
///   parallel), in which case the lock is somebody else's and the record is
///   withheld. That keeps a burst from collecting real `KE2`s past the
///   threshold.
/// - **The charge or the re-read fails** → withheld. Failing closed this way
///   looks, from outside, exactly like every other answer: a `500` only for
///   accounts with a record would be an enumeration oracle.
///
/// Locked, unknown and real accounts all get a `200` of the same shape; the
/// withheld record keeps the account's own credential identifier and KSF
/// parameters so that nothing visible without the password changes at the
/// moment of locking.
///
/// # Equal database work on every branch (wave-3 review L3)
///
/// The charge is a counter write and a re-read. Were only the real, unlocked
/// branch to make them, one database round trip more would separate "exists
/// and unlocked" from "unknown" and "locked". So the other two branches —
/// `user` is `None` (the decoy) or names a locked account (withheld) — make the
/// same two calls against a fresh random id: the conditional
/// `increment_failed_logins` matches no row (`UPDATE` of a record that does not
/// exist creates nothing, and the `WHERE` scopes it to the tenant), and the
/// re-read answers not found. Nothing is written and nobody is charged; the
/// results are discarded. What remains is that a write which matches a row
/// commits and one which matches none does not — a difference inside one
/// round trip, far below the network jitter, and the residual `/auth/login`
/// carries for its own failed-attempt write.
async fn charge_login_start<U: UserRepository>(
    user_repo: &U,
    tenant_id: Uuid,
    user: Option<&axiam_core::models::user::User>,
    policy: &axiam_core::models::settings::LockoutPolicy,
) -> Option<axiam_auth::opaque::LoginStartCharge> {
    let Some(user) =
        user.filter(|u| !u.password_disabled() && !axiam_auth::lockout::is_locked_out(u))
    else {
        // Unknown or locked: the same two calls, against no row.
        let nobody = Uuid::new_v4();
        let _ = user_repo
            .increment_failed_logins(
                tenant_id,
                nobody,
                policy.max_failed_login_attempts,
                policy.lockout_duration_secs as i64,
                policy.lockout_backoff_multiplier,
                policy.max_lockout_duration_secs as i64,
            )
            .await;
        let _ = user_repo.get_by_id(tenant_id, nobody).await;
        return None;
    };
    if let Err(e) =
        axiam_auth::lockout::charge_attempt_in_advance(user_repo, policy, tenant_id, user).await
    {
        tracing::warn!(
            target: "axiam::auth",
            tenant_id = %tenant_id,
            user_id = %user.id,
            error = %e,
            "failed to charge an OPAQUE login/start; withholding the record"
        );
        return None;
    }
    let after = match user_repo.get_by_id(tenant_id, user.id).await {
        Ok(after) => after,
        Err(e) => {
            tracing::warn!(
                target: "axiam::auth",
                tenant_id = %tenant_id,
                user_id = %user.id,
                error = %e,
                "failed to re-read an account after charging an OPAQUE \
                 login/start; withholding the record"
            );
            return None;
        }
    };
    let only_this_charge =
        after.failed_login_attempts == user.failed_login_attempts.saturating_add(1);
    if axiam_auth::lockout::is_locked_out(&after) && !only_this_charge {
        return None;
    }
    // TA-31: the charge that reached the limit of consecutive failures is still
    // served, as one that sets a lock is; one past it is not.
    if after.password_failures > axiam_core::models::user::PASSWORD_FAILURE_LIMIT {
        return None;
    }
    Some(axiam_auth::opaque::LoginStartCharge {
        failures: after.failed_login_attempts,
        at: after.last_failed_login_at,
    })
}

#[cfg(test)]
mod tests {
    //! Wave-3 review L3: `login/start` does the same database work whether the
    //! name is unknown (decoy), names a locked account (withheld), or names an
    //! unlocked one (charged). Counted structurally, not by wall clock.

    use std::sync::atomic::{AtomicUsize, Ordering};

    use axiam_core::error::AxiamResult;
    use axiam_core::models::opaque::{
        CreateOpaqueCredential, OpaqueCredential, OpaqueKsf, OpaqueKsfParams, OpaqueSuite,
    };
    use axiam_core::models::settings::LockoutPolicy;
    use axiam_core::models::user::{CreateUser, UpdateUser, User, UserStatus};
    use axiam_core::repository::{
        OpaqueCredentialRepository, PaginatedResult, Pagination, UserRepository,
    };
    use axiam_db::repository::{SurrealOpaqueCredentialRepository, SurrealUserRepository};
    use surrealdb::Surreal;
    use surrealdb::engine::local::{Db, Mem};
    use uuid::Uuid;

    use super::{charge_login_start, find_credential};

    /// The in-memory repository, counting the lookups by name and the two
    /// calls the charge makes.
    struct Counting {
        inner: SurrealUserRepository<Db>,
        lookups: AtomicUsize,
        increments: AtomicUsize,
        reads: AtomicUsize,
    }

    impl Counting {
        fn calls(&self) -> (usize, usize) {
            (
                self.increments.swap(0, Ordering::SeqCst),
                self.reads.swap(0, Ordering::SeqCst),
            )
        }
    }

    impl UserRepository for Counting {
        async fn create(&self, input: CreateUser) -> AxiamResult<User> {
            self.inner.create(input).await
        }
        async fn get_by_id(&self, tenant_id: Uuid, id: Uuid) -> AxiamResult<User> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            self.inner.get_by_id(tenant_id, id).await
        }
        async fn get_by_username(&self, tenant_id: Uuid, username: &str) -> AxiamResult<User> {
            self.lookups.fetch_add(1, Ordering::SeqCst);
            self.inner.get_by_username(tenant_id, username).await
        }
        async fn get_by_email(&self, tenant_id: Uuid, email: &str) -> AxiamResult<User> {
            self.lookups.fetch_add(1, Ordering::SeqCst);
            self.inner.get_by_email(tenant_id, email).await
        }
        async fn update(&self, tenant_id: Uuid, id: Uuid, input: UpdateUser) -> AxiamResult<User> {
            self.inner.update(tenant_id, id, input).await
        }
        async fn delete(&self, tenant_id: Uuid, id: Uuid) -> AxiamResult<()> {
            self.inner.delete(tenant_id, id).await
        }
        async fn update_totp_step(
            &self,
            tenant_id: Uuid,
            id: Uuid,
            step: u64,
        ) -> AxiamResult<bool> {
            self.inner.update_totp_step(tenant_id, id, step).await
        }
        async fn list(
            &self,
            tenant_id: Uuid,
            pagination: Pagination,
        ) -> AxiamResult<PaginatedResult<User>> {
            self.inner.list(tenant_id, pagination).await
        }
        async fn increment_failed_logins(
            &self,
            tenant_id: Uuid,
            user_id: Uuid,
            lockout_threshold: u32,
            base_lockout_secs: i64,
            backoff_multiplier: f64,
            max_lockout_secs: i64,
        ) -> AxiamResult<()> {
            self.increments.fetch_add(1, Ordering::SeqCst);
            self.inner
                .increment_failed_logins(
                    tenant_id,
                    user_id,
                    lockout_threshold,
                    base_lockout_secs,
                    backoff_multiplier,
                    max_lockout_secs,
                )
                .await
        }
        async fn anonymize_user(
            &self,
            tenant_id: Uuid,
            user_id: Uuid,
            email_hash: &str,
            pseudonym: &str,
        ) -> AxiamResult<()> {
            self.inner
                .anonymize_user(tenant_id, user_id, email_hash, pseudonym)
                .await
        }
    }

    #[tokio::test]
    async fn l3_every_login_start_branch_makes_the_same_database_calls() {
        let db = Surreal::new::<Mem>(()).await.unwrap();
        db.use_ns("test").use_db("test").await.unwrap();
        axiam_db::run_migrations(&db).await.unwrap();
        let repo = Counting {
            inner: SurrealUserRepository::new(db.clone()),
            lookups: AtomicUsize::new(0),
            increments: AtomicUsize::new(0),
            reads: AtomicUsize::new(0),
        };
        let tenant_id = Uuid::new_v4();
        let make = |name: &'static str| {
            let repo = &repo;
            async move {
                let user = repo
                    .create(CreateUser {
                        tenant_id,
                        username: name.into(),
                        email: format!("{name}@example.test"),
                        password: axiam_test_support::test_password(),
                        metadata: None,
                    })
                    .await
                    .unwrap();
                repo.update(
                    tenant_id,
                    user.id,
                    UpdateUser {
                        status: Some(UserStatus::Active),
                        ..Default::default()
                    },
                )
                .await
                .unwrap()
            }
        };
        let open = make("open").await;
        let locked = make("locked").await;
        let policy = LockoutPolicy {
            max_failed_login_attempts: 1,
            lockout_duration_secs: 300,
            lockout_backoff_multiplier: 2.0,
            max_lockout_duration_secs: 3600,
        };
        // Lock `locked` with one charge (threshold 1).
        charge_login_start(&repo, tenant_id, Some(&locked), &policy).await;
        let locked = repo.get_by_id(tenant_id, locked.id).await.unwrap();
        assert!(axiam_auth::lockout::is_locked_out(&locked));
        let locked_count = locked.failed_login_attempts;
        let _ = repo.calls();

        // Real, unlocked.
        assert!(
            charge_login_start(&repo, tenant_id, Some(&open), &policy)
                .await
                .is_some()
        );
        let real = repo.calls();
        // Locked: withheld.
        assert!(
            charge_login_start(&repo, tenant_id, Some(&locked), &policy)
                .await
                .is_none()
        );
        let withheld = repo.calls();
        // Unknown: decoy.
        assert!(
            charge_login_start(&repo, tenant_id, None, &policy)
                .await
                .is_none()
        );
        let decoy = repo.calls();

        assert_eq!(real, (1, 1), "the charge is one write and one re-read");
        assert_eq!(withheld, real, "a locked account costs the same calls");
        assert_eq!(decoy, real, "an unknown name costs the same calls");

        // The equalising calls touch nobody: the locked account was not
        // charged again, and no row was written for the random id.
        assert_eq!(
            repo.inner
                .get_by_id(tenant_id, locked.id)
                .await
                .unwrap()
                .failed_login_attempts,
            locked_count
        );
        let all = repo
            .inner
            .list(
                tenant_id,
                Pagination {
                    limit: 100,
                    ..Pagination::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(all.items.len(), 2, "no junk row was written");
    }

    /// The credential repository, counting the lookups.
    struct CountingCredentials {
        inner: SurrealOpaqueCredentialRepository<Db>,
        reads: AtomicUsize,
    }

    impl OpaqueCredentialRepository for CountingCredentials {
        async fn upsert(&self, input: CreateOpaqueCredential) -> AxiamResult<OpaqueCredential> {
            self.inner.upsert(input).await
        }
        async fn get_by_user(
            &self,
            tenant_id: Uuid,
            user_id: Uuid,
        ) -> AxiamResult<OpaqueCredential> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            self.inner.get_by_user(tenant_id, user_id).await
        }
        async fn delete_for_user(&self, tenant_id: Uuid, user_id: Uuid) -> AxiamResult<bool> {
            self.inner.delete_for_user(tenant_id, user_id).await
        }
        async fn count_for_tenant(&self, tenant_id: Uuid) -> AxiamResult<u64> {
            self.inner.count_for_tenant(tenant_id).await
        }
    }

    /// OPAQUE-LEN: finding the record costs the same reads for every name.
    #[tokio::test]
    async fn every_name_costs_the_same_lookups() {
        let db = Surreal::new::<Mem>(()).await.unwrap();
        db.use_ns("test").use_db("test").await.unwrap();
        axiam_db::run_migrations(&db).await.unwrap();
        let users = Counting {
            inner: SurrealUserRepository::new(db.clone()),
            lookups: AtomicUsize::new(0),
            increments: AtomicUsize::new(0),
            reads: AtomicUsize::new(0),
        };
        let credentials = CountingCredentials {
            inner: SurrealOpaqueCredentialRepository::new(db.clone()),
            reads: AtomicUsize::new(0),
        };
        let tenant_id = Uuid::new_v4();
        for name in ["enrolled", "plain", "directory"] {
            let user = users
                .create(CreateUser {
                    tenant_id,
                    username: name.into(),
                    email: format!("{name}@example.test"),
                    password: axiam_test_support::test_password(),
                    metadata: None,
                })
                .await
                .unwrap();
            match name {
                "enrolled" => {
                    let suite = OpaqueSuite::Ristretto255Sha512;
                    credentials
                        .upsert(CreateOpaqueCredential {
                            tenant_id,
                            user_id: user.id,
                            suite,
                            ksf_params: OpaqueKsfParams::defaults_for(OpaqueKsf::Argon2id),
                            credential_identifier: "00".repeat(32),
                            record: "00".repeat(suite.record_len()),
                        })
                        .await
                        .unwrap();
                }
                "directory" => {
                    users
                        .inner
                        .mark_directory_account(tenant_id, user.id, "entry-1")
                        .await
                        .unwrap();
                }
                _ => {}
            }
        }
        for (name, found) in [
            ("enrolled", true),
            ("enrolled@example.test", true),
            ("plain", false),
            ("plain@example.test", false),
            ("directory", false),
            ("nobody", false),
        ] {
            let credential = find_credential(&users, &credentials, tenant_id, name).await;
            assert_eq!(credential.is_some(), found, "{name}");
            let cost = (
                users.lookups.swap(0, Ordering::SeqCst),
                credentials.reads.swap(0, Ordering::SeqCst),
            );
            assert_eq!(cost, (2, 1), "{name}");
        }
    }
}
