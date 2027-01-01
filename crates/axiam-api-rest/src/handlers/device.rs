//! Device-flow verification endpoints — the API behind the `/device` page (B2).
//!
//! RFC 8628 splits the ceremony across two devices. The input-constrained one
//! (a television, a CLI, a sensor) talks to `/oauth2/device_authorization` and
//! then polls `/oauth2/token`; the *user* walks to a second device with a
//! keyboard, visits `/device`, types the short code, and approves or refuses.
//! This module is that second half.
//!
//! # Why these two endpoints are authenticated and CSRF-protected
//!
//! They live under `/api/v1`, not under `/oauth2`, and that placement is the
//! design rather than an accident of routing:
//!
//! * **Approval is an act of authorization by a specific human.** The grant
//!   records `user_id` as the subject the eventual token is minted for, so the
//!   caller must be authenticated — an anonymous approve endpoint would let
//!   anyone who guesses a user code mint a token for *themselves* on a device
//!   someone else is holding, or worse, be tricked into approving one.
//! * **Approval is state-changing and cross-site reachable.** A user code is
//!   short and typed by a human, which means a page on another origin can
//!   plausibly know or guess one. `/api/v1`'s CSRF double-submit is what stops
//!   an attacker's page from silently POSTing an approval using the victim's
//!   session — the exact "device code phishing" shape RFC 8628 §5.4 warns
//!   about, from the other direction.
//! * **Approval takes a console sign-in only.** The user extractor also admits
//!   an access token AXIAM minted for an OAuth2 client (code, refresh, CIBA or
//!   device grant), and CSRF does not apply to a bearer token. A relying party
//!   holding one of its user's tokens could otherwise start a device
//!   authorization for a device client it controls — so it knows the user
//!   code — and approve it in the user's name, without the user ever seeing
//!   this page. Both endpoints take a [`ConsoleSignIn`], which answers such a
//!   token `403 authorization_denied` before the session is checked and long
//!   before the code is read (T-447, the rule the CIBA approval routes apply).
//!   A device-grant token is one of them since it names its client (#681):
//!   it used to be refused `401` only because it names no session.
//!
//! # Why both endpoints answer the same way for three different failures
//!
//! Unknown code, expired code, already-decided code: all three come back as
//! `found: false` / `ok: false` with one message. Distinguishing them would
//! turn this page into an oracle telling an attacker which of the codes they
//! are guessing exist and are still live — and the user-code space is small by
//! construction (8 characters from a 20-letter alphabet), because a human has
//! to read it off a screen and type it.
//!
//! Guessing is additionally bounded by this endpoint's own rate-limit bucket
//! (see `server.rs`), which is what keeps the brute-force window above the
//! OWASP bar rather than the code length alone.

use actix_web::{HttpResponse, web};
use axiam_core::error::AxiamError;
use axiam_core::models::oauth2_client::DeviceApproval;
use axiam_core::repository::SessionRepository;
use serde::{Deserialize, Serialize};
use surrealdb::Connection;

use crate::error::AxiamApiError;
use crate::extractors::auth::ConsoleSignIn;
use crate::extractors::body::DeferredJson;
use crate::state::AppState;

/// `GET /api/v1/device/verify?user_code=…` — what is this code asking for?
#[derive(Deserialize, utoipa::IntoParams)]
pub struct VerifyQuery {
    /// The code as the user typed it. Case, spaces and dashes are normalized
    /// server-side, so `WXYZ-1234`, `wxyz 1234` and `WXYZ1234` are one code.
    pub user_code: String,
}
axiam_core::redacted_debug!(VerifyQuery);

/// The consent screen's data. Deliberately minimal: a client id, the scopes
/// being asked for and the resource. Nothing here identifies the device or its network.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct VerifyResponse {
    /// `false` for unknown, expired, or already-decided codes alike.
    pub found: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scopes: Option<Vec<String>>,
    /// The RFC 8707 resource the token will be for. Absent when the device
    /// asked for none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
}

/// `POST /api/v1/device/decide` — the user approves or refuses.
#[derive(Deserialize, utoipa::ToSchema)]
pub struct DecideRequest {
    pub user_code: String,
    /// `true` approves, `false` refuses. A refusal is recorded rather than
    /// ignored: it is what lets the polling device stop immediately instead
    /// of waiting out the full grant lifetime after the user has already said
    /// no (see `device_service`'s polling table).
    pub approved: bool,
}
axiam_core::redacted_debug!(DecideRequest);

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct DecideResponse {
    /// `false` for unknown, expired, or already-decided codes alike.
    pub ok: bool,
}

/// Look up a pending grant by the code the user typed.
#[utoipa::path(
    get,
    path = "/api/v1/device/verify",
    tag = "device",
    params(VerifyQuery),
    responses(
        (status = 200, description = "Grant details, or found=false", body = VerifyResponse),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "The token is not a console sign-in's: AXIAM minted it for an OAuth2 client"),
    ),
    security(("session" = [])),
)]
pub async fn verify<C: Connection + Clone>(
    ConsoleSignIn(user): ConsoleSignIn,
    query: web::Query<VerifyQuery>,
    state: web::Data<AppState<C>>,
) -> HttpResponse {
    match state
        .oauth2
        .device_authorization_service
        .lookup_for_verification(user.tenant_id, &query.user_code)
        .await
    {
        Ok(Some((client_id, scopes, resource))) => HttpResponse::Ok().json(VerifyResponse {
            found: true,
            client_id: Some(client_id),
            scopes: Some(scopes),
            resource,
        }),
        Ok(None) => HttpResponse::Ok().json(VerifyResponse {
            found: false,
            client_id: None,
            scopes: None,
            resource: None,
        }),
        Err(e) => {
            tracing::error!(error = %e, "device verification lookup failed");
            HttpResponse::InternalServerError().finish()
        }
    }
}

/// The answer of the authentication itself to a token whose session has ended.
fn session_ended() -> HttpResponse {
    HttpResponse::from_error(AxiamApiError::from(AxiamError::AuthenticationFailed {
        reason: "session revoked or expired".into(),
    }))
}

/// Record the user's approval or refusal.
#[utoipa::path(
    post,
    path = "/api/v1/device/decide",
    tag = "device",
    request_body = DecideRequest,
    responses(
        (status = 200, description = "Decision recorded, or ok=false", body = DecideResponse),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "The token is not a console sign-in's: AXIAM minted it for an OAuth2 client"),
    ),
    security(("session" = [])),
)]
pub async fn decide<C: Connection + Clone>(
    ConsoleSignIn(user): ConsoleSignIn,
    body: DeferredJson<DecideRequest>,
    state: web::Data<AppState<C>>,
) -> HttpResponse {
    let body = match body.read().await {
        Ok(body) => body,
        Err(refusal) => return HttpResponse::from_error(refusal),
    };
    let body = body.into_inner();
    let service = &state.oauth2.device_authorization_service;
    let decided = if body.approved {
        // TA-61 — the session may have ended since this request was
        // authenticated, here or while the approval is written.
        let session = match state
            .session_repo
            .get_by_id(user.principal_tenant_id, user.session_id)
            .await
        {
            Ok(session) if session.user_id == user.user_id => session,
            Ok(_) | Err(AxiamError::NotFound { .. }) => return session_ended(),
            Err(e) => {
                tracing::error!(error = %e, "the device approval could not read the session");
                return HttpResponse::InternalServerError().finish();
            }
        };
        match service
            .approve(user.tenant_id, &body.user_code, &session)
            .await
        {
            Ok(DeviceApproval::SessionEnded) => return session_ended(),
            Ok(outcome) => Ok(outcome == DeviceApproval::Recorded),
            Err(e) => Err(e),
        }
    } else {
        service
            .refuse(user.tenant_id, &body.user_code, user.user_id)
            .await
    };
    match decided {
        Ok(ok) => HttpResponse::Ok().json(DecideResponse { ok }),
        Err(e) => {
            tracing::error!(error = %e, "device decision failed");
            HttpResponse::InternalServerError().finish()
        }
    }
}
