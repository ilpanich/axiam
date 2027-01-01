//! Route ↔ OpenAPI parity test (D-15).
//!
//! Guarantees bi-directional consistency between the live route surface
//! (expressed as `ROUTE_PERMISSION_MAP` + `PUBLIC_PATHS`) and the OpenAPI
//! specification returned by `api_doc()`.
//!
//! **Test A** — every protected route in `ROUTE_PERMISSION_MAP` has a matching
//! path in the OpenAPI spec.  Failure means a route is implemented but not
//! documented — clients will miss it.
//!
//! **Test B** — every path in the OpenAPI spec is either:
//!   a) a protected route in `ROUTE_PERMISSION_MAP`,
//!   b) an explicit public path in `PUBLIC_PATHS`, or
//!   c) a "JWT-authenticated, no discrete permission" path (self-service
//!      endpoints like `/api/v1/auth/me` that are guarded by the session
//!      extractor rather than the permission authz layer).
//!
//! Failure means a documented path has no access-control annotation —
//! a potential phantom or undocumented endpoint.

use crate::openapi::api_doc;
use crate::permissions::{PUBLIC_PATHS, ROUTE_PERMISSION_MAP};
use std::collections::HashSet;

/// Paths that appear in the OpenAPI spec and ARE authenticated (JWT-required)
/// but do NOT require a specific named permission.  These are self-service
/// endpoints enforced by the `AuthenticatedUser` extractor rather than by
/// `ROUTE_PERMISSION_MAP`.  They are neither public nor permission-gated, so
/// they form a third category in the bi-directional parity check (Test B).
///
/// When adding a new authenticated, no-permission endpoint to the OpenAPI spec
/// (`openapi.rs` `paths()`), also add its path here if it is not already
/// covered by `ROUTE_PERMISSION_MAP` or `PUBLIC_PATHS`.
const AUTHENTICATED_SELF_SERVICE_PATHS: &[&str] = &[
    // Auth — session-guarded but no discrete permission needed
    "/api/v1/auth/logout",
    "/api/v1/auth/me",
    "/api/v1/auth/mfa/enroll",
    "/api/v1/auth/mfa/confirm",
    "/api/v1/auth/password/change",
    // TA-30: proves a passkey of the caller's own account; opens no session.
    "/api/v1/auth/webauthn/step-up/start",
    // Resend the *caller's own* verification email. Deliberately not
    // permission-gated: it acts on the caller's own record and reads the
    // address off it, so there is nothing here an operator could sensibly
    // grant or withhold as a capability. Its public sibling
    // `/api/v1/auth/resend-verification` takes an arbitrary address and is in
    // PUBLIC_PATHS; this one exists because that sibling must answer a
    // constant 200 (or it would disclose which addresses have accounts), which
    // made the profile button report success while nothing happened.
    "/api/v1/users/me/resend-verification",
    // U-2b — linking a provider to the caller's OWN account: the caller acts
    // on their own record only (and re-enters their password to start), so
    // there is no capability for an operator to grant or withhold.
    "/api/v1/users/me/federation-links",
    "/api/v1/users/me/federation-links/start",
    "/api/v1/users/me/federation-links/complete",
    "/api/v1/users/me/federation-links/native",
    "/api/v1/users/me/federation-links/native/start",
    "/api/v1/users/me/federation-links/step-up/start",
    "/api/v1/users/me/federation-links/step-up/complete",
    "/api/v1/users/me/federation-links/offer/complete",
    "/api/v1/users/me/federation-links/{link_id}",
    // Federation OIDC account-linking (authenticated user, no role permission)
    "/api/v1/federation/oidc/authorize",
    // Federation SAML SP-initiated AuthnRequest (authenticated user, no role
    // permission). Only present in the OpenAPI spec when the `saml` feature is
    // compiled; listing it unconditionally is harmless (no reverse openapi
    // membership check) and mirrors the SAML entries in PUBLIC_PATHS.
    "/api/v1/federation/saml/authn-request",
    // Federation SAML SP metadata (authenticated user, no role permission).
    // Kept JWT-gated by the D-15 scope decision (Phase 28 FUNC-01): it was
    // removed from PUBLIC_PATHS because its handler requires AuthenticatedUser,
    // so it belongs here (JWT-authenticated, no named permission), same
    // saml-feature-conditional OpenAPI presence as authn-request above.
    "/api/v1/federation/saml/metadata",
    // Authz check — JWT-authenticated; authz:check_as check is conditional
    // inside the handler (not a route-level gate), so these paths are not
    // in ROUTE_PERMISSION_MAP (see PATTERNS.md Pitfall 4).
    "/api/v1/authz/check",
    "/api/v1/authz/check/batch",
    // Device Authorization Grant verification page (B2, RFC 8628 §3.3).
    // JWT-authenticated and deliberately *not* permission-gated: the endpoint
    // exists so a user can approve a device for themselves, and approval
    // records the authenticated caller as the subject the token is minted for.
    // A named permission would be the wrong gate — it would let an operator
    // grant "may approve devices" as a capability, when the only thing being
    // authorised here is the caller acting on their own behalf.
    "/api/v1/device/verify",
    "/api/v1/device/decide",
    // CIBA user approval (G-7, T23.7.2): the same class as the device routes
    // above. JWT-authenticated and deliberately not permission-gated — the
    // caller approves or refuses a request addressed to *themselves*, and the
    // service answers `404` for anyone else's; "may approve sign-in requests"
    // is not a capability an operator should hand out.
    "/api/v1/ciba/requests",
    "/api/v1/ciba/requests/{request_id}",
    "/api/v1/ciba/requests/{request_id}/approve",
    "/api/v1/ciba/requests/{request_id}/deny",
    // GDPR data-subject endpoints (D-12/D-13/D-07). Session-guarded by the
    // `AuthenticatedUser` extractor and deliberately not route-gated: acting on
    // your OWN account needs no permission, and the `gdpr:export` / `users:erase`
    // check fires inside the handler only when `user_id` names somebody else.
    // A route-level gate would be the wrong shape — it would make exporting your
    // own data a capability an operator has to grant. Same reasoning, and the
    // same category, as the authz-check entries above.
    //
    // The fourth GDPR path, `/api/v1/auth/account/delete/cancel`, is in
    // PUBLIC_PATHS instead: it is reached from an emailed single-use token by
    // someone whose account is already disabled.
    "/api/v1/account/export",
    "/api/v1/account/export/{token}",
    "/api/v1/account/delete",
    // GDPR Art. 7 consent (X7 G8 / W7). The same category as the three above
    // and, unlike them, with no "act on behalf of" branch at all: an
    // administrator cannot consent for a data subject, because Art. 4(11)
    // defines consent as an indication of the *subject's* wishes. There is
    // deliberately no `user_id` parameter to try it with, so there is nothing
    // a route-level permission could gate — the caller acts on their own
    // record or not at all.
    "/api/v1/account/consents",
    "/api/v1/account/consents/oidc-client",
    "/api/v1/account/consents/oidc-scopes",
    "/api/v1/account/consents/oidc-scopes/{client_id}",
    // UMA 2.0 Protection API (X2). Authenticated by the `ProtectionApiToken`
    // extractor — a client-credentials token carrying `uma_protection` — and
    // deliberately not permission-gated. The scope IS the gate: it is what an
    // operator grants to make a client a resource server, and a second named
    // permission on top would be a different answer to the same question.
    "/uma2/perm",
    // UMA 2.0 resource registration (FedAuthz §2.2), same PAT gate as
    // `/uma2/perm`. Not in ROUTE_PERMISSION_MAP for the same reason: the
    // `uma_protection` scope is the gate.
    "/uma2/rreg/resource_set",
    "/uma2/rreg/resource_set/{id}",
    // SSF 1.0 stream management API (G-5, T23.5.2). Authenticated by the
    // `SsfReceiverToken` extractor — an OAuth2 client's client-credentials
    // token carrying `ssf.manage` — and not permission-gated, for the UMA
    // reason: the scope is the gate, and the stream binding to the client is
    // the authorization.
    "/ssf/v1/stream",
    "/ssf/v1/status",
    "/ssf/v1/verify",
    // SSF 1.0 / RFC 8936 poll delivery (G-5, T23.5.3): the same extractor and
    // the same reasoning; the stream is looked up for the token's client, so
    // another client's stream id is a `404`.
    "/ssf/v1/poll/{stream_id}",
];

/// Returns true if `openapi_path` is covered by any `PUBLIC_PATHS` entry.
///
/// Entries ending with `*` are prefix-matched after stripping the `*`.
/// All other entries are compared by exact equality.
fn is_public(openapi_path: &str) -> bool {
    for &p in PUBLIC_PATHS {
        if let Some(prefix) = p.strip_suffix('*') {
            if openapi_path.starts_with(prefix) {
                return true;
            }
        } else if openapi_path == p {
            return true;
        }
    }
    // T21.6 — a documented per-tenant path carries its UUID in the MIDDLE, so
    // no entry above can spell it. Rather than re-implement the middleware's
    // tenant-prefix rule here — two implementations of one access-control
    // decision is precisely the drift this test exists to catch — substitute a
    // real UUID for the `{tenant_id}` placeholder and ask the middleware the
    // live request would be answered by.
    if let Some(rest) = openapi_path.strip_prefix("/t/{tenant_id}") {
        let concrete = format!(
            "{}{}{}",
            axiam_auth::config::TENANT_PATH_PREFIX,
            uuid::Uuid::nil(),
            rest
        );
        return crate::middleware::authz::is_public_path(&concrete);
    }
    false
}

/// **Test A:** Every path in `ROUTE_PERMISSION_MAP` must have a matching key
/// in the OpenAPI spec.
///
/// Path templates use `{param}` placeholders in both sources, so comparison
/// is exact.  If this test fails, a route was added to `permissions.rs` but
/// its `#[utoipa::path]` annotation is missing or uses a different template.
#[test]
fn every_authed_route_is_in_openapi() {
    let spec = api_doc();
    let openapi_paths: HashSet<String> = spec.paths.paths.keys().cloned().collect();

    let missing: Vec<_> = ROUTE_PERMISSION_MAP
        .iter()
        .filter(|(_, path, _)| !openapi_paths.contains(*path))
        .collect();

    assert!(
        missing.is_empty(),
        "Routes in ROUTE_PERMISSION_MAP are missing from the OpenAPI spec.\n\
         Add a `#[utoipa::path]` annotation (or fix the path template) for:\n\
         {missing:#?}"
    );
}

/// **Test B:** Every path in the OpenAPI spec must be accounted for — either
/// as a protected route, a public path, or a known self-service endpoint.
///
/// If this test fails, a path was added to the OpenAPI `paths()` list without
/// a corresponding entry in `ROUTE_PERMISSION_MAP`, `PUBLIC_PATHS`, or
/// `AUTHENTICATED_SELF_SERVICE_PATHS`.  Add the missing entry to whichever
/// constant is appropriate for the endpoint's access-control model.
#[test]
fn every_openapi_path_is_registered() {
    let spec = api_doc();

    let authed: HashSet<&str> = ROUTE_PERMISSION_MAP.iter().map(|(_, p, _)| *p).collect();
    let self_service: HashSet<&str> = AUTHENTICATED_SELF_SERVICE_PATHS.iter().copied().collect();

    let missing: Vec<_> = spec
        .paths
        .paths
        .keys()
        .filter(|p| {
            !authed.contains(p.as_str()) && !is_public(p) && !self_service.contains(p.as_str())
        })
        .collect();

    assert!(
        missing.is_empty(),
        "OpenAPI paths are not in ROUTE_PERMISSION_MAP, PUBLIC_PATHS, or \
         AUTHENTICATED_SELF_SERVICE_PATHS.\n\
         Register each path in the appropriate constant in `permissions.rs` \
         (or add to AUTHENTICATED_SELF_SERVICE_PATHS if it is JWT-authenticated \
         but requires no named permission):\n\
         {missing:#?}"
    );
}

// ---------------------------------------------------------------------------
// R-6 — `/health/jobs` is in the document (closes an omission T-213 relies on)
// ---------------------------------------------------------------------------

/// `/health/jobs` must appear in the generated OpenAPI document, with its
/// response schema.
///
/// The endpoint has carried a `#[utoipa::path]` annotation and a route since
/// T-129 and was listed in `paths(…)` by nothing — the same class of omission
/// contract 1.36 recorded for `/auth/me`, `/auth/password/change` and
/// `/admin/bootstrap`. It is what an operator alerts on to learn that a
/// GDPR-erasure or certificate-expiry sweep has stopped running, and it existed
/// in the server and in no generated document, so no SDK and no monitoring
/// integration could find it.
///
/// The parity tests above would not have caught this on their own: Test A only
/// walks `ROUTE_PERMISSION_MAP`, which an unauthenticated probe is not in, and
/// Test B only checks the other direction. An omission in `paths(…)` is
/// invisible to both, which is precisely why it survived.
#[test]
fn health_jobs_is_documented() {
    let doc = api_doc();

    let path = doc
        .paths
        .paths
        .get("/health/jobs")
        .expect("/health/jobs must be in the OpenAPI document (R-6)");
    assert!(
        path.get.is_some(),
        "/health/jobs is a GET, and the document must say so"
    );

    // The envelope AND its element type: utoipa does not pull nested schemas in
    // transitively from `paths`, so a document carrying `JobsHealthResponse`
    // and not `JobStatus` would generate a client whose `jobs` array has no
    // element type — which is worse than the endpoint being absent, because it
    // looks complete.
    let schemas = &doc
        .components
        .as_ref()
        .expect("the document must carry components")
        .schemas;
    for schema in ["JobsHealthResponse", "JobStatus", "RequestAuditHealth"] {
        assert!(
            schemas.contains_key(schema),
            "{schema} must be in components.schemas, or a generated client \
             cannot type the /health/jobs response"
        );
    }
}

/// Tagged `health`, alongside the two probes it belongs with.
///
/// A tag is what decides which section of a generated document — and which
/// SDK namespace — an operation lands in, so an untagged or differently
/// tagged probe is one an operator does not find where they look for it.
#[test]
fn health_jobs_shares_the_health_tag() {
    let doc = api_doc();
    let op = doc
        .paths
        .paths
        .get("/health/jobs")
        .and_then(|p| p.get.as_ref())
        .expect("/health/jobs GET");
    assert_eq!(
        op.tags.as_deref(),
        Some(&["health".to_string()][..]),
        "/health/jobs belongs with /health and /ready"
    );
}
