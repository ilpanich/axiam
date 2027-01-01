//! Every sign-in and grant route has a decided notification event (TA-13).
//!
//! Reads the route registrations of the REST and SCIM sources and requires each
//! one to be in [`EVENTS`] or on [`EXCEPTIONS`] with a reason. A new route that
//! is on neither fails here until somebody decides its event.
//!
//! Classified: every route that is not a `GET`/`HEAD`, and every `GET` under a
//! sign-in protocol prefix. Other `GET`s read; they sign nobody in and grant
//! nothing.

use std::collections::BTreeSet;

use axiam_api_rest::openapi::api_doc;
use axiam_core::models::notification_rule::NotificationEventType as E;

const SERVER: &str = include_str!("../src/server.rs");
const SCIM: &str = include_str!("../../axiam-scim/src/routes.rs");

type Route = (String, String);

// ---------------------------------------------------------------------------
// The decisions
// ---------------------------------------------------------------------------

/// Routes that raise an event: the route, on a failed request, on a successful
/// one.
#[rustfmt::skip]
const EVENTS: &[(&str, Option<E>, Option<E>)] = &[
    // Sign-in: a failure is `login_failure` (M-12).
    ("POST /api/v1/auth/login", Some(E::LoginFailure), None),
    ("POST /api/v1/auth/opaque/login/finish", Some(E::LoginFailure), None),
    ("POST /api/v1/auth/mfa/verify", Some(E::LoginFailure), None),
    ("POST /api/v1/auth/mfa/setup/confirm", Some(E::LoginFailure), Some(E::MfaEnrollmentChanged)),
    ("POST /api/v1/auth/webauthn/setup/register/finish", Some(E::LoginFailure), Some(E::MfaEnrollmentChanged)),
    ("POST /api/v1/auth/webauthn/authenticate/finish", Some(E::LoginFailure), None),
    ("POST /api/v1/auth/webauthn/authenticate/discoverable/finish", Some(E::LoginFailure), None),
    ("POST /api/v1/auth/device", Some(E::LoginFailure), None),
    ("POST /api/v1/auth/federation/oidc/callback", Some(E::LoginFailure), None),
    ("POST /api/v1/auth/federation/oidc/callback/form", Some(E::LoginFailure), None),
    ("POST /api/v1/auth/federation/oidc/callback/form/{config_id}", Some(E::LoginFailure), None),
    ("POST /api/v1/auth/federation/oauth2/callback", Some(E::LoginFailure), None),
    ("POST /api/v1/auth/federation/handoff", Some(E::LoginFailure), None),
    ("POST /api/v1/auth/federation/saml/acs", Some(E::LoginFailure), None),
    ("POST /api/v1/auth/federation/saml/acs/form", Some(E::LoginFailure), None),
    // Grants and memberships.
    ("POST /api/v1/roles/{role_id}/users", None, Some(E::RoleAssigned)),
    ("POST /api/v1/roles/{role_id}/groups", None, Some(E::RoleAssigned)),
    ("POST /api/v1/roles/{role_id}/service-accounts", None, Some(E::RoleAssigned)),
    ("POST /api/v1/groups/{group_id}/members", None, Some(E::RoleAssigned)),
    ("POST /api/v1/groups/{group_id}/service-accounts", None, Some(E::RoleAssigned)),
    ("DELETE /api/v1/roles/{role_id}/users/{user_id}", None, Some(E::RoleUnassigned)),
    ("DELETE /api/v1/roles/{role_id}/groups/{group_id}", None, Some(E::RoleUnassigned)),
    ("DELETE /api/v1/roles/{role_id}/service-accounts/{service_account_id}", None, Some(E::RoleUnassigned)),
    ("DELETE /api/v1/groups/{group_id}/members/{user_id}", None, Some(E::RoleUnassigned)),
    ("DELETE /api/v1/groups/{group_id}/service-accounts/{service_account_id}", None, Some(E::RoleUnassigned)),
    ("POST /api/v1/roles/{role_id}/permissions", None, Some(E::PermissionGranted)),
    ("DELETE /api/v1/roles/{role_id}/permissions/{permission_id}", None, Some(E::PermissionRevoked)),
    // The other events.
    ("POST /api/v1/auth/mfa/enroll", None, Some(E::MfaEnrollmentChanged)),
    ("POST /api/v1/auth/mfa/confirm", None, Some(E::MfaEnrollmentChanged)),
    ("POST /api/v1/auth/webauthn/register/finish", None, Some(E::MfaEnrollmentChanged)),
    ("DELETE /api/v1/users/{user_id}/mfa-methods/{method_id}", None, Some(E::MfaEnrollmentChanged)),
    ("POST /api/v1/users/{user_id}/reset-mfa", None, Some(E::MfaEnrollmentChanged)),
    ("POST /api/v1/auth/reset", None, Some(E::PasswordResetRequested)),
    ("POST /api/v1/auth/reset/confirm", None, Some(E::PasswordChanged)),
    ("POST /api/v1/auth/password/change", None, Some(E::PasswordChanged)),
    ("POST /api/v1/certificates", None, Some(E::CertificateIssued)),
    ("POST /api/v1/certificates/sign-csr", None, Some(E::CertificateIssued)),
    ("POST /api/v1/certificates/{id}/revoke", None, Some(E::CertificateRevoked)),
    ("POST /api/v1/organizations/{org_id}/ca-certificates/{id}/revoke", None, Some(E::CaCertificateRevoked)),
    ("POST /api/v1/users", None, Some(E::UserCreated)),
    ("PUT /api/v1/users/{user_id}", None, Some(E::UserUpdated)),
    ("DELETE /api/v1/users/{user_id}", None, Some(E::UserDeleted)),
    ("POST /api/v1/service-accounts", None, Some(E::ServiceAccountCreated)),
    ("DELETE /api/v1/service-accounts/{sa_id}", None, Some(E::ServiceAccountDeleted)),
];

/// Routes whose event their handler raises, because route and status do not
/// say what happened: the route, the source that must raise it, and the text
/// that does.
const RAISED_BY_HANDLER: &[(&str, &str, &str)] = &[
    (
        "POST /oauth2/token",
        include_str!("../src/handlers/oauth2.rs"),
        "AuditSignInAttempt",
    ),
    (
        "POST /api/v1/auth/email-change/report",
        include_str!("../src/handlers/account_lock_reports.rs"),
        "NotificationEventType::MfaEnrollmentChanged",
    ),
    (
        "POST /api/v1/account-lock-reports/{report_id}/unlock",
        include_str!("../src/handlers/account_lock_reports.rs"),
        "NotificationEventType::MfaEnrollmentChanged",
    ),
    (
        "POST /api/v1/tenants/{tenant_id}/directory/links",
        include_str!("../src/handlers/directory.rs"),
        "NotificationEventType::MfaEnrollmentChanged",
    ),
    (
        "POST /scim/v2/Groups",
        include_str!("../../axiam-scim/src/groups.rs"),
        "membership_added(",
    ),
    (
        "PUT /scim/v2/Groups/{id}",
        include_str!("../../axiam-scim/src/groups.rs"),
        "membership_removed(",
    ),
    (
        "PATCH /scim/v2/Groups/{id}",
        include_str!("../../axiam-scim/src/groups.rs"),
        "membership_removed(",
    ),
    (
        "POST /scim/v2/Users",
        include_str!("../../axiam-scim/src/users.rs"),
        "NotificationEventType::UserCreated",
    ),
    (
        "PUT /scim/v2/Users/{id}",
        include_str!("../../axiam-scim/src/users.rs"),
        "NotificationEventType::UserUpdated",
    ),
    (
        "PATCH /scim/v2/Users/{id}",
        include_str!("../../axiam-scim/src/users.rs"),
        "NotificationEventType::UserUpdated",
    ),
    (
        "DELETE /scim/v2/Users/{id}",
        include_str!("../../axiam-scim/src/users.rs"),
        "NotificationEventType::UserDeleted",
    ),
];

/// Routes that raise nothing, with why.
#[rustfmt::skip]
const EXCEPTIONS: &[(&str, &[&str])] = &[
    ("a first step of a sign-in: nothing has been judged yet", &[
        "POST /api/v1/auth/opaque/login/start",
        "POST /api/v1/auth/mfa/setup/enroll",
        "POST /api/v1/auth/webauthn/setup/register/start",
        "POST /api/v1/auth/webauthn/authenticate/start",
        "POST /api/v1/auth/webauthn/authenticate/discoverable/start",
        "POST /api/v1/auth/federation/oidc/start",
        "POST /api/v1/auth/federation/oauth2/start",
        "POST /api/v1/auth/federation/saml/login",
    ]),
    ("continues or ends a session; no credential of a person is judged", &[
        "POST /api/v1/auth/refresh",
        "POST /api/v1/auth/logout",
        "GET /api/v1/auth/me",
        "POST /oauth2/revoke",
        "GET /oauth2/end_session",
        "POST /oauth2/end_session",
        "GET /oauth2/authorize/logout",
        "POST /oauth2/authorize/logout",
        "GET /saml/v2/{tenant_id}/sso/logout",
        "GET /saml/v2/{tenant_id}/slo",
        "POST /saml/v2/{tenant_id}/slo",
    ]),
    ("acts on a sign-in that already happened, or is OAuth2/OIDC/SAML/UMA protocol traffic", &[
        "GET /oauth2/authorize",
        "POST /oauth2/introspect",
        "POST /oauth2/device_authorization",
        "POST /oauth2/bc-authorize",
        "POST /oauth2/par",
        "GET /oauth2/jwks",
        "GET /oauth2/userinfo",
        "POST /oauth2/userinfo",
        "GET /oauth2/revocations",
        "GET /saml/v2/{tenant_id}/metadata",
        "HEAD /saml/v2/{tenant_id}/metadata",
        "GET /saml/v2/{tenant_id}/sso",
        "POST /saml/v2/{tenant_id}/sso",
        "GET /saml/v2/{tenant_id}/sso/continue",
        "GET /saml/v2/{tenant_id}/sso/idp-initiated",
        "POST /api/v1/device/decide",
        "POST /api/v1/ciba/requests/{request_id}/approve",
        "POST /api/v1/ciba/requests/{request_id}/deny",
        "POST /uma2/perm",
        "POST /uma2/rreg/resource_set",
        "PUT /uma2/rreg/resource_set/{id}",
        "DELETE /uma2/rreg/resource_set/{id}",
    ]),
    ("account self-service and recovery; no sign-in, no grant", &[
        "POST /api/v1/auth/opaque/register/start",
        "POST /api/v1/auth/webauthn/register/start",
        "POST /api/v1/auth/webauthn/step-up/start",
        "POST /api/v1/auth/verify-email",
        "POST /api/v1/auth/resend-verification",
        "GET /api/v1/auth/reset/context",
        "GET /api/v1/auth/account/delete/cancel",
        "POST /api/v1/auth/federation/link-offer",
        "POST /api/v1/auth/federation/link-offer/decline",
        "GET /api/v1/auth/federation/providers",
        "POST /api/v1/users/me/resend-verification",
        "POST /api/v1/users/me/federation-links/start",
        "POST /api/v1/users/me/federation-links/complete",
        "POST /api/v1/users/me/federation-links/native",
        "POST /api/v1/users/me/federation-links/native/start",
        "POST /api/v1/users/me/federation-links/step-up/start",
        "POST /api/v1/users/me/federation-links/step-up/complete",
        "POST /api/v1/users/me/federation-links/offer/complete",
        "DELETE /api/v1/users/me/federation-links/{link_id}",
        "POST /api/v1/account/export",
        "POST /api/v1/account/delete",
    ]),
    ("an authorization decision or the account's own consent: changes no role", &[
        "POST /api/v1/authz/check",
        "POST /api/v1/authz/check/batch",
        "POST /api/v1/account/consents/oidc-scopes",
        "DELETE /api/v1/account/consents/oidc-scopes/{client_id}",
    ]),
    ("runs once, before any notification rule can exist", &["POST /api/v1/admin/bootstrap"]),
    ("authenticated federation endpoints that issue no session", &[
        "POST /api/v1/federation/oidc/authorize",
        "POST /api/v1/federation/oidc/callback",
        "POST /api/v1/federation/saml/authn-request",
        "POST /api/v1/federation/saml/acs",
    ]),
    ("creates, changes or deletes an object; grants no role and no permission", &[
        "POST /api/v1/organizations",
        "PUT /api/v1/organizations/{org_id}",
        "DELETE /api/v1/organizations/{org_id}",
        "POST /api/v1/organizations/{org_id}/tenants",
        "PUT /api/v1/organizations/{org_id}/tenants/{tenant_id}",
        "DELETE /api/v1/organizations/{org_id}/tenants/{tenant_id}",
        "POST /api/v1/organizations/{org_id}/tenants/{tenant_id}/audit-export",
        "POST /api/v1/groups",
        "PUT /api/v1/groups/{group_id}",
        "DELETE /api/v1/groups/{group_id}",
        "POST /api/v1/roles",
        "PUT /api/v1/roles/{role_id}",
        "DELETE /api/v1/roles/{role_id}",
        "POST /api/v1/permissions",
        "PUT /api/v1/permissions/{permission_id}",
        "DELETE /api/v1/permissions/{permission_id}",
        "POST /api/v1/resources",
        "PUT /api/v1/resources/{resource_id}",
        "DELETE /api/v1/resources/{resource_id}",
        "POST /api/v1/resources/{resource_id}/scopes",
        "PUT /api/v1/resources/{resource_id}/scopes/{scope_id}",
        "DELETE /api/v1/resources/{resource_id}/scopes/{scope_id}",
        "PUT /api/v1/service-accounts/{sa_id}",
        "DELETE /scim/v2/Groups/{id}",
    ]),
    ("user lifecycle and credentials: not a sign-in or a grant", &[
        "POST /api/v1/users/{user_id}/unlock",
        "POST /api/v1/users/{user_id}/federation-link-invitations",
        "DELETE /api/v1/federation-links/{id}",
        "POST /api/v1/service-accounts/{sa_id}/rotate-secret",
        "POST /api/v1/service-accounts/{sa_id}/bind-certificate",
        "POST /scim/v2/Bulk",
    ]),
    ("configuration and key management: signs nobody in and grants no role or permission", &[
        "POST /ssf/v1/stream",
        "PATCH /ssf/v1/stream",
        "PUT /ssf/v1/stream",
        "DELETE /ssf/v1/stream",
        "POST /ssf/v1/status",
        "POST /ssf/v1/verify",
        "POST /ssf/v1/poll/{stream_id}",
        "PUT /api/v1/organizations/{org_id}/settings",
        "PUT /api/v1/organizations/{org_id}/email-config",
        "DELETE /api/v1/organizations/{org_id}/email-config",
        "POST /api/v1/organizations/{org_id}/email-config/test",
        "PUT /api/v1/organizations/{org_id}/email-templates/{kind}",
        "DELETE /api/v1/organizations/{org_id}/email-templates/{kind}",
        "POST /api/v1/organizations/{org_id}/ca-certificates",
        "POST /api/v1/organizations/{org_id}/ca-certificates/import",
        "PUT /api/v1/organizations/{org_id}/ca-certificates/{id}/mtls-trust-anchor",
        "POST /api/v1/organizations/{org_id}/ca-certificates/{id}/migrate-custody",
        "POST /api/v1/organizations/{org_id}/tenants/{tenant_id}/signing-cas",
        "POST /api/v1/organizations/{org_id}/tenants/{tenant_id}/signing-cas/sign-csr",
        "POST /api/v1/scim-tokens",
        "DELETE /api/v1/scim-tokens/{id}",
        "POST /api/v1/pgp-keys/sign-audit-batch",
        "POST /api/v1/pgp-keys",
        "POST /api/v1/pgp-keys/{id}/revoke",
        "POST /api/v1/pgp-keys/{id}/encrypt",
        "POST /api/v1/notification-rules",
        "PUT /api/v1/notification-rules/{id}",
        "DELETE /api/v1/notification-rules/{id}",
        "POST /api/v1/reactors",
        "PUT /api/v1/reactors/{id}",
        "DELETE /api/v1/reactors/{id}",
        "POST /api/v1/webhooks",
        "PUT /api/v1/webhooks/{id}",
        "DELETE /api/v1/webhooks/{id}",
        "POST /api/v1/oauth2-clients",
        "POST /api/v1/oauth2-clients/registration-tokens",
        "DELETE /api/v1/oauth2-clients/registration-tokens/{token_id}",
        "PUT /api/v1/oauth2-clients/{id}",
        "DELETE /api/v1/oauth2-clients/{id}",
        "POST /api/v1/federation-configs",
        "PUT /api/v1/federation-configs/{id}",
        "DELETE /api/v1/federation-configs/{id}",
        "PUT /api/v1/settings",
        "PUT /api/v1/tenants/{tenant_id}/email-config",
        "DELETE /api/v1/tenants/{tenant_id}/email-config",
        "POST /api/v1/tenants/{tenant_id}/email-config/test",
        "PUT /api/v1/tenants/{tenant_id}/email-templates/{kind}",
        "DELETE /api/v1/tenants/{tenant_id}/email-templates/{kind}",
        "PUT /api/v1/tenants/{tenant_id}/directory",
        "PATCH /api/v1/tenants/{tenant_id}/directory",
        "DELETE /api/v1/tenants/{tenant_id}/directory",
        "POST /api/v1/tenants/{tenant_id}/saml/service-providers",
        "PUT /api/v1/tenants/{tenant_id}/saml/service-providers/{sp_id}",
        "DELETE /api/v1/tenants/{tenant_id}/saml/service-providers/{sp_id}",
        "POST /api/v1/tenants/{tenant_id}/saml/parse-sp-metadata",
        "POST /api/v1/tenants/{tenant_id}/saml/idp-credentials",
        "POST /api/v1/tenants/{tenant_id}/saml/idp-credentials/{credential_id}/promote",
        "POST /api/v1/tenants/{tenant_id}/saml/idp-credentials/{credential_id}/retire",
        "POST /api/v1/tenants/{tenant_id}/ssf/streams",
        "PUT /api/v1/tenants/{tenant_id}/ssf/streams/{stream_id}",
        "DELETE /api/v1/tenants/{tenant_id}/ssf/streams/{stream_id}",
        "POST /api/v1/scim-targets",
        "PUT /api/v1/scim-targets/{id}",
        "DELETE /api/v1/scim-targets/{id}",
        "POST /api/v1/scim-targets/{id}/reconcile",
        "POST /api/v1/network/segments",
        "PUT /api/v1/network/segments/{id}",
        "DELETE /api/v1/network/segments/{id}",
        "POST /api/v1/network/profiles",
        "PUT /api/v1/network/profiles/{segment_id}",
        "DELETE /api/v1/network/profiles/{segment_id}",
        "PUT /api/v1/network/policy",
        "POST /api/v1/network/decide",
        "PUT /api/v1/tenants/{tenant_id}/settings",
        "DELETE /api/v1/tenants/{tenant_id}/settings",
        "PUT /api/v1/tenants/{tenant_id}/webauthn/attestation-policy",
        "POST /api/v1/mds/refresh",
        "POST /oauth2/register",
        "GET /oauth2/register/{client_id}",
        "PUT /oauth2/register/{client_id}",
        "DELETE /oauth2/register/{client_id}",
    ]),
];

/// `GET` routes under these are classified too.
const SIGN_IN_PREFIXES: &[&str] = &["/api/v1/auth/", "/oauth2/", "/saml/"];

// ---------------------------------------------------------------------------
// The scan
// ---------------------------------------------------------------------------

/// `"METHOD /pattern"` for every route `source` registers.
fn routes(source: &str) -> BTreeSet<Route> {
    let code: String = source
        .lines()
        .take_while(|l| l.trim() != "#[cfg(test)]")
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    let bytes = code.as_bytes();
    let literal = |at: usize| -> Option<String> {
        let rest = code[at..].trim_start().strip_prefix('"')?;
        Some(rest[..rest.find('"')?].to_string())
    };
    let method = |at: usize| -> Option<&'static str> {
        let rest = code[at..].trim_start().strip_prefix("web::")?;
        ["get", "post", "put", "patch", "delete", "head"]
            .into_iter()
            .find(|m| rest.strip_prefix(m).is_some_and(|r| r.starts_with("()")))
    };

    let mut found = BTreeSet::new();
    let mut scopes: Vec<(usize, String)> = Vec::new();
    let mut resource = String::new();
    // Scopes bound to a variable, for the routes added after the binding.
    let mut bound: Vec<(String, String)> = Vec::new();
    let mut depth = 0usize;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            i += 1;
            while i < bytes.len() && bytes[i] != b'"' {
                i += 1 + usize::from(bytes[i] == b'\\');
            }
            i += 1;
            continue;
        }
        let rest = &code[i..];
        if rest.starts_with("web::scope(") {
            let prefix = literal(i + "web::scope(".len()).expect("a literal scope");
            if let Some(binding) = code[..i].trim_end().strip_suffix('=') {
                let name = binding.split_whitespace().last().expect("a binding name");
                bound.push((name.to_string(), prefix.clone()));
            }
            scopes.push((depth, prefix));
        } else if rest.starts_with("web::resource(") {
            resource = literal(i + "web::resource(".len()).expect("a literal resource");
        } else if rest.starts_with(".route(") {
            let at = i + ".route(".len();
            let prefix = scopes.last().map_or("", |(_, prefix)| prefix);
            if let Some(path) = literal(at) {
                let comma = at + code[at..].find(',').expect("a route handler") + 1;
                let m = method(comma).expect("a method");
                found.insert((m.to_uppercase(), format!("{prefix}{path}")));
            } else {
                let m = method(at).expect("a method");
                found.insert((m.to_uppercase(), format!("{prefix}{resource}")));
            }
        }
        // `auth_scope.service(..)`, once the binding's own chain has ended.
        let starts_word = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        if starts_word
            && let Some((_, prefix)) = bound.iter().find(|(name, _)| {
                rest.strip_prefix(name.as_str())
                    .is_some_and(|after| after.trim_start().starts_with('.'))
            })
        {
            scopes.push((depth, prefix.clone()));
        }
        match bytes[i] {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                while scopes.last().is_some_and(|(d, _)| *d > depth) {
                    scopes.pop();
                }
            }
            b';' => {
                while scopes.last().is_some_and(|(d, _)| *d == depth) {
                    scopes.pop();
                }
            }
            _ => {}
        }
        i += 1;
    }
    found
}

fn registered() -> BTreeSet<Route> {
    routes(SERVER).union(&routes(SCIM)).cloned().collect()
}

fn key(route: &Route) -> String {
    format!("{} {}", route.0, route.1)
}

#[test]
fn the_scan_reads_every_documented_route() {
    let found = registered();
    let doc = serde_json::to_value(api_doc()).unwrap();
    let mut missing = Vec::new();
    for (path, item) in doc["paths"].as_object().unwrap() {
        for method in ["get", "post", "put", "patch", "delete", "head"] {
            let route = (method.to_uppercase(), path.clone());
            // The tenant-issuer form re-mounts the `/oauth2` routes.
            if item.get(method).is_some() && !path.starts_with("/t/") && !found.contains(&route) {
                missing.push(key(&route));
            }
        }
    }
    // Served outside the two files read here.
    missing.retain(|r| !(r.starts_with("GET /health") || r == "GET /ready"));
    assert!(missing.is_empty(), "documented but not read: {missing:#?}");
}

#[test]
fn notification_event_paths_match_served_routes() {
    let found = registered();
    let mut decided = BTreeSet::new();
    let mut failures = Vec::new();
    let mut decide = |route: &str, failures: &mut Vec<String>| {
        if !decided.insert(route.to_string()) {
            failures.push(format!("{route}: decided twice"));
        }
        if !found.iter().any(|r| key(r) == route) {
            failures.push(format!("{route}: not a served route"));
        }
    };
    let mapped = |route: &str, outcome: &str| E::from_audit_action(route, outcome);

    for (route, on_failure, on_success) in EVENTS {
        decide(route, &mut failures);
        for (outcome, want) in [("Failure", on_failure), ("Success", on_success)] {
            let got = mapped(route, outcome);
            if got != (*want).into_iter().collect::<Vec<_>>() {
                failures.push(format!("{route} {outcome}: {got:?}, decided {want:?}"));
            }
        }
    }
    let silent = RAISED_BY_HANDLER
        .iter()
        .map(|(route, source, raises)| {
            if !source.contains(raises) {
                failures.push(format!("{route}: its handler no longer calls {raises}"));
            }
            *route
        })
        .collect::<Vec<_>>()
        .into_iter()
        .chain(
            EXCEPTIONS
                .iter()
                .flat_map(|(_, routes)| routes.iter().copied()),
        );
    for route in silent.collect::<Vec<_>>() {
        decide(route, &mut failures);
        for outcome in ["Failure", "Success", "Denied"] {
            if !mapped(route, outcome).is_empty() {
                failures.push(format!("{route}: on the silent list, but mapped"));
            }
        }
    }
    for route in &found {
        let (method, path) = (route.0.as_str(), route.1.as_str());
        let read = matches!(method, "GET" | "HEAD")
            && !SIGN_IN_PREFIXES.iter().any(|p| path.starts_with(p));
        if read || decided.contains(&key(route)) {
            continue;
        }
        failures.push(format!(
            "{}: no decision. Add it to EVENTS (and the mapping), or to EXCEPTIONS with why",
            key(route)
        ));
    }
    assert!(failures.is_empty(), "{failures:#?}");
}
