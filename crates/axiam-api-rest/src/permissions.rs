//! Compile-time permission registry and public-path allowlist.
//!
//! [`PERMISSION_REGISTRY`] lists every `(action, description)` pair that the
//! permission seeder will UPSERT into SurrealDB on startup.
//!
//! [`PUBLIC_PATHS`] enumerates every path that the [`AuthzMiddleware`] must
//! allow through without requiring a JWT (D-04).
//!
//! [`ROUTE_PERMISSION_MAP`] maps `(HTTP_METHOD, path_pattern, permission)`
//! and is used by the integration test in Plan 05 to verify that every
//! registered route has an authorisation check (D-08).

// ---------------------------------------------------------------------------
// Permission registry (D-05, D-06, D-07)
// ---------------------------------------------------------------------------

/// All permissions managed by AXIAM.
///
/// Format: `(action, human-readable description)`.
/// The seeder generates a deterministic UUID from `namespace = tenant_id` +
/// `name = action` so the same record is always targeted on subsequent
/// restarts (true idempotency via UPSERT).
pub const PERMISSION_REGISTRY: &[(&str, &str)] = &[
    // Users
    ("users:list", "List users in the tenant"),
    ("users:get", "Retrieve a single user"),
    ("users:create", "Create a new user"),
    ("users:update", "Update an existing user"),
    ("users:delete", "Delete a user"),
    (
        "users:admin",
        "Perform administrative user actions (unlock, reset MFA)",
    ),
    // O-7: the reports an account's previous address files through the
    // "this wasn't me" link of an email-change notice. Reading one shows both
    // addresses; resolving one unlocks the account and mails a password reset
    // to the restored address. Seeded to `admin` and `super-admin` (not
    // `viewer`: the action does not end in `:list` or `:get`).
    (
        "users:review_lock_reports",
        "Review the account-lock reports filed through an email-change notice, and \
         unlock the account by resetting its password",
    ),
    // SA-12 (N4, D-2): the gRPC `UserService/ValidateCredentials` gate. Held
    // only by a service account an operator chose — `axiam_db::seeder` gives
    // it to no default role — and refused to every user token regardless.
    (
        "users:validate_credentials",
        "Check any user's password over gRPC UserService/ValidateCredentials \
         (service accounts only). WARNING: a password oracle over every \
         account in the tenant; seeded to no role.",
    ),
    // Groups
    ("groups:list", "List groups"),
    ("groups:get", "Retrieve a single group"),
    ("groups:create", "Create a new group"),
    ("groups:update", "Update a group"),
    ("groups:delete", "Delete a group"),
    ("groups:add_member", "Add a user to a group"),
    ("groups:remove_member", "Remove a user from a group"),
    ("groups:list_members", "List members of a group"),
    // Roles
    ("roles:list", "List roles"),
    ("roles:get", "Retrieve a single role"),
    ("roles:create", "Create a new role"),
    ("roles:update", "Update a role"),
    ("roles:delete", "Delete a role"),
    ("roles:assign", "Assign a role to a user or group"),
    ("roles:unassign", "Remove a role from a user or group"),
    // Permissions
    ("permissions:list", "List permissions"),
    ("permissions:get", "Retrieve a single permission"),
    ("permissions:create", "Create a new permission"),
    ("permissions:update", "Update a permission"),
    ("permissions:delete", "Delete a permission"),
    ("permissions:grant", "Grant a permission to a role"),
    ("permissions:revoke", "Revoke a permission from a role"),
    // Resources
    ("resources:list", "List resources"),
    ("resources:get", "Retrieve a single resource"),
    ("resources:create", "Create a new resource"),
    ("resources:update", "Update a resource"),
    ("resources:delete", "Delete a resource"),
    ("resources:list_children", "List child resources"),
    ("resources:list_ancestors", "List ancestor resources"),
    // Scopes
    ("scopes:list", "List scopes on a resource"),
    ("scopes:get", "Retrieve a single scope"),
    ("scopes:create", "Create a new scope"),
    ("scopes:update", "Update a scope"),
    ("scopes:delete", "Delete a scope"),
    // Certificates
    ("certificates:list", "List certificates"),
    ("certificates:get", "Retrieve a single certificate"),
    ("certificates:generate", "Generate a new certificate"),
    ("certificates:revoke", "Revoke a certificate"),
    (
        "certificates:bind",
        "Bind a certificate to a service account",
    ),
    // CA Certificates
    ("ca_certificates:list", "List CA certificates"),
    ("ca_certificates:get", "Retrieve a single CA certificate"),
    ("ca_certificates:generate", "Generate a new CA certificate"),
    ("ca_certificates:revoke", "Revoke a CA certificate"),
    (
        "ca_certificates:manage",
        "Change what a CA certificate is used for (e.g. offer it as an mTLS trust anchor)",
    ),
    // Audit Logs
    ("audit_logs:list", "List audit logs for the tenant"),
    (
        "audit_logs:list_system",
        "List system-wide audit logs (all tenants)",
    ),
    // Service Accounts
    ("service_accounts:list", "List service accounts"),
    ("service_accounts:get", "Retrieve a single service account"),
    ("service_accounts:create", "Create a new service account"),
    ("service_accounts:update", "Update a service account"),
    ("service_accounts:delete", "Delete a service account"),
    (
        "service_accounts:rotate_secret",
        "Rotate a service account secret",
    ),
    // PGP Keys
    ("pgp_keys:list", "List PGP keys"),
    ("pgp_keys:get", "Retrieve a single PGP key"),
    ("pgp_keys:generate", "Generate a new PGP key"),
    ("pgp_keys:revoke", "Revoke a PGP key"),
    ("pgp_keys:encrypt", "Encrypt data with a PGP key"),
    (
        "pgp_keys:sign_audit_batch",
        "Sign an audit log batch with a PGP key",
    ),
    // Reactors (X1)
    //
    // Deliberately the same five verbs as every other admin surface rather
    // than a bespoke set. A reactor registration can veto a login or add a
    // claim to a token, so it is emphatically not a low-privilege object —
    // but the privilege lives in `reactors:create`/`update` being admin-only,
    // not in inventing a permission vocabulary an operator has to learn.
    (
        "reactors:list",
        "List reactors and the hookable event registry",
    ),
    ("reactors:get", "Retrieve a single reactor"),
    ("reactors:create", "Register a reactor"),
    ("reactors:update", "Update a reactor registration"),
    ("reactors:delete", "Delete a reactor registration"),
    // Network segments and RADIUS reply profiles (RADIUS Live profile,
    // `claude_dev/radius-reply-profile-design.md` §4.2).
    //
    // The whole `network:` namespace is reserved: `permissions:create` must
    // refuse an action that starts with it, so a tenant cannot mint a look-alike
    // (W6.2). A role carrying any of these is *network-sensitive* and is bound
    // by the write-time rules of §4.2 and §5.3. `network:admin` and
    // `network:grant_admin` are defined and not grantable under option B (the
    // administrative `Service-Type` class is disabled, §3.3); they exist so that
    // option A inherits the rule instead of inventing one.
    (
        "network:join",
        "Be placed on a network segment (held by a device's service account; cascades from the site and branch)",
    ),
    (
        "network:admin",
        "Administrative login to a segment's network devices (defined, not grantable under option B)",
    ),
    (
        "network:read",
        "Read network segments and their reply profiles",
    ),
    (
        "network:segments_write",
        "Create, change and delete network segments: the tree and each segment's envelope (kind, VLAN, filter ids, rank, enabled), and, at the /network root, the tenant's Session-Timeout cap",
    ),
    (
        "network:profiles_write",
        "Create, replace and delete the reply profile of a network segment",
    ),
    (
        "network:grant",
        "Confer network:join on a node: write a reply profile, or assign or unassign a role that carries a network permission",
    ),
    (
        "network:grant_admin",
        "Confer the administrative class on a network segment (option A only)",
    ),
    (
        "network:decide",
        "Ask for RADIUS placement decisions for a site (held by the RADIUS server's service account)",
    ),
    (
        "network:export",
        "Read the rendered RADIUS placement export for a site",
    ),
    // Webhooks
    ("webhooks:list", "List webhooks"),
    ("webhooks:get", "Retrieve a single webhook"),
    ("webhooks:create", "Create a new webhook"),
    ("webhooks:update", "Update a webhook"),
    ("webhooks:delete", "Delete a webhook"),
    // OAuth2 Clients
    ("oauth2_clients:list", "List OAuth2 clients"),
    ("oauth2_clients:get", "Retrieve a single OAuth2 client"),
    ("oauth2_clients:create", "Create a new OAuth2 client"),
    ("oauth2_clients:update", "Update an OAuth2 client"),
    ("oauth2_clients:delete", "Delete an OAuth2 client"),
    // Federation
    ("federation:list", "List federation configurations"),
    (
        "federation:get",
        "Retrieve a single federation configuration",
    ),
    ("federation:create", "Create a federation configuration"),
    ("federation:update", "Update a federation configuration"),
    ("federation:delete", "Delete a federation configuration"),
    // Notification Rules
    ("notification_rules:list", "List notification rules"),
    (
        "notification_rules:get",
        "Retrieve a single notification rule",
    ),
    ("notification_rules:create", "Create a notification rule"),
    ("notification_rules:update", "Update a notification rule"),
    ("notification_rules:delete", "Delete a notification rule"),
    // Settings
    ("settings:get", "Read tenant or organization settings"),
    ("settings:update", "Update tenant or organization settings"),
    // Email Config (FUNC-03 / D-13)
    (
        "email_config:read",
        "Read organization or tenant email configuration (secrets never returned)",
    ),
    (
        "email_config:write",
        "Create, update, or delete organization or tenant email configuration",
    ),
    // Directory — LDAP / Active Directory identity source (G-3, T23.3.8,
    // CONTRACT §30). `directory:link` is kept apart from `directory:write`
    // because linking acts on an account (it signs its owner out everywhere and
    // retires its passkeys), not on the configuration (T-337).
    (
        "directory:read",
        "Read the tenant's directory configuration and sync status (the bind secret is never returned)",
    ),
    (
        "directory:write",
        "Create, replace, edit or delete the tenant's directory configuration",
    ),
    (
        "directory:link",
        "Link an existing local account to its directory entry (revokes its sessions and passkeys)",
    ),
    // SAML 2.0 identity provider — service-provider registry and signing
    // credential (G-2, T23.2.5, CONTRACT §29). `saml_idp:credential` is kept
    // apart from `saml_sp:write` because one call can change or stop sign-on at
    // every SP of the tenant at once (T-364): whoever may rename an SP must not,
    // by that alone, be able to retire the signing key.
    (
        "saml_sp:read",
        "Read the tenant's SAML IdP settings, its registered service providers and its signing credentials (never a key)",
    ),
    (
        "saml_sp:write",
        "Register, replace or delete SAML service providers, and import SP metadata into a draft",
    ),
    (
        "saml_idp:credential",
        "Issue, promote or retire the tenant's SAML IdP signing credential (retiring the active one stops SAML sign-on at once)",
    ),
    // Shared Signals Framework transmitter — the stream registry (G-5,
    // T23.5.2, CONTRACT §32). A stream decides which third party receives
    // security events about the tenant's users and where they are pushed.
    (
        "ssf_streams:read",
        "Read the tenant's SSF streams (the push authorization header is never returned)",
    ),
    (
        "ssf_streams:write",
        "Register, replace or delete SSF streams: which receiver gets which security events, and where they are pushed",
    ),
    // Outbound SCIM provisioning — the target registry (G-6, T23.6.4,
    // CONTRACT §31). A target decides which downstream service provider
    // receives the tenant's users and groups, and holds the credential AXIAM
    // pushes with.
    (
        "scim_targets:read",
        "Read the tenant's outbound SCIM targets and their delivery state (the credential is never returned)",
    ),
    (
        "scim_targets:write",
        "Register, replace, delete or reconcile outbound SCIM targets: which downstream service provider receives the tenant's users and groups, and the credential used to push",
    ),
    // Tenants
    ("tenants:list", "List tenants within an organization"),
    ("tenants:get", "Retrieve a single tenant"),
    ("tenants:create", "Create a new tenant"),
    ("tenants:update", "Update a tenant"),
    ("tenants:delete", "Delete a tenant"),
    (
        "tenants:export_audit",
        "Export a tenant's audit trail (required before deletion, T-118)",
    ),
    // Organizations
    ("organizations:list", "List organizations"),
    ("organizations:get", "Retrieve a single organization"),
    ("organizations:create", "Create a new organization"),
    ("organizations:update", "Update an organization"),
    ("organizations:delete", "Delete an organization"),
    ("organizations:get_settings", "Read organization settings"),
    (
        "organizations:update_settings",
        "Update organization settings",
    ),
    // Bootstrap
    (
        "admin:bootstrap",
        "Bootstrap the first admin user in a tenant",
    ),
    // GDPR data-subject rights (D-07/D-13)
    (
        "gdpr:export",
        "Request or download a GDPR Art. 15 data export",
    ),
    (
        "users:erase",
        "Request GDPR Art. 17 erasure of a user account",
    ),
    // Authz check-as override (FND-04, D-06)
    (
        "authz:check_as",
        "Perform an authorization check on behalf of another subject (admin override)",
    ),
    // WebAuthn Attestation Policy (X3 wave 3, D5/D9). Deliberately its own
    // pair rather than reusing settings:get/settings:update — see
    // handlers::webauthn_policy's module docs for why the attestation
    // policy is not part of the SecuritySettings inheritance model.
    (
        "webauthn_policy:read",
        "Read a tenant's WebAuthn attestation policy or compliance report",
    ),
    (
        "webauthn_policy:write",
        "Update a tenant's WebAuthn attestation policy",
    ),
    // SCIM 2.0 provisioning (R3.1/B4). A single dedicated permission gates
    // every `/scim/v2/*` route (Users + Groups CRUD/PATCH) — the crate lives
    // outside this one (`axiam-scim`) and is not part of `ROUTE_PERMISSION_MAP`
    // (a different mount point, wired directly in `axiam-server`), but the
    // permission itself is declared here, the same registry every other
    // AXIAM permission is declared in, so it is seeded per-tenant exactly
    // like `users:create` etc. See `axiam_scim::auth` for the enforcement
    // code path.
    (
        // SEC-098: the description names the password capability because the
        // permission is strictly more powerful than `users:create` +
        // `users:update` combined, and nothing else told the operator. RFC
        // 7643 §4.1.1 makes `password` a writable User attribute, and
        // `PATCH /scim/v2/Users/{id}` honours it — so a holder can set ANY
        // user's password in the tenant, including a tenant administrator's,
        // and then log in as them. The native admin API has no equivalent:
        // `handlers::users::update` never writes `password_hash`. An operator
        // granting this to an Okta or Entra integration identity is granting
        // tenant-wide account takeover, and must know that before they grant
        // it.
        "scim:provision",
        "Provision/deprovision users and groups via the SCIM 2.0 endpoint. \
         WARNING: includes setting ANY user's password in this tenant \
         (RFC 7643 §4.1.1), including an administrator's — a capability no \
         native users:* permission confers.",
    ),
    // SCIM provisioning tokens — the long-lived credential an IdP pastes into
    // its SCIM connector (`claude_dev/scim-provisioning-token-design.md`).
    //
    // Separate from `scim:provision` on purpose. Minting a credential for a
    // provisioner is an administrative act; the provisioner itself must not be
    // able to mint more of itself, which is exactly what would happen if these
    // rode along on the permission the token's own principal holds.
    (
        "scim_tokens:create",
        "Mint a SCIM provisioning token. WARNING: the resulting credential \
         authenticates as the tenant user it is bound to, so it inherits \
         everything that user's scim:provision grant confers — including \
         setting any user's password.",
    ),
    (
        "scim_tokens:list",
        "List SCIM provisioning tokens and their status (metadata only — a \
         token's value is shown once, at creation, and never again)",
    ),
    ("scim_tokens:revoke", "Revoke a SCIM provisioning token"),
];

// ---------------------------------------------------------------------------
// Which permission families admit a service account (S-9, D-5)
// ---------------------------------------------------------------------------

/// The permission families whose routes accept a **service-account** token
/// (`aud = axiam:m2m`) as well as a user token — decision D-5 of
/// `claude_dev/dogfooding-findings-fix-plan.md` (S-9, DF-013).
///
/// A route's family is the namespace of the permission it requires in
/// [`ROUTE_PERMISSION_MAP`] — the part before the `:`. So
/// `GET /users/{id}/roles`, which requires `roles:get`, is a *roles* route and
/// admits a service account, while `GET /users/{id}` is a *users* route and
/// does not. The handlers of these families take
/// [`crate::AuthenticatedPrincipal`]; every other guarded route takes
/// [`crate::AuthenticatedUser`] and refuses a machine token with 401.
///
/// Admitting a service account is not granting it anything: RBAC is
/// default-deny, and an account with no role assignment is refused every one
/// of these routes with 403 `authorization_denied`, exactly as a user with no
/// role is.
pub const M2M_MANAGEMENT_FAMILIES: &[&str] = &[
    "resources",
    "scopes",
    "permissions",
    "roles",
    "groups",
    "service_accounts",
    "certificates",
    "webhooks",
];

/// Every other permission family, which keeps a human audience.
///
/// Named rather than derived as "the rest", so that a family added to
/// [`PERMISSION_REGISTRY`] fails `m2m_management_test` until someone decides
/// which list it belongs in. The routes behind these either mint long-lived
/// secrets, change the trust posture of the organization or the deployment,
/// or act on a person (D-5): each would need its own argument to admit a
/// machine, and none has had one yet.
pub const HUMAN_ONLY_FAMILIES: &[&str] = &[
    "users",
    "ca_certificates",
    "audit_logs",
    "pgp_keys",
    "reactors",
    "oauth2_clients",
    "federation",
    "notification_rules",
    "settings",
    "email_config",
    // G-3: the bind secret is a human administrator's to enter (§30.3 rule 8),
    // and linking signs a person out everywhere.
    "directory",
    // G-2: registering where a tenant's signed assertions go, and the key they
    // are signed with, is a human administrator's act (§29.3 rule 9).
    "saml_sp",
    "saml_idp",
    // G-5: deciding which third party receives security events about the
    // tenant's users, and the credential they are pushed with, is a human
    // administrator's act (§32.3).
    "ssf_streams",
    // G-6: deciding which downstream service provider receives the tenant's
    // users and groups, and the credential they are pushed with, is a human
    // administrator's act (§31.3).
    "scim_targets",
    "tenants",
    "organizations",
    "admin",
    "gdpr",
    "authz",
    "webauthn_policy",
    "scim",
    "scim_tokens",
    // RADIUS Live profile (W6.1): a segment's profile decides what VLAN and ACL a device
    // gets, and writing one is a grant (design note §5.2). A network
    // administrator is a human's role. The one machine caller, FreeRADIUS's
    // `network:decide` on the decision route, is placed by W6.4 as a named
    // exception (`CERTIFICATE_BOUND_MACHINE_ROUTES`), not by admitting the
    // family: a service account still cannot reach a management route.
    "network",
];

/// Routes of a **human-only** family whose one caller is a machine, admitted by
/// name, each with the condition it adds — an exception to
/// [`HUMAN_ONLY_FAMILIES`], never a widening of a family.
///
/// Today one: `POST /api/v1/network/decide` (RADIUS Live profile, W6.4; design note §6.3,
/// T-468). Its caller is a FreeRADIUS server's service account, so a person's
/// token is refused (`401`); and because it is an authenticated oracle on
/// "is this certificate good here", a service account is admitted only with a
/// token **bound to its own certificate** (`cnf.x5t#S256`), presented over mTLS
/// with that certificate, which still resolves to the same account: a plain
/// bearer token of the same account is `401`. Admitting the whole `network`
/// family instead would hand every service account the management routes'
/// audience, which is the decision D-5 keeps human.
///
/// Each entry is `(method, path, permission)`; the route is in
/// [`ROUTE_PERMISSION_MAP`] too, and `m2m_management_test` holds the two in step.
pub const CERTIFICATE_BOUND_MACHINE_ROUTES: &[(&str, &str, &str)] =
    &[("POST", "/api/v1/network/decide", "network:decide")];

// ---------------------------------------------------------------------------
// Public-path allowlist (D-04)
// ---------------------------------------------------------------------------

/// Paths that do NOT require authentication.
///
/// Matching rules applied by `AuthzMiddleware`:
/// - Entries ending with `*` are prefix-matched (strip the `*`, use `starts_with`).
/// - All other entries are exact-matched against `req.path()`.
pub const PUBLIC_PATHS: &[&str] = &[
    // Authentication flows (under /api/v1/auth scope)
    "/api/v1/auth/login",
    // OPAQUE login is a sibling of /login and is unauthenticated for the same
    // reason: it is how a caller *becomes* authenticated. Both halves of the
    // exchange must be listed — the start because the caller has no credential
    // yet, and the finish because the credential it presents is a `KE3`, which
    // this middleware knows nothing about.
    //
    // `register/start` is public by necessity rather than by analogy: it is
    // called while creating a user who does not exist yet, so there is nobody
    // to authenticate as. It is safe because the server mints the credential
    // identifier itself, so the OPRF evaluations an anonymous caller can
    // obtain are under identifiers they neither chose nor can predict.
    "/api/v1/auth/opaque/register/start",
    "/api/v1/auth/opaque/login/start",
    "/api/v1/auth/opaque/login/finish",
    // Token-gated: the caller presents a reset token, which is the credential.
    "/api/v1/auth/reset/context",
    // Refresh authenticates via its own opaque `axiam_refresh` cookie, not the
    // access token. It MUST be public: the `axiam_access` cookie expires with
    // the 15-min access token, so a client refreshing after expiry carries no
    // access credential — `AuthzMiddleware` would otherwise 401 it before the
    // handler runs, making token rotation impossible.
    "/api/v1/auth/refresh",
    // SEC-047: /api/v1/auth/register removed from public paths — registration is now gated.
    "/api/v1/auth/device",
    "/api/v1/auth/mfa/verify",
    "/api/v1/auth/mfa/setup/enroll",
    "/api/v1/auth/mfa/setup/confirm",
    "/api/v1/auth/reset",
    "/api/v1/auth/reset/confirm",
    "/api/v1/auth/verify-email",
    "/api/v1/auth/resend-verification",
    // WebAuthn — public registration/authentication initiation
    "/api/v1/auth/webauthn/register/start",
    "/api/v1/auth/webauthn/register/finish",
    "/api/v1/auth/webauthn/authenticate/start",
    "/api/v1/auth/webauthn/authenticate/finish",
    // M-3: the setup-token registration pair, public for the same reason
    // `/mfa/setup/enroll` and `/setup/confirm` are — the caller is in the
    // middle of a forced first-login enrolment and has no session yet, so
    // requiring one to reach them would be circular. The setup token is the
    // credential, checked by the handler; `AuthzMiddleware` would otherwise
    // 401 the request before the handler could look at it.
    "/api/v1/auth/webauthn/setup/register/start",
    "/api/v1/auth/webauthn/setup/register/finish",
    // Usernameless sign-in: public for the same reason as the pair above —
    // these ARE the authentication, so requiring a credential to reach them
    // would be circular.
    "/api/v1/auth/webauthn/authenticate/discoverable/start",
    "/api/v1/auth/webauthn/authenticate/discoverable/finish",
    // Health probes
    "/health",
    "/ready",
    // T-129 / R-6. Unauthenticated like the other two, for the reason
    // `server.rs` gives at the route: it reports whether background sweeps are
    // running and when they last succeeded — operational metadata about this
    // server, not tenant data, the same category as `/ready` disclosing that
    // the database is reachable. Listed here since R-6 put it in the OpenAPI
    // document; before that the route existed and no parity check saw it.
    // T-213 is why it must not be routed at the edge, which the document is
    // where to say.
    "/health/jobs",
    // OIDC discovery and token endpoints
    "/.well-known/openid-configuration",
    // RFC 8414 §3 authorization-server metadata (T21.1) — the same document as
    // the OIDC discovery entry above, at the path MCP clients probe first.
    "/.well-known/oauth-authorization-server",
    // T21.6 — the RFC 8414 §3.1 path-insertion forms of the two entries above,
    // `{well-known}/t/{tenant_id}`, served only where
    // `AXIAM__AUTH__TENANT_ISSUER_PATHS` is set. Public for exactly the reason
    // their root forms are: a client fetches discovery before it holds any
    // credential.
    //
    // Prefix entries because the tenant is a UUID at the END of the path, which
    // no exact entry can spell. The trailing-`*` rule is segment-boundary
    // aware, so `/.well-known/openid-configuration/tenants` does NOT match; and
    // everything reachable under a `/.well-known/` prefix is metadata this
    // deployment publishes to anyone, so the prefix admits nothing an exact
    // entry would have kept out. The THIRD form,
    // `/t/{tenant_id}/.well-known/openid-configuration`, carries its UUID in
    // the middle and is matched by `is_public_path`'s tenant-prefix strip
    // against the `/.well-known/openid-configuration` entry above — see
    // `middleware::authz::strip_tenant_path_prefix` for why that is the rule
    // rather than a `/t/*` blanket.
    "/.well-known/oauth-authorization-server/t/*",
    "/.well-known/openid-configuration/t/*",
    // UMA 2.0 discovery (X2). Public for the same reason as OIDC discovery:
    // §2 makes it the document a resource server fetches *before* it holds any
    // credential, and it carries only endpoint URLs the deployment publishes.
    "/.well-known/uma2-configuration",
    // G-5 / T23.5.2 — SSF 1.0 §7.2 transmitter metadata, unauthenticated by
    // specification, at the root form (`?tenant_id=`) and, where the
    // deployment serves tenant issuers, the path-insertion form. Both answer
    // the same empty `404` for every way of having nothing to say (D-45).
    "/.well-known/ssf-configuration",
    "/.well-known/ssf-configuration/t/*",
    "/oauth2/jwks",
    // #565 (T-102) — each issuing CA's certificate revocation list, at
    // `/pki/v1/{org_id}/ca/{ca_id}/crl`. Public for the reason the JWKS above
    // is, and more so: a relying party — a FreeRADIUS server, a VPN gateway —
    // fetches it before it can validate anything, holds no AXIAM credential,
    // and finds the URL in a certificate's CRL distribution points. The list is
    // signed by the CA and carries only serial numbers and dates. Mounted
    // outside every `AuthzMiddleware` scope; a prefix entry because the ids sit
    // mid-path, and everything under `/pki/v1` is published material — the
    // segment-aware rule keeps `/pki/v10` out.
    "/pki/v1/*",
    // T-39/T-143. Public for the same reason as the JWKS beside it: a route
    // guard fetches it before it holds any credential, and it carries only
    // hashes — never a session id, a subject or a tenant. Mounted only where
    // `AXIAM__AUTH__REVOCATION_FEED_ENABLED` is set, so on most deployments
    // this entry describes a path that does not exist.
    "/oauth2/revocations",
    "/oauth2/authorize",
    "/oauth2/token",
    "/oauth2/userinfo",
    "/oauth2/revoke",
    "/oauth2/introspect",
    // B2 / RFC 8628 §3.1. Necessarily public: the grant exists precisely for
    // clients that cannot hold a secret (a television, a headless CLI), so
    // there is no credential the device could present here. `client_id` is
    // still checked against the tenant's registered clients inside the
    // handler — the endpoint is unauthenticated, not unvalidated.
    "/oauth2/device_authorization",
    // B5 / RFC 9126. Public to `AuthzMiddleware` in the same sense the token
    // endpoint is: it takes no AXIAM session or bearer token, because the
    // caller is a client authenticating with its own credentials in the form
    // body — which the handler verifies through the same
    // `authenticate_client` path the token endpoint uses. Unauthenticated by
    // the middleware's definition, not by the endpoint's.
    "/oauth2/par",
    // G-7 / CIBA Core §7. Public to `AuthzMiddleware` for the reason `/par`
    // is: the caller is a client authenticating with its own credentials
    // (form body, Basic header, client certificate or assertion), verified by
    // the handler through the token endpoint's `authenticate_client`.
    "/oauth2/bc-authorize",
    // T21.4 / RFC 7591 §3.1. Necessarily public in the strongest sense of any
    // entry in this list: it is the endpoint a client that does not exist yet
    // calls in order to exist, so there is by construction no credential it
    // could present. The tenant's `dynamic_registration` policy is what
    // decides whether it does anything — `disabled`, the default, answers
    // `403` — and in `initial_access_token` mode the handler requires a bearer
    // this middleware knows nothing about (a single-use RFC 7591 §1.2 handle,
    // not an AXIAM access token). Unauthenticated by the middleware's
    // definition, and rate-limited, quota-bounded and audited by the handler's.
    "/oauth2/register",
    // T23.4.1 / RFC 7592 — `GET`/`PUT`/`DELETE /oauth2/register/{client_id}`.
    // Public to the middleware for the reason `/oauth2/register` is: the
    // credential is not one it understands. It is the registration access
    // token the registration returned, checked by the handler against the
    // digest on that client's row, and the handler — not the middleware —
    // must produce the refusal, because RFC 6750 §3 fixes its shape (a `401`
    // with a `WWW-Authenticate: Bearer` challenge) and RFC 7592 §2.1 fixes
    // that an unknown client and a wrong token are answered alike.
    // Rate-limited, audited, and a wildcard only because the `client_id`
    // segment is variable; nothing else is mounted beneath it.
    "/oauth2/register/*",
    // B5 / RP-Initiated Logout 1.0 §2. Necessarily public: a user whose
    // session has ALREADY expired must still be able to complete a logout,
    // and requiring a live session to end a session is a contradiction. The
    // endpoint identifies what to terminate from a *signed* `id_token_hint`,
    // so it is unauthenticated, not unauthenticated-and-unbounded.
    "/oauth2/end_session",
    // T23.1.8 / P23W1-10 — `end_session`'s cookie-reading hop, public on the
    // same ground: it ends a session, and a logout must work for a session
    // that is already gone. It reads the OP browser-session cookie only to
    // revoke the row it names, and validates its continuation exactly as
    // `end_session` does.
    "/oauth2/authorize/logout",
    // Federation callback endpoints (unauthenticated — IdP redirects here)
    "/api/v1/federation/oidc/callback",
    "/api/v1/federation/saml/acs",
    // NOTE: /api/v1/federation/saml/metadata is intentionally NOT public — its
    // handler requires an authenticated admin (AuthenticatedUser/JWT). It was
    // previously listed here, which contradicted the handler and returned 401
    // to unauthenticated callers (Phase 28 FUNC-01 verification, D-15 scope
    // decision: keep metadata JWT-gated rather than making it public).
    // First-time SSO (Phase 4 D-22) — unauthenticated, distinct from
    // /api/v1/federation/* link-account endpoints (which require auth).
    "/api/v1/auth/federation/oidc/start",
    "/api/v1/auth/federation/oidc/callback",
    "/api/v1/auth/federation/saml/login",
    "/api/v1/auth/federation/saml/acs",
    // Login providers. Public for the same reason /login is: the caller is at
    // a login page and has no credential yet. It returns only what a button
    // needs — id, kind, display name, protocol — and answers an unknown
    // organization with an empty list rather than a 401, so it is not a
    // two-valued oracle for organization slugs. Rate-limited on the login
    // budget. See `handlers::federation_login::list_providers_public`.
    "/api/v1/auth/federation/providers",
    // The plain-OAuth2 variant's two halves, public exactly as the OIDC pair
    // above is.
    "/api/v1/auth/federation/oauth2/start",
    "/api/v1/auth/federation/oauth2/callback",
    // The two cross-site form-POST returns. The IdP performs these, so there
    // is by construction no AXIAM credential on them; each verifies the
    // provider's own assertion and answers 303 with a single-use handoff code.
    "/api/v1/auth/federation/oidc/callback/form",
    // The first of the two at the URL each provider has for itself; a wildcard
    // only because its last segment is the provider's id.
    "/api/v1/auth/federation/oidc/callback/form/*",
    "/api/v1/auth/federation/saml/acs/form",
    // Redeeming that handoff code. Public because the SPA holding it has no
    // session yet — obtaining one is what the call is for. The code is the
    // credential: 256 bits, single-use, 60-second TTL, stored only as a hash.
    "/api/v1/auth/federation/handoff",
    // LINK-AT-SIGN-IN: describe and decline a link offer. Public because the
    // person has not signed in yet. The offer is a 256-bit token stored only as
    // a hash and is of no use without the browser's binding cookie. Accepting
    // one needs the account's own session and is not here.
    "/api/v1/auth/federation/link-offer",
    "/api/v1/auth/federation/link-offer/decline",
    // Admin bootstrap (public until first admin is created; handler enforces one-shot logic)
    "/api/v1/admin/bootstrap",
    // OpenAPI docs
    "/api/docs/*",
    // GDPR delete-cancel link (emailed, public — single-use token-gated, D-09)
    "/api/v1/auth/account/delete/cancel",
    // O-7: the "this wasn't me" link of an email-change notice, POSTed by its
    // confirmation page. The link's single-use secret is the credential; the
    // answer is uniform.
    "/api/v1/auth/email-change/report",
];

// ---------------------------------------------------------------------------
// Route-permission map (D-08)
// ---------------------------------------------------------------------------

/// `(HTTP_METHOD, path_pattern, required_permission)` for every protected route.
///
/// Used by the Plan 05 integration test to verify that every registered route
/// has a matching permission in [`PERMISSION_REGISTRY`].
///
/// Path patterns use `{param}` placeholders (matching server.rs registration
/// patterns). Public routes do NOT appear here — they are exempt from the
/// permission check.
pub const ROUTE_PERMISSION_MAP: &[(&str, &str, &str)] = &[
    // Organizations
    ("GET", "/api/v1/organizations", "organizations:list"),
    ("POST", "/api/v1/organizations", "organizations:create"),
    ("GET", "/api/v1/organizations/{org_id}", "organizations:get"),
    (
        "PUT",
        "/api/v1/organizations/{org_id}",
        "organizations:update",
    ),
    (
        "DELETE",
        "/api/v1/organizations/{org_id}",
        "organizations:delete",
    ),
    // Organization Settings
    (
        "GET",
        "/api/v1/organizations/{org_id}/settings",
        "organizations:get_settings",
    ),
    (
        "PUT",
        "/api/v1/organizations/{org_id}/settings",
        "organizations:update_settings",
    ),
    // Tenants
    (
        "GET",
        "/api/v1/organizations/{org_id}/tenants",
        "tenants:list",
    ),
    (
        "POST",
        "/api/v1/organizations/{org_id}/tenants",
        "tenants:create",
    ),
    (
        "GET",
        "/api/v1/organizations/{org_id}/tenants/{tenant_id}",
        "tenants:get",
    ),
    (
        "PUT",
        "/api/v1/organizations/{org_id}/tenants/{tenant_id}",
        "tenants:update",
    ),
    (
        "DELETE",
        "/api/v1/organizations/{org_id}/tenants/{tenant_id}",
        "tenants:delete",
    ),
    (
        "POST",
        "/api/v1/organizations/{org_id}/tenants/{tenant_id}/audit-export",
        "tenants:export_audit",
    ),
    // CA Certificates
    (
        "GET",
        "/api/v1/organizations/{org_id}/ca-certificates",
        "ca_certificates:list",
    ),
    (
        "POST",
        "/api/v1/organizations/{org_id}/ca-certificates",
        "ca_certificates:generate",
    ),
    // Importing a CA is the same act as generating one from every relying
    // party's point of view: both decide what this organization's certificates
    // chain to. Same permission.
    (
        "POST",
        "/api/v1/organizations/{org_id}/ca-certificates/import",
        "ca_certificates:generate",
    ),
    (
        "GET",
        "/api/v1/organizations/{org_id}/ca-certificates/{id}",
        "ca_certificates:get",
    ),
    (
        "POST",
        "/api/v1/organizations/{org_id}/ca-certificates/{id}/revoke",
        "ca_certificates:revoke",
    ),
    // Its own permission, not `:generate` or `:revoke`. Flagging a CA as an
    // mTLS trust anchor changes what the deployment's TLS listener will accept
    // as a client identity — a different and broader act from issuing under
    // that CA, and one an operator may want to grant separately.
    (
        "PUT",
        "/api/v1/organizations/{org_id}/ca-certificates/{id}/mtls-trust-anchor",
        "ca_certificates:manage",
    ),
    // Moving a CA's signing key between custodians is likewise about what the
    // CA *is* rather than about issuing with it.
    (
        "POST",
        "/api/v1/organizations/{org_id}/ca-certificates/{id}/migrate-custody",
        "ca_certificates:manage",
    ),
    // Tenant signing CAs. Creating one and signing a CSR for one are the same
    // act — both mint a CA beneath the organization's anchor — so both carry
    // `ca_certificates:generate`. Revocation goes through the CA route above:
    // a tenant signing CA is a CA certificate and is revoked as one.
    (
        "GET",
        "/api/v1/organizations/{org_id}/tenants/{tenant_id}/signing-cas",
        "ca_certificates:list",
    ),
    (
        "POST",
        "/api/v1/organizations/{org_id}/tenants/{tenant_id}/signing-cas",
        "ca_certificates:generate",
    ),
    (
        "POST",
        "/api/v1/organizations/{org_id}/tenants/{tenant_id}/signing-cas/sign-csr",
        "ca_certificates:generate",
    ),
    // Users
    ("GET", "/api/v1/users", "users:list"),
    ("POST", "/api/v1/users", "users:create"),
    ("GET", "/api/v1/users/{user_id}", "users:get"),
    ("PUT", "/api/v1/users/{user_id}", "users:update"),
    ("DELETE", "/api/v1/users/{user_id}", "users:delete"),
    ("POST", "/api/v1/users/{user_id}/unlock", "users:admin"),
    ("POST", "/api/v1/users/{user_id}/reset-mfa", "users:admin"),
    // O-7: account-lock reports.
    (
        "GET",
        "/api/v1/account-lock-reports",
        "users:review_lock_reports",
    ),
    (
        "GET",
        "/api/v1/account-lock-reports/{report_id}",
        "users:review_lock_reports",
    ),
    (
        "POST",
        "/api/v1/account-lock-reports/{report_id}/unlock",
        "users:review_lock_reports",
    ),
    ("GET", "/api/v1/users/{user_id}/mfa-methods", "users:get"),
    // T-254 — a session list carries the refresh-replay marker. `users:get`
    // rather than `users:admin`, matching its sibling above: the handler
    // additionally lets a principal read its OWN sessions with no named
    // permission at all, and requires `users:admin` for anybody else's.
    ("GET", "/api/v1/users/{user_id}/sessions", "users:get"),
    (
        "DELETE",
        "/api/v1/users/{user_id}/mfa-methods/{method_id}",
        "users:admin",
    ),
    // Groups
    ("GET", "/api/v1/groups", "groups:list"),
    ("POST", "/api/v1/groups", "groups:create"),
    ("GET", "/api/v1/groups/{group_id}", "groups:get"),
    ("PUT", "/api/v1/groups/{group_id}", "groups:update"),
    ("DELETE", "/api/v1/groups/{group_id}", "groups:delete"),
    (
        "GET",
        "/api/v1/groups/{group_id}/members",
        "groups:list_members",
    ),
    (
        "POST",
        "/api/v1/groups/{group_id}/members",
        "groups:add_member",
    ),
    (
        "DELETE",
        "/api/v1/groups/{group_id}/members/{user_id}",
        "groups:remove_member",
    ),
    // Service accounts are members on the same terms as users, so they are
    // gated by the same three permissions: a group is a collection of
    // principals, and which table a principal's record lives in is not a
    // different kind of administrative act.
    (
        "GET",
        "/api/v1/groups/{group_id}/service-accounts",
        "groups:list_members",
    ),
    (
        "POST",
        "/api/v1/groups/{group_id}/service-accounts",
        "groups:add_member",
    ),
    (
        "DELETE",
        "/api/v1/groups/{group_id}/service-accounts/{service_account_id}",
        "groups:remove_member",
    ),
    (
        "GET",
        "/api/v1/service-accounts/{service_account_id}/groups",
        "groups:list_members",
    ),
    // Roles
    ("GET", "/api/v1/roles", "roles:list"),
    ("POST", "/api/v1/roles", "roles:create"),
    ("GET", "/api/v1/roles/{role_id}", "roles:get"),
    ("PUT", "/api/v1/roles/{role_id}", "roles:update"),
    ("DELETE", "/api/v1/roles/{role_id}", "roles:delete"),
    // Reading which roles a subject holds is role data, so it takes the same
    // permission as reading a role's members from the other side.
    ("GET", "/api/v1/users/{user_id}/roles", "roles:get"),
    ("GET", "/api/v1/groups/{group_id}/roles", "roles:get"),
    ("GET", "/api/v1/roles/{role_id}/users", "roles:get"),
    ("POST", "/api/v1/roles/{role_id}/users", "roles:assign"),
    (
        "DELETE",
        "/api/v1/roles/{role_id}/users/{user_id}",
        "roles:unassign",
    ),
    ("GET", "/api/v1/roles/{role_id}/groups", "roles:get"),
    ("POST", "/api/v1/roles/{role_id}/groups", "roles:assign"),
    (
        "DELETE",
        "/api/v1/roles/{role_id}/groups/{group_id}",
        "roles:unassign",
    ),
    // Granting a machine identity a role is the same administrative act as
    // granting one to a person, and takes the same permission. Splitting it out
    // would let a deployment hand out `roles:assign` while believing machine
    // grants were separately gated.
    (
        "GET",
        "/api/v1/roles/{role_id}/service-accounts",
        "roles:get",
    ),
    (
        "POST",
        "/api/v1/roles/{role_id}/service-accounts",
        "roles:assign",
    ),
    (
        "DELETE",
        "/api/v1/roles/{role_id}/service-accounts/{service_account_id}",
        "roles:unassign",
    ),
    (
        "GET",
        "/api/v1/service-accounts/{service_account_id}/roles",
        "roles:get",
    ),
    // Permissions
    ("GET", "/api/v1/permissions", "permissions:list"),
    ("POST", "/api/v1/permissions", "permissions:create"),
    (
        "GET",
        "/api/v1/permissions/{permission_id}",
        "permissions:get",
    ),
    (
        "PUT",
        "/api/v1/permissions/{permission_id}",
        "permissions:update",
    ),
    (
        "DELETE",
        "/api/v1/permissions/{permission_id}",
        "permissions:delete",
    ),
    (
        "GET",
        "/api/v1/roles/{role_id}/permissions",
        "permissions:list",
    ),
    (
        "POST",
        "/api/v1/roles/{role_id}/permissions",
        "permissions:grant",
    ),
    (
        "DELETE",
        "/api/v1/roles/{role_id}/permissions/{permission_id}",
        "permissions:revoke",
    ),
    // Resources
    ("GET", "/api/v1/resources", "resources:list"),
    ("POST", "/api/v1/resources", "resources:create"),
    ("GET", "/api/v1/resources/{resource_id}", "resources:get"),
    ("PUT", "/api/v1/resources/{resource_id}", "resources:update"),
    (
        "DELETE",
        "/api/v1/resources/{resource_id}",
        "resources:delete",
    ),
    (
        "GET",
        "/api/v1/resources/{resource_id}/children",
        "resources:list_children",
    ),
    (
        "GET",
        "/api/v1/resources/{resource_id}/ancestors",
        "resources:list_ancestors",
    ),
    // Scopes
    (
        "GET",
        "/api/v1/resources/{resource_id}/scopes",
        "scopes:list",
    ),
    (
        "POST",
        "/api/v1/resources/{resource_id}/scopes",
        "scopes:create",
    ),
    (
        "GET",
        "/api/v1/resources/{resource_id}/scopes/{scope_id}",
        "scopes:get",
    ),
    (
        "PUT",
        "/api/v1/resources/{resource_id}/scopes/{scope_id}",
        "scopes:update",
    ),
    (
        "DELETE",
        "/api/v1/resources/{resource_id}/scopes/{scope_id}",
        "scopes:delete",
    ),
    // Certificates
    ("GET", "/api/v1/certificates", "certificates:list"),
    ("POST", "/api/v1/certificates", "certificates:generate"),
    // The same permission as generation, deliberately: a caller allowed to mint
    // a certificate under a CA is allowed to mint one for a key they already
    // hold, and this path is the less powerful of the two — no key material is
    // produced and none is returned. `signing-cas/sign-csr` reuses
    // `ca_certificates:generate` for the same reason.
    (
        "POST",
        "/api/v1/certificates/sign-csr",
        "certificates:generate",
    ),
    ("GET", "/api/v1/certificates/{id}", "certificates:get"),
    (
        "POST",
        "/api/v1/certificates/{id}/revoke",
        "certificates:revoke",
    ),
    (
        "POST",
        "/api/v1/service-accounts/{sa_id}/bind-certificate",
        "certificates:bind",
    ),
    // Audit Logs
    ("GET", "/api/v1/audit-logs", "audit_logs:list"),
    ("GET", "/api/v1/audit-logs/system", "audit_logs:list_system"),
    ("GET", "/api/v1/audit-logs/verify", "audit_logs:list"),
    (
        "GET",
        "/api/v1/audit-logs/system/verify",
        "audit_logs:list_system",
    ),
    // SCIM provisioning tokens
    ("POST", "/api/v1/scim-tokens", "scim_tokens:create"),
    ("GET", "/api/v1/scim-tokens", "scim_tokens:list"),
    ("DELETE", "/api/v1/scim-tokens/{id}", "scim_tokens:revoke"),
    // Service Accounts
    ("GET", "/api/v1/service-accounts", "service_accounts:list"),
    (
        "POST",
        "/api/v1/service-accounts",
        "service_accounts:create",
    ),
    (
        "GET",
        "/api/v1/service-accounts/{sa_id}",
        "service_accounts:get",
    ),
    (
        "PUT",
        "/api/v1/service-accounts/{sa_id}",
        "service_accounts:update",
    ),
    (
        "DELETE",
        "/api/v1/service-accounts/{sa_id}",
        "service_accounts:delete",
    ),
    (
        "POST",
        "/api/v1/service-accounts/{sa_id}/rotate-secret",
        "service_accounts:rotate_secret",
    ),
    // PGP Keys
    ("GET", "/api/v1/pgp-keys", "pgp_keys:list"),
    ("POST", "/api/v1/pgp-keys", "pgp_keys:generate"),
    ("GET", "/api/v1/pgp-keys/{id}", "pgp_keys:get"),
    ("POST", "/api/v1/pgp-keys/{id}/revoke", "pgp_keys:revoke"),
    ("POST", "/api/v1/pgp-keys/{id}/encrypt", "pgp_keys:encrypt"),
    (
        "POST",
        "/api/v1/pgp-keys/sign-audit-batch",
        "pgp_keys:sign_audit_batch",
    ),
    // Notification Rules
    (
        "GET",
        "/api/v1/notification-rules",
        "notification_rules:list",
    ),
    (
        "POST",
        "/api/v1/notification-rules",
        "notification_rules:create",
    ),
    (
        "GET",
        "/api/v1/notification-rules/{id}",
        "notification_rules:get",
    ),
    (
        "PUT",
        "/api/v1/notification-rules/{id}",
        "notification_rules:update",
    ),
    (
        "DELETE",
        "/api/v1/notification-rules/{id}",
        "notification_rules:delete",
    ),
    // Reactors (X1)
    //
    // `/reactors/events` returns the hookable-event registry. It is gated by
    // `reactors:list` rather than left public: the registry names every hook
    // that exists and what each may mutate, which is a map of the extension
    // surface and not something to hand to an unauthenticated caller.
    ("GET", "/api/v1/reactors/events", "reactors:list"),
    ("GET", "/api/v1/reactors", "reactors:list"),
    ("POST", "/api/v1/reactors", "reactors:create"),
    ("GET", "/api/v1/reactors/{id}", "reactors:get"),
    ("PUT", "/api/v1/reactors/{id}", "reactors:update"),
    ("DELETE", "/api/v1/reactors/{id}", "reactors:delete"),
    // Webhooks
    ("GET", "/api/v1/webhooks", "webhooks:list"),
    ("POST", "/api/v1/webhooks", "webhooks:create"),
    ("GET", "/api/v1/webhooks/{id}", "webhooks:get"),
    ("PUT", "/api/v1/webhooks/{id}", "webhooks:update"),
    ("DELETE", "/api/v1/webhooks/{id}", "webhooks:delete"),
    // OAuth2 Clients
    ("GET", "/api/v1/oauth2-clients", "oauth2_clients:list"),
    ("POST", "/api/v1/oauth2-clients", "oauth2_clients:create"),
    // T21.4 — RFC 7591 initial access tokens. Gated on the same two
    // permissions as the clients themselves rather than a pair of its own: a
    // token minted here authorises exactly one registration, which is strictly
    // less than what `oauth2_clients:create` already confers (an administrator
    // holding it can create any client directly, with any scopes and any
    // audiences). A separate permission would suggest this is the more
    // dangerous of the two, which it is not.
    (
        "POST",
        "/api/v1/oauth2-clients/registration-tokens",
        "oauth2_clients:create",
    ),
    (
        "GET",
        "/api/v1/oauth2-clients/registration-tokens",
        "oauth2_clients:list",
    ),
    (
        "DELETE",
        "/api/v1/oauth2-clients/registration-tokens/{token_id}",
        "oauth2_clients:delete",
    ),
    ("GET", "/api/v1/oauth2-clients/{id}", "oauth2_clients:get"),
    (
        "PUT",
        "/api/v1/oauth2-clients/{id}",
        "oauth2_clients:update",
    ),
    (
        "DELETE",
        "/api/v1/oauth2-clients/{id}",
        "oauth2_clients:delete",
    ),
    // Federation
    ("GET", "/api/v1/federation-configs", "federation:list"),
    ("POST", "/api/v1/federation-configs", "federation:create"),
    (
        "GET",
        "/api/v1/federation-configs/callback-urls",
        "federation:create",
    ),
    ("GET", "/api/v1/federation-configs/{id}", "federation:get"),
    (
        "PUT",
        "/api/v1/federation-configs/{id}",
        "federation:update",
    ),
    (
        "DELETE",
        "/api/v1/federation-configs/{id}",
        "federation:delete",
    ),
    // U-2b — an administrator's invitation to link a provider, gated like
    // every other write to a user.
    (
        "POST",
        "/api/v1/users/{user_id}/federation-link-invitations",
        "users:update",
    ),
    // Federation Links (user-scoped, admin view)
    (
        "GET",
        "/api/v1/federation-links/user/{user_id}",
        "federation:list",
    ),
    (
        "DELETE",
        "/api/v1/federation-links/{id}",
        "federation:delete",
    ),
    // Settings
    ("GET", "/api/v1/settings", "settings:get"),
    ("PUT", "/api/v1/settings", "settings:update"),
    // The same overrides addressed by tenant id, for the organization's tenant
    // detail page. Same permissions: it is the same tenant-scoped policy, and
    // the handler additionally refuses a tenant that is not the caller's own.
    (
        "GET",
        "/api/v1/tenants/{tenant_id}/settings",
        "settings:get",
    ),
    (
        "PUT",
        "/api/v1/tenants/{tenant_id}/settings",
        "settings:update",
    ),
    (
        "DELETE",
        "/api/v1/tenants/{tenant_id}/settings",
        "settings:update",
    ),
    // Email Config (FUNC-03 / D-13) — single email_config:read/write permission
    // shared across org and tenant scopes (D-03), NOT per-verb-per-scope.
    (
        "GET",
        "/api/v1/organizations/{org_id}/email-config",
        "email_config:read",
    ),
    (
        "PUT",
        "/api/v1/organizations/{org_id}/email-config",
        "email_config:write",
    ),
    (
        "DELETE",
        "/api/v1/organizations/{org_id}/email-config",
        "email_config:write",
    ),
    (
        "GET",
        "/api/v1/tenants/{tenant_id}/email-config",
        "email_config:read",
    ),
    (
        "PUT",
        "/api/v1/tenants/{tenant_id}/email-config",
        "email_config:write",
    ),
    (
        "DELETE",
        "/api/v1/tenants/{tenant_id}/email-config",
        "email_config:write",
    ),
    // The delivery self-test sends real mail through the configured provider.
    // Gated on `email_config:write` rather than `:read`: it is the permission
    // that could change the sender identity anyway, and a read-only viewer
    // should not be able to make the system emit traffic.
    (
        "POST",
        "/api/v1/organizations/{org_id}/email-config/test",
        "email_config:write",
    ),
    (
        "POST",
        "/api/v1/tenants/{tenant_id}/email-config/test",
        "email_config:write",
    ),
    // Mail templates (#1110): guarded as the mail configuration is, since
    // whoever controls the mail server already sees every mail.
    (
        "GET",
        "/api/v1/organizations/{org_id}/email-templates",
        "email_config:read",
    ),
    (
        "GET",
        "/api/v1/organizations/{org_id}/email-templates/{kind}",
        "email_config:read",
    ),
    (
        "PUT",
        "/api/v1/organizations/{org_id}/email-templates/{kind}",
        "email_config:write",
    ),
    (
        "DELETE",
        "/api/v1/organizations/{org_id}/email-templates/{kind}",
        "email_config:write",
    ),
    (
        "GET",
        "/api/v1/tenants/{tenant_id}/email-templates",
        "email_config:read",
    ),
    (
        "GET",
        "/api/v1/tenants/{tenant_id}/email-templates/{kind}",
        "email_config:read",
    ),
    (
        "PUT",
        "/api/v1/tenants/{tenant_id}/email-templates/{kind}",
        "email_config:write",
    ),
    (
        "DELETE",
        "/api/v1/tenants/{tenant_id}/email-templates/{kind}",
        "email_config:write",
    ),
    // Directory — LDAP / Active Directory identity source (G-3, T23.3.8)
    (
        "GET",
        "/api/v1/tenants/{tenant_id}/directory",
        "directory:read",
    ),
    (
        "PUT",
        "/api/v1/tenants/{tenant_id}/directory",
        "directory:write",
    ),
    (
        "PATCH",
        "/api/v1/tenants/{tenant_id}/directory",
        "directory:write",
    ),
    (
        "DELETE",
        "/api/v1/tenants/{tenant_id}/directory",
        "directory:write",
    ),
    (
        "POST",
        "/api/v1/tenants/{tenant_id}/directory/links",
        "directory:link",
    ),
    (
        "GET",
        "/api/v1/tenants/{tenant_id}/directory/sync-status",
        "directory:read",
    ),
    // SAML 2.0 identity provider — registry and signing credential (G-2,
    // T23.2.5, CONTRACT §29)
    (
        "GET",
        "/api/v1/tenants/{tenant_id}/saml/idp",
        "saml_sp:read",
    ),
    (
        "GET",
        "/api/v1/tenants/{tenant_id}/saml/service-providers",
        "saml_sp:read",
    ),
    (
        "POST",
        "/api/v1/tenants/{tenant_id}/saml/service-providers",
        "saml_sp:write",
    ),
    (
        "GET",
        "/api/v1/tenants/{tenant_id}/saml/service-providers/{sp_id}",
        "saml_sp:read",
    ),
    (
        "PUT",
        "/api/v1/tenants/{tenant_id}/saml/service-providers/{sp_id}",
        "saml_sp:write",
    ),
    (
        "DELETE",
        "/api/v1/tenants/{tenant_id}/saml/service-providers/{sp_id}",
        "saml_sp:write",
    ),
    (
        "POST",
        "/api/v1/tenants/{tenant_id}/saml/parse-sp-metadata",
        "saml_sp:write",
    ),
    (
        "GET",
        "/api/v1/tenants/{tenant_id}/saml/idp-credentials",
        "saml_sp:read",
    ),
    (
        "POST",
        "/api/v1/tenants/{tenant_id}/saml/idp-credentials",
        "saml_idp:credential",
    ),
    (
        "POST",
        "/api/v1/tenants/{tenant_id}/saml/idp-credentials/{credential_id}/promote",
        "saml_idp:credential",
    ),
    (
        "POST",
        "/api/v1/tenants/{tenant_id}/saml/idp-credentials/{credential_id}/retire",
        "saml_idp:credential",
    ),
    // SSF stream registry (G-5, T23.5.2, CONTRACT §32)
    (
        "GET",
        "/api/v1/tenants/{tenant_id}/ssf/streams",
        "ssf_streams:read",
    ),
    (
        "POST",
        "/api/v1/tenants/{tenant_id}/ssf/streams",
        "ssf_streams:write",
    ),
    (
        "GET",
        "/api/v1/tenants/{tenant_id}/ssf/streams/{stream_id}",
        "ssf_streams:read",
    ),
    (
        "PUT",
        "/api/v1/tenants/{tenant_id}/ssf/streams/{stream_id}",
        "ssf_streams:write",
    ),
    (
        "DELETE",
        "/api/v1/tenants/{tenant_id}/ssf/streams/{stream_id}",
        "ssf_streams:write",
    ),
    // Outbound SCIM target registry (G-6, T23.6.4, CONTRACT §31)
    ("GET", "/api/v1/scim-targets", "scim_targets:read"),
    ("POST", "/api/v1/scim-targets", "scim_targets:write"),
    ("GET", "/api/v1/scim-targets/{id}", "scim_targets:read"),
    ("PUT", "/api/v1/scim-targets/{id}", "scim_targets:write"),
    ("DELETE", "/api/v1/scim-targets/{id}", "scim_targets:write"),
    (
        "POST",
        "/api/v1/scim-targets/{id}/reconcile",
        "scim_targets:write",
    ),
    // Network segments and RADIUS reply profiles (RADIUS Live profile, W6.3). The route
    // permission is the one the write gate asks for first (design note §5.2,
    // §4.2); a profile write also needs `network:grant` on the segment (H2).
    ("GET", "/api/v1/network/segments", "network:read"),
    ("POST", "/api/v1/network/segments", "network:segments_write"),
    ("GET", "/api/v1/network/segments/{id}", "network:read"),
    (
        "PUT",
        "/api/v1/network/segments/{id}",
        "network:segments_write",
    ),
    (
        "DELETE",
        "/api/v1/network/segments/{id}",
        "network:segments_write",
    ),
    ("GET", "/api/v1/network/profiles", "network:read"),
    ("POST", "/api/v1/network/profiles", "network:profiles_write"),
    (
        "GET",
        "/api/v1/network/profiles/{segment_id}",
        "network:read",
    ),
    (
        "PUT",
        "/api/v1/network/profiles/{segment_id}",
        "network:profiles_write",
    ),
    (
        "DELETE",
        "/api/v1/network/profiles/{segment_id}",
        "network:profiles_write",
    ),
    // The tenant's `Session-Timeout` cap (plan 13.6, W6.3b): read at the
    // `/network` root; written with `network:segments_write` there (the cap is
    // the envelope every profile is clamped to), which the write gate asks for
    // itself (`NetworkWrite::PolicyWrite`).
    ("GET", "/api/v1/network/policy", "network:read"),
    ("PUT", "/api/v1/network/policy", "network:segments_write"),
    // The RADIUS placement decision (RADIUS Live profile, W6.4): checked on every site
    // node the decision reads, inside the handler. Its caller is a machine, by
    // the named exception `CERTIFICATE_BOUND_MACHINE_ROUTES`.
    ("POST", "/api/v1/network/decide", "network:decide"),
    // WebAuthn Attestation Policy (X3 wave 3)
    (
        "GET",
        "/api/v1/tenants/{tenant_id}/webauthn/attestation-policy",
        "webauthn_policy:read",
    ),
    (
        "PUT",
        "/api/v1/tenants/{tenant_id}/webauthn/attestation-policy",
        "webauthn_policy:write",
    ),
    (
        "GET",
        "/api/v1/tenants/{tenant_id}/webauthn/compliance-report",
        "webauthn_policy:read",
    ),
    // FIDO MDS3 (X3 wave 3) — server-global, reuses the CA-admin permission
    // pair (see handlers::mds's module docs for the rationale).
    ("GET", "/api/v1/mds/status", "ca_certificates:list"),
    ("POST", "/api/v1/mds/refresh", "ca_certificates:generate"),
];
