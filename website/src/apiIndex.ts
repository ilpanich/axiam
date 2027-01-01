// AUTO-GENERATED — do not edit by hand.
//
// Produced by `npm run gen:api-index` from `sdks/openapi.json`, which is
// itself drift-gated in CI against a fresh export from the server. Re-run the
// generator whenever the OpenAPI document changes.

/** One REST operation, in the shape the docs `api` block renders. */
export interface ApiOperation {
  method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  path: string;
  summary: string;
  /** Reachable without an access token. */
  public?: boolean;
}

/** One domain's operations, in path order. */
export interface ApiGroup {
  /** Heading anchor, stable across regenerations. */
  id: string;
  label: string;
  blurb: string;
  operations: ApiOperation[];
}

/** The API version the document was exported from. */
export const API_VERSION = "1.9.0";
export const API_OPERATION_COUNT = 323;
export const API_PATH_COUNT = 224;

export const API_INDEX: ApiGroup[] = [
 {
  "id": "api-authentication-sessions",
  "label": "Authentication & sessions",
  "blurb": "Signing in, keeping a session alive, the account lifecycle, and the WebAuthn ceremonies.",
  "operations": [
   {
    "method": "POST",
    "path": "/api/v1/auth/device",
    "summary": "Authenticate a device via its client certificate (mTLS).",
    "public": true
   },
   {
    "method": "POST",
    "path": "/api/v1/auth/email-change/report",
    "summary": "(the link's secret is the credential).",
    "public": true
   },
   {
    "method": "POST",
    "path": "/api/v1/auth/login",
    "summary": "",
    "public": true
   },
   {
    "method": "POST",
    "path": "/api/v1/auth/logout",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/auth/me",
    "summary": "Returns the authenticated user's profile."
   },
   {
    "method": "POST",
    "path": "/api/v1/auth/mfa/confirm",
    "summary": "Make the enrolled authenticator app the account's."
   },
   {
    "method": "POST",
    "path": "/api/v1/auth/mfa/enroll",
    "summary": ""
   },
   {
    "method": "POST",
    "path": "/api/v1/auth/mfa/setup/confirm",
    "summary": "Confirm MFA enrollment and complete login using a setup token.",
    "public": true
   },
   {
    "method": "POST",
    "path": "/api/v1/auth/mfa/setup/enroll",
    "summary": "Start MFA enrollment using a setup token (issued during login when MFA is enforced but not yet configured).",
    "public": true
   },
   {
    "method": "POST",
    "path": "/api/v1/auth/mfa/verify",
    "summary": "",
    "public": true
   },
   {
    "method": "POST",
    "path": "/api/v1/auth/opaque/login/finish",
    "summary": "Returns the same three outcomes as `POST /api/v1/auth/login` — `200` with session cookies, `202` for an MFA challenge, `403` for MFA setup — so a client can share one result handler across both login paths.",
    "public": true
   },
   {
    "method": "POST",
    "path": "/api/v1/auth/opaque/login/start",
    "summary": "",
    "public": true
   },
   {
    "method": "POST",
    "path": "/api/v1/auth/opaque/register/start",
    "summary": "",
    "public": true
   },
   {
    "method": "POST",
    "path": "/api/v1/auth/password/change",
    "summary": "Change the authenticated user's password."
   },
   {
    "method": "POST",
    "path": "/api/v1/auth/refresh",
    "summary": "",
    "public": true
   },
   {
    "method": "POST",
    "path": "/api/v1/auth/resend-verification",
    "summary": "Creates a new email verification token and enqueues it for async delivery via the mail queue (D-14).",
    "public": true
   },
   {
    "method": "POST",
    "path": "/api/v1/auth/reset",
    "summary": "Initiates a password reset by enqueuing an `OutboundMailMessage` to the async mail queue.",
    "public": true
   },
   {
    "method": "POST",
    "path": "/api/v1/auth/reset/confirm",
    "summary": "Confirms a password reset using a one-time token and a new password.",
    "public": true
   },
   {
    "method": "GET",
    "path": "/api/v1/auth/reset/context",
    "summary": "Password reset would otherwise be a permanent hole in OPAQUE coverage.",
    "public": true
   },
   {
    "method": "POST",
    "path": "/api/v1/auth/verify-email",
    "summary": "Verifies a user's email using a one-time token.",
    "public": true
   },
   {
    "method": "POST",
    "path": "/api/v1/auth/webauthn/authenticate/discoverable/finish",
    "summary": "Complete a usernameless ceremony.",
    "public": true
   },
   {
    "method": "POST",
    "path": "/api/v1/auth/webauthn/authenticate/discoverable/start",
    "summary": "Begin a **usernameless** WebAuthn ceremony for a workspace.",
    "public": true
   },
   {
    "method": "POST",
    "path": "/api/v1/auth/webauthn/authenticate/finish",
    "summary": "Complete a WebAuthn passkey authentication ceremony.",
    "public": true
   },
   {
    "method": "POST",
    "path": "/api/v1/auth/webauthn/authenticate/start",
    "summary": "Begin a WebAuthn passkey authentication ceremony.",
    "public": true
   },
   {
    "method": "POST",
    "path": "/api/v1/auth/webauthn/register/finish",
    "summary": "Complete a WebAuthn passkey registration ceremony."
   },
   {
    "method": "POST",
    "path": "/api/v1/auth/webauthn/register/start",
    "summary": "Begin a WebAuthn passkey registration ceremony for the authenticated user."
   },
   {
    "method": "POST",
    "path": "/api/v1/auth/webauthn/setup/register/finish",
    "summary": "Complete the registration and, with it, the login the forced enrolment interrupted — the setup-token twin of `POST /auth/mfa/setup/confirm`.",
    "public": true
   },
   {
    "method": "POST",
    "path": "/api/v1/auth/webauthn/setup/register/start",
    "summary": "Begin registering a passkey or security key as the **first** factor, during a forced first-login enrolment.",
    "public": true
   },
   {
    "method": "POST",
    "path": "/api/v1/auth/webauthn/step-up/start",
    "summary": "Begin the ceremony that proves a passkey or security key of the caller's account, for a request that changes the account's factors or providers."
   },
   {
    "method": "GET",
    "path": "/api/v1/ciba/requests",
    "summary": "List the signed-in user's own pending CIBA sign-in requests."
   },
   {
    "method": "GET",
    "path": "/api/v1/ciba/requests/{request_id}",
    "summary": "Read a pending CIBA sign-in request addressed to the signed-in user."
   },
   {
    "method": "POST",
    "path": "/api/v1/ciba/requests/{request_id}/approve",
    "summary": "Approve a pending CIBA sign-in request, conditional on the version read."
   },
   {
    "method": "POST",
    "path": "/api/v1/ciba/requests/{request_id}/deny",
    "summary": "Refuse a pending CIBA sign-in request, conditional on the version read."
   },
   {
    "method": "POST",
    "path": "/api/v1/device/decide",
    "summary": "Record the user's approval or refusal."
   },
   {
    "method": "GET",
    "path": "/api/v1/device/verify",
    "summary": "Look up a pending grant by the code the user typed."
   },
   {
    "method": "POST",
    "path": "/api/v1/mds/refresh",
    "summary": "Fetches (or, when `AXIAM__PKI__MDS_BLOB_PATH` is set, loads locally), verifies, and ingests the FIDO MDS3 BLOB."
   },
   {
    "method": "GET",
    "path": "/api/v1/mds/status",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/tenants/{tenant_id}/webauthn/attestation-policy",
    "summary": ""
   },
   {
    "method": "PUT",
    "path": "/api/v1/tenants/{tenant_id}/webauthn/attestation-policy",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/tenants/{tenant_id}/webauthn/compliance-report",
    "summary": ""
   }
  ]
 },
 {
  "id": "api-oauth2-openid-connect",
  "label": "OAuth2 & OpenID Connect",
  "blurb": "The authorization server, its clients, and the discovery documents.",
  "operations": [
   {
    "method": "GET",
    "path": "/.well-known/oauth-authorization-server",
    "summary": "",
    "public": true
   },
   {
    "method": "GET",
    "path": "/.well-known/oauth-authorization-server/t/{tenant_id}",
    "summary": "Authorization-server metadata for one tenant, at the RFC 8414 §3.1\npath-insertion form of the issuer `{root}/t/{tenant_id}`.",
    "public": true
   },
   {
    "method": "GET",
    "path": "/.well-known/openid-configuration",
    "summary": "",
    "public": true
   },
   {
    "method": "GET",
    "path": "/.well-known/openid-configuration/t/{tenant_id}",
    "summary": "The same tenant discovery document, at the OIDC Discovery path with the\nRFC 8414 §3.1 insertion applied.",
    "public": true
   },
   {
    "method": "GET",
    "path": "/api/v1/oauth2-clients",
    "summary": ""
   },
   {
    "method": "POST",
    "path": "/api/v1/oauth2-clients",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/oauth2-clients/{id}",
    "summary": ""
   },
   {
    "method": "PUT",
    "path": "/api/v1/oauth2-clients/{id}",
    "summary": ""
   },
   {
    "method": "DELETE",
    "path": "/api/v1/oauth2-clients/{id}",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/oauth2-clients/registration-tokens",
    "summary": "Metadata only — the handle is not stored, so it cannot be listed."
   },
   {
    "method": "POST",
    "path": "/api/v1/oauth2-clients/registration-tokens",
    "summary": "Mints the single-use credential RFC 7591 §1.2's protected registration profile requires."
   },
   {
    "method": "DELETE",
    "path": "/api/v1/oauth2-clients/registration-tokens/{token_id}",
    "summary": "Ends an initial access token that has not been used, so that a handle that reached the wrong hands registers nothing."
   },
   {
    "method": "GET",
    "path": "/oauth2/authorize",
    "summary": "A request carrying an access token authorizes as its subject."
   },
   {
    "method": "GET",
    "path": "/oauth2/authorize/logout",
    "summary": "Asks whether to sign out when no valid hint ended the browser's session, and finishes the logout otherwise.",
    "public": true
   },
   {
    "method": "POST",
    "path": "/oauth2/authorize/logout",
    "summary": "Ends the one session the cookie names, and nothing else: back-channel logout stays reserved for a request that proves which session it means with a signed hint.",
    "public": true
   },
   {
    "method": "POST",
    "path": "/oauth2/bc-authorize",
    "summary": "",
    "public": true
   },
   {
    "method": "POST",
    "path": "/oauth2/device_authorization",
    "summary": "Issues a `device_code` (the secret the device polls with), a short `user_code` (the string a human reads off a screen and types elsewhere), and the `verification_uri` to send them to.",
    "public": true
   },
   {
    "method": "GET",
    "path": "/oauth2/end_session",
    "summary": "/`POST /oauth2/end_session` — OIDC RP-Initiated Logout 1.0 (B5).",
    "public": true
   },
   {
    "method": "POST",
    "path": "/oauth2/introspect",
    "summary": "Accepts form-encoded body.",
    "public": true
   },
   {
    "method": "GET",
    "path": "/oauth2/jwks",
    "summary": "Returns the public signing keys used by the authorization server so that relying parties can verify JWTs without sharing a secret.",
    "public": true
   },
   {
    "method": "POST",
    "path": "/oauth2/par",
    "summary": "Accepts an authorization request over a direct, client-authenticated POST and returns an opaque `request_uri` to put in the browser redirect instead of the parameters.",
    "public": true
   },
   {
    "method": "POST",
    "path": "/oauth2/register",
    "summary": "",
    "public": true
   },
   {
    "method": "GET",
    "path": "/oauth2/register/{client_id}",
    "summary": "Returns the client information response without the token: only its digest is stored, and the token is rotated on `PUT`, never on read."
   },
   {
    "method": "PUT",
    "path": "/oauth2/register/{client_id}",
    "summary": "A full replacement, held to the same `validate` a registration is under the tenant's current policy, and the management token rotates: the response carries the new one, once, and the presented one is dead."
   },
   {
    "method": "DELETE",
    "path": "/oauth2/register/{client_id}",
    "summary": "Deletes the row through a delete conditional on the token, so the management token dies with it and a second `DELETE` is `401`; then revokes every refresh token issued to the client."
   },
   {
    "method": "GET",
    "path": "/oauth2/revocations",
    "summary": "Mounted only where `AXIAM__AUTH__REVOCATION_FEED_ENABLED` is set; a deployment that has not opted in does not serve this path at all.",
    "public": true
   },
   {
    "method": "POST",
    "path": "/oauth2/revoke",
    "summary": "Accepts form-encoded body.",
    "public": true
   },
   {
    "method": "POST",
    "path": "/oauth2/token",
    "summary": "Accepts form-encoded body per RFC 6749.",
    "public": true
   },
   {
    "method": "GET",
    "path": "/oauth2/userinfo",
    "summary": "Returns claims about the authenticated user."
   },
   {
    "method": "POST",
    "path": "/oauth2/userinfo",
    "summary": "# Why a second handler rather than a second extractor The access token may arrive in the `Authorization` header (RFC 6750 §2.1) or — on POST only — in an `access_token` form field (§2.2)."
   },
   {
    "method": "GET",
    "path": "/t/{tenant_id}/.well-known/openid-configuration",
    "summary": "The same tenant discovery document, at the path OpenID Connect Discovery\n1.0 §4 constructs by appending `/.well-known/openid-configuration` to the\nissuer.",
    "public": true
   }
  ]
 },
 {
  "id": "api-federation",
  "label": "Federation",
  "blurb": "SAML service provider and OIDC relying-party configuration, the SSO entry points, a tenant's LDAP / Active Directory identity source, and the registry of service providers for AXIAM's own SAML identity provider.",
  "operations": [
   {
    "method": "POST",
    "path": "/api/v1/auth/federation/handoff",
    "summary": "Exchange a handoff code for session cookies.",
    "public": true
   },
   {
    "method": "POST",
    "path": "/api/v1/auth/federation/link-offer",
    "summary": "Describe a link offer, for the page that asks the person to sign in to their account.",
    "public": true
   },
   {
    "method": "POST",
    "path": "/api/v1/auth/federation/link-offer/decline",
    "summary": "The person does not want the link.",
    "public": true
   },
   {
    "method": "POST",
    "path": "/api/v1/auth/federation/oauth2/callback",
    "summary": "Complete a plain-OAuth2 login.",
    "public": true
   },
   {
    "method": "POST",
    "path": "/api/v1/auth/federation/oauth2/start",
    "summary": "Begin a login through a plain-OAuth2 provider (GitHub, Facebook, or any configured `generic_oauth2`).",
    "public": true
   },
   {
    "method": "POST",
    "path": "/api/v1/auth/federation/oidc/callback",
    "summary": "Consumes the state row (single-use), runs the verified OIDC flow from plan 04-02 (nonce from DB — not caller-supplied), provisions or links the user, and returns Set-Cookie response (no token in body).",
    "public": true
   },
   {
    "method": "POST",
    "path": "/api/v1/auth/federation/oidc/callback/form",
    "summary": "The `response_mode=form_post` return, which Apple uses whenever `name` or `email` is requested.",
    "public": true
   },
   {
    "method": "POST",
    "path": "/api/v1/auth/federation/oidc/callback/form/{config_id}",
    "summary": "[`oidc_form_callback_public`] at the URL a provider has for itself (T-65).",
    "public": true
   },
   {
    "method": "POST",
    "path": "/api/v1/auth/federation/oidc/start",
    "summary": "Generates a server-side state+nonce pair, persists it in `federation_login_state` (10-min TTL), and returns the IdP authorization URL.",
    "public": true
   },
   {
    "method": "GET",
    "path": "/api/v1/auth/federation/providers",
    "summary": "Which \"Sign in with X\" buttons to render for a workspace.",
    "public": true
   },
   {
    "method": "GET",
    "path": "/api/v1/federation-configs",
    "summary": ""
   },
   {
    "method": "POST",
    "path": "/api/v1/federation-configs",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/federation-configs/{id}",
    "summary": ""
   },
   {
    "method": "PUT",
    "path": "/api/v1/federation-configs/{id}",
    "summary": ""
   },
   {
    "method": "DELETE",
    "path": "/api/v1/federation-configs/{id}",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/federation-configs/callback-urls",
    "summary": ""
   },
   {
    "method": "DELETE",
    "path": "/api/v1/federation-links/{id}",
    "summary": "An administrator's unlink."
   },
   {
    "method": "GET",
    "path": "/api/v1/federation-links/user/{user_id}",
    "summary": ""
   },
   {
    "method": "POST",
    "path": "/api/v1/federation/oidc/authorize",
    "summary": "Start linking an OIDC provider to the **caller's own** account (U-2b)."
   },
   {
    "method": "POST",
    "path": "/api/v1/federation/oidc/callback",
    "summary": "Finish linking a provider to the **caller's own** account (U-2b)."
   },
   {
    "method": "GET",
    "path": "/api/v1/tenants/{tenant_id}/directory",
    "summary": ""
   },
   {
    "method": "PUT",
    "path": "/api/v1/tenants/{tenant_id}/directory",
    "summary": "A replacement resets every omitted optional member to its default."
   },
   {
    "method": "PATCH",
    "path": "/api/v1/tenants/{tenant_id}/directory",
    "summary": ""
   },
   {
    "method": "DELETE",
    "path": "/api/v1/tenants/{tenant_id}/directory",
    "summary": "Removes the configuration and its sync state."
   },
   {
    "method": "POST",
    "path": "/api/v1/tenants/{tenant_id}/directory/links",
    "summary": "The directory resolves the entry from the account's own username; the caller supplies only the account."
   },
   {
    "method": "GET",
    "path": "/api/v1/tenants/{tenant_id}/directory/sync-status",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/tenants/{tenant_id}/saml/idp",
    "summary": "The tenant's IdP as an SP will meet it, and whether it answers yet: readiness is visible only here, never on the unauthenticated metadata route (T-368)."
   },
   {
    "method": "GET",
    "path": "/api/v1/tenants/{tenant_id}/saml/idp-credentials",
    "summary": ""
   },
   {
    "method": "POST",
    "path": "/api/v1/tenants/{tenant_id}/saml/idp-credentials",
    "summary": "Generates an RSA-4096 key and a leaf under `issuer_ca_id` into an **empty** slot."
   },
   {
    "method": "POST",
    "path": "/api/v1/tenants/{tenant_id}/saml/idp-credentials/{credential_id}/promote",
    "summary": "In **one transaction**, retires the `active` credential (its key destroyed) and makes the `next` one `active`."
   },
   {
    "method": "POST",
    "path": "/api/v1/tenants/{tenant_id}/saml/idp-credentials/{credential_id}/retire",
    "summary": "Retires a `next` or an `active` credential and destroys its key."
   },
   {
    "method": "POST",
    "path": "/api/v1/tenants/{tenant_id}/saml/parse-sp-metadata",
    "summary": "Takes exactly one of `metadata_xml` and `metadata_url` and returns what a registration of that SP could look like, the fingerprints of the certificates it carries and warnings."
   },
   {
    "method": "GET",
    "path": "/api/v1/tenants/{tenant_id}/saml/service-providers",
    "summary": ""
   },
   {
    "method": "POST",
    "path": "/api/v1/tenants/{tenant_id}/saml/service-providers",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/tenants/{tenant_id}/saml/service-providers/{sp_id}",
    "summary": ""
   },
   {
    "method": "PUT",
    "path": "/api/v1/tenants/{tenant_id}/saml/service-providers/{sp_id}",
    "summary": ""
   },
   {
    "method": "DELETE",
    "path": "/api/v1/tenants/{tenant_id}/saml/service-providers/{sp_id}",
    "summary": "Removes the registration and what the datastore holds for it, in one transaction."
   },
   {
    "method": "GET",
    "path": "/api/v1/users/me/federation-links",
    "summary": "The caller's own provider links, and the providers their tenant offers."
   },
   {
    "method": "DELETE",
    "path": "/api/v1/users/me/federation-links/{link_id}",
    "summary": "Remove one of the caller's own provider links."
   },
   {
    "method": "POST",
    "path": "/api/v1/users/me/federation-links/complete",
    "summary": "Finish a link the caller started: the `state` must name a link row started by the signed-in account, in this browser."
   },
   {
    "method": "POST",
    "path": "/api/v1/users/me/federation-links/native",
    "summary": "Link the identity behind a provider ID token an app obtained from the provider's mobile SDK."
   },
   {
    "method": "POST",
    "path": "/api/v1/users/me/federation-links/native/start",
    "summary": "Start a native link (H-136): the server chooses the nonce, so that the ID token presented to `/native` is one the app asked for in this attempt."
   },
   {
    "method": "POST",
    "path": "/api/v1/users/me/federation-links/offer/complete",
    "summary": "Link the offer's provider account to the caller's account."
   },
   {
    "method": "POST",
    "path": "/api/v1/users/me/federation-links/start",
    "summary": "Start linking a provider to the caller's own account."
   },
   {
    "method": "POST",
    "path": "/api/v1/users/me/federation-links/step-up/complete",
    "summary": "Finish a step-up the caller started, in this browser and session: the provider must name the linked identity and say that it signed in after the start."
   },
   {
    "method": "POST",
    "path": "/api/v1/users/me/federation-links/step-up/start",
    "summary": "Confirm a change to the caller's links or second factors by signing in again at a provider that is already linked."
   }
  ]
 },
 {
  "id": "api-identity",
  "label": "Identity",
  "blurb": "Users, the groups they belong to, and the service accounts that act without one.",
  "operations": [
   {
    "method": "GET",
    "path": "/api/v1/account-lock-reports",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/account-lock-reports/{report_id}",
    "summary": ""
   },
   {
    "method": "POST",
    "path": "/api/v1/account-lock-reports/{report_id}/unlock",
    "summary": "Unlocks the account of an open report, sending the password reset to the address the reviewer chose (`outcome`, O-7b D-b): the report's `old_email` (`restore_previous`) or its `new_email` (`reject_report`), and no other."
   },
   {
    "method": "GET",
    "path": "/api/v1/groups",
    "summary": ""
   },
   {
    "method": "POST",
    "path": "/api/v1/groups",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/groups/{group_id}",
    "summary": ""
   },
   {
    "method": "PUT",
    "path": "/api/v1/groups/{group_id}",
    "summary": ""
   },
   {
    "method": "DELETE",
    "path": "/api/v1/groups/{group_id}",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/groups/{group_id}/members",
    "summary": ""
   },
   {
    "method": "POST",
    "path": "/api/v1/groups/{group_id}/members",
    "summary": ""
   },
   {
    "method": "DELETE",
    "path": "/api/v1/groups/{group_id}/members/{user_id}",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/groups/{group_id}/service-accounts",
    "summary": ""
   },
   {
    "method": "POST",
    "path": "/api/v1/groups/{group_id}/service-accounts",
    "summary": ""
   },
   {
    "method": "DELETE",
    "path": "/api/v1/groups/{group_id}/service-accounts/{service_account_id}",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/service-accounts",
    "summary": ""
   },
   {
    "method": "POST",
    "path": "/api/v1/service-accounts",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/service-accounts/{sa_id}",
    "summary": ""
   },
   {
    "method": "PUT",
    "path": "/api/v1/service-accounts/{sa_id}",
    "summary": ""
   },
   {
    "method": "DELETE",
    "path": "/api/v1/service-accounts/{sa_id}",
    "summary": ""
   },
   {
    "method": "POST",
    "path": "/api/v1/service-accounts/{sa_id}/rotate-secret",
    "summary": "Issues a new client secret and ends the old one."
   },
   {
    "method": "GET",
    "path": "/api/v1/service-accounts/{service_account_id}/groups",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/users",
    "summary": ""
   },
   {
    "method": "POST",
    "path": "/api/v1/users",
    "summary": "Creates a user and atomically records a `terms_of_service` consent row (REQ-8 / Art. 7 proof of consent)."
   },
   {
    "method": "GET",
    "path": "/api/v1/users/{user_id}",
    "summary": ""
   },
   {
    "method": "PUT",
    "path": "/api/v1/users/{user_id}",
    "summary": "`metadata` is merged into the stored object (RFC 7386): an absent key keeps its value, `null` removes it."
   },
   {
    "method": "DELETE",
    "path": "/api/v1/users/{user_id}",
    "summary": "Ends every credential of the account before it is tombstoned (SB-14): sessions and refresh tokens, federation links, passkeys, password history, the OPAQUE record, SCIM provisioning tokens, group memberships and role assignments, and its still-active `User` certificates — those issued for it (`user_id`), and, for a certificate issued without that binding, those its `metadata.user_id` or subject common name ties to it."
   },
   {
    "method": "POST",
    "path": "/api/v1/users/{user_id}/federation-link-invitations",
    "summary": "Mail a user a single-use, seven-day invitation to link one provider to their own account."
   },
   {
    "method": "GET",
    "path": "/api/v1/users/{user_id}/mfa-methods",
    "summary": "List all MFA methods registered for a user."
   },
   {
    "method": "DELETE",
    "path": "/api/v1/users/{user_id}/mfa-methods/{method_id}",
    "summary": "Remove a specific MFA method."
   },
   {
    "method": "POST",
    "path": "/api/v1/users/{user_id}/reset-mfa",
    "summary": "Reset MFA for a user — evicts **every** factor: the WebAuthn credentials as well as the TOTP secret, clears `mfa_enabled`, and revokes all existing sessions (T-34)."
   },
   {
    "method": "GET",
    "path": "/api/v1/users/{user_id}/sessions",
    "summary": "List the sessions a user currently holds, with the T-254 refresh-replay marker on each."
   },
   {
    "method": "POST",
    "path": "/api/v1/users/{user_id}/unlock",
    "summary": "Resets a locked user account: clears `locked_until`, resets `failed_login_attempts` to 0, and sets status back to `Active`."
   },
   {
    "method": "POST",
    "path": "/api/v1/users/me/resend-verification",
    "summary": "Resend the caller's **own** verification email, and say what happened."
   }
  ]
 },
 {
  "id": "api-data-subject-rights",
  "label": "Data-subject rights",
  "blurb": "GDPR export (Art. 15) and erasure (Art. 17), acting on the caller's own account.",
  "operations": [
   {
    "method": "GET",
    "path": "/api/v1/account/consents",
    "summary": "Art. 7(1) says a controller must be able to demonstrate that consent was given; Art. 15(1)(a) says the subject may see what is held about them."
   },
   {
    "method": "GET",
    "path": "/api/v1/account/consents/oidc-client",
    "summary": "The client is looked up in the caller's own tenant, so another tenant's client is answered exactly like an unknown one."
   },
   {
    "method": "POST",
    "path": "/api/v1/account/consents/oidc-scopes",
    "summary": "What the SPA's consent screen calls when the end user says yes."
   },
   {
    "method": "DELETE",
    "path": "/api/v1/account/consents/oidc-scopes/{client_id}",
    "summary": "Art. 7(3): as easy to withdraw as to give."
   },
   {
    "method": "POST",
    "path": "/api/v1/account/delete",
    "summary": "Initiates Art. 17 erasure: immediately disables the account, revokes all sessions, emails a single-use cancel link, and schedules purge at +30 d (D-07/D-08/D-09)."
   },
   {
    "method": "POST",
    "path": "/api/v1/account/export",
    "summary": "Enqueues an async GDPR Art. 15 data-export job."
   },
   {
    "method": "GET",
    "path": "/api/v1/account/export/{token}",
    "summary": "Single-use download of the GDPR export blob (D-13)."
   },
   {
    "method": "GET",
    "path": "/api/v1/auth/account/delete/cancel",
    "summary": "(token-authenticated; listed in `PUBLIC_PATHS`).",
    "public": true
   }
  ]
 },
 {
  "id": "api-authorization",
  "label": "Authorization",
  "blurb": "The graph a decision is read from — roles, permissions, resources and scopes — the check endpoints, and UMA's protection API.",
  "operations": [
   {
    "method": "GET",
    "path": "/.well-known/uma2-configuration",
    "summary": "Advertises only what v1 actually serves.",
    "public": true
   },
   {
    "method": "POST",
    "path": "/api/v1/authz/check",
    "summary": "Evaluate a single authorization check for the authenticated caller (or, if the caller holds `authz:check_as`, for an arbitrary subject)."
   },
   {
    "method": "POST",
    "path": "/api/v1/authz/check/batch",
    "summary": "Evaluate an ordered list of authorization checks."
   },
   {
    "method": "GET",
    "path": "/api/v1/groups/{group_id}/roles",
    "summary": "Lists a group's role assignments with the resource each is scoped to."
   },
   {
    "method": "GET",
    "path": "/api/v1/permissions",
    "summary": ""
   },
   {
    "method": "POST",
    "path": "/api/v1/permissions",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/permissions/{permission_id}",
    "summary": ""
   },
   {
    "method": "PUT",
    "path": "/api/v1/permissions/{permission_id}",
    "summary": ""
   },
   {
    "method": "DELETE",
    "path": "/api/v1/permissions/{permission_id}",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/resources",
    "summary": ""
   },
   {
    "method": "POST",
    "path": "/api/v1/resources",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/resources/{resource_id}",
    "summary": ""
   },
   {
    "method": "PUT",
    "path": "/api/v1/resources/{resource_id}",
    "summary": ""
   },
   {
    "method": "DELETE",
    "path": "/api/v1/resources/{resource_id}",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/resources/{resource_id}/ancestors",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/resources/{resource_id}/children",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/resources/{resource_id}/scopes",
    "summary": ""
   },
   {
    "method": "POST",
    "path": "/api/v1/resources/{resource_id}/scopes",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/resources/{resource_id}/scopes/{scope_id}",
    "summary": ""
   },
   {
    "method": "PUT",
    "path": "/api/v1/resources/{resource_id}/scopes/{scope_id}",
    "summary": ""
   },
   {
    "method": "DELETE",
    "path": "/api/v1/resources/{resource_id}/scopes/{scope_id}",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/roles",
    "summary": ""
   },
   {
    "method": "POST",
    "path": "/api/v1/roles",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/roles/{role_id}",
    "summary": ""
   },
   {
    "method": "PUT",
    "path": "/api/v1/roles/{role_id}",
    "summary": ""
   },
   {
    "method": "DELETE",
    "path": "/api/v1/roles/{role_id}",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/roles/{role_id}/groups",
    "summary": "Lists this role's group assignments (the inverse of `GET /groups/{group_id}/roles`), each with the resource it is scoped to — see [`list_users`] for why that field is here."
   },
   {
    "method": "POST",
    "path": "/api/v1/roles/{role_id}/groups",
    "summary": ""
   },
   {
    "method": "DELETE",
    "path": "/api/v1/roles/{role_id}/groups/{group_id}",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/roles/{role_id}/permissions",
    "summary": ""
   },
   {
    "method": "POST",
    "path": "/api/v1/roles/{role_id}/permissions",
    "summary": ""
   },
   {
    "method": "DELETE",
    "path": "/api/v1/roles/{role_id}/permissions/{permission_id}",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/roles/{role_id}/service-accounts",
    "summary": ""
   },
   {
    "method": "POST",
    "path": "/api/v1/roles/{role_id}/service-accounts",
    "summary": ""
   },
   {
    "method": "DELETE",
    "path": "/api/v1/roles/{role_id}/service-accounts/{service_account_id}",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/roles/{role_id}/users",
    "summary": "Lists this role's user assignments (the inverse of `GET /users/{user_id}/roles`)."
   },
   {
    "method": "POST",
    "path": "/api/v1/roles/{role_id}/users",
    "summary": ""
   },
   {
    "method": "DELETE",
    "path": "/api/v1/roles/{role_id}/users/{user_id}",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/service-accounts/{service_account_id}/roles",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/users/{user_id}/roles",
    "summary": "Lists a user's role assignments with the resource each is scoped to."
   },
   {
    "method": "POST",
    "path": "/uma2/perm",
    "summary": "# Who may call this A **Protection API Token**: an ordinary AXIAM access token carrying the `uma_protection` scope."
   },
   {
    "method": "GET",
    "path": "/uma2/rreg/resource_set",
    "summary": "Lists only the resources **this client** registered."
   },
   {
    "method": "POST",
    "path": "/uma2/rreg/resource_set",
    "summary": "Creates the resource **and** its declared scopes."
   },
   {
    "method": "GET",
    "path": "/uma2/rreg/resource_set/{id}",
    "summary": ""
   },
   {
    "method": "PUT",
    "path": "/uma2/rreg/resource_set/{id}",
    "summary": "The scope list is **replaced**, not merged: FedAuthz defines the update as putting the resource set's new state, and a merge would make it impossible to remove a scope."
   },
   {
    "method": "DELETE",
    "path": "/uma2/rreg/resource_set/{id}",
    "summary": ""
   }
  ]
 },
 {
  "id": "api-organizations-tenants",
  "label": "Organizations & tenants",
  "blurb": "The tenancy boundary itself, the first-run bootstrap that creates it, and the settings and mail configuration that hang off it.",
  "operations": [
   {
    "method": "POST",
    "path": "/api/v1/admin/bootstrap",
    "summary": "Creates the initial admin user with the super-admin role and seeds the default permission set.",
    "public": true
   },
   {
    "method": "GET",
    "path": "/api/v1/organizations",
    "summary": "Lists the caller's own organization."
   },
   {
    "method": "POST",
    "path": "/api/v1/organizations",
    "summary": "Only a deployment operator may create an organization: the account created at bootstrap, or an account whose user ID is listed in the server configuration (`AXIAM__DEPLOYMENT_OPERATORS`)."
   },
   {
    "method": "GET",
    "path": "/api/v1/organizations/{org_id}",
    "summary": ""
   },
   {
    "method": "PUT",
    "path": "/api/v1/organizations/{org_id}",
    "summary": ""
   },
   {
    "method": "DELETE",
    "path": "/api/v1/organizations/{org_id}",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/organizations/{org_id}/email-config",
    "summary": ""
   },
   {
    "method": "PUT",
    "path": "/api/v1/organizations/{org_id}/email-config",
    "summary": ""
   },
   {
    "method": "DELETE",
    "path": "/api/v1/organizations/{org_id}/email-config",
    "summary": ""
   },
   {
    "method": "POST",
    "path": "/api/v1/organizations/{org_id}/email-config/test",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/organizations/{org_id}/email-templates",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/organizations/{org_id}/email-templates/{kind}",
    "summary": ""
   },
   {
    "method": "PUT",
    "path": "/api/v1/organizations/{org_id}/email-templates/{kind}",
    "summary": ""
   },
   {
    "method": "DELETE",
    "path": "/api/v1/organizations/{org_id}/email-templates/{kind}",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/organizations/{org_id}/settings",
    "summary": ""
   },
   {
    "method": "PUT",
    "path": "/api/v1/organizations/{org_id}/settings",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/organizations/{org_id}/tenants",
    "summary": ""
   },
   {
    "method": "POST",
    "path": "/api/v1/organizations/{org_id}/tenants",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/organizations/{org_id}/tenants/{tenant_id}",
    "summary": ""
   },
   {
    "method": "PUT",
    "path": "/api/v1/organizations/{org_id}/tenants/{tenant_id}",
    "summary": ""
   },
   {
    "method": "DELETE",
    "path": "/api/v1/organizations/{org_id}/tenants/{tenant_id}",
    "summary": "#523 (D-4): the tenant is tombstoned and its sessions, refresh tokens, certificates and signing CAs are revoked before the `204` (R1W1-01: the certificates go on their issuers' revocation lists and stay there until they expire); its data is purged afterwards by the cleanup job's `tenant_purge` sweep, on the cleanup interval."
   },
   {
    "method": "POST",
    "path": "/api/v1/organizations/{org_id}/tenants/{tenant_id}/audit-export",
    "summary": "Streams the tenant's complete audit trail as newline-delimited JSON, one [`axiam_core::models::audit::AuditLogEntry`] per line, newest first, and records the export in that tenant's audit log — which is what [`delete`] then requires (T-118)."
   },
   {
    "method": "GET",
    "path": "/api/v1/settings",
    "summary": "Returns the effective (merged) security settings for the authenticated user's tenant."
   },
   {
    "method": "PUT",
    "path": "/api/v1/settings",
    "summary": "Set tenant-level overrides."
   },
   {
    "method": "GET",
    "path": "/api/v1/tenants/{tenant_id}/email-config",
    "summary": ""
   },
   {
    "method": "PUT",
    "path": "/api/v1/tenants/{tenant_id}/email-config",
    "summary": ""
   },
   {
    "method": "DELETE",
    "path": "/api/v1/tenants/{tenant_id}/email-config",
    "summary": ""
   },
   {
    "method": "POST",
    "path": "/api/v1/tenants/{tenant_id}/email-config/test",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/tenants/{tenant_id}/email-templates",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/tenants/{tenant_id}/email-templates/{kind}",
    "summary": ""
   },
   {
    "method": "PUT",
    "path": "/api/v1/tenants/{tenant_id}/email-templates/{kind}",
    "summary": ""
   },
   {
    "method": "DELETE",
    "path": "/api/v1/tenants/{tenant_id}/email-templates/{kind}",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/tenants/{tenant_id}/settings",
    "summary": ""
   },
   {
    "method": "PUT",
    "path": "/api/v1/tenants/{tenant_id}/settings",
    "summary": ""
   },
   {
    "method": "DELETE",
    "path": "/api/v1/tenants/{tenant_id}/settings",
    "summary": ""
   }
  ]
 },
 {
  "id": "api-pki-certificates",
  "label": "PKI & certificates",
  "blurb": "Certificate authorities, issued certificates, each issuing CA's revocation list, and the OpenPGP keys that sign chosen audit entries and encrypt data on request.",
  "operations": [
   {
    "method": "GET",
    "path": "/api/v1/certificates",
    "summary": ""
   },
   {
    "method": "POST",
    "path": "/api/v1/certificates",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/certificates/{id}",
    "summary": ""
   },
   {
    "method": "POST",
    "path": "/api/v1/certificates/{id}/revoke",
    "summary": "Under a CA whose key Vault's PKI engine holds, the certificate is revoked in Vault as well, so Vault's own revocation list names it (T-470)."
   },
   {
    "method": "POST",
    "path": "/api/v1/certificates/sign-csr",
    "summary": "Issue an end-entity certificate for a key AXIAM never sees."
   },
   {
    "method": "GET",
    "path": "/api/v1/organizations/{org_id}/ca-certificates",
    "summary": ""
   },
   {
    "method": "POST",
    "path": "/api/v1/organizations/{org_id}/ca-certificates",
    "summary": "Generate a CA."
   },
   {
    "method": "GET",
    "path": "/api/v1/organizations/{org_id}/ca-certificates/{id}",
    "summary": ""
   },
   {
    "method": "POST",
    "path": "/api/v1/organizations/{org_id}/ca-certificates/{id}/migrate-custody",
    "summary": "Move this CA's signing key to the custodian the deployment is configured for."
   },
   {
    "method": "PUT",
    "path": "/api/v1/organizations/{org_id}/ca-certificates/{id}/mtls-trust-anchor",
    "summary": "Offer this CA — or stop offering it — as a trust anchor for mutual TLS."
   },
   {
    "method": "POST",
    "path": "/api/v1/organizations/{org_id}/ca-certificates/{id}/revoke",
    "summary": "A subordinate CA its parent signed through Vault's PKI engine is revoked on the parent's list in Vault as well (#612)."
   },
   {
    "method": "POST",
    "path": "/api/v1/organizations/{org_id}/ca-certificates/import",
    "summary": "Register a CA an organization already has, instead of generating one."
   },
   {
    "method": "GET",
    "path": "/api/v1/organizations/{org_id}/tenants/{tenant_id}/signing-cas",
    "summary": ""
   },
   {
    "method": "POST",
    "path": "/api/v1/organizations/{org_id}/tenants/{tenant_id}/signing-cas",
    "summary": "Create a tenant signing CA beneath one of the organization's CAs, with the key generated by whoever the deployment's custodian is."
   },
   {
    "method": "POST",
    "path": "/api/v1/organizations/{org_id}/tenants/{tenant_id}/signing-cas/sign-csr",
    "summary": "Sign a certificate signing request the tenant produced elsewhere."
   },
   {
    "method": "GET",
    "path": "/api/v1/pgp-keys",
    "summary": ""
   },
   {
    "method": "POST",
    "path": "/api/v1/pgp-keys",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/pgp-keys/{id}",
    "summary": ""
   },
   {
    "method": "POST",
    "path": "/api/v1/pgp-keys/{id}/encrypt",
    "summary": ""
   },
   {
    "method": "POST",
    "path": "/api/v1/pgp-keys/{id}/revoke",
    "summary": ""
   },
   {
    "method": "POST",
    "path": "/api/v1/pgp-keys/sign-audit-batch",
    "summary": ""
   },
   {
    "method": "POST",
    "path": "/api/v1/service-accounts/{sa_id}/bind-certificate",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/pki/v1/{org_id}/ca/{ca_id}/crl",
    "summary": "/`HEAD /pki/v1/{org_id}/ca/{ca_id}/crl`",
    "public": true
   }
  ]
 },
 {
  "id": "api-eventing",
  "label": "Eventing",
  "blurb": "Webhooks, reactors and notification rules — everything that tells something else what happened.",
  "operations": [
   {
    "method": "GET",
    "path": "/api/v1/notification-rules",
    "summary": ""
   },
   {
    "method": "POST",
    "path": "/api/v1/notification-rules",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/notification-rules/{id}",
    "summary": ""
   },
   {
    "method": "PUT",
    "path": "/api/v1/notification-rules/{id}",
    "summary": ""
   },
   {
    "method": "DELETE",
    "path": "/api/v1/notification-rules/{id}",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/reactors",
    "summary": ""
   },
   {
    "method": "POST",
    "path": "/api/v1/reactors",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/reactors/{id}",
    "summary": ""
   },
   {
    "method": "PUT",
    "path": "/api/v1/reactors/{id}",
    "summary": ""
   },
   {
    "method": "DELETE",
    "path": "/api/v1/reactors/{id}",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/reactors/events",
    "summary": "Served rather than documented so an admin UI, an SDK generator and an operator all read the same list the dispatcher enforces."
   },
   {
    "method": "GET",
    "path": "/api/v1/webhooks",
    "summary": ""
   },
   {
    "method": "POST",
    "path": "/api/v1/webhooks",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/webhooks/{id}",
    "summary": ""
   },
   {
    "method": "PUT",
    "path": "/api/v1/webhooks/{id}",
    "summary": ""
   },
   {
    "method": "DELETE",
    "path": "/api/v1/webhooks/{id}",
    "summary": ""
   }
  ]
 },
 {
  "id": "api-provisioning",
  "label": "Provisioning",
  "blurb": "SCIM provisioning tokens, and the outbound SCIM targets AXIAM pushes users and groups to. The SCIM 2.0 endpoints themselves are served under `/scim/v2`.",
  "operations": [
   {
    "method": "GET",
    "path": "/api/v1/scim-targets",
    "summary": ""
   },
   {
    "method": "POST",
    "path": "/api/v1/scim-targets",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/scim-targets/{id}",
    "summary": ""
   },
   {
    "method": "PUT",
    "path": "/api/v1/scim-targets/{id}",
    "summary": "A **replacement**: an omitted optional member takes its default, except the credential, which absent keeps."
   },
   {
    "method": "DELETE",
    "path": "/api/v1/scim-targets/{id}",
    "summary": "The target, its link rows and its delivery state."
   },
   {
    "method": "POST",
    "path": "/api/v1/scim-targets/{id}/reconcile",
    "summary": "Start a reconciliation now."
   },
   {
    "method": "GET",
    "path": "/api/v1/scim-tokens",
    "summary": ""
   },
   {
    "method": "POST",
    "path": "/api/v1/scim-tokens",
    "summary": ""
   },
   {
    "method": "DELETE",
    "path": "/api/v1/scim-tokens/{id}",
    "summary": "Revokes rather than deletes: the row is what lets an operator later answer \"was this credential still live on the day of the incident?\", and a deleted row answers nothing."
   }
  ]
 },
 {
  "id": "api-shared-signals",
  "label": "Shared signals",
  "blurb": "Shared Signals Framework streams: the management API that registers a receiver, and the receiver protocol the receiver itself calls.",
  "operations": [
   {
    "method": "GET",
    "path": "/.well-known/ssf-configuration",
    "summary": "",
    "public": true
   },
   {
    "method": "GET",
    "path": "/.well-known/ssf-configuration/t/{tenant_id}",
    "summary": "",
    "public": true
   },
   {
    "method": "GET",
    "path": "/api/v1/tenants/{tenant_id}/ssf/streams",
    "summary": ""
   },
   {
    "method": "POST",
    "path": "/api/v1/tenants/{tenant_id}/ssf/streams",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/tenants/{tenant_id}/ssf/streams/{stream_id}",
    "summary": ""
   },
   {
    "method": "PUT",
    "path": "/api/v1/tenants/{tenant_id}/ssf/streams/{stream_id}",
    "summary": ""
   },
   {
    "method": "DELETE",
    "path": "/api/v1/tenants/{tenant_id}/ssf/streams/{stream_id}",
    "summary": ""
   },
   {
    "method": "POST",
    "path": "/ssf/v1/poll/{stream_id}",
    "summary": "The receiver's token, as on the stream API, and the same single `404` for a stream that is not its own."
   },
   {
    "method": "GET",
    "path": "/ssf/v1/status",
    "summary": ""
   },
   {
    "method": "POST",
    "path": "/ssf/v1/status",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/ssf/v1/stream",
    "summary": ""
   },
   {
    "method": "POST",
    "path": "/ssf/v1/stream",
    "summary": ""
   },
   {
    "method": "PUT",
    "path": "/ssf/v1/stream",
    "summary": ""
   },
   {
    "method": "PATCH",
    "path": "/ssf/v1/stream",
    "summary": ""
   },
   {
    "method": "DELETE",
    "path": "/ssf/v1/stream",
    "summary": ""
   },
   {
    "method": "POST",
    "path": "/ssf/v1/verify",
    "summary": ""
   }
  ]
 },
 {
  "id": "api-network-access",
  "label": "Network access",
  "blurb": "Network segments and the RADIUS reply profile each owns: the reserved `/network` subtree of the resource tree, what a device placed on a segment is given, and the tenant's cap on its Session-Timeout. `POST /api/v1/network/decide` is the placement decision FreeRADIUS asks for, over mTLS with a token bound to its own certificate; it is not SDK surface.",
  "operations": [
   {
    "method": "POST",
    "path": "/api/v1/network/decide",
    "summary": "The RADIUS placement decision FreeRADIUS asks for once per EAP-TLS authentication (RADIUS Live profile)."
   },
   {
    "method": "GET",
    "path": "/api/v1/network/policy",
    "summary": "The tenant's `Session-Timeout` cap."
   },
   {
    "method": "PUT",
    "path": "/api/v1/network/policy",
    "summary": "A **replacement** of the tenant's `Session-Timeout` cap, conditional on `version`."
   },
   {
    "method": "GET",
    "path": "/api/v1/network/profiles",
    "summary": ""
   },
   {
    "method": "POST",
    "path": "/api/v1/network/profiles",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/network/profiles/{segment_id}",
    "summary": ""
   },
   {
    "method": "PUT",
    "path": "/api/v1/network/profiles/{segment_id}",
    "summary": "A **replacement** of the segment's profile, conditional on the profile's `version` and the segment's."
   },
   {
    "method": "DELETE",
    "path": "/api/v1/network/profiles/{segment_id}",
    "summary": "No profile means the segment is not a placement candidate, so the delete removes every device placed on it: the write gate asks `network:profiles_write` (H1) and the placing right, `network:grant` on the segment (and on `/network/quarantine/<site>` for a quarantine segment), and refuses a caller that may join the segment (H6)."
   },
   {
    "method": "GET",
    "path": "/api/v1/network/segments",
    "summary": ""
   },
   {
    "method": "POST",
    "path": "/api/v1/network/segments",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/network/segments/{id}",
    "summary": ""
   },
   {
    "method": "PUT",
    "path": "/api/v1/network/segments/{id}",
    "summary": "A **replacement** of the envelope, conditional on `version`."
   },
   {
    "method": "DELETE",
    "path": "/api/v1/network/segments/{id}",
    "summary": "The segment, **its reply profile** and its resource node, in one transaction."
   }
  ]
 },
 {
  "id": "api-audit-operations",
  "label": "Audit & operations",
  "blurb": "The append-only trail, and the endpoints a monitor reads.",
  "operations": [
   {
    "method": "GET",
    "path": "/api/v1/audit-logs",
    "summary": ""
   },
   {
    "method": "GET",
    "path": "/api/v1/audit-logs/system",
    "summary": "Returns audit entries for unauthenticated/system requests (nil tenant_id)."
   },
   {
    "method": "GET",
    "path": "/api/v1/audit-logs/system/verify",
    "summary": "As `GET /api/v1/audit-logs/verify`, for the system entries of the caller's organization, with the access rules of `GET /api/v1/audit-logs/system`."
   },
   {
    "method": "GET",
    "path": "/api/v1/audit-logs/verify",
    "summary": "Compares the tenant's audit log with its signatures: names every signed entry that was changed or deleted, every entry that was inserted, and every signed batch that was changed or removed."
   },
   {
    "method": "GET",
    "path": "/health",
    "summary": "Also states the deployment profile (`full` | `minimal`) and, in `minimal`, what that profile does not provide.",
    "public": true
   },
   {
    "method": "GET",
    "path": "/health/jobs",
    "summary": "Always 200, including when a job is stalled, and that is deliberate.",
    "public": true
   },
   {
    "method": "GET",
    "path": "/ready",
    "summary": "",
    "public": true
   }
  ]
 }
];
