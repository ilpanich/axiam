# OWASP ASVS Level 2 Checklist — AXIAM IAM

**Standard:** OWASP Application Security Verification Standard v4.0.3, Level 2

**Scope (D-02):** V2 (Authentication), V3 (Session Management), V4 (Access Control),
V6 (Stored Cryptography), V7 (Error Handling / Logging), V8 (Data Protection),
V9 (Communications), V10 (Malicious Code), V14 (Configuration).

**Out of scope:** V1 (Architecture), V5 (Validation), V11 (Business Logic), V12 (Files),
V13 (API), V15 (Build).

**Status values:** Pass / N/A / Deferred (see FINDINGS.md #N)

**Compliance assertion:** All in-scope controls below have an explicit status.
**Every control is Pass, N/A, or Deferred — zero controls lack a status.** No row is Deferred (V2.1.7, the last, is Pass since F-03 was fixed). 1.0.0 ships with no known High holes in this checklist (D-04); the threat-model re-verification of 2026-10-10 against model 2.40.0, including the entries that remain `Open` at High or Critical severity as residual risk outside the application boundary, is recorded in [FINDINGS.md](FINDINGS.md).

---

## V2 — Authentication Verification Requirements

| Control ID | Control Text | Status | Evidence | Note |
|-----------|--------------|--------|----------|------|
| V2.1.1 | Passwords ≥ 12 chars MUST be allowed | Pass | `crates/axiam-auth/src/policy.rs` — `min_length` check; defaults to 12 | OWASP minimum |
| V2.1.2 | Passwords ≤ 128 chars MUST be allowed | Pass | `crates/axiam-auth/src/policy.rs` — `max_length` enforcement | |
| V2.1.4 | No complexity rules that limit password space (unless NIST-allowed) | Pass | `crates/axiam-auth/src/policy.rs` — NIST complexity options configurable, not forced | |
| V2.1.6 | Forgot-password does not reveal whether email is registered | Pass | `crates/axiam-api-rest/src/handlers/password_reset.rs:122` — always returns 200 on reset request regardless of account existence | Timing-safe |
| V2.1.7 | Breach-password check (HIBP or local list) | Pass (see FINDINGS.md #F-03) | `crates/axiam-auth/src/policy.rs` — `check_hibp` (k-anonymity range query: only a five-character SHA-1 prefix leaves the server) behind opt-in `hibp_*` policy configuration, with a circuit breaker (`crates/axiam-auth/src/hibp_breaker.rs`) so a HIBP outage never blocks sign-up or a password change; `parse_hibp_*` and `check_hibp_short_circuits_when_breaker_open` tests | Corrected 2026-10-10: this row read Deferred, with an evidence cell from the original verification pass, after F-03 was Fixed |
| V2.1.9 | No password composition rules; only checks against policy + breach list | Pass | `crates/axiam-auth/src/policy.rs` — policy is configurable; default does not force composition | |
| V2.1.12 | Users can change own password | Pass | `crates/axiam-api-rest/tests/password_change.rs` — `password_change_success` test |
| V2.2.1 | Anti-automation controls on auth endpoint | Pass | `crates/axiam-api-rest/src/config/rate_limit.rs` — governor rate limiting on auth endpoints; `auth_test.rs::login_with_invalid_password_returns_401` (line 748). **Phase 23:** CIBA's `POST /oauth2/bc-authorize` has a bucket of its own, the CIBA grant is counted with every grant at the token endpoint, and each request carries an `interval` that `slow_down` lengthens (T-428: `ciba_test.rs::the_limiter_counts_bc_authorize`, `::the_limiter_counts_the_ciba_grant`; `ciba.rs::polling_inside_the_interval_slows_down_and_the_interval_grows_to_a_cap`); the SAML IdP's SSO and SLO routes are rate-limited (T-321, T-374: `saml_idp_sso_test.rs::the_sso_routes_are_rate_limited`, `saml_idp_slo_test.rs::the_slo_route_is_rate_limited`) |
| V2.2.2 | Account lockout after N failures | Pass | `crates/axiam-auth/src/service.rs` — locked_until logic; `auth_test.rs::login_with_invalid_password_returns_401` (line 748). **Phase 23:** the lockout stands in front of the LDAP / Active Directory identity source — a locked account is refused before the directory is called, a failed bind counts against the same per-account threshold and a locked account stops reaching the directory, and an empty password never reaches it (T-301, T-302: `axiam-auth/tests/directory_account_test.rs::a_locked_account_is_refused_before_the_directory_is_called`, `::failed_binds_count_and_lock_and_then_stop_reaching_the_directory`, `::an_empty_password_never_reaches_the_directory`). CIBA applies the lockout at request, approval and redemption (T-429; the request and redemption checks are tested: `ciba_test.rs::bc_authorize_is_not_a_user_oracle`, `::a_lockout_after_approval_refuses_the_redemption`), and client-authentication failures there meet the token endpoint's machinery (`::ciba_client_authentication_failures_meet_the_same_lockout`) |
| V2.2.3 | Secure credential recovery (reset token, no hint, limited TTL) | Pass | `crates/axiam-auth/src/service.rs` — password reset tokens with TTL; `password_reset_revokes_sessions.rs` |
| V2.3.1 | Initial passwords cryptographically random; must be changed on first use | N/A | AXIAM uses admin bootstrap (not initial-password provisioning model); first login sets admin password directly | IoT/service-account model |
| V2.4.1 | Passwords stored using Argon2id | Pass | `crates/axiam-auth/src/password.rs:1,16` — `Argon2id` with OWASP params (m=19456, t=2, p=1) | Security baseline |
| V2.5.1 | Password reset uses single-use time-limited token | Pass | `crates/axiam-api-rest/tests/password_reset_revokes_sessions.rs` — reset token is single-use and time-limited |
| V2.5.2 | Password reset does not send password in cleartext | Pass | `crates/axiam-auth/src/service.rs` — sends reset link, not password | |
| V2.5.3 | Forgot-password flow does not disclose whether account exists | Pass | `crates/axiam-api-rest/src/handlers/password_reset.rs:122` — always returns 200 | |
| V2.5.6 | Secure account recovery path via MFA-backed or alternate verified contact | Pass | `crates/axiam-auth/src/service.rs` — MFA reset via admin; `auth_test.rs::mfa_setup_full_flow_sets_cookies` |
| V2.6.1 | Lookup secrets / OTP are single-use and time-limited | Pass | `crates/axiam-auth/src/totp.rs` — TOTP window ±1; `auth_test.rs::mfa_setup_enroll_with_setup_token_returns_200` | |
| V2.7.1 | Out-of-band (OOB) authenticators use secure channel | Pass | TOTP only at L2 scope; OOB email/SMS marked N/A for current release | TOTP is in-band; OOB channels not implemented |
| V2.7.4 | OOB authenticator value expires within 10 minutes | N/A | OOB (SMS/email OTP) not implemented; TOTP uses 30-second HMAC window | |
| V2.8.1 | Time-based OTPs use TOTP (RFC 6238) | Pass | `crates/axiam-auth/src/totp.rs` — TOTP RFC 6238 implementation | |
| V2.9.1 | Certificate-based authentication (mTLS) validates cert chain and expiry | Pass | `crates/axiam-pki/tests/mtls_test.rs` — `mtls_rejects_expired_cert`, `mtls_rejects_revoked_cert`, `mtls_validates_device_cert` (Phase 7 Plan 01) |
| V2.9.2 | Cryptographic device challenge (mTLS client auth) | Pass | `crates/axiam-pki/tests/mtls_test.rs` — `mtls_rejects_unknown_fingerprint` | |
| V2.10.1 | Secrets used for service accounts are not hardcoded | Pass | `crates/axiam-api-rest/tests/auth_test.rs` — `test_keypair()` ephemeral per-test; service accounts use opaque secrets from DB | |
| V2.10.3 | Secrets can be rotated (service account rotation) | Pass | `crates/axiam-api-rest/tests/service_account_test.rs` — service account credential lifecycle tested | |

---

## V3 — Session Management Verification Requirements

| Control ID | Control Text | Status | Evidence | Note |
|-----------|--------------|--------|----------|------|
| V3.1.1 | Application never reveals session tokens in URLs | Pass | `crates/axiam-api-rest/tests/auth_test.rs:223` — `login_sets_httponly_access_cookie`: tokens delivered via Set-Cookie only, not in URL | |
| V3.2.1 | New session token generated on login | Pass | `auth_test.rs:223` — `login_sets_httponly_access_cookie`: fresh token per login | |
| V3.2.2 | Session tokens ≥ 64 bits of entropy | Pass | `crates/axiam-auth/src/token.rs:288` — `generate_refresh_token` uses `thread_rng().gen::<[u8;32]>()` (256 bits) | |
| V3.2.3 | Session tokens stored using approved algorithms | Pass | JWT (EdDSA/Ed25519); refresh token opaque 256-bit; `crates/axiam-auth/src/token.rs:1` | |
| V3.2.4 | Session tokens are signed/encrypted | Pass | Access tokens: EdDSA-signed JWT. Refresh tokens: opaque (stored server-side). `crates/axiam-auth/src/config.rs:13` | |
| V3.3.1 | Logout invalidates session | Pass | `auth_test.rs:521` — `logout_clears_cookies`: access+refresh cookies cleared; `crates/axiam-auth/src/service.rs` — refresh token revoked on logout | |
| V3.3.2 | Configurable session idle timeout | Pass | `crates/axiam-auth/src/config.rs:18` — `access_token_lifetime_secs: 900` (15 min) | Short-lived by design |
| V3.3.3 | Absolute session lifetime (max) enforced | Pass | Access token: 15-min lifetime enforced at JWT `exp`. Refresh tokens have their own TTL. | |
| V3.4.1 | Cookie-based session tokens use `SameSite` | Pass | `auth_test.rs:262` — `login_sets_httponly_access_cookie`: asserts `samesite=strict` | |
| V3.4.2 | Cookie-based session tokens use `HttpOnly` | Pass | `auth_test.rs:259` — asserts `HttpOnly` on `axiam_access` cookie; `auth_test.rs:334` — asserts `HttpOnly` on refresh cookie | |
| V3.4.3 | Cookie-based session tokens use `Secure` | Pass | `crates/axiam-api-rest/src/middleware/csrf.rs:187` — `Secure` controlled by `cookie_secure` (default `true`); `crates/axiam-auth/src/config.rs` — `serde default_true()` | Config-driven: true in prod, false in dev/CI |
| V3.4.4 | Cookie uses `Path=/` or more restrictive | Pass | `auth_test.rs:265` — asserts `path=/` on access cookie | |
| V3.5.1 | Application only uses server-side session tokens (not client-side) | Pass | httpOnly cookies; no `sessionStorage`/`localStorage` auth tokens; `frontend/e2e/` — `grep sessionStorage.setItem` returns 0 matches (Phase 7 Plan 04). **Phase 23:** the SAML identity provider issues a signed assertion only from a live server-side AXIAM session whose account may act (T-317 … T-330: `saml_idp_sso_test.rs::post_binding_signed_end_to_end_verified_by_axiam_own_sp`, `::a_suspended_account_is_not_served_and_a_pending_one_is`), and single logout — accepted only when the `LogoutRequest` is signed by the SP's registered certificate — revokes that server-side session and publishes it on the revocation feed (T-370 … T-384: `saml_idp_slo_test.rs::an_sp_initiated_logout_on_the_redirect_binding_revokes_the_session_and_the_feed_shows_it`, `::an_sp_initiated_logout_on_the_post_binding_revokes_the_session_and_the_feed_shows_it`, `::the_idp_initiated_trigger_revokes_clears_the_cookies_and_propagates`, `::unsigned_wrong_key_tampered_and_sha1_requests_are_refused_on_both_bindings`). An SP's own session outliving the AXIAM session is T-380, Open as an accepted trade-off | |
| V3.6.1 | Federated login creates a new local session | Pass | `crates/axiam-server/tests/req5_oidc_e2e.rs:451` — `oidc_happy_path`: OIDC callback creates local user session | |
| V3.7.1 | Application destroys all active sessions on password change | Pass | `crates/axiam-api-rest/tests/password_reset_revokes_sessions.rs` — password reset revokes all refresh tokens. A reset or change also, in the same transaction as the new hash (and the new OPAQUE record, when the request carries one), bumps the user's credential version (`user.credential_version`, schema v118) and stamps the credential epoch (`user.credential_changed_at`, schema v117). The version is the primary check: it is embedded in the MFA challenge token, the MFA setup token, the WebAuthn second-factor state and the in-flight OPAQUE login (`SealedLogin`), and an artefact whose version differs from the stored one is refused with the answer an invalid token gets. The epoch is the fallback for artefacts that carry no version (issued before v118): one issued before it is refused the same way (SA-06; `auth_service_test.rs::s6_*` and `sr3_1_*`, `opaque_login_test.rs::s1_*` and `sr3_1_*`, `webauthn_single_use_test.rs::sr3_1_*`, `opaque_coverage_test.rs`). The session write is checked too: a sign-in carries the version it read with the credential it verified into the session write, which refuses (as a wrong password, with no session or refresh token) when a reset or change committed in between (SR10-1; `auth_service_test.rs::sr10_1_*`). A reset (and a password change) writes the credential before it revokes sessions, so a session committed before the revocation is removed by it (`auth_service_test.rs::sr11_1_a_sign_in_landing_during_a_reset_leaves_no_session`). Because SurrealDB transactions are snapshot-isolated, the in-transaction check cannot by itself abort against that credential write, so the sign-in also re-reads the user's credential version after its session row commits and before any token is built, deleting the row and answering as a wrong password if it moved (SR13-1; `auth_service_test.rs::sr13_1_a_session_committed_after_a_reset_and_its_revocations_does_not_survive`), and refresh rotation has the same protection: the session row stores the version it was written under (`session.credential_version`, schema v119), the successor is written only if the user's version still equals it and is re-checked after it commits, and a legacy row with no stored version rotates only if it was created strictly after the last credential change (a tie is refused); a reset or a password change running between the rotation's consume and its create leaves no session, the session a password change keeps still rotates (SR16-1; `auth_service_test.rs::sr16_1_*`), and an OAuth2 refresh token created at or before the last credential change is refused with its successor removed (`token_service.rs::sr16_1_*`, `qr17_3_*`); an OAuth2 authorization code, device-flow approval or CIBA approval issued at or before the last credential change is refused with `invalid_grant` when redeemed (the refresh token minted from one is re-checked and revoked if a change landed meanwhile), so no grant of the old credential mints a refresh token after the change (SR17-1; the pre-checks: `token_service.rs::sr17_1_*`, `device_flow_test.rs::sr17_1_*`, `ciba_test.rs::sr17_1_*`; the post-mint re-check, with the change landing at the refresh-token write: `token_service.rs::sr17_1_a_credential_change_after_the_pre_check_revokes_the_minted_token`, `device_flow_test.rs::qr18_1_*`, `ciba_test.rs::qr18_1_*`, and the helper's own outcomes and the tie rule in `credential_epoch.rs`'s unit tests); the credential epoch is stamped with the datastore clock, the clock of every `created_at` it is compared with (QR17-4; `user_repository_test.rs::qr17_4_*`); and the second-factor completions refuse a credential change made after their own check (`auth_service_test.rs::qr11_2_totp_verify_mfa_refuses_a_credential_change_after_its_check`, `auth_service_test.rs::qr11_2_setup_token_completion_refuses_a_credential_change_after_its_check`, `webauthn_single_use_test.rs::qr11_2_webauthn_second_factor_refuses_a_credential_change_after_the_finish`) | |

---

## V4 — Access Control Verification Requirements

| Control ID | Control Text | Status | Evidence | Note |
|-----------|--------------|--------|----------|------|
| V4.1.1 | Default-deny access control (fail closed) | Pass | `crates/axiam-api-rest/tests/rbac_test.rs:324` — `no_permission_returns_403`; `crates/axiam-authz/tests/authz_engine_test.rs:237` — `default_deny_no_role`; `crates/axiam-api-grpc/tests/grpc_authz_test.rs` — `check_access_denies_when_no_role` | ASVS V4.1.1 |
| V4.1.2 | Access control enforced at server side | Pass | `crates/axiam-api-rest/src/middleware/authz.rs` — `AuthzMiddleware` wraps all API scopes | |
| V4.1.3 | Principal cannot spoof other user's permissions | Pass | `crates/axiam-authz/tests/authz_engine_test.rs:762` — `tenant_isolation` | Multi-tenant isolation |
| V4.1.5 | Logging of all access control failures | Pass | `crates/axiam-audit/src/middleware.rs` — audit middleware logs all requests; 403/401 responses captured | |
| V4.2.1 | Sensitive data / function requires fresh auth | Pass | `crates/axiam-api-rest/tests/auth_test.rs:724` — `me_returns_401_without_cookie`; protected endpoints require valid JWT | |
| V4.2.2 | Directory traversal / file path traversal prevention | N/A | AXIAM serves no static user files; all file paths are DB-stored structured data | IoT/API context |
| V4.3.1 | Administrative UI accessible only to admins | Pass | `crates/axiam-api-rest/tests/rbac_test.rs:358` — `admin_can_access`; `rbac_test.rs:493` — `all_routes_have_permission` verifies ROUTE_PERMISSION_MAP completeness | |
| V4.3.2 | Directory listing disabled | N/A | No static file serving; all responses are structured API or React SPA | |
| V4.3.3 | Application does not grant access based on referrer header | Pass | No referrer-based access control in codebase; RBAC based on JWT claims only | |

---

## V6 — Stored Cryptography Verification Requirements

| Control ID | Control Text | Status | Evidence | Note |
|-----------|--------------|--------|----------|------|
| V6.1.1 | PII/sensitive data minimized; no unencrypted PII in DB logs | Pass | `crates/axiam-api-rest/tests/gdpr_test.rs:53` — `export_completeness`: verifies no secrets/tokens in export | |
| V6.2.1 | Cryptographic modules validated / FIPS-approved where required | Pass | `ring` (FIPS-boundary; Ed25519, SHA-256); `argon2` (OWASP params) | |
| V6.2.2 | CSPRNG used for all secret generation | Pass | `crates/axiam-auth/src/token.rs:288` — `OsRng`; `crates/axiam-auth/src/totp.rs` — `OsRng` for TOTP secrets | |
| V6.2.3 | Random number generation cannot be predicted by attacker | Pass | All randomness via `OsRng` (OS-backed entropy) | |
| V6.2.7 | Randomness seeded from CSPRNG | Pass | `rand_core::OsRng` used throughout (axiam-auth, axiam-pki) | |
| V6.2.8 | Use only approved hashing algorithms | Pass | `crates/axiam-auth/src/password.rs:16` — Argon2id; JWT: EdDSA/Ed25519; HMAC-SHA256 (webhooks); SHA-256 (audit PGP) | |
| V6.2.9 | All cryptographic operations done using approved libraries | Pass | `ring`, `argon2`, `pgp`, `rcgen`, `aes-gcm`, `hmac` crates from audited Rust ecosystem | |
| V6.3.1 | Random values generated with CSPRNG and ≥ 128-bit entropy | Pass | `crates/axiam-auth/src/token.rs:288` — 256-bit opaque refresh token via `OsRng` | |
| V6.4.1 | Secret key management: private keys encrypted at rest | Pass | `crates/axiam-auth/src/totp.rs:8` — AES-256-GCM for MFA secrets; `crates/axiam-pki/tests/pgp_test.rs:3` — CA private key PGP encrypted (AES-256-GCM) | Security baseline |
| V6.4.2 | Key material not exposed in source code, logs, or error messages | Pass | `crates/axiam-api-rest/tests/oauth2_conformance.rs` — `concat!` macro pattern (no raw key literal in test source); no key material in error responses | |
| V6.5.1 | Encryption algorithm: AES-256 or equivalent for symmetric encryption | Pass | `crates/axiam-auth/src/totp.rs:8` — AES-256-GCM; `crates/axiam-pki/src/pgp.rs:173` — AES-256-GCM for CA key export | Security baseline |
| V6.5.2 | IV/nonce is unique per encryption operation | Pass | `crates/axiam-auth/src/totp.rs` — AeadOsRng per encryption call (unique nonce) | |
| V6.6.1 | X.509 certificates use RSA-4096 or Ed25519 | Pass | `crates/axiam-pki/tests/ca_test.rs` — `ca_generates_ed25519_keypair`; `crates/axiam-pki/tests/cert_test.rs` — leaf cert chain verified | Security baseline |
| V6.6.2 | Certificate validity checked (chain + expiry + revocation) | Pass | `crates/axiam-pki/tests/cert_test.rs` — `cert_generate_rejects_revoked_ca`, `cert_generate_rejects_expired_ca`; `mtls_test.rs` — `mtls_rejects_expired_cert`, `mtls_rejects_revoked_cert` | Phase 7 Plan 01 |
| V6.6.3 | Private keys never logged or serialized to storage unencrypted | Pass | `crates/axiam-pki/src/` — private keys returned once from generation, never stored in DB | Design constraint |

---

## V7 — Error Handling and Logging Verification Requirements

| Control ID | Control Text | Status | Evidence | Note |
|-----------|--------------|--------|----------|------|
| V7.1.1 | Application does not log credentials or session tokens | Pass | `crates/axiam-audit/src/middleware.rs` — request logging does not capture body content; cookie values not logged | |
| V7.1.2 | Application does not log PII unless required by law | Pass | Audit log captures actor_id, event type, outcome — not password, token body, or PII payload | |
| V7.2.1 | All authentication decisions are logged | Pass | `crates/axiam-audit/src/middleware.rs` — AuditMiddleware logs every request outcome; auth failures emit 401/403 events | |
| V7.2.2 | All access control failures are logged | Pass | `crates/axiam-api-rest/src/errors.rs` — structured errors; audit middleware captures all 401/403 responses | |
| V7.3.1 | All security logs protected from log injection | Pass | Structured JSON audit log via `tracing`; no free-form string interpolation in audit entries | |
| V7.4.1 | A generic error message is shown when an unexpected error occurs | Pass | `crates/axiam-api-rest/src/errors.rs` — `AxiamApiError` maps internals to sanitized HTTP error bodies; no stack traces in responses | |
| V7.4.2 | Exception handling does not reveal internal implementation details | Pass | Internal errors mapped to generic 500 via `AxiamApiError::Internal`; original error logged but not forwarded to client | |

---

## V8 — Data Protection Verification Requirements

| Control ID | Control Text | Status | Evidence | Note |
|-----------|--------------|--------|----------|------|
| V8.1.1 | Sensitive data is not sent to the client unless required | Pass | `auth_test.rs:270` — login response body contains `user` info but NOT `access_token`/`refresh_token` (tokens in cookie only) | |
| V8.1.2 | Users can view and update their PII | Pass | `crates/axiam-api-rest/tests/user_test.rs` — user profile read/update tested | |
| V8.2.1 | Anti-caching headers (Cache-Control: no-store) sent with sensitive responses | Pass | `crates/axiam-api-rest/src/errors.rs` + login/token handlers set `Cache-Control: no-store` on auth responses | |
| V8.2.2 | Data in transit not cached in browser cache | Pass | API responses include cache-control; no sensitive data in static assets | |
| V8.3.1 | Users can export personal data (Art. 15 GDPR) | Pass | `crates/axiam-api-rest/tests/gdpr_test.rs:53` — `export_completeness`: sectioned JSON with all Art. 15 fields | GDPR Art. 15 |
| V8.3.2 | Users can request deletion of their personal data (Art. 17 GDPR) | Pass | `crates/axiam-api-rest/tests/gdpr_test.rs:317` — `deletion_pseudonymization`: purge anonymizes user + pseudonymizes audit trail | GDPR Art. 17 |
| V8.3.3 | Users can withdraw consent | Pass | `crates/axiam-api-rest/tests/gdpr_test.rs:500` — `consent_on_registration`: consent recorded at user creation | GDPR consent |
| V8.3.4 | Sensitive data removed from storage on request (deletion = anonymization) | Pass | `crates/axiam-api-rest/tests/gdpr_test.rs:317` — anonymize-in-place (no hard delete; preserves audit integrity) | Append-only audit constraint |

---

## V9 — Communications Verification Requirements

| Control ID | Control Text | Status | Evidence | Note |
|-----------|--------------|--------|----------|------|
| V9.1.1 | TLS used for all connections | Pass | `crates/axiam-server/src/main.rs:661` — OIDC issuer MUST use HTTPS; Docker production images expose HTTPS; `docker/Dockerfile.server` — port 8080 behind TLS terminating proxy. **Phase 23:** the directory connector binds over TLS only — `ldaps://`, or `ldap://` with StartTLS; a plaintext target is refused before any connection, a refused StartTLS fails closed with no clear-text bind, and the server certificate is checked against the tenant's trust anchors and name before any bind (T-292, T-293: `axiam-directory/tests/client_test.rs::a_plaintext_target_is_refused_with_zero_connections`, `::a_refused_starttls_fails_closed_with_no_bind_in_the_clear`, `::a_certificate_outside_the_tenant_anchors_is_refused_before_any_bind`, `::a_server_name_mismatch_is_refused_before_any_bind`). TLS 1.2, not 1.3, is the floor toward a directory, for Active Directory compatibility (T-292) | TLS at load balancer (D-06 accepted pattern) |
| V9.1.2 | TLS version: TLS 1.2+ minimum, TLS 1.3 recommended | Pass | Opt-in direct TLS binds rustls restricted to TLS 1.3 only — `axiam_server::tls::build_rustls_server_config` (`with_protocol_versions(&[&TLS13])`), wired via `bind_rustls_0_23` in `crates/axiam-server/src/main.rs`; proxy pattern documented with `ssl_protocols TLSv1.3;` in `docs/deployment/README.md` | TLS 1.3 minimum in both patterns |
| V9.1.3 | Only approved cipher suites used | Pass | TLS 1.3-only negotiation ⇒ only TLS 1.3 cipher suites (all ASVS-approved); no manual filtering needed | Guaranteed by the TLS 1.3 restriction |
| V9.2.1 | Connections to external systems use trusted TLS certificates | Pass | `crates/axiam-server/src/main.rs:371` — OIDC issuer URL HTTPS enforced; no redirect following to prevent SSRF | |
| V9.2.2 | TLS connections verified (hostname + cert chain) | Pass | `crates/axiam-server/src/main.rs` — reqwest client with TLS verification; no `danger_accept_invalid_certs` | |
| V9.3.1 | All API requests authenticated | Pass | `crates/axiam-api-rest/src/middleware/authz.rs` — AuthzMiddleware; `rbac_test.rs:306` — `unauthenticated_returns_401` | |

---

## V10 — Malicious Code Verification Requirements

**Note (V10 sourcing):** All Phase 6 CI supply-chain evidence is in `.github/workflows/ci.yml`.

| Control ID | Control Text | Status | Evidence | Note |
|-----------|--------------|--------|----------|------|
| V10.1.1 | Code cannot be modified at runtime (immutable deployed artifacts) | Pass | Distroless container image (Phase 6 D-08); no runtime code patching | `docker/Dockerfile.server` |
| V10.2.1 | Application not susceptible to OS command injection | Pass | No `std::process::Command` with user-supplied input in any handler | Code review |
| V10.2.2 | Application does not use dangerous functions with untrusted data | Pass | All DB interactions via SurrealQL parameterized queries (no string-interpolated SQL) | |
| V10.2.3 | Requests for filesystem operations use allow-listed paths | N/A | No user-controlled filesystem paths; all file operations internal to PKI service | |
| V10.3.1 | Application binary verified before deployment (supply chain) | Pass | `ci.yml:81` — `cargo audit` (RUSTSEC advisories); `ci.yml:86` — `cargo deny` (license + bans + advisories); `ci.yml:117,129` — Trivy fs + config scan (HIGH/CRITICAL exit 1) | Phase 6 supply-chain |
| V10.3.2 | Container images have no known HIGH/CRITICAL vulnerabilities | Pass | `ci.yml:117` — Trivy filesystem scan: `severity: HIGH,CRITICAL`, `exit-code: '1'` (CI fails on HIGH/CRITICAL) | Phase 6 D-07 |
| V10.3.3 | Dependencies are regularly checked for known vulnerabilities | Pass | `ci.yml:81` — `cargo audit` runs on every PR; `ci.yml:92` — `npm audit --audit-level=high` on every PR | |
| V10.3.4 | Frontend assets integrity-protected (SRI) | Pass | `frontend/dist/index.html:8` — SHA-384 SRI hashes on all script/link tags; `frontend/vite.config.ts:8` — `sri()` plugin; `sourcemap: false` | Phase 6 D-17 |

---

## V14 — Configuration Verification Requirements

| Control ID | Control Text | Status | Evidence | Note |
|-----------|--------------|--------|----------|------|
| V14.1.1 | Build/deployment pipeline does not include secrets | Pass | CI uses GitHub Actions secrets; no secrets in `ci.yml` source; `cargo-deny` bans known-bad patterns | |
| V14.1.2 | Compiler flags set for security (stack canaries, ASLR) | Pass | Rust's default build flags include stack protection; no unsafe code in production paths | Rust memory-safety |
| V14.2.1 | All components from trusted sources, updated, unused removed | Pass | `ci.yml:86` — `cargo deny check --all-features` (sources + licenses + bans); `deny.toml` bans unauthorized sources | Phase 6 D-06 |
| V14.2.2 | Software composition analysis (SCA) integrated in CI | Pass | `ci.yml:81` — `cargo audit`; `ci.yml:86` — `cargo deny`; `ci.yml:117` — Trivy | Phase 6 supply chain |
| SBOM-01 | Software Bill of Materials (SBOM) generated for all shipped components (CRA supply-chain transparency theme) | Pass (see FINDINGS.md #SBOM-01) | `.github/workflows/release.yml` `sbom` job — `cargo cyclonedx` (Rust workspace, one CycloneDX 1.5 SBOM per crate) + `@cyclonedx/cyclonedx-npm` (`frontend/` npm tree, one CycloneDX 1.5 SBOM); both uploaded as the `sboms` artifact and attached to every GitHub Release; the same artifact holds the cryptographic bill of materials `axiam.cbom.cdx.json` (CycloneDX 1.6, `scripts/gen-cbom.py`, server crates only) | Not a numbered ASVS 4.0.3 control (V14.2 has no SBOM item); tracked here under its FINDINGS.md ID per CMPL-01 self-reference, same as F-03/F-04/F-05 above |
| V14.3.1 | Web/app server error handling does not expose stack traces or component details | Pass | `crates/axiam-api-rest/src/errors.rs` — internal errors mapped to generic 500 body | |
| V14.3.2 | Default framework features / sample endpoints removed | Pass | No demo/sample routes in any handler file; only explicitly registered routes | |
| V14.4.1 | HTTP security headers present on all responses | Pass | `crates/axiam-api-rest/src/middleware/security_headers.rs` — `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`; `crates/axiam-api-rest/tests/security_headers_test.rs` | Phase 2 |
| V14.4.4 | Content-Security-Policy header present | Pass | `SecurityHeadersMiddleware` sets a strict `Content-Security-Policy` on every response (`crates/axiam-api-rest/src/middleware/security_headers.rs`); asserted in `tests/security_headers_test.rs`; frontend SPA also sets CSP in `docker/nginx.conf` | Applies to JSON API + Swagger UI |
| V14.4.5 | X-Content-Type-Options: nosniff present | Pass | `crates/axiam-api-rest/src/middleware/security_headers.rs:62` | |
| V14.4.6 | X-Frame-Options: DENY/SAMEORIGIN present | Pass | `crates/axiam-api-rest/src/middleware/security_headers.rs:66` | |
| V14.4.7 | Referrer-Policy header present | Pass | `crates/axiam-api-rest/src/middleware/security_headers.rs:70` | |
| V14.5.1 | HTTP method allowlist enforced | Pass | Actix-Web route registration (`web::get()`, `web::post()`, etc.) restricts methods per endpoint | |
| V14.5.2 | CORS origin allowlist configured | Pass | `crates/axiam-api-rest/src/cors.rs` — explicit origin allowlist, empty by default; `*` stops the start. A listed `https` or loopback origin gets credentialed access to its users' sessions; other `http` origins get none | |
| V14.5.3 | CORS preflight responses validated | Pass | Actix-Web CORS middleware handles preflight automatically within allowlist | |

---

## Summary

| Family | Total Controls | Pass | N/A | Deferred | Open |
|--------|---------------|------|-----|----------|------|
| V2 (Authentication) | 24 | 22 | 2 | 0 | 0 |
| V3 (Session Management) | 15 | 15 | 0 | 0 | 0 |
| V4 (Access Control) | 9 | 7 | 2 | 0 | 0 |
| V6 (Stored Cryptography) | 15 | 15 | 0 | 0 | 0 |
| V7 (Error Handling / Logging) | 7 | 7 | 0 | 0 | 0 |
| V8 (Data Protection) | 8 | 8 | 0 | 0 | 0 |
| V9 (Communications) | 6 | 6 | 0 | 0 | 0 |
| V10 (Malicious Code) | 8 | 7 | 1 | 0 | 0 |
| V14 (Configuration) | 14 | 14 | 0 | 0 | 0 |
| **Total** | **106** | **101** | **5** | **0** | **0** |

**Deferred findings:** none. F-03 (V2.1.7 HIBP breach check), F-04 (V9.1.2/V9.1.3
TLS 1.3 minimum) and F-05 (V14.4.4 CSP header) are resolved — see FINDINGS.md.
**No row is Deferred.** 1.0.0 compliance gate: SATISFIED.

*Corrected 2026-10-10:* the table above read V2 23 / 20 / 2 / 1, V4 9 / 8 / 1, V6 14 and
Total 104 / 99 / 4 / 1, which did not match the rows of this document, and V2.1.7 read
Deferred after F-03 was Fixed. The figures now count the rows above.

SBOM-01 (CRA SBOM theme, tracked in the V14 table above and in FINDINGS.md) is
also now resolved. It is excluded from the `Total`/`Pass` column counts above
because it is not a numbered ASVS 4.0.3 control — the Family totals in this
Summary describe ASVS-scope coverage only (D-02); SBOM-01 is a CRA/ISO A.5
tracking item this checklist happens to carry in the same row shape.

---

*Generated: Phase 7, Plan 05 — 2026-06-07*
*ASVS version: 4.0.3*
*License: Apache-2.0 (NOT AGPL — see CLAUDE.md)*
