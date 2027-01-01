# Residuals after the 1.9.0 round

What is known and still open when 1.9.0 is done. This is the starting list of the round after it.
Issues: #1163 to #1167, #1175 and #1176; axiam-java-sdk#172; and the older #1109 and #1142.

## 1. Low entries of the audit of 2026-12-16 that concern the server

33 entries were marked LATER in [the triage](security-audit-2026-12-16-hardening-triage.md). On 2026-12-30 each was compared with the code of this
round (by reading, nothing was run). Paths are relative to `crates/` unless they name another directory.

**Resolved, no work left:**

- H-004, the timing of `resend-verification`: the answer no longer waits for the token and the mail
  (`axiam-api-rest/src/handlers/email_verification.rs`, `resend_verification`; test `resend_verification_does_not_wait_for_the_broker`).
- H-108, resumed TLS sessions of a removed certificate authority: all sessions are forgotten when an anchor leaves
  (`axiam-server/src/tls.rs`, `ResumableSessions`; test `a_session_is_not_resumed_after_its_ca_leaves_the_trust_store`).

**Do these two first.** They weigh more than the others:

- **H-088** (#1163): with a custom `external_subject` mapping, token exchange and browser sign-in link one person to two accounts. Disabling one leaves the other.
- **H-112** (#1164): per-address limits count each IPv6 address on its own, so they do not hold for a client that owns a /64 network.

**Open or partly open:**

| Entry | State | Evidence | Effect | Fix | Size | Changes contract, wire or a default |
|---|---|---|---|---|---|---|
| H-005 | OPEN | axiam-api-rest/src/handlers/bootstrap.rs:305 (handler), :597-600 (hash); only an emptiness check on the password | The first administrator can be created with a password the policy would refuse. | Run the policy check before anything is written. | S | yes (error response in OpenAPI text) |
| H-006 | OPEN | axiam-auth/src/webauthn.rs:332 and :1230 always store SecurityKey; the only Passkey writer is a test (:2222) | Synced passkeys are reported as hardware-key sign-ins (amr hwk). | Derive the kind from the authenticator data (backup-eligible flag) or the ceremony. | M | yes (amr value) |
| H-011 | OPEN | axiam-api-rest/src/handlers/oauth2.rs:771-848: cookie session and account are read, tenant status is not | Only a race can matter: suspension deletes the tenant's sessions in the status write's transaction (axiam-db/src/repository/tenant.rs:1256-1260) and the token endpoint refuses the code. | Check tenant_accepts_principals before issuing on the cookie path. | S | no |
| H-012 | PARTLY | New: the cookie hop asks before ending a live session of the requested tenant (axiam-api-rest/src/handlers/oauth2.rs:7290-7305, bad0bbd). Unchanged: axiam-oauth2/src/logout.rs:138-156 IdTokenHint carries no tenant or issuer; oauth2.rs:7110-7137 uses the query's tenant | A hint from tenant A sent with tenant B ends nothing and, if the browser has no live cookie for B, shows "signed out" (cookies cleared) while A's session stays. | Carry tenant/issuer out of the hint and refuse, or render "not signed out", on mismatch. | S | yes (a response changes) |
| H-017 | OPEN | axiam-api-rest/src/handlers/oauth2.rs:3343-3351: replay row keyed by the request's tenant_id | One proof can be recorded once per tenant; grants are tenant-scoped, so no gain. | Key the row without the tenant (or bind the tenant after client authentication). | S | no |
| H-018 | OPEN | axiam-api-rest/src/handlers/oauth2.rs:2820 dpop_from_request runs before client authentication (PAR does it after) | Unauthenticated callers can add short-lived replay rows, bounded by the token route limiter. | Verify first, record the jti after client authentication. | M | no |
| H-021 | OPEN | axiam-auth/src/mfa_methods.rs:212-300: count, delete, re-count | Two concurrent deletes can remove the last factor and switch MFA off (both need step-up). | Do the check and delete in one transaction, or claim the user row. | M | no |
| H-031 | OPEN | justfile:742 defaults trusted proxies to the whole 172.28.80.0/24 | Datastore, broker and Vault containers may state a client address. | Pin frontend and gateway addresses in compose and list only those. | S | yes (deployment default) |
| H-033 | OPEN | .github/workflows/release-opaque.yml:240 builds the web target that is published; :258-276 smoke-tests a separate nodejs build | The published artifact is never executed before release. | Run the round trip against pkg/ (web build) in node or a headless browser. | M | no |
| H-035 | OPEN | axiam-amqp/src/cache_invalidation.rs:352 signs with derive_tenant_key, the same subkey as other AMQP messages (messages.rs:133) | A producer holding a tenant subkey and broker publish rights can force cache flushes (load only). | Separate HKDF domain or key for invalidations. | M | yes (AMQP signing) |
| H-037 | OPEN | axiam-api-grpc/src/services/user.rs:377-397 returns email on self-read with no scope check; REST users.rs:350-368 behaves the same | A token without the email scope can read its own user's email. | Apply the scope rule to both twins, or document it. | S | yes (behaviour) |
| H-062 | OPEN | axiam-db/src/repository/oauth2_registration_token.rs:142-175: single conditional UPDATE with write-conflict retry, no nonce read-back; test api-rest/tests/mcp_authorization_test.rs:1396 v3_an_initial_access_token_survives_concurrent_redemption (in-memory engine) | Single use rests on the engine's conflict detection alone; no race shown. | Add the two-layer claim (transaction plus nonce read-back) used for other single-use rows. | M | no (may need a schema field) |
| H-064 | OPEN | axiam-api-rest/src/cimd.rs:370-373 writes client_id (a URL a stranger chose) into the audit metadata | A stranger-chosen, validated URL appears in the audit viewer. | Store a digest or host only, or length-bound it. | S | no |
| H-067 | OPEN | axiam-federation/src/oidc.rs:955 set_audience only; azp is checked only in native_login.rs | A multi-audience ID token without matching azp is accepted on the browser callback (nonce-bound, back channel). | Require azp == client_id when aud has more than one member. | S | no (stricter only) |
| H-068 | OPEN | test only: axiam-federation/src/saml.rs:3469 nameid_with_interior_comment_parses_to_full_text exists; no CDATA twin | Parser behaviour for split text is not pinned. | Add the CDATA test (needs libxml2). | S | no |
| H-082 | OPEN | axiam-directory/src/dn.rs:364-384 (is_whitespace, to_lowercase), :273-275 (oid. prefix) | Unusual DNs could compare equal under folds the directory does not apply. | ASCII-only folding, or refuse non-ASCII whitespace in mapping DNs. | S | no |
| H-086 | OPEN | axiam-auth/src/service/directory.rs:294 and :595 eq_ignore_ascii_case; axiam-db/src/repository/user.rs:1959 exact; axiam-directory/src/sync.rs:1204 uses the exact read | For a free-text identifier attribute, sign-in and sync can disagree when only the case differs (UUIDs are canonicalised, client.rs:1218-1231). | Compare one way everywhere. | S | no |
| H-088 | OPEN | axiam-federation/src/token_exchange.rs:602 keys on raw claims.sub and ignores attribute_map; browser login keys on the mapped, trimmed subject (oidc.rs:774, core/src/models/federation_claims.rs:297-300) | With a custom external_subject mapping one person gets two accounts; with JIT on, disabling the browser-linked one does not stop the exchange one. Possibly more than "duplicates": consider re-ranking. | Resolve the subject through the same mapping in both doors. | S | yes (which account an exchange resolves to) |
| H-090 | OPEN | axiam-federation/src/token_shape.rs:20-30 markers only; token_exchange.rs:323-348 and audience check core/src/models/federation.rs:744 | A marker-less ID token whose audience is listed in accepted_audiences is accepted as a subject token (configuration dependent). | Refuse aud equal to the provider's login client_id, or require an access-token type per provider. | M | yes (config/default) |
| H-100 | OPEN | axiam-pki/src/ssrf.rs:166-169 matches the host name only | An allow-listed internal host is reachable on any port by every guarded caller. | Accept host:port entries. | M | yes (config format) |
| H-103 | OPEN | axiam-api-rest/src/handlers/org_scope.rs:117-123 loads the home tenant, never compares home.organization_id with user.org_id (the tenant-switch path does, extractors/auth.rs:1371) | Defence in depth only; org_id is set by the server at every mint. | Add the comparison and deny on mismatch. | S | no |
| H-110 | OPEN | axiam-api-rest/src/server.rs:2070-2073, no limiter on /admin/bootstrap | Each unauthenticated request costs one datastore read, unthrottled. | Add the governor and shared limiter. | S | yes (429 in spec) |
| H-112 | OPEN | axiam-api-rest/src/extractors/rate_limit.rs:459 buckets on the full address; gRPC extractor likewise (grpc middleware/rate_limit.rs:208) | An IPv6 client with a /64 gets a fresh bucket per address, so per-IP limits on sign-in and other anonymous routes do not hold (lockout and the Argon2 gate still do). Worth ranking above plain low where IPv6 clients are served. | Mask IPv6 to /64 in the key. | M | yes (limit behaviour) |
| H-113 | OPEN | axiam-amqp/src/authz_consumer.rs:147-172 and audit_consumer.rs:165-180 parse and MAC the whole body with no cap; no broker max_message_size set in docker/k8s config found | A broker publisher can make consumers spend memory and CPU up to the broker's own maximum. | Byte cap before parsing. | S | yes (new limit) |
| H-114 | OPEN | axiam-server/src/boot.rs:660 and axiam-api-rest/src/middleware/request_deadline.rs: deadline only for engine=ws (default http); c540266 bounds only how long a body may be held back | A datastore that accepts and never answers holds REST requests with no bound. | Apply a deadline for the HTTP engine too. | M | yes (default) |
| H-124 | OPEN | axiam-api-rest/src/middleware/csrf.rs:172-177 exempts only "bearer " | A DPoP-scheme call without cookies on /api/v1 is refused as CSRF (fails closed). | Also exempt the DPoP scheme when no session cookie is present. | S | yes (behaviour) |
| H-125 | DECIDED (TA-13) | axiam-audit/src/middleware.rs:588-606: a failed append is recorded, then the event is still offered to the sink | A notification can announce a row that is not in the audit log (it is dead-lettered). | Alerting anyway is wanted: a failing store must not silence an alert. Documented in `docs/admin/README.md`. | S | no |
| H-127 | OPEN | axiam-api-rest/src/handlers/authz_check.rs:81 and :301, no item cap; bounded by the 64 KiB JSON limit (server.rs:884) and the per-minute limiter | One request can carry many hundreds of checks (and check_as audit rows). | Cap the item count and document it. | S | yes (spec text, new 400) |
| H-128 | OPEN | axiam-api-rest/src/handlers/roles.rs:620-660 and axiam-db/src/repository/role.rs:1073-1083 check subject and role tenant, not the resource | Assignments naming a missing or foreign resource id are stored; they grant nothing. | Look the resource up in the acting tenant first. | S | yes (new 404/400) |
| H-129 | OPEN | axiam-api-rest/src/handlers/scopes.rs:90-101; axiam-db/src/repository/scope.rs:71-92 | Scopes can be created under any resource id; inert. | Same lookup before create. | S | yes (new 404) |
| H-130 | PARTLY | docs/admin/organization-scope.md:59-72 and docs/admin/README.md:479 explain the reach; sdks/openapi.json still says only "across all resources" (Role) or nothing (CreateRoleRequest, UpdateRole); core/src/models/role.rs:16 | API readers can think is_global reaches beyond the tenant. | Add one doc sentence on the three types and regenerate the spec. | S | yes (spec text) |

## 2. Residuals recorded during the round

Found or left open while the round was carried out. None blocks 1.9.0. "Decision" marks an entry
that changes an answer, a default or a public type and therefore needs the maintainer's word first.

### 2.1 Server: sessions, tokens and accounts

- A token obtained by token exchange through another client lives until its `exp` after the first
  client is deleted.
- ~~Suspending a tenant leaves authorization codes, device and CIBA grants and handoff codes to expire.~~ Closed in 1.10.0 (TA-07, T-584).
- There is no deployment-wide "revoke all sessions and tokens".
- `POST /api/v1/users/{id}/unlock` sends no `account_enabled` for Inactive to Active, and in one
  sequence `account_enabled` can appear without an earlier `account_disabled`.
- Unlocking through a report mails the password reset to the old or new address of that report.
- Dynamic registration and client metadata documents accept `private_key_jwt` without a usable issuer.
- RFC 7592 `update_registration` judges the body's size before its token.
- Federation `allowed_algorithms` accepts unknown names; every sign-in through that provider would then
  be refused. Fix: answer 400. **Decision.**
- Reactors: the rule on registering a `listen` reactor (ilpanich/axiam#1123) is checked and then written,
  without a condition on the write; two simultaneous requests can pass it.

### 2.2 Server: keys, certificates and stored secrets

- `x509-parser` accepts RSA with SHA-1 in device chains, FIDO chains and CSR possession.
- CRL texts promise identical bytes on every replica; this does not hold for ECDSA CAs.
- ilpanich/axiam#957 has no check of the signed leaf after signing.
- A stored CA key leaves no log line when the server stops between the key store and the row.
- No ordinary operation clears a CA, OpenPGP or OPAQUE setup key that can no longer be opened.
- The seeder writes a new Vault version even if nothing changed, and mints new keys after
  `vault kv delete`.
- `default_cert_validity_days` and `max_cert_validity_days` are not read anywhere.
- `CreateFederationConfig` and similar request models derive `Debug` over `client_secret`;
  `LoginOutcome` and `RegistrationOutcome` of `axiam-opaque` over keys.
- `saml_idp::test_support` is compiled into the server.
- The crypto gate does not notice a library it does not know.
- Automatic signing of audit batches (own issue).
- TLS 1.3 is the floor for everything AXIAM serves; the directory client and the broker connection
  still accept 1.2, which CLAUDE.md does not say.

### 2.3 Server: messaging, mail and background work

- Dead-letter queues have no length limit (documented); one deleted at run time is not declared again.
- When eight requesters' reply queues do not confirm, answers to all requesters stop (documented in the
  deployment guide).
- A mail that is being queued during shutdown is lost; the minimal profile's queue stops before the
  last notices.
- A mail that cannot even be attempted appears only in the server log.
- Webhook, SCIM, SSF and federation hosts need a certificate from a public CA; there is no setting for
  a private one (documented). **Decision.**
- SCIM `POST`/`PATCH`, `/Users` and the native group and user routes flush the decision cache in the
  request's own future.
- Mail templates: further placeholders are not enforced, `mfa_setup_reminder` is never sent,
  `TemplateKind::builtin_template` is stale, there is no audit action of their own, and CSS can hide a
  required link (documented).
- The passkey algorithm fill scans at each start; what a 1.8 replica registers is filled at the next.
- SCIM groups above 64 members are not covered by a test of the batching rule.

- When the broker connection recovers, the reactor's server-named reply queue is declared again by name
  and refused; the connection is made once more and works. Found in the trials with real services.
- A broker account without a right that is needed at start ends the server with a panic (`boot.rs`), not
  with an error line that names the right.

### 2.4 SDKs

- An unassign that times out without a cancellation leaves its outcome unknown in all eleven, and an
  assign that times out can be followed by a 409 to the restore that is reported as "holds NEITHER".
- `kind: "none"` in the registry for operations that answer with a small JSON confirmation (at least eight:
  the three certificate and key `revoke` operations and five of `privacy`); nothing irreplaceable is lost.
- Java: the DPoP verifier accepts any RSA algorithm (RS256, PS512); §21.7.2 allows PS256, ES256 and EdDSA, and
  the server and the other six verifiers accept only these. No forgery; a stricter check can refuse proofs that
  work today, so it needs a decision.
- SDK exports: a gzip stream cut by a proxy before framing is returned as a short success in PHP, Python and
  TypeScript; a browser can re-send the single-use `GET` itself; the exports have no size limit.
- Python: the `httpx` logger writes every request URL at INFO, the export token included, when an application
  enables it.
- The run gates of the SDKs are not re-entrant: a synchronous hook that calls `plan` inside `apply` waits forever.
- TypeScript: `listAll` does not end when a page's `items` is a string (a malformed answer); the other
  SDKs' walkers are to be checked.
- Rust: an `apply` future that is kept but not polled holds other runs of the client off (documented).
- TypeScript, PHP, C and C++ (to be checked: Swift, whose ids are plain strings too) send an id that is not a UUID
  on management routes; CONTRACT §27.4 rule 2 asks for a refusal without a call. Best emitted by the
  generators, for every path value except the three text ones. **Decision** (new refusal).
- The guards accept more than one spelling of a UUID in Python (FastAPI, Django), C#
  (`AxiamPolicyHandler`), Rust (`authz.rs`) and the Java and Kotlin reactor protocol.
- base64url decoding is stricter in some SDKs (C, C++, Python, Swift differ).
- C, C++ and Swift leave no trace for the operator when a token is refused or a key fetch fails.
- TypeScript: `customCa` replaces the system roots; the browser build on another origin.
- The tenant id of the mail template calls defaults to the client's in C# and Swift, not in Rust.
- Rust: `AuthzGuardError::misconfigured` puts the application's message in its 500 body, and wasm32
  warns about an unused `REFRESH_DEADLINE`.
- C: `test_ssf_receiver` leaks when an assertion fails; clang reports `-Wcomment`. C++: unused
  `userinfo` in `src/oidc.cpp`. C#: unused local function in `examples/AccountLifecycle`.
- A reverse proxy that refuses `%2F` breaks `withdraw_scope_consent` for a client named by a URL.

- lapin 4.13.0 can deadlock when the broker connection breaks while a channel is being opened, for example
  in a silent network partition: all AMQP work stops until AXIAM restarts, and the process does not end
  by itself. Older than 1.9.0. Options: a fix in lapin, or a watchdog that ends the process. The ignored
  test `the_shared_connection_recovers_from_a_broker_restart` hung once, probably for this reason.
- The console tells a pending user with an expired link to sign in instead of offering a new link.
- A notice of an OPAQUE lockout is lost if the process restarts within about 130 s. The lock stands.

- `verify-email`, `resend-verification` and `reset/confirm` need the limiter that `reset` has. Without it, a caller can
  use up the daily resend cap of somebody else's address, and can load the database without a brake.
- An invalidation from another replica that arrives stale (clocks apart by more than the freshness window) or with
  another signing key is refused with a warning, while the decision cache stays trusted. A revocation then takes
  effect only when the entry expires (at most 300 s). A stale but correctly signed one could be applied, because it
  only empties; a wrong signature needs an alert.
- On a silent network cut the decision cache loses its trust after about 50 s with the defaults, later than three
  heartbeat intervals. The consumer writes no further log line while it waits for a reconnecting channel.
- `login.account_locked_out` with OPAQUE: a second row is possible when a refunded lock is followed by a real one within
  130 s, and none is written when an administrator, a reset or a sign-in ends the lock within that time.

### 2.5 Tests, tools and documents

- Benchmark scenarios count a refusal as success: `token_introspection.js`, `authz_check_rest.js`,
  `authz_batch_rest.js`, `device_flow_poll.js` and partly `authz_nested_grpc.js`.
- `wiremock`'s `MockGuard` can block when dropped, like the mock server of ilpanich/axiam#1129.
- A test of `axiam-auth` calls `api.pwnedpasswords.com`.
- Two e2e scripts look for the organization on the first page only; some pass test passwords as
  arguments.
- `release.yml` does not check the CBOM against its schema.
- `coverage.yml` starts a broker, but does not run the `#[ignore]`d broker tests that `ci.yml` runs. The
  measured coverage of `axiam-amqp` is therefore far below the real one (`confirm.rs` 6 %,
  `cache_invalidation.rs` 53 %).
- Counts in section 3 of the design document are stale; `oidc-conformance.md` row 173 is pending.
- The guide advises to run 1.9 "until you are satisfied" before the at-rest format is switched, while
  the VM script switches right after its health checks when asked to.
- Caddy on the VM: without a matching SNI the fallback TLS policy sets neither a floor nor curves, and
  the template leaves out P-256 and P-384.
- Licences: the dates of the exceptions in `deny.toml` have passed, and `actix-governor` is
  GPL-3.0-or-later in an Apache-2.0 project. The second is a legal judgement for the maintainer.
- ilpanich/axiam#1142 and ilpanich/axiam#1109 stay open.
