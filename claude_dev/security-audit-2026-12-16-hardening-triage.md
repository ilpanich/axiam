# Hardening triage — 2026-12-20 (before the 1.73 contract bump / SDK fan-out)

> **Re-triage status (2026-12-21).** This file is the triage as written on 2026-12-20; its
> verdicts below are left unchanged. The re-triage against merged `origin/main` and the SDK mains,
> recorded in [`security-next-round-plan.md`](security-next-round-plan.md) §3 with its evidence,
> changes the standing of these rows only:
>
> | Row | Verdict here (2026-12-20) | Status on 2026-12-21 |
> |---|---|---|
> | H-051 | FIX LATER (ask), promoted on 2026-12-20 | **Done by main**: CONTRACT §6.3 (contract 1.73, TLS 1.3 minimum); C SDK `transport_curl.c:290` |
> | H-093 | FIX NOW (B7) | **Done by main**: C `opaque.c:195-204` (`secure_getenv`/`issetugid`), C++ `opaque.cpp:291-293` |
> | H-119 | FIX NOW (B6) | **Done by main**: `contents: read` at workflow level, write only on the release job (C and C++) |
> | H-120 | FIX NOW (B6) | **Done by main**: `npm@12.2.3` pinned (TypeScript, Rust WASM) |
> | H-151 | FIX NOW (B6) | **Done by this round** (O-2, `a137795`): `release-opaque.yml` asserts the DLL imports no C runtime; it runs only on a Windows release runner |
> | H-049 | FIX NOW (B7) | **Partly done by main**: the C part is clamped (`config.c:157`); TypeScript, Python and Swift remain |
> | H-084 | FIX LATER (ask) | **Closed by decision** (maintainer, 2026-12-20): directory addresses stay vouched (D-25); no work |
>
> References to `executed/notes.md` and to this session's branch HEADs are to the execution
> session's scratchpad decision log and branch state on 2026-12-20; the log is not committed, and
> the maintainer's entries in it are quoted in the next-round plan §2.


Inputs: the audit's "Hardening notes (non-findings)" (297 bullets → **151 unique** after merging the
copies repeated across the C / C++ / Swift / C# / Go / Java / Python SDK groups), the GAPS-ASK list and
W5-REVIEW "Gaps added" in `executed/notes.md`, and this session's branch `claude/upbeat-albattani-c492rs`
(HEAD 7c88a1e) plus SDK checkouts (waves 2, 6, 7, O-1..O-6). Items the running W5-FIX executor is
fixing (F1–F9) are counted as fixed-in-progress. Owner-accepted postures are excluded.
Status verified against code (file:line); SDK items were spot-checked in every SDK named and have had no
change since the audit except the wave-7/O commits listed.

Legend — Risk: L low, LM low-medium, M medium. Effort: S <1h, M half-day, L day+.
"Contract": changes CONTRACT/OpenAPI/proto/registry (*spec-text* = OpenAPI description/response only,
needs spec regen + registry, no SDK code). "SDK": SDK code must change.

## 1. Summary

| | Count |
|---|---|
| Unique rows: audit 137 (151 unique bullets, near-duplicates merged) + session gaps 22 + housekeeping 1 | **160** (H-001…H-160) |
| Already fixed in this session (incl. 1 being fixed by W5-FIX F2) | **14** |
| Open or partly fixed (FIX NOW + FIX LATER + ACCEPT) | **143** — risk M 1 · LM 36 · L 105 · n/a 1 |
| ACCEPT (by design / owner-accepted class / negligible) | 14 |
| Owner-side actions (not code here) | 2 (H-150, H-157) + housekeeping H-159 |
| **Recommended FIX NOW** | **62** (M 1 · LM 26 · L 35) — server 39 · SDK 13 (ride along the fan-out) · CI 8 · server+SDK 2 |
| FIX NOW needing a contract change | **4** (H-063 new mgmt op, H-116 §32.7, H-152 + H-153 reactor coverage text) |
| FIX NOW changing OpenAPI text only (spec regen + registry, no SDK code) | 7 (H-055, H-083, H-104, H-109, H-111, H-121, H-155) |
| FIX LATER | 67, of which 15 marked "ask" (need a maintainer decision): H-003, H-009, H-034, H-051, H-056, H-059, H-084, H-085, H-092, H-099, H-105, H-131, H-134, H-135, H-140. LATER rows that would change the contract: H-034, H-059, H-131, H-134, H-136 |

Real findings rather than hardening (see report): **H-072** (GDPR Art. 15 permanently refused / Art. 17
leaves the export blob — M), and borderline **H-105** (any organization's super-admin can create
organizations), **H-080** (Kotlin webhook `eventType` taken from an unsigned header).

## 2. Recommended FIX NOW — by executor batch

Order: B4 and B5 after W5-FIX lands (same files: `cert.rs`, `ca.rs`, federation config). B8/B10 before
the 1.73 bump (contract text). B7 is folded into each SDK's 1.73 task, not a separate executor.

| Batch | Items | Effort | Model | Contract impact |
|---|---|---|---|---|
| **B1 Server account/session admission, caches, internal consumers** | 11 | M–L (~1 day) | Sonnet (escalate H-026 to Opus if the per-request SA read needs cache design) | none (H-104 spec text) |
| **B2 OAuth2 endpoints & DPoP** | 7 | M | Sonnet | none (H-121 spec text) |
| **B4 PKI & SSRF** | 6 | M | Sonnet | spec text (H-055 409, H-109 description) |
| **B5 Federation, token exchange & directory** | 8 | M–L | Opus (policy calls: H-144, H-155, H-083) | spec text (H-083, H-155 400s) |
| **B6 CI / release supply chain** | 8 | M | Sonnet | none |
| **B7 SDK hardening ride-along (in each SDK's 1.73 task)** | 13 | S–M per SDK | Sonnet | none |
| **B8 Contract additions for 1.73** | 2 | M | Sonnet | **yes** (new mgmt op; §32.7) |
| **B9 GDPR retention** | 5 | M | Sonnet | none (409 semantics; personal-data inventory doc) |
| **B10 Reactor coverage (D-3 "every grant")** | 2 | M–L | Opus | **yes** (CONTRACT reactor §, docs/admin/reactors.md) |

### B1 Server account/session admission, caches, internal consumers (server)

| ID | Item | Area | Evidence (still open) | Risk | Eff | Contract | SDK |
|---|---|---|---|---|---|---|---|
| H-001 | Setup-token completions (TOTP confirm, WebAuthn setup finish) don't re-check account status/lock | server auth | `axiam-auth/src/service.rs:2609-2627` (`complete_setup_token_login` → `create_session_and_tokens`, version check only) | L — one session ≤300 s for a just-disabled account | S | no | no |
| H-025 | Disabling/locking a user over REST revokes no session (access token lives ≤15 min) | lifecycle | `handlers/users.rs:544-557` only flushes the authz cache; REST extractor never re-reads status | LM — admin "disable" is not immediate, unlike SCIM/DELETE | S | no | no |
| H-026 | Disabled service account not read per request; SA token lives to exp | lifecycle | `extractors/auth.rs:1956-1987` (machine branch: tenant binding only) | LM — compromised SA can't be cut off | M | no | no |
| H-041 | Session admission not bound to token `sub` (cache stores user_id, never compared) | caches | `axiam-db/src/session_validation_cache.rs:206-231`; `extractors/auth.rs:1495` | L — defence in depth | S | no | no |
| H-102 | `require_organization_principal_for_tenant` doesn't check the path tenant is in the caller's org | server authz | `handlers/org_scope.rs:256-337` (org compared only inside the suspension check, :331) | L — CA rows mislabelled; no cross-org read found | S | no | no |
| H-104 | `max_failed_login_attempts = 0` = lock-on-first for known users, never for unknown → username oracle | server auth | `axiam-auth/src/unknown_name_lockout.rs:98` vs db `user.rs` lockout | LM — enumeration in a tenant that sets 0 | S | spec text (400 on 0) | no |
| H-147 | Locked/Inactive accounts keep their pending reset token (session gap) | lifecycle | `password_reset` tokens deleted only by tombstone/anonymize (ba3d2dd M2c) | L | S | no | no |
| H-036 | AMQP audit consumer runs no tenant admission (deleted/suspended tenants keep appending audit) | AMQP | `axiam-amqp/src/audit_consumer.rs` (no `admit`); authz consumer fixed by SB-03 | L | S | no | no |
| H-040 | User writes outside `SurrealUserRepository` don't drop the record cache | caches | `axiam-db/src/repository/account_deletion.rs`, `opaque_credential.rs`, `mail_cap.rs` (no `RecordCaches` use) | L — ≤5 s stale status on one replica | S | no | no |
| H-042 | `evaluate_batch` ancestor lookup falls back to empty (fail-open for ancestor deny) | authz | `axiam-authz/src/engine.rs:1054` `.unwrap_or(&empty_ancestors)` | L — safe only by an invariant | S | no | no |
| H-053 | `*_finish` documented to consume state on any failure, but NULL state/ksf returns early | FFI | `axiam-opaque-ffi/src/lib.rs:242-247, 330-335`; `include/axiam/opaque.h:17` | L | S | no (header text) | no (re-vendor header) |

### B2 OAuth2 endpoints & DPoP (server)

| ID | Item | Area | Evidence | Risk | Eff | Contract | SDK |
|---|---|---|---|---|---|---|---|
| H-008 | DB error on client lookup at /oauth2/authorize 302s to the unvalidated `redirect_uri` with the DB error text | oauth2 | `axiam-oauth2/src/authorize.rs:322-331` → `handlers/oauth2.rs:2376-2382` | L — open redirect only on DB failure | S | no | no |
| H-010 | Authorize Path 1 stores the code in `user.tenant_id` (acted-on tenant) instead of `principal_tenant_id` | oauth2 | `handlers/oauth2.rs:668-677` | L — redemption fails later | S | no | no |
| H-013 | Public DPoP-bound client: replayed code revokes the session before `dpop_jkt` is checked | oauth2 | `axiam-oauth2/src/token.rs:2520` precedes `:2609` | L — forced logout with a leaked used code | S | no | no |
| H-014 | `JwksAssertionVerifier` built from possibly-empty `oauth2_issuer_url` (aud `""` accepted, conformant refused) | oauth2 | `axiam-server/src/boot.rs:1499-1503` (CIBA uses `root_issuer()`) | LM — misconfiguration accepts `aud=""` | S | no | no |
| H-016 | DPoP `(iat - now).abs()` overflow | oauth2 | `axiam-oauth2/src/dpop.rs:523` | L | S | no | no |
| H-019 | DPoP/assertion replay rows expire at the last valid second (sub-second sweep window) | oauth2 | `dpop.rs:367-369`, `axiam-db/src/helpers.rs:486,495` | L | S | no | no |
| H-121 | `oauth2_clients` update skips `reject_public_client_grants` | oauth2 | `handlers/oauth2_clients.rs:976` (create only) | L — inconsistent registration storable | S | spec text (400) | no |

### B4 PKI & SSRF (server; after W5-FIX)

| ID | Item | Area | Evidence | Risk | Eff | Contract | SDK |
|---|---|---|---|---|---|---|---|
| H-055 | Revoked DB-custody CA keeps its sealed key; `migrate_key_custody` doesn't check status → revoked CA can become a live Vault issuer | PKI | `axiam-pki/src/ca.rs:868-935` (no status check); `axiam-db/.../ca_certificate.rs:421-424` sets status only | LM | S–M | spec text (409) | no |
| H-109 | `sign_intermediate_csr` never checks the RSA modulus; weak key signed and recorded as Rsa4096 | PKI | `ca.rs:615` (`csr_common_name` only) | LM | S | spec text | no |
| H-097 | `is_never_allowed` doesn't fold NAT64 / 6to4 / SIIT embedded IPv4 (IMDS via `allow_private` or SEC-107 host) | SSRF | `axiam-core/src/ip_class.rs:238-252` (classify folds them, `is_never_allowed` doesn't) | LM | S | no | no |
| H-101 | Azure WireServer 168.63.129.16 not in `is_never_allowed` | SSRF | `ip_class.rs:238-252` | L | S | no | no |
| H-098 | Stale doc: `allow_http` said to reach 169.254.169.254 | SSRF | `axiam-oauth2/src/cimd.rs:835-840`, `settings.rs:818-826` | L | S | no | no |
| H-111 | sign-csr 400 description stale (P-384/P-521 accepted; SB-21 extension rules) | PKI | `handlers/certificates.rs:378-385` | L | S | spec text | no |

### B5 Federation, token exchange & directory (server; after W5-FIX)

| ID | Item | Area | Evidence | Risk | Eff | Contract | SDK |
|---|---|---|---|---|---|---|---|
| H-155 | Apple-style configs: moving `metadata_url` without re-supplying the key still sends the client-secret JWT to the new host (session gap, SB-19) | federation | SB-19 rule covers secret-bearing configs only (cc25f76) | LM | S | spec text (400) | no |
| H-144 | Directory sync and JIT can update a locked account, incl. one with an open lock report (session gap) | federation / lifecycle | O-7 lock-report check runs in `UserRepository::update` only for status (ba3d2dd L4) | LM — sync can rewrite the restored email | S–M | no | no |
| H-083 | Directory `external_id` may map to any (user-writable) attribute → sync/sign-in admit by attacker value | directory | `axiam-directory/src/config.rs:346` (syntax only) | LM — admin misconfiguration → takeover | S | spec text (400/warn) | no |
| H-066 | Apple form_post: unsigned `user.email` fills email/username when ID token has none | federation | `handlers/federation_login.rs:1266-1275` | LM | S | no | no |
| H-065 | `resolve_workspace` accepts a tenant UUID of another organization | federation | `federation_login.rs:138-175` | L — dead login state only | S | no | no |
| H-089 | `nbf` not validated on external subject tokens | exchange | `axiam-federation/src/token_exchange.rs` (no `validate_nbf`) | L | S | no | no |
| H-091 | Exchange status gate ignores `locked_until` and the PendingVerification grace | exchange | `token_exchange.rs:540-548` | L | S | no | no |
| H-087 | `RbacScopeAuthority` counts grants that don't reach the exchange tenant / network-gated | exchange | `axiam-api-rest/src/token_exchange.rs` (no `reaches_tenant`) | L | S | no | no |

### B6 CI / release supply chain

| ID | Item | Area | Evidence | Risk | Eff | Contract | SDK |
|---|---|---|---|---|---|---|---|
| H-028 | Released image is a second build, not the scanned one (cache-hit assumption) | CI-release | `.github/workflows/release.yml:191-272` | LM | M | no | no |
| H-032 | OPAQUE C ABI libraries (vendored by 8 SDKs) get SHA256SUMS only, no provenance attestation | CI-release | `release-opaque.yml:472` | LM | S | no | no |
| H-119 | C/C++ SDK CI grants `contents: write` to every job (3rd-party build code holds a write token) | CI (SDK-c, cpp) | `axiam-c-sdk/.github/workflows/sdk-ci-c.yml:9-10`; `axiam-cplusplus-sdk/.../sdk-ci-cpp.yml:10-11` | LM | S | no | workflow only |
| H-120 | `npm install -g npm@latest` inside OIDC publish jobs | CI (SDK-ts, rust) | `sdk-ci-typescript.yml:245`; `axiam-rust-sdk/.../release-wasm-npm.yml:97` | LM | S | no | workflow only |
| H-029 | Index digest re-resolved from the mutable version tag | CI-release | `release.yml:436, 586` | L | S | no | no |
| H-030 | Docker Hub moving tags (incl. latest) pushed before signature verify | CI-release | `release.yml:591-615` | L | S | no | no |
| H-027 | `website-link-check.yml` checkout by tag | CI | `.github/workflows/website-link-check.yml:43` | L | S | no | no |
| H-151 | O-2: no `dumpbin /dependents` check that the Windows FFI DLL has no VCRUNTIME import (session gap) | CI-release | `release-opaque.yml` (O-2 907c589 sets the flag, nothing asserts it) | L | S | no | no |

### B7 SDK hardening ride-along (each SDK's 1.73 task)

| ID | Item | SDKs | Evidence | Risk | Eff | Contract |
|---|---|---|---|---|---|---|
| H-080 | Webhook verify returns `eventType`/`deliveryId` from unsigned headers (relabel / dedup bypass in 300 s) | Kotlin | `AxiamWebhooks.kt:113` (Java reads the body) | LM | S | no (signing the delivery id = H-131, later) |
| H-075 | `ensure_amqps` echoes the full URL incl. broker password into an error | Rust | `src/amqp/transport.rs:199` `{amqp_url:?}` | LM | S | no |
| H-046 | Empty webhook secret accepted | C, Swift, Go, Rust | `webhook.c:115`; `AxiamWebhooks.swift`; Go `webhook.go`; Rust webhook | LM | S | no |
| H-043 | C++ cookie extractor has no §3a CSRF companion | C++ | `authenticator.cpp:315-333`, `authenticator.hpp:174` | LM | S–M | no |
| H-117 | `verifyAndDispatch` builds a fresh nonce store per call when none passed (no replay protection) | TS | `src/amqp/consumer.ts:463` | LM | S | no |
| H-052 | PHP FFI `const char*` last_error → `FFI::string()` TypeError; optional-mode password fallback never runs | PHP | `src/Opaque/FfiOpaqueNative.php:36, 99-105` | LM (fails closed; availability) | S | no |
| H-079 | Spring fallback chain disables CSRF globally (app's own session unprotected) | Java | `AxiamAutoConfiguration.java:142` | LM | S–M | no |
| H-045 | Guards don't refuse missing/empty `sub` (falls back to app's own principal) | C, C++, Go | `guard.c:204-205`; `authenticator.cpp:255`; Go `middleware` | L | S | no |
| H-049 | Logout-token skew unclamped (C, TS, Python); Swift accepts no `exp` | C, TS, Python, Swift | `oidc_logout.c:173`; `node/oidc.ts:2473`; `_oidc.py:2285`; `Logout.swift:166` | L | S | no |
| H-054 | Embedded NUL truncates the password at the C ABI | Py, PHP, Java, Kotlin, C#, Swift | e.g. `_opaque.py:574` | L | S | no |
| H-058 | Event consumer records nonce before the handler; requeued redelivery dropped as replay | C#, PHP, Go, Python | e.g. `AxiamAmqpConsumer.cs:125-190`, Python `_consumer.py` | L (reliability) | S | no (check §8 wording) |
| H-047 | Swift accepts the tenant slug as a `tenant_id` comparand | Swift | `AxiamRequestAuthenticator.swift:64-107, 419` | L | S | no |
| H-093 | `AXIAM_OPAQUE_LIBRARY` read with `getenv` (setuid/PAM host) | C, C++ | `opaque.c:195`; `opaque.cpp:288` | L | S | no |

### B8 Contract additions for 1.73

| ID | Item | Area | Evidence | Risk | Eff | Contract | SDK |
|---|---|---|---|---|---|---|---|
| H-063 | No revocation route for an initial access token (leaked IAT spendable 168 h) | oauth2 / DCR | `axiam-api-rest/src/server.rs:1541-1543` (POST/GET only) | LM | M | **yes** (new mgmt op, registry) | yes (mgmt op, all 11) |
| H-116 | SSF receivers bound `iat` only by type; captured SET replays after restart/7 days | SDK-Python, TS | `ssf/_receiver.py:610`; `node/ssf.ts:641` | LM | S | **yes** (§32.7 step 8) | yes (Py, TS) |

### B9 GDPR retention (server)

| ID | Item | Area | Evidence | Risk | Eff | Contract | SDK |
|---|---|---|---|---|---|---|---|
| H-072 | `export_job` never swept: one failed/expired export → permanent 409 on Art. 15; Art. 17 purge leaves the encrypted export blob | GDPR | `axiam-db/.../export_job.rs:108-128` (counts ready+failed forever); deletes only at :292/:317 (download) and `tenant_purge.rs:429`; `cleanup.rs:4176-` purge has no export step | **M** | S–M | no | no |
| H-143 | Reset + email-verification tokens never swept in production (session gap) | GDPR / lifecycle | no `delete_expired` wired in `axiam-server/src/cleanup.rs` | L | S | no | no |
| H-071 | Purge step (b) swallows federation-link failures, yet the proof is written | GDPR | `cleanup.rs:4176` (tombstone txn now deletes links, ba3d2dd L3; purge step unchanged) | L | S | no | no |
| H-073 | Audit dead-letter file keeps un-pseudonymised rows; replay after erasure re-inserts them | GDPR | `handlers/gdpr.rs:225-274`, `axiam-audit dead_letter.rs` | L | S (filter replay vs erasure_proof, or doc) | no | no |
| H-074 | Consent/session_client/… rows with IP/UA not purged; inventory covers user-row columns only | GDPR | `axiam-core/src/personal_data.rs` (no consent/export_job) | L | S (doc) | no | no |

### B10 Reactor coverage (server; Opus)

| ID | Item | Area | Evidence | Risk | Eff | Contract | SDK |
|---|---|---|---|---|---|---|---|
| H-152 | First-party `/auth/login`, `/auth/refresh` and mTLS device sign-in mint tokens without `token.pre_issue`; device sign-in runs no reactor; refresh continues after a `login.post_auth` veto (session gaps SB-18, W5) | server auth | SB-18 6c0a70a covers OAuth2 grants + external exchange; W5-FIX F7 only documents | LM — D-3 said "every grant" | M | **yes** (CONTRACT reactor table text) | no |
| H-153 | External exchange: JIT provisioning (and `user.pre_create` bypass) happens before the `login.post_auth` veto (session gap + audit) | exchange | `axiam-federation/src/token_exchange.rs` JIT before veto (F7 documents it) | LM | M | **yes** (same text) | no |

## 3. FIX LATER / ACCEPT

"ask" = needs a maintainer decision; recommended default in the Reason column.

| ID | Item | Area | Status / evidence | Risk | Eff | Contract | SDK | Rec | Reason |
|---|---|---|---|---|---|---|---|---|---|
| H-003 | Wrong `current_password` on /auth/password/change not counted toward lockout | server auth | OPEN `service.rs:2251` (step-up routes do count, SB-08) | L | S | no | no | LATER (ask) | counting it adds the self-DoS the SB-08 review flagged; per-IP limiter bounds it |
| H-004 | resend-verification timing reveals unverified accounts | server auth | OPEN `verification.rs:194-211` | L | S | no | no | LATER | existence of unverified accounts only |
| H-005 | Bootstrap skips the password policy | server auth | OPEN `bootstrap.rs:350-358` | L | S | spec text | no | LATER | operator-only |
| H-006 | Synced passkeys recorded as SecurityKey (amr `hwk`) | server auth | OPEN: no production path yields `Passkey` (only tests `webauthn.rs:1253+`) | L | M | no (amr value) | no | LATER | claim accuracy only |
| H-007 | OPAQUE login/finish doesn't re-read `opaque_mode` | server auth | OPEN `opaque.rs:238-363` | L | S | no | no | ACCEPT | 120 s window, negligible |
| H-009 | `axiam_login_hop` unbound (P23W1-08) | oauth2 | OPEN (accepted residual) | L | M–L | no | no | LATER (ask) | needs SAML-style first-leg record (Opus) |
| H-011 | Authorize Path 2 skips tenant liveness | oauth2 | OPEN `oauth2.rs:690-860` | L | S | no | no | LATER | token endpoint refuses; wasted work only |
| H-012 | end_session doesn't bind the hint's tenant | oauth2 | OPEN `axiam-oauth2/src/logout.rs:138-155` | L | S | no | no | LATER | false "logged out" page only |
| H-015 | `cnf` of claim_token / subject_token ignored | oauth2 | PARTLY: session+account checks SB-16 / W5-FIX F2; cnf not checked | L | M | no | no | LATER | needs proof-of-subject-key design |
| H-017 | DPoP replay row keyed by caller-chosen tenant | oauth2 | OPEN `oauth2.rs:3017-3026` | L | S | no | no | LATER | grants tenant-scoped; no gain |
| H-018 | DPoP jti written before client authentication | oauth2 | OPEN `oauth2.rs:~2495` | L | S–M | no | no | LATER | bounded by route limiter |
| H-020 | Voluntary DPoP from a non-DPoP client → unbound refresh | oauth2 | OPEN | L | S | no | no | ACCEPT | RFC 9449 §5 |
| H-021 | MFA delete count-then-delete non-atomic | lifecycle | OPEN `mfa_methods.rs:220-273` | L | M | no | no | LATER | now needs step-up; two concurrent deletes |
| H-031 | `prod-security` trusts the whole /24 for XFF | deployment | OPEN `justfile:741` | L | S | no | no | LATER | peers already higher-trust |
| H-033 | release-opaque smoke-tests the nodejs build, publishes the web build | CI-release | OPEN `release-opaque.yml:240, 265` | L | S–M | no | no | LATER | functional test gap |
| H-034 | AMQP authz `reply_to` honoured for any non-`axiam.` queue | AMQP | OPEN `authz_consumer.rs:307-340` | LM | S–M | **yes** (§8) | yes (7 AMQP SDKs) | LATER (ask) | restricting breaks named reply queues; decide now if it should ride 1.73 |
| H-035 | Cache-invalidation signed with the tenant subkey every producer holds | AMQP | OPEN `cache_invalidation.rs:350` | L | M | no | no | LATER | load lever only |
| H-037 | gRPC GetUser self-read returns email regardless of scope | gRPC | OPEN `services/user.rs:378-398` | L | S | behaviour | no | LATER | REST has the same parity |
| H-039 | Session/record caches lack a generation guard (≤5 s re-insert) | caches | OPEN; = session gap "5-second tenant cache window" | L | M | no | no | ACCEPT | accepted 5 s TTL |
| H-048 | C reactor nonce: accept on OOM; retention from receipt | SDK-C, C++, Swift | OPEN `reactor.c:493, 498` | L | S | no | yes | LATER (optional ride-along) | |
| H-050 | C++ base64url tolerates trailing data after `=` | SDK-C++ | OPEN `jwks.cpp:36` | L | S | no | yes | LATER (optional ride-along) | malleability only |
| H-051 | C transport TLS floor 1.2 | SDK-C | OPEN `transport_curl.c:287` | L | S | posture table §6.2 | yes | LATER (ask) | PHP was set to 1.2/1.3 in wave 7; decide one policy |
| H-056 | vault_pki writes CSR O/OU/C verbatim (local path drops them) | PKI | OPEN (values sanitised `ca.rs:1541-1562`) | L | S | behaviour (400) | no | LATER (ask) | refusing breaks `openssl -subj /O=…` CSRs |
| H-059 | Guards accept any same-tenant audience by default | SDK-C#, PHP, Java, Kotlin | OPEN by design (CONTRACT §10.1 r6) | LM | S each | **yes** | yes | LATER (ask) | could ride 1.73 as a default/warning |
| H-060 | In-memory OIDC state store evicts oldest at 10 000 | SDK-C#, PHP, Python, TS | OPEN | L | — | no | — | ACCEPT | availability; docs say shared store |
| H-061 | PHP DpopVerifier doesn't pin `JWT::$leeway` | SDK-PHP | OPEN (`JwksVerifier.php:355-360` pins, Dpop doesn't) | L | S | no | yes | LATER (optional ride-along) | explicit iat check still applies |
| H-062 | IAT single-use is a bare conditional UPDATE, not the X6 arbiter | oauth2 / DCR | OPEN `oauth2_registration_token.rs:133-160` | L | S–M | no | no | LATER | race not demonstrated |
| H-064 | CIMD audit writes the stranger-chosen URL client_id | oauth2 | OPEN `axiam-api-rest/src/cimd.rs:294-308` | L | S | no | no | LATER | validated value |
| H-067 | Browser OIDC callback: multi-aud ID token without `azp` check | federation | OPEN (`azp` only in `native_login.rs`) | L | S | no | no | LATER | back-channel, nonce-bound |
| H-068 | SAML CDATA regression test | federation | OPEN (test only) | L | S | no | no | LATER | needs libxml2 build |
| H-069 | SAML IdP-initiated SSO relies on Sec-Fetch-Site | federation | OPEN | L | — | no | no | ACCEPT | opt-in per SP; self only |
| H-076 | Event consumers don't compare body `tenant_id` with configured tenant | SDK-Go, Rust, Python, TS | OPEN | L | S | no | yes | LATER (optional ride-along) | same-subkey trust |
| H-077 | Rust actix guard returns verifier's detail in 401 body | SDK-Rust | OPEN `middleware/actix.rs:219-224` | L | S | no | yes | LATER (optional ride-along) | |
| H-081 | Java `@AxiamRequireAccess` uses lenient `UUID.fromString` | SDK-Java | OPEN | L | S | no | yes | LATER (optional ride-along) | robustness |
| H-082 | `dn::normalize` Unicode folds | directory | OPEN | L | S | no | no | LATER | needs unusual directory |
| H-084 | Directory sync changes email without clearing `email_verified_at` | directory | OPEN (D-25 vouches directory addresses) | L | S | no | no | LATER (ask, with H-085) | |
| H-085 | SCIM PUT/PATCH email write keeps `email_verified_at` → `email_verified=true` to RPs | SCIM | PARTLY: admin REST clears (O-7b, `users.rs:506`); SCIM `axiam-scim/src/users.rs:839, 1090` doesn't | LM | S | no | no | **ask** (FIX NOW if "SCIM addresses are not vouched") | policy decision |
| H-086 | Sign-in vs JIT compare external_id case-insensitively, repo exact | directory | OPEN | L | S | no | no | LATER | |
| H-088 | Exchange keys links on untrimmed `sub` (custom mapping → duplicates) | exchange | OPEN | L | S | no | no | LATER | duplicates, not takeover |
| H-090 | ID-token detection relies on optional markers | exchange | OPEN `token_shape.rs:20-30` | L | S–M | config | no | LATER | |
| H-092 | No subject-token jti single-use; no client↔provider binding | exchange | OPEN | LM | M | maybe (config field) | no | LATER (ask) | design (Opus); pairs with B10 |
| H-094 | dlopen accepted on symbol presence | SDK-C, C++ | OPEN | L | M | no | yes | ACCEPT | D-4 chose absolute path |
| H-095 | KE3 / registration record not zeroized (FFI); C++ KE1 copy | FFI, SDK-C++ | OPEN `lib.rs:116`; `opaque.cpp:221` | L | S | no | yes | LATER | |
| H-096 | C `json_int` double→long long UB | SDK-C | OPEN `oidc_validate.c:175-177, 322` | L | S | no | yes | LATER (optional ride-along) | |
| H-099 | `cimd.allow_http` has no operator veto | SSRF | OPEN | LM | S–M | config | no | LATER (ask) | dev-only setting; gate behind env flag |
| H-100 | SEC-107 SSRF allowlist matches host only (any port) | SSRF | OPEN | L | M | config format | no | LATER | |
| H-103 | Org principal: home `organization_id` not compared with token `org_id` | server authz | OPEN `org_scope.rs:118-121` | L | S | no | no | LATER | org_id server-derived at every mint |
| H-105 | `organizations::create` admits any org's `super-admin` | server authz | OPEN `organizations.rs:59-110` | LM | L | maybe | no | LATER (ask) | needs a deployment-operator principal |
| H-106 | Device auth under a P-521 CA fails closed (x509-parser) | PKI | OPEN `axiam-pki/src/mtls.rs:155` | L | S–M | no | no | LATER | availability; add test |
| H-108 | TLS 1.3 resumption keeps an un-flagged anchor's peer | PKI | OPEN `axiam-server/src/tls.rs:1534-1544` | L | S–M | no | no | LATER | DB checks still apply |
| H-110 | No route limiter on /admin/bootstrap | server auth | OPEN `server.rs:2102` | L | S | no | no | LATER | 1:1 work |
| H-112 | Rate-limit keys without IPv6 /64 aggregation | server | OPEN | L | S–M | no | no | LATER | |
| H-113 | AMQP consumers HMAC full body before a byte cap | AMQP | OPEN `authz_consumer.rs:83-110` | L | S | no | no | LATER | broker max size bounds |
| H-114 | No request deadline under the HTTP DB engine | server | OPEN `boot.rs` | L | M | no | no | LATER | |
| H-115 | Python webhook `t=` parser accepts `+N`, `1_7` | SDK-Python | OPEN | L | S | no | yes | LATER (optional ride-along) | no forgery |
| H-118 | C# unsigned nupkgs (SignPath disabled) | CI (SDK-C#) | OPEN (documented) | L | — | no | — | ACCEPT | owner-side signing account |
| H-122 | /auth/logout accepts an RP's token (ends the console session) | server auth | OPEN `handlers/auth.rs:852` | L | S | behaviour | no | ACCEPT | = RP-initiated logout |
| H-123 | `is_public_path` doesn't decode `%2F` | server | OPEN | L | — | no | no | ACCEPT | no impact |
| H-124 | CSRF exemption only for `Bearer ` scheme (DPoP refused) | server | OPEN `middleware/csrf.rs:168-173` | L | S | behaviour | no | LATER | fails closed |
| H-125 | Audit worker notifies after a failed append | audit | OPEN `middleware.rs:577-600` | L | S | no | no | LATER | |
| H-126 | SA rotate_secret has no privilege ceiling | server authz | OPEN | LM | M | no | no | ACCEPT | owner-accepted no-ceiling class |
| H-127 | authz/check/batch has no item cap | server | OPEN `handlers/authz_check.rs` | L | S | spec text | maybe | LATER | body limit + per-min limiter bound it |
| H-128 | `has_role.resource_id` not checked to exist in tenant | RBAC | OPEN | L | S | no | no | LATER | inert |
| H-129 | scope create accepts any resource_id | RBAC | OPEN | L | S | no | no | LATER | inert |
| H-130 | `is_global` docs for standard tenants | RBAC | OPEN (doc) | L | S | spec text | no | LATER | |
| H-131 | Sign `X-Axiam-Delivery` server-side (webhook dedup key unsigned) | server + SDKs | OPEN (CONTRACT §13.3 r7) | L | L | **yes** | yes (11) | LATER (ask) | Kotlin part is H-080 (FIX NOW) |
| H-132 | Client-minted user tokens carry full RBAC on /api/v1 | server | OPEN by design (CONTRACT §34.11a) | LM | L | yes | — | ACCEPT | design; W5-FIX F1 closes the RPT case |
| H-133 | UMA failed redemption burns the ticket | oauth2 | by design | — | — | — | — | ACCEPT | single use |
| H-134 | (session gap) federated-only accounts can't link a 2nd provider without a password (403) | federation | OPEN (U-2b) | L | M | yes (step-up alternative) | yes | LATER (ask) | |
| H-135 | (session gap) directory account disabled after linking keeps its links (M1) | federation | OPEN | LM | M | no | no | LATER (ask) | depends on sync cadence; decide policy |
| H-136 | (session gap) native link has no re-auth parameter; OAuth2 providers give no auth_time (T-493) | federation | OPEN | L | M | yes | yes (Swift/Kotlin/TS) | LATER | |
| H-137 | (session gap) legacy `metadata.provisioned_by` still counts; legacy `state` field ignored, not removed | federation | OPEN | L | S | no | no | LATER | migration clean-up |
| H-138 | (session gap) signed-in SAML pair resolves only the tenant's own config | federation | OPEN | L | M | no | no | LATER | functional |
| H-139 | (session gap) M3: tenants with no deleted record; `deleting_at` stuck after crash | lifecycle | OPEN | L | M | no | no | LATER | |
| H-140 | (session gap) trust-anchor reload reaches a single replica | PKI | OPEN | LM | M–L | no | no | LATER (ask) | needs AMQP control broadcast (Opus) |
| H-141 | (session gap) new mail kinds have no tenant template override | email | OPEN | L | M | no | no | LATER | functional |
| H-142 | (session gap) SB-20: re-read instead of merge; flag-CA message overstates under a curated path | PKI | PARTLY (F4 fixes default-path overwrite and required un-flag) | L | S | message = API text | no | LATER | |
| H-145 | (session gap) SCIM caps 100 ops / 1 000 members unchecked vs Okta/Entra; not advertised | SCIM | OPEN | L | S | no | no | LATER | ServiceProviderConfig has no field; document |
| H-146 | (session gap) SB-08: wrong step-up password counts toward lockout | server auth | by design | L | — | no | no | ACCEPT | self-DoS needs the session |
| H-148 | (session gap) SB-10: optional-mode double charge, refund race | server auth | OPEN | L | M | no | no | LATER | |
| H-149 | (session gap) ExchangeOrigin IP is the backend's | exchange | documented by W5-FIX F7 | L | — | no | no | ACCEPT | |
| H-150 | (session gap) SB-11(b) directory matching rule | directory | blocked | — | — | — | — | owner | owner runs directory searches |
| H-157 | (session gap) SB-21 leaf allow-list measured against a real Vault | PKI | owner-side (maintainer decision W5) | — | — | — | — | owner | |

## 4. Already fixed (this session)

| ID | Item | Fixed by |
|---|---|---|
| H-002 | Self-service MFA management without re-auth | SB-08 1c3c6d7 (`handlers/auth.rs:254-333` step-up) |
| H-022 | Status write / unlock of a Deleted/Anonymized tombstone | wave-4 review ba3d2dd M2(a) |
| H-023 | Subject-token (internal RFC 8693) admission: no session / account check | in progress W5-FIX F2 (+ `sid` stamp) |
| H-038 | gRPC admits tombstoned tenants' tokens; AMQP authz answers deleted tenants | SB-03 0a2ffa6 (`axiam-core/src/models/tenant.rs:186-193`) |
| H-044 | C guard matched the cookie name by substring | SB-27 c 818f106 (`guard.c:12-33`) |
| H-057 | Post-sign assertion that a Vault-signed leaf is not a CA / carries only profile extensions | SB-21 1c940c1 (`cert.rs:1556-1593`); W5-FIX F3 refines (SKI, Freshest CRL, revoke in Vault, local path) |
| H-070 | Authenticated SAML ACS / OIDC callback provisioned whoever the IdP vouched for | U-2b c5043be + review 4103e61 (link-to-caller, step-up) |
| H-078 | CONTRACT listed Go among SDKs without login glue | SB-05 fee27d2 (contract 1.72) |
| H-160 | UMA claim_token: m2m token relabelled as User | SB-16 e61fd71 (`sub_kind != User` refused) |
| H-107 | CA revoke didn't reload the live trust store | ba3d2dd L2 (single replica → H-140) |
| H-154 | C workflow interpolated `github.sha`/`ref_name` into `run:` | wave 6 / O-1 (none left in `sdk-ci-c.yml`) |
| H-156 | docs.yml `workflow_dispatch` from any branch | O-1 + O-6 (c, cpp, kotlin, swift) |
| H-158 | Swift CocoaPods trunk token in an unprotected job | O-3 swift 4f65be6 |
| H-024 | Swift `git fetch --depth=0` | fixed: `sdk-ci-swift.yml:132` now `fetch-depth: 0` on checkout |
| — | W5-FIX in flight (not hardening rows): RPT as user credential (F1), CSR SKI + leaf check (F3), SB-20 required/curated (F4), UMA claim_token docs/errors (F5), userinfo_endpoint move + 400 (F6), reactor docs (F7), CHANGELOG (F8), SCIM 413 scimType (F9) | W5-FIX |

## Operator housekeeping

- H-159: `/mnt_err.txt` (1 831-byte rustc diagnostic, no secrets) was written to the audit host outside the
  sandbox; the maintainer should delete it.
