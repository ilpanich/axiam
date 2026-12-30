# AXIAM next development round: plan of 2026-12-28

Status: development and end gate finished on 2026-12-30, pull requests in review. Target: **AXIAM 1.9.0**, **contract 1.76**, the eleven SDKs 1.9.0.
Base: 1.8.0, contract 1.75, `main` at `3785ee0`; the eleven SDKs at their 1.8.0 release commits.
Previous round: [`security-next-round-plan.md`](security-next-round-plan.md); its section 10 is the starting list,
its section 2.1 decisions stay valid. Design of the crypto items: [`crypto-keyring-design.md`](crypto-keyring-design.md).

## 1. How to read this plan

- **Executor**: **S** = the standard executor, for a clear and local approach. **D** = the deep one, where the design is open or
  a mistake is expensive. An S task that turns out larger stops, reports and goes to D.
- **C** = contract or OpenAPI change, **M** = database migration (additive unless said otherwise), **Q** = the decision in section 3.
- Migrations: the highest is v145. Numbers are handed out in execution order, starting with v146.
- Every defect: regression test, seen to fail on the unfixed code, then the fix. Server tasks run one at a time.
- Each wave ends with an independent security review of its diff by a D reviewer who wrote none of it; findings are fixed before the next wave.

## 2. Triage result (2026-12-28, by reading the code; no tests were run for it)

### 2.1 Already fixed: nothing to do, the maintainer can close them

| Issue | Evidence |
|---|---|
| #1002 empty webhook secret | refused, with a test, in all eleven SDKs |
| #1003 token without subject | refused, with a test, in all eleven |
| #1004 requeued delivery dropped | nonce released in Python, Java, C#, PHP, Go; Rust and TypeScript never requeue. (Python: a custom nonce store without the optional `forget` still drops it) |
| #1006 logout skew | clamped in the SDKs it names (TypeScript, Python). Found beside it: Java does not handle a negative or unset value (item K2) and C# has no test (K3) |
| #1008 embedded NUL | refused in Python, PHP, Java, Kotlin, C#, Swift, C++. Not applicable to Go, Rust, TypeScript. C takes a `const char *` and cannot see it |
| #1019 audience default | all eleven refuse to start without an audience or the opt-out |
| #1020 captured SET | both `iat` bounds and the longer retention in all eleven |
| #1028 callback tenant | tenant option in Go and Kotlin, with tests |

Residuals of the old section 10 that are no longer true: `active: false` over SCIM turning a lock into `Inactive` (fixed by S2-R2);
`prompt=login` under PAR spending the `request_uri` (fixed by S2-R3); the 409 text of a registration token; the empty AMQP key in
C#, Go and Swift (refused, with tests); the slow path in other `FOR` loops (the only one left addresses records by id).

### 2.2 Dependabot

axiam-go-sdk#140 (`jwx` 3.5.1 to 3.5.2): safe to merge. Its one functional change is an error for a key with an empty value; all checks
pass. Not mixed into this work. No other Dependabot pull request is open.

### 2.3 Not development work of this round

| Item | State |
|---|---|
| #513 certification submissions | every development task is done; the runs, the signature and the submission are the maintainer's |
| #957 sign-csr extensions | the code is fixed; open is the measurement against a real Vault. Tried here with a Vault container (item T4) |
| CA-10, CA-11, CA-12 | later round (old decision) |

## 3. Decisions

All taken by the maintainer on 2026-12-28, with the multiple-choice tool. No default was applied.

| Item | Decision |
|---|---|
| Scope | Everything in this plan, in one round |
| Version | 1.9.0, contract 1.76 |
| #1109 (CA-07, server half) | **Postponed.** Reasons: every AXIAM SDK accepts EdDSA only, FAPI 2.0 allows it, and no post-quantum signature is available in the JWT library. The keyring of B1 is built for several algorithms, so nothing is lost. The issue stays open |
| Residuals of section 5 | Accepted, **except the order of errors**: the permission is checked before the body is read (new item C16) |
| CA-04, new format | **Off until the operator switches it on**; both formats are always read. In addition the upgrade script of `infra/axiam-tech-vm` gets an option that switches it on during an upgrade and performs every step this needs (item B3) |
| CA-04, re-encryption | Command `axiam-server rekey` with dry run, status and a way back to the 1.8 format |
| CA-03, configuration | Two optional settings with public keys only (next, previous) and an optional end date |
| CA-03, internal tokens | They stay without a key name; the server tries its keys. The contract text stays. This overrules that part of #1104 |
| JWT key halves that do not match | The server refuses to start. Upgrade note |
| #1113 | Refuse disabled and deleted service accounts, and also users that are `Inactive`, `Locked`, deleted or anonymized. **Not** a temporary lock after wrong passwords. Upgrade note |
| #1112 | Tokens of a deleted client end; rotating a service account's secret ends its tokens. Upgrade note |
| #1112, UMA | UMA permission tokens also carry `client_id`, so they end with their client (decided during execution) |
| Dead letters | Refused audit events and authorization requests are kept, failed mails are not (personal data, live links); decided during execution |
| #1102 | **Show only**: the report lists the changes of the last seven days, the reviewer corrects the address by hand. No new choice in the unlock request |
| #1121 | Links are deleted 7 days after the entry vanished, configurable; deactivation stays immediate |
| #1110 | All kinds can be replaced; saving is refused when a text lacks the link its mail needs. Organization and tenant routes, admin UI, SDK operations. The widened assertion is approved |
| #1114 | Names of self-registered clients are shown and marked as unverified, with the address the sign-in returns to |
| #1116 | The full list needs the same as creating an organization (direct sign-in of the operator). List only |
| #1106 (CA-09) | Optional field in API and admin UI; existing credentials are filled once in the background at start |
| #1126 | No change; documented behaviour. The maintainer closes the issue |
| axiam-rust-sdk#180 | Works for origins on the CORS list too: the server allows credentials and exposes the CSRF header for listed origins only. The list stays empty by default. Upgrade note |
| axiam-rust-sdk#180, after a reload | (same day, during execution) `GET /api/v1/auth/me` also returns `X-CSRF-Token`, so that a page on another listed origin keeps its session after a reload. Additive, contract 1.76 |
| Migration v147 (B2) | (2026-12-29, during execution) Approved, although it is not purely additive: it fills required fields that old rows lack with the default the server already assumes, and overwrites nothing |
| Audit entries marked LATER | (2026-12-30, during execution) The nine that concern SDKs (H-048, H-050, H-061, H-076, H-077, H-081, H-095, H-096, H-115) are fixed in wave 6. The 33 that concern the server are checked against today's code; what is still open is tracked for the next round |
| Parallel work on main | (2026-12-30, during execution) Rebase before the SDK work and before the pull requests |
| Failed role restore (K4) | Additive fields in Java, Swift and Kotlin; in C the public structure grows and the SOVERSION goes from 5 to 6 |
| UUID-typed text parameters in C# and Kotlin (2026-12-30) | Add variants that take text and mark the UUID ones as deprecated; the contract sentence is corrected (§27.4 rule 2) |
| Defects from the trials with real services (2026-12-30) | All three are fixed in 1.9.0: the activation link and the request for a new one work without a session, the decision cache is trusted again after a broker restart, `account_locked` is sent |
| Personal data export and audit export in the SDKs (2026-12-30) | Fix in 1.9.0 in all eleven: `privacy.download_export` and `tenants.export_audit` return the content (registry kind `bytes`). Java, Kotlin and C# applications recompile |
| Deadlock of the broker library lapin after a network partition (2026-12-30) | Next round. No watchdog in 1.9.0; recorded in the residuals, with an issue |
| C# message consumer (2026-12-30) | An overload with a private CA and a client certificate |
| Swift error type (2026-12-30) | A missing organization or tenant id becomes a network error, with an upgrade note |

## 4. Work list

### Wave 1: medium security and functional defects

| ID | Issue | What is wrong | Approach | Tests | Ex. | Flags |
|---|---|---|---|---|---|---|
| A1 | #1113 | A disabled service account named as the subject of a check is evaluated. Wider than the issue: deleting a service account leaves its `member_of` edges, so its group roles still count | Read the subject's status in the engine's own query (`authorization_inputs` and batch), deny if it may not act; delete the edges with the account; flush the decision cache on a status change. Covers REST, batch, gRPC, AMQP, UMA | per path; deleted account in a group; cache on | D: authorization, hot query | Q |
| A2 | #1112 | Tokens issued through a deleted OAuth2 client live as long as the session; `rotate-secret` ends no token | Admission looks the client up through the existing 5-second cache for tokens that name one (REST, gRPC, introspection, exchange); a per-account cut-off for rotation | per path; console token pays nothing; same-second token | D: admission path | M, Q |
| A3 | new | An outbound message is acknowledged although the broker could not route it: if the retry queue is gone the delivery is lost silently (`outbound/publisher.rs`) | `mandatory` publish; a returned message is an error | against a real broker | S: cause known | |
| A4 | #1124 | A queue deleted at run time is not declared again | Declare the topology on every (re)connect; with A3 | delete the queue, message arrives | S | |
| A5 | #1117, #1118 | Provider creation takes two writes; no SAML metadata for an inherited provider | One `CREATE` with the ciphertext; resolve inherited providers as sign-in does | failure between the writes; inherited, disabled, foreign | S | |
| A6 | #1123 | gRPC accepts an enabled `listen` reactor that REST refuses | One rule in `axiam-core`, used by both, create and update | both APIs | S | |
| A7 | #1133 | The Vault StatefulSet does not start | Call `vault` directly; start the container in CI under the manifest's restrictions | CI start | S | infra |
| A8 | axiam-rust-sdk#180 | The browser build can neither sign in, renew nor sign out | Session mode without a readable token, renewal by session, CSRF token from the response header, a logout that is always sent, credentials on `fetch`; Chromium test in CI. Server half: credentials and the exposed CSRF header for listed origins | real browser against a real server | D: new session mode | Q |
| A9 | new | `axiam.audit.events` and `axiam.authz.request` name a dead-letter exchange that nothing declares: the broker drops what they refuse | Declare the exchange and bind the existing dead-letter queue; no queue argument changes. Mail stays dropped by decision, its documentation is corrected | refused message arrives in the dead-letter queue, real broker | S | |

### Wave 2: postponed crypto work

| ID | Issue | Approach (tasks in the design document) | Ex. | Flags |
|---|---|---|---|---|
| B1 | #1104 (CA-03) | JWT keyring: pending, active, retired; four tasks 3a to 3d, runbook included | D: key handling (3d: S) | Q |
| B2 | #1105 (CA-04) | One at-rest envelope with key id and associated data, previous keys, `rekey` command; six tasks 4a to 4f | D: key handling (4f: S) | Q |
| B3 | decision | `infra/axiam-tech-vm`: an option of the upgrade that switches the new format on: backup, upgrade, checks, switch, `rekey`, status, and the way back | S: after 4f | |

### Wave 3: low severity

| ID | Issue | Approach | Ex. | Flags |
|---|---|---|---|---|
| C1 | #1120, #1119 | A retry layer around the cache broadcast (bounded, collapses to a tenant flush); then a SCIM group `PUT` flushes only the members it changed | D: concurrency | |
| C2 | #1102, #1111 | The report records the address changes of the last seven days and shows them (display only). A later activation of an account that was already locked sends `account_enabled` once | S: display only since the decision | C, M |
| C3 | #1125 | On a failed row write, delete the stored CA key once the row is confirmed absent; never on an ambiguous error | S | |
| C4 | #1114 | The consent page shows the client's name and origin; names of self-registered clients are marked as unverified | S | C, Q |
| C5 | #1116 | `search` works; the deployment operator lists every organization | S | C (text), Q |
| C6 | #1115 | Discovery lists `private_key_jwt` only with a usable issuer | S | |
| C7 | #1122 | The credential-change event is sent once the factor is stored, whatever the sign-in does | S | |
| C8 | #1121 | Links of a vanished directory entry are deleted only after a grace period; deactivation stays immediate | S | M, Q |
| C9 | #1106 (CA-09) | COSE algorithm in a column, filled for existing credentials by a job in the server | S | M, C, Q |
| C10 | #1110 (H-141) | Routes and admin UI for mail templates of organization and tenant; all twelve kinds | S | M (widens an assertion), C, Q |
| C11 | #1127 | The health check runs outside the async runtime with AXIAM's TLS provider | S | |
| C12 | #1126 | No work: decided, documented | - | |
| C13 | new | Seven mail paths wait for the broker without a limit (the old plan named two): one limit in the publisher | S | |
| C14 | new | An invalid entry in the two origin lists is not reported: warn at start | S | |
| C15 | residual | Address-change notices of a directory sync are lost at shutdown: wait for them, bounded | S | |
| C16 | residual | The permission is checked before the request body is read, on every handler that parses a body; a test keeps it so | D: touches every handler | upgrade note |

### Wave 4: crypto policy

| ID | Issue | Approach | Ex. | Flags |
|---|---|---|---|---|
| D1 | #1107 (CA-05) | Registry of algorithms, CI gate for uses outside it, CycloneDX CBOM in the release | D: defines the gate (CBOM: S) | |
| D2 | #1109 (CA-07) | No work: postponed by decision | - | |
| D3 | #1108 (CA-06) | Runbook for the break of an algorithm, describing what then exists | S | |
| D4 | new (H-106 of the December audit) | Devices whose certificate comes from a P-521 CA cannot sign in: x509-parser verifies no P-521. Verify EC signatures as the signing-request path does | S: cause known, pattern exists | |

### Wave 5: tests, benchmarks, documents

| ID | Issue | Approach | Ex. |
|---|---|---|---|
| T1 | #1129 | One mock-server wrapper in `axiam-test-support`; a check against direct use (about 83 calls) | S |
| T2 | #1128 | Seed a service account with the permission; assert the RPC's own result | S |
| T3 | residual | Gate the SAML cases of `federation_test` and run the binary without SAML in CI | S |
| T4 | #957 and old 10.4 | Try for real with containers: Vault (`sign-verbatim`), LDAP, SMTP, a broker account with restricted rights, Compose, two replicas on one volume | S |
| T5 | residual | Refresh the coverage tables of `threat-modeling-and-security.md`; stale comments listed in the design document, section 6 | S |

### Wave 6: contract 1.76 and the SDKs

One contract version, one fan-out, after the server side is reviewed. Reference SDK first, reviewed, then the others in parallel.
Rust is the reference: it carries A8 as well.

| ID | What | SDKs | Ex. |
|---|---|---|---|
| K1 | Re-sync the contract files; the new fields and operations of A2, C2, C4, C5, C9, C10; README, CHANGELOG, examples, benchmarks | all | S |
| K2 | Logout skew: negative and unset values resolved as for ID tokens | Java | S |
| K3 | Test for the clamped logout skew | C# | S |
| K4 | The error of a failed role restore is thrown away; CONTRACT §27.6.1 wants it reported | C, Java, Swift, Kotlin | S, Q |
| K5 | gRPC clients do not take the CA and client certificate of the client they belong to (§6.1) | TypeScript | S |
| K6 | Run against a real server built from the branch, Swift and the webhook verifiers included | all | S |
| K8 | The nine audit entries of the SDKs: H-048 (C, C++, Swift), H-050 (C++), H-061 (PHP), H-076 (Go, Rust, Python, TypeScript), H-077 (Rust), H-081 (Java), H-095 (C++; the server's FFI crate), H-096 (C), H-115 (Python) | see left | S |
| K7 | A coroutine cancelled during a role rebind also cancels the restore and reports it as failed: run the restore uncancellable, as Swift does; check the others | Kotlin, all | S |

### Wave 7: end gate

Full server tier, Playwright, Vitest, fmt and clippy with the toolchain of CI, upgrade rehearsal 1.8.0 to the new state,
`infra/axiam-tech-vm`, upgrade notes. Then one pull request per repository.

## 5. Residuals accepted without work

Accepted by the maintainer on 2026-12-28, each documented or without a sound fix:

- **Sign-in:** `auth_time` up to 60 seconds young and the 60-second PAR limit; an honest `login_required` with a provider whose clock lags.
- **Accounts of earlier releases:** passwordless accounts that v132 cannot recognise, and lock history: nothing in the data tells them apart.
- **Directory and SCIM:** a second unlock of an `Inactive` directory account lasts until the next sync; addresses synced earlier stay verified;
  `externalId` is bounded by the request size only; group answers list the first 1,000 members.
- **Audit:** a dead letter is signed again before a replay; a failed append spends its nonce.
- **Erasure:** records of earlier erasures are not filled in; after an administrator's delete the address stays in audit rows until their retention ends.
- **OAuth2:** revoking a registration token twice answers 204, and 404 after the cleanup.
- **Pi backup:** a dump cut between two batches of its last table is not noticed.
- **Every row the old section 10 marks "documented"** and its section 10.5.

## 6. Execution record

One block per task: what shipped, the tests, what turned out differently.

### A7 Vault StatefulSet (#1133), `127c401`

`command: vault server ...` replaces the image's entrypoint. Reproduced in Docker: the entrypoint first fails on `setcap`, and with
`SKIP_SETCAP` alone on a second listener, so the issue's first suggestion was not enough. `scripts/check-vault-manifest-start.py` reads the
manifest, starts it, initialises, unseals, restarts and reads a value back; in CI, and it fails on the old manifest. Not tried on a cluster.

### T4, Vault part (#957), `c3717c2`

Measured on Vault 1.20.4 and 1.18.3: every AXIAM leaf fits the allow-list. `sign-verbatim` copies every requested extension except
`basicConstraints`; AXIAM's check before signing refuses all of them, so #957 is closed by this round.
[Measurement](vault-sign-verbatim-measurement-2026-12-28.md). *Differently than expected:* the check after signing would miss a copied CRLDP,
AIA, policy, SAN, key usage, SKI and AKI. Not a hole, a second line of defence; proposal for the next round in the measurement.

### A8 browser package (axiam-rust-sdk#180), SDK half `8efe290`, `f3464ea`

Sign-in, renewal, checks and logout work without a readable token. 51 tests in Chromium against a stub; 32 of the first 34 failed before. Native suite:
1,565 passed. Independent review: 4 medium and 7 low findings, all fixed; one of them is contract text for 1.76. *Not anticipated:* the server's CORS list must also allow `X-Tenant-ID`, or every preflight fails; retries used a timer that
does not exist in a browser. Open: the run against a real server (K6).

### K3 logout skew test (C#), `e23bce1`

The code was right. Seven values (unset, zero, negative, too large) on `exp`, `iat` and `nbf`; six fail with the clamp removed. .NET 11 not run.

### K5 gRPC identity (TypeScript), `7ee4be0`

The three gRPC clients take CA and client certificate from their session. Certificate and key always come from one source. Six of nine new tests
failed before; whole suite 3,115 passed on Node 22. *Residual:* a `customCa` passed directly to a gRPC client replaces the default roots, while
CONTRACT §6 says it adds one. Stricter than the contract, so not a hole; changing it alters a default and is not part of this round.

### K4 failed role restore (C, Swift), C `d20fdb4`, Swift `a1c47eb`

The restore's own error is reported as data. C holds it by value at the end of the apply report: SOVERSION 6, recompile. In Swift the restore's
error had also replaced the original one; both are reported now. C 104 tests, also under ASan, UBSan and valgrind; Swift 1,816. C++ already did it.

### A1 subject's status (#1113), `2725872`, `65575ce`

Status and assignments are read in one request, single and batch; every write of a status drops the cached decisions. *Differently than
expected:* SurrealDB already removes the edges of a deleted record, so the leftover `member_of` edges do not exist; the delete is explicit now.
One server test cached its allow for an account that was no longer active; it now caches it before, with the same assertions.

### A2 tokens end with client and secret (#1112), `a0427aa`

One admission rule for REST, gRPC, introspection, exchange and the UMA `claim_token`. Migration v146 adds `tokens_valid_after`. *Not
anticipated:* `iat` is a whole second, so a sign-in within two seconds after a rotation waits; a metadata-document client registered again
under its URL must not revive old tokens; a rotation also ends tokens obtained with a certificate. A token exchanged from a deleted client's
token lives until its own `exp`. `axiam-server` 469 tests, `axiam-api-rest` 2,675 with one mistake in a new test, fixed and run alone.
Not verified: several replicas with differing clocks.

### K2 logout skew and K4 restore error (Java, Kotlin), Java `fd031f4`, `5998379`, Kotlin `dfce5f6`

Java resolves the logout skew as for ID tokens: unset 60 seconds, negative 0. The restore error is a new record component in Java (a record
pattern over all components must name it) and a property outside the constructor in Kotlin, so `copy` drops it. Java 2,131 tests, Kotlin 1,771,
on JDK 21 only. *Found on the way:* K7.

### Security review of A1 and A2

No high or medium finding, seven low. To fix: two protected APIs ignore an exchanged token's client; a rotation cut-off can move backwards.
To document: clock requirement in both directions, the five-second leeway of metadata-document clients, and (residual) a token exchanged
before the original client was deleted lives until its `exp`. By decision, UMA permission tokens also name their client.
Fixed in `55e35bb` and `4df8478`, five tests failed before. The cut-off also got a gap closed for a slow database write. *Consequence:* after a
rotation on a replica whose clock is far ahead, the account cannot sign in until that time; in the upgrade notes.

### A3 unroutable messages, `2afaf58`, and A4 deleted queues (#1124), `3e2d5d8`

Every publish to a queue of AXIAM is `mandatory`, and a returned message is an error; five more publish paths had the same loss. Outbound, mail,
response and reactor queues are declared again when they are gone. *Not anticipated:* lapin attaches a returned message to whichever confirm
completes next, so a channel carries one publish at a time, with up to eight channels per publisher. A deleted authorization, audit or mail
queue still stops the server on purpose, and the restart declares it. Against a real RabbitMQ: 24 broker tests, 7 failed before; CI runs them
in the `Test` job. `axiam-scim` 296 tests after A1 and A2. Not verified: a revoked configure right, a broker restart, a complete server start.
*Found on the way:* three older queues name a dead-letter exchange that does not exist, so what they refuse is dropped, not kept.

### Review of A3 and A4

No high finding, three medium, nine low, all in failure cases without a test: a refused declaration ends the authorization consumer unnoticed;
channels leak at every broker outage; a dead letter is lost if its queue cannot be restored. Two are older: the broker password in two error
messages, and redelivered audit events refused as replays. Moved from S to D, because it is about concurrency and recovery. The time limit of C13 is done with it.

### Fixes for the queue review, A9 and C13: `fced1f5`, `3810273`, `2f0d424`, `57bd4e8`

All findings were confirmed and fixed, L4 and L6 documented. Consumers end on a closed channel (five loops waited forever), a publish keeps its
channel until the broker answers, a delivery without its dead-letter queue comes again, and a redelivery is no replay. Every publish has a limit of
10 seconds. A9 declares two exchanges; if the broker refuses, the server starts and says so. 27 broker tests cover refusals, outages and
cancelled publishes. `authz_reply_queue_broker_test` ran in no workflow; it does now. *Consequence:* the server stops where it used to hang.
*Residuals:* a mail that cannot be attempted at all (no usable configuration) is only in the server log, not in the audit log; both dead-letter
queues grow until an operator empties them (documented, with a broker policy). Not verified: a real memory alarm, a broker upgraded from 1.8.

### A5 providers (#1117, #1118), `48e0783`, `6e1daaa`; A6 `listen` rule (#1123), `c9e7266`; A8 server half, `7218ce8`

A provider and its encrypted secret are one write. Metadata of an inherited SAML provider follows the rule of sign-in. REST and gRPC share the
rule that refuses an enabled `listen` reactor. Listed CORS origins get credentials, the tenant headers and the CSRF token; `/auth/me` returns
the token to a cookie session only, if it has AXIAM's format. `null` in the list is ignored now, `*` stays a refusal. Tests failed before:
create 500 with a provider left behind, metadata 404, gRPC accepted the listener, listed preflight 400. Not verified: a real browser (K6), SAML off.

### Second review of the queue code

Every medium finding is closed. Nine new points, one medium (a test that could pass without its defect), eight low; one was fixed already, the
others are being fixed or documented. Among them an older one: resending a verification mail could tell an outsider that an account exists.

### Fixes for the second queue review, `4c44102`, `94305c2`, `d1953e4`

Consumers wait for a late confirm, so retry copies no longer multiply; the limit of 10 seconds stays for publishes on behalf of a request and for
answers to a requester's own queue, which are sent once and have channels of their own. The public resend of a verification mail answers before
the mail is queued. 19 broker failure tests, among them five outages with all consumers and a reactor. *Residuals:* with eight requester queues
that never confirm, no requester's queue gets answers until one does (the shared queue does); a mail being queued at a shutdown is lost.

### Review of A5, A6 and the CORS half of A8

No high finding, one medium, seven low. Medium: an `http://` origin on the list would get the session; only `https` and loopback will. C14 is done
with the fixes, because the origin lists are checked at the same place.

### Fixes for the CORS review and C14, `a1870a8`, `77f04e5`, `974a10f`, `f26055e`; browser package README `721dfb8`

Only `https` origins, and `http` ones on the loopback, get the browser session; any other listed `http` origin keeps the answer of 1.8, except
that preflights are kept for five minutes instead of an hour. Both origin lists are checked right after the configuration is loaded: `*` or an
unparsable CORS entry stops the start there, an entry that cannot work is named in a warning. A datastore failure while a tenant is read is a
`500` now, not a `401`. Tests failed before for M1, L2, L3 and C14. Not verified: a real browser (K6), a build without SAML.

**Wave 1 is complete.** Every review finding is fixed or documented. The last fixes were checked by reading the diff, not by another review; they
are part of the review at the end of the server work.

### B1, task 3d: deployment side of the JWT key rollover (#1104), `e8907e2`

Vault scripts, Compose, Kubernetes, VM settings, runbook and website. Security event tokens are signed at delivery, so an undelivered one gets the
new key. The runbook's commands were tried with openssl and a development Vault, not yet with a server.

### New: a repeated seed removed keys from Vault, `0daeb68`

`vault-seed.sh` (and so every repeated `just prod-up`) wrote the secret from a fixed list: `directory_encryption_key`, `saml_pairwise_key` and an
operator's own fields were lost. Directory sign-in failed after the next start; a new pairwise key would give users new identities at service
providers. Now every field is kept, and a payload that drops one is refused. `vault.md` 5.5 describes the recovery from an older version of the
secret; Vault keeps ten by default. 103 script tests, 9 of them failed before. *Residuals:* the seeder writes a version even if nothing changed;
after `vault kv delete` of the latest version it makes new keys.

### New: UMA discovery names a key address that does not exist

Decision of 2026-12-28: `jwks_uri` becomes `/oauth2/jwks`, in this round, contract 1.76. Done with B1.

### K7: a cancelled caller no longer costs an account its role

Affected and fixed: Kotlin `96f7a0a`, Python (async) `6127cba`, Go `7fe2894`, Java `58784ad`, Rust `317bc76`. The restore runs whatever happens to the
caller, for at most the client's request deadline; in Rust the whole change runs in a task of its own. A cancelled `apply` in Kotlin now throws
instead of returning a report. C# was protected already; TypeScript, PHP, C and C++ offer no way to cancel. Swift had a gap while the removal
was on the wire: `1f3cc95`. Java `bd2fee0`: an interrupt no longer leaves `apply` as an undeclared exception; `plan` still does that (residual). *Residual, all eleven:* a removal that times out although the server did it gets no restore; §27.6.1 does not say what to
do with an unknown outcome. Proposal for the next round: read the assignment again, then decide.

### B1, tasks 3a to 3c: JWT key ring (#1104), `7d1e976`, `dc7fe63`, `8a60d24`; UMA key address, `4e75daa`

One active key signs; the public halves of the next and the previous key are published and accepted, the previous one until an optional date. The
algorithm comes from the key, never from the token; a token that names a key is checked with that key only. The server refuses to start with
halves that do not match, a private key in a public setting or an unreadable date. One verifier replaces six for the internal tokens. Two
configurations before and after a switch accept each other's tokens; without the announcing step they do not (tested). The UMA document names
`/oauth2/jwks`; the old address answered 404. *Not verified:* a rolling restart of the real server, the SDKs with two published keys.

### B2, task 4f: deployment side of the encryption format (#1105), `e42b2e0`

Settings, status report, Compose, a Kubernetes job and network policy for `rekey`, runbooks. Rule for its modes, decided while building it: the
forward run needs the new format switched on, `--to-legacy` needs `compat_1_8`, `--status` and `--dry-run` run in any format.

### T5, first half: coverage tables, `83c233c`

Counts corrected to the model (578 threats), missing controls added. Finding: the public texts say audit batches are signed; nothing is signed
unless somebody asks, and no signature is stored. Decision of 2026-12-29: correct the texts, reopen T-19 and T-111, build automatic signing in the
next round (ilpanich/axiam#1142).

The container restarted in the night of 2026-12-29 while a question was open; about eight hours passed without work. Nothing was lost.

### Review of B1, and what followed: `ce37e51`, `d088e1d`; audit texts `06eefbd`; runbook corrections `bfe0f98`

One high finding, in the runbook only: it called a leaked signing key harmless for sessions. The key alone allows account takeover. The section now
stops all replicas, ends every session, refresh token and pending grant in one transaction (tried on a SurrealDB container with the full schema),
changes the key and lists what to review. Four medium, in runbook and scripts: the old key stays in older Vault versions; a stale key file could
make the old key sign again; the seeder passed secrets as command arguments (1.8.0 too), and so did the new Kubernetes command. All fixed; 114
script tests. Server code: no finding above low. *Open, for the next server task:* a test that calls `resolve_keys` again where it claims "without
a restart", a source test that misses other key constructors, a warning when a rollover field is missing in Vault but set in the environment.
*Residual:* suspending a tenant leaves authorization codes, device and CIBA grants and hand-off codes in place; no operation ends every session of
a deployment.

Threat model 2.51.0: T-19, T-103 and T-111 are open and name ilpanich/axiam#1142; 25 threats are open instead of 22.

### B3 (#1105, VM scripts): `8c55762`, `b562a8d`

`./run.sh upgrade --encrypt-new-format [<version>]` checks, backs up, upgrades in the 1.8 form, switches to `envelope`, runs `rekey` and requires a
status without old values. `--encrypt-old-format` is the way back, with its own backup. Both can be repeated after an interruption. A mark on the VM
keeps a release before 1.9 away while new values may exist; a plain upgrade changes nothing. The first tests of these scripts
(`infra/axiam-tech-vm/tests/encrypt_format_test.sh`, in CI) use stand-ins for docker, SSH and the server. *Open:* `remaining()` in `axiam-tech-data`
must read what the real `rekey --status` prints (4e); a run with the real binary (wave 7); nothing was tried on the VM.

### B2, first part (#1105, tasks 4a to 4c): `e3bd8af`, `d7d491d`, `22efa31`, `6192106`, `999623d`

One implementation of the stored form (`axiam-core/src/at_rest.rs`, feature `at-rest`), seven optional previous keys, the format setting, and its use
for MFA secrets, passkeys, OPAQUE setups, and CA, SAML and OpenPGP keys. Fixed vectors were computed separately; values written by the 1.8.0 code
are test fixtures. No migration, no contract change. A passkey that cannot be decrypted is now logged instead of hidden, and `Debug` of `AuthConfig`
no longer prints keys. *Different from the design:* the id of a federation provider is not known when its secret is sealed. *Open:* no 1.8.0 binary
has read data written by this version yet (wave 7). The remaining tables follow in the next entry.

### B2, second part (#1105, tasks 4d and 4e): `9988a9a`, `9d35f41`, `7e899c7`, `8c39708`, `c550f6a`, `4106758`, `bf3f7d0`

Webhook, federation, mail, directory, SCIM, SSF, CIBA and export values use the same implementation, so the seven previous keys and the format now work
for every encrypted field. `axiam-server rekey` counts, rewrites, tries out and goes back to the 1.8 form. It replaces a value only if it still is the one that
was read, so it can run beside servers and be repeated. One list of fields drives it; a field without an entry does not compile, and a test compares the list
with the schema. *Different from the design:* a row changed meanwhile is counted and left to the next run; the command uses its own database connection, because
the ordinary one redefines the root user and would sign out running servers. *Also:* `Debug` of `AppConfig` shows no key; a JWT rollover key that comes only
from the environment is reported at start; three tests of the audit replay recipe that `e8907e2` had broken pass again. *Tests:* about 4,000 in the
affected crates, `rekey_test` also with the built binary against SurrealDB 4.0.0. *Open:* `rekey` beside a serving server, with Vault, and as a
Kubernetes Job (wave 7); the CI variable for these tests has not run in CI yet.

### Fixes after the reviews of wave 2 (#1105): `1ea58b5`, `dc9fc46`, `7fdadee`, `21a432e`, `902f32c`, `5fe0343`, `ad057d8`, `7202054`, `032bd24`, `4cf57b9`

Two independent reviews: scripts and guides (1 high, 5 medium, 6 low), server and `rekey` (2 medium, 7 low, 3 gaps in tests). All are fixed.
*Scripts:* a rollback in strict mode starts in the mode that reads both forms; 1.8.0 is refused on new data also after an interrupted restore; the tests
run the real scripts. *Server:* a row the database refuses is listed and the run goes on; rows that change meanwhile are tried three times, then exit code 3;
under `envelope_only` old-form values are refused, not rewritten; a mail save cannot bring back an old ciphertext; an MFA confirmation survives a `rekey`;
one damaged value no longer blocks the others of its row; warnings go to standard error. Migration v147, see section 3. *Tests:* `rekey_test` 22, also with
the built binary against SurrealDB 4.0.0; the races are stepped statement by statement instead of with sleeps; `encrypt_format_test.sh` 171 checks.
*Not verified:* a connection lost in the middle of a run (read only); two transactions that overlap inside the server.

### C1 (#1120, #1119): `8ac1539`, `32c6b86`

One retry layer around the cache broadcast that every engine uses: an event the broker did not confirm is kept, equal ones once, and sent again with growing
pauses until it is; from 1,000 pending events a subject's becomes its tenant's. Callers still get their error, so changes still answer `503`. A SCIM group
`PUT` flushes only the members it changed, or the tenant above 64 of them; its write and flush survive a client that disconnects. *Tests:* 10 for the layer
(9 failed before), 4 new for SCIM that failed before. *Remaining:* after an ambiguous datastore error, a retry that reaches another replica does not flush
the tenant; the cache lifetime (5 seconds by default) bounds it. *Not verified:* a real broker outage with two replicas (wave 7). *Residual:* SCIM `POST`,
`PATCH` and `/Users` and the native group and user routes flush in the request itself, so a client that disconnects between write and flush leaves the cached decision until its lifetime ends.

### C2 and C7 (#1102, #1111, #1122): `6f9108a`, `afad09c`, `0296967`

*#1102:* filing a report copies the address changes of the last seven days onto it (at most 50, oldest first; migration v148, additive), and the console lists
them. They are read from the change notices, which exist only for a change away from a verified address. So after A → B (never verified) → C only A → B is
listed; interface and documentation say so. *#1111:* the report of an account that was already locked owes one `account_enabled`, taken once by whichever
write activates the account (migration v149, additive); this includes reports from before the upgrade. *#1122:* the event is sent as soon as the factor is
stored, for TOTP and passkeys. *Tests:* new ones for all three failed before; the affected suites, Vitest for the report pages, clippy and fmt pass.
*Not verified:* v148 and v149 on a persistent datastore with old rows (upgrade rehearsal, wave 7). *Residuals:* `POST /users/{id}/unlock` announces no
`account_enabled` for an inactive account it activates, unlike `PUT`; the unlock of a report mails the reset to the old or the new address of that report,
also when neither is the owner's; the history is not part of a GDPR export, as reports are not.

### C6, C11, C15, C3 (#1115, #1127, #1125): `f25869f`, `74e9a71`, `ba3752e`, `11d6d7e`, `7064ccf`

*#1115:* without an absolute issuer URL discovery lists `private_key_jwt` nowhere and leaves out its three algorithm lists, as the token endpoint refuses such
assertions then. *#1127:* the health check runs on a thread of its own with AXIAM's TLS provider and a TLS 1.3 floor. *C15:* the notices of a directory sync are
tracked tasks; the stop waits for them within its existing budget. *#1125:* the stored CA key is deleted only if the database rejected the write as a duplicate
or a write conflict and a read then finds no row. *Narrower than planned:* a timeout and a rejection by the schema arrive as the same error, so after either the
key is kept and named in the log with what to do; deleting the key of a CA that exists would destroy it. *Tests:* new ones for all four failed before; the
affected suites, clippy and fmt pass. *Not verified:* a real Vault for #1125. *Residuals:* in the minimal profile the in-process mail queue stops before the
notices are waited for; a failure between storing the key and writing the row, or a process that ends there, leaves a key without a log line; a registration
with `private_key_jwt` is accepted without a usable issuer; the review date of RUSTSEC-2026-0387 in `deny.toml` (2026-12-23) has passed (T5).

### C5, C4 and the rest of C6 (#1116, #1114, #1115): `f9f2ad3`, `186cc16`, `23b2830`

*#1116:* creating an organization and seeing the full list share one gate; a refusal means the own organization only, any other error fails the request.
`search` works on name, slug and id. The organizations page shows other organizations without controls; the tenants page and the top bar, which the longer list
would have broken, use the own one. *#1114:* new route `GET /api/v1/account/consents/oidc-client` for the console sign-in: name without control and
direction characters, the origin of the **registered** redirect URI that matches the request (all of them for a pushed request), and whether an administrator
created the client. *#1115:* the algorithms of signed CIBA requests are left out as well without a usable issuer. *Tests:* new ones failed before; the
test that expected the operator to see one organization was changed to the decision. *Not verified:* a browser. *For wave 6:* `get_oidc_consent_client` must
be added to `scripts/gen-management-registry.py`. Two website pages listed a route that does not exist (`DELETE …/oidc-scopes` without a client); removed.

### C8, C9 (#1121, #1106): `93a6e3d`, `34a89e4`

*#1121:* the first full directory run that does not find an entry records the time on the account; its sign-in links go once that is
`link_deletion_grace_days` ago (0 to 365, default 7, per directory; migration v150, additive). Any run that sees the entry again forgets the time. A run that
fails while reading, finds nobody or trips the safety valve records nothing, and the deletion checks the time again in its own transaction. Accounts
deactivated by an earlier release start their period at the first new run. *#1106:* the algorithm is a column (migration v151, additive), written at
registration, filled for older passkeys in the background at each start, and shown as optional `algorithm` in the MFA method list, the registration response,
the compliance report and the admin UI. *Tests:* new ones for both failed before; affected suites, 2,103 Vitest tests, clippy and fmt pass. *Not verified:*
the attested registration path end to end (no fixture); the fill with two replicas or beside a `rekey`; 1.8.0 on the new schema (wave 7). *Residuals:* a
passkey that a 1.8 replica registers during a rolling upgrade is filled at the next start only; the fill scans the table at each start (no index).

### C10 (#1110): `eff1f05`, `478f9f0`

Eight routes under `/organizations/{org_id}/email-templates` and `/tenants/{tenant_id}/email-templates` (list, and `GET`, `PUT`, `DELETE` per kind), with the
guards and permissions of the mail configuration, because whoever sets the mail server already sees every mail. A read returns the effective text and its
source. Migration v152 widens the assertion to all twelve kinds; as approved, no data is touched. *Checked on save:* only placeholders the mail really
receives; the link in both bodies where the built-in text has one; in HTML the link only as the whole address of an `<a>` or as text that stands alone, so
opening the mail cannot send the secret elsewhere. The check reads a small subset of HTML and refuses what it cannot classify, which may refuse some real
designs. The raw `{{token}}` is refused. The admin UI has an editor per level, without preview. *Tests:* the kinds test failed before with the five
kinds; affected suites, clippy, fmt and lint pass. Vitest 2,879 pass; of the 2 failures one was a missing entry for the consent page of C4 (fixed here), the
other waits for the regenerated specification (wave 6). *Not verified:* a browser, real mail clients. *Residuals:* values that would be good to require as
well (for example `new_email` in the address notice, `client_name` and `binding_message` in the approval mail) are not, by decision only the link is;
`mfa_setup_reminder` is never sent by anything; `TemplateKind::builtin_template` in `axiam-core` is a stale second copy; rows written into the table by hand
are not checked. *For wave 6:* the eight operations must be added to `scripts/gen-management-registry.py`.

### C16 (accepted residual, "fix the error order"): `601831d`

112 handlers (106 REST, 6 SCIM) take the body through `Deferred<E>` (`extractors/body.rs`), which holds the ordinary extractor back until the handler has
run its guards; a permitted caller gets byte-identical answers. *More than planned:* a session that is over lost to a bad body in the same way (`400` instead
of `401`), so every authenticated handler is included, self-service ones too. *Still after the body, because it decides the permission:* creating a network segment
or reply profile, `authz:check_as`, export or erasure of another account; the three network `PUT`s ask the permission separately only when the body is
unreadable. *Tests:* a gate walks every write of the route map (`403`) and of the OpenAPI document (`401`), scans the source for new handlers and checks over real
connections that a refusal arrives although the body was not read (HTTP/1.1, cleartext HTTP/2). On the unfixed code it named 70 routes and 102 operations.
All 153 test binaries of both crates passed (2,561); after a last change of an error type the affected ones only. The OpenAPI document was unchanged.
*Not verified:* HTTP/2 over TLS, a reverse proxy.

### T5, dependency exceptions

Three advisory exceptions in `deny.toml` had passed their review date, not one. Checked on 2026-12-30: all still apply, because actix-http 3.25.1 requires
h2 ^0.3.27, SurrealDB 4.1 brings bincode, and SurrealDB and the stable OPAQUE crates hold crypto-bigint 0.5. The next date is 2027-03-30. `cargo deny` with the version
and arguments CI uses passes against the advisory database of that day. *Residuals:* pgp 0.23 has left the affected generation and can be taken by an ordinary
dependency update. The licence exceptions have passed their date (2026-06-04) as well; the one for `actix-governor` (GPL-3.0-or-later in an Apache-2.0
server) asks for a legal judgement and is the maintainer's to review.

### Security review of wave 3

Two independent reviews of `9e22c53..3332039`, one of the server's request path, one of mails, consent and passkeys. Nothing critical or high; three medium
and five low findings, all fixed.

- **Held-back body (medium, `c540266`).** After C16 a caller could keep the body back without limit and so keep the permission it had at the start. Reading a
  body now has 30 seconds, then `408` and the end of the connection; `/scim/v2` answers in its own error form.
- **Pushed request on the consent page (medium, `5f8f741`).** Beside a `request_uri` the page took the return address from the query. It now ignores that
  copy, and the server replaces it with the pushed address. It is replaced and not dropped, because the authorization endpoint sends a refusal of a dead
  `request_uri` there. Allow waits for the lookup.
- **Mail templates (medium and low, `843f33c`).** Styles that load something, form elements, unchecked conditional comments and characters directly after the
  link are refused. Stricter than asked: placeholders in styles are refused too, and so is a full stop directly after the link.
- **CA custody migration (low, `4be2a06`; the defect is in 1.8.0 too).** After an ambiguous database error the migration could delete the only copy the row
  would name a moment later. The copy is now deleted only when the write was certainly refused; otherwise it stays and a `WARN` says what to do. One existing
  test asserted the old behaviour and was changed.
- **Passkey fill (low, `39ad9dd`).** One row that cannot be decoded no longer stops the fill for all others.
- **Two follow-ups.** The consent page could also ask about a `scope` that a self-registered client wrote beside the `request_uri` but did not push, and
  would have recorded an answer for it; the server now drops it (`363050f`). Mails with a link accept `http-equiv` for `Content-Type` only, so no
  automatic redirect (`3873b61`).

*Tests:* each fix has a test that failed on the unfixed code. The affected test files of api-rest, scim, pki, oauth2, email, auth and db pass, and 44 Vitest
tests. *Not verified:* real mail clients, a real Vault or database fault, a held body over HTTP/2 or behind nginx, several replicas.

### Contract 1.76, text

`1780dc2` describes all client-visible changes of this round in one contract version: section 34.20 has the clause table, section 27.18 the management
notes. The registry generator knows nine more operations (216 in 30 namespaces). `openapi.json` and `management-registry.json` are regenerated in wave 6,
until then `gen-management-registry.py --check` fails on this branch.

### D1, part 5a: registry of algorithms and its gate (#1107), `8141808`

`crates/axiam-core/src/crypto_policy.rs` has 50 entries (data only, nothing in a server path reads it). `scripts/check-crypto-primitives.py` runs in the
job Architecture Invariants and compares the registry with the source in both directions: 118 uses in 79 files, all covered.
*Tests:* 54 equality tests compare entries with real constants or real output; each was seen failing with a wrong value. 70 self-test cases of the gate.
Library tests of the ten touched crates: 3,208 passed, 2 ignored as before.
*Different from the design:* an entry can name several keys and has parameters and libraries; the gate's unit is a file and a library.
*Not covered:* three entries have no equality test (`saml-test-support`, `erased-email-placeholder`, `tls-session-ticket`); a digest inside a longer function is
held by the gate only; the gate sees places, not which algorithm of a library is used. *Not verified:* a build without SAML (wave 7).
*Found with it:* D4. And x509-parser accepts RSA signatures with SHA-1 for a device certificate against its CA, for the FIDO metadata chain and as proof of
possession. AXIAM signs nothing with SHA-1, a device certificate must also be registered by its SHA-256 fingerprint, and the FIDO chain ends in a
pinned root. It is recorded as deprecated in the registry; refusing it changes what is accepted and is a residual for the next round.

### D3: runbook for a broken algorithm (#1108), `7baf51c`

`docs/security/algorithm-break.md`: is AXIAM affected, a table of algorithm families over all 50 registry entries, 14 procedures with check, way back and who
is affected, what cannot be repaired, and a rehearsal. It says plainly where only a new release helps. Every setting and route named was looked up in the code.
*Not verified:* no procedure was tried against a running server, and the two queries for old client-secret rows were not run (both in wave 7).
*Found while writing:* six settings of an organization or tenant are stored, merged and shown, but nothing reads them: `access_token_lifetime_secs`,
`refresh_token_lifetime_secs`, `mfa_challenge_lifetime_secs`, `email_verification_required`, `email_verification_grace_period_hours` and
`admin_notifications_enabled`. The deployment's configuration applies instead. The two `*_cert_validity_days` are in the same position, which the website already
says. Put to the maintainer. A wrong route in `docs/admin/README.md` is corrected. *Residual:* the text on revocation lists says every replica produces the same
bytes; for ECDSA CAs, whose signatures are random, this does not hold.

### D4: device sign-in under a P-521 CA (H-106), `8ed9524`

x509-parser still decides first. Only what it calls unsupported is verified with aws-lc, and only for an issuing CA key on P-384 or P-521; so nothing that was
refused for another reason is accepted now. It also covers P-384 with SHA-512. The registry entry is now called `x509-ec-signature`.
*Tests:* two device sign-ins under a P-521 CA, seen failing with "certificate chain verify failed"; a certificate signed by another P-521 key and a changed
certificate stay refused. axiam-pki: 162 library tests, 17 + 7 + 5 + 44 in the four related files. *Not verified:* a sign-in against a running server.

### D1, part 5b: cryptographic bill of materials (#1107), `32751e3`

`axiam-server --dump-crypto-registry` prints the registry; `scripts/gen-cbom.py` makes a CycloneDX 1.6 document of it, and the release publishes it.
*Tests:* 8 of the command line, 21 cases of the script's self-test; two runs on the real registry (50 uses, 42 algorithms, 31 libraries) are identical and
valid against the schema. A damaged document and an unknown algorithm fail. *Not verified:* the changed CI and release workflows have not run on GitHub.

### T2: `ValidateCredentials` benchmark (#1128), `2621d27`

The benchmark now has the permission it needs and counts only a successful answer. *Tests:* run against a real server with SurrealDB and RabbitMQ (TLS):
758 of 758 checks for this call, 23,550 for the single and 35,658 for the batch check. With a wrong password the preparation fails, so a refusal no longer
passes as a result. These are smoke figures of a shared machine, not published results.

### Rebase onto main (2026-12-30)

Main had gained 38 commits: pgp 0.23, SurrealDB 4.1.5, the conformance work, the sign-out question of RP-initiated logout, and `upgrade-stack` for the VM.
The hashes in this record are those after the rebase. Conflicts were in seven files; both sides are kept. In the SDKs only the changelogs conflicted.
*Found while merging:* `rollback-stack surrealdb` did not know the encryption format. After a switch it could bring back old values under `envelope_only`,
which AXIAM then refuses, or new values without the mark that keeps 1.8 from starting on them. Fixed, with a test case for each, seen failing before.

### The 33 low server entries of the audit

Compared with today's code on 2026-12-30: 2 are resolved (H-004, H-108), 2 partly (H-012, H-130), 29 open. None is clearly worse than low, but H-088 and
H-112 come first in the next round. The list: [residuals-after-1.9.0.md](residuals-after-1.9.0.md).

### K8: the nine audit entries of the SDKs

| Entry | Result |
|---|---|
| H-048 | C `d053290`: a nonce that cannot be recorded is refused. C++ and Swift end with an exception or the process instead, so nothing to fix. The entries live long enough in all three |
| H-050 | C++ `3601349`; C had it too, `4577fdc`. Wrong padding is refused, and any padding in a token or key |
| H-061 | PHP `37a5471` |
| H-076 | Missing in all seven SDKs with AMQP, not in four. Go `729aa9d`, Python `5525dac`, TypeScript `3871eb9`, Java `69b4e68`, C# `942be28`, PHP `14aac67`; Rust with the contract update. New rule in contract 1.76, section 8 |
| H-077 | Rust, with the contract update |
| H-081 | Java `d671a7f`; Kotlin had it too, `62ec8e1` |
| H-095 | C++ `33c33e3`. The shared OPAQUE library too, in this repository: a test that watches the allocator failed before and passes now |
| H-096 | Already fixed before this round |
| H-115 | The signature header was strict already. Python was lenient in the separate timestamp header, `3c7847d` |

*Tests:* each fix has a test that failed before. C 104 test programs and C++ 1,916 cases, both also with memory checks; Go AMQP package; Python 241 and 111;
TypeScript 3,119; Java 2,141; Kotlin 1,775; C# 2,303; PHP 3,328. *Not verified:* a real broker, .NET 11, the full Python suite.
*Upgrade note in the changelogs:* a consumer whose configured tenant is not a UUID does not start.

### Security review of waves 4 and 5, the rebase and the SDK entries

By an agent that wrote none of it, from reading and the scripts' own tests. No exploitable defect in the code, and no conflict between main's changes and
this round's. One important finding, in the text of the runbook; nine minor.

| Finding | Result |
|---|---|
| Important: the runbook changed one setting with calls that replace all of them, so stricter tenant rules would be lost | Runbook corrected |
| Deleting a passkey ends no session and is refused for the last method | Runbook corrected |
| The crypto gate missed two spellings of the certificate verification | Fixed, four self-test cases |
| A crypto library the gate does not know passes | Documented limit; next round |
| `deny.toml` described jsonwebtoken 10 and 11 | Corrected |
| VM: rolling back only Vault or only SurrealDB after a key change | Warning in the guide |
| Rust SDK does not compare the tenant of an event | Known (H-076); with the contract update |
| Python, C# and Rust middleware take other spellings of a resource id | No bypass; next round |
| base64url is decoded with different strictness in the SDKs | No effect found; next round |
| C# dropped a nonce at the last instant its message was accepted | Fixed, C# SDK `197f832` |

### T1, T3 test infrastructure (#1129), `7a5d6c7`, `548040f`

One mock-server wrapper that closes the server outside the test's runtime, a gate against direct use (52 uses converted), and the federation suite in the
build without SAML (21 cases that call SAML routes are compiled out; 15 of them had failed). *Differently than expected:* the hang comes from the
runtime's cooperative budget, not from an open connection. Later: `MockGuard` has the same weakness and is not forbidden; one test calls
`api.pwnedpasswords.com`.

### The rebased server

Compiled and tested: 3,283 tests of nine crates in one run, then all 133 REST test binaries: 2,429 passed, 9 skipped as always. One failed first: the
gate's list of public handlers did not name main's sign-out confirmation; it does now. Main moved again (#1144) and is merged, not rebased, so that the
commits cited here keep their ids. Its section "Upgrading from 1.8.0 to 1.9.0" said there is no migration, setting or contract change; corrected.

### T4, the rest

Moved into the upgrade rehearsal of wave 7: LDAP, SMTP, restricted broker account, Compose, two replicas need the same finished server.

### K1 contract 1.76, Rust (reference)

Commits `0705a99` to `ec6e866`: clauses (a) to (j) and (s), H-076, H-077, #180 compared with the text. Independent review: one important and eight minor
findings; all fixed but one that the contract accepts. The important one is a question the contract had left open: after a cancelled `apply`, a `close` or a sign-out
ends the rebind too. Decided in §27.6.1: they win, documented, and an error is logged. Also new there: no restore after a definite refusal. Found on the way:
text in request paths was not encoded. 1,597 tests, 54 in a browser against a stub.

### K1 to K8, the eleven SDKs

All eleven implement contract 1.76, each with code, tests, README, CHANGELOG and examples, and vendor identical contract files. The exports return their
content, `privacy.cancel_delete` is sent once and without a session, a read keeps to its origin, and no error quotes a URL with a secret or an answer.
Reviews 7 to 10 looked at all eleven and found no blocker; their findings are fixed, the last ones by corrections that only the orchestrator read.

*Differently than expected:* the contract changed several times after the first fan-out, because the reviews and the runs against a real server found
gaps in it (exports, redirects, secrets in errors, operations that need no session). Each change went to all eleven.

**K6.** All eleven passed against a real server built from this branch: sign-in, renewal, sign-out, management, plan and apply, exports, cancelling a
deletion, webhook signatures v1 and v2, gRPC and AMQP where the SDK has them. The corrections made after that run were tested with simulated servers only.

### Issues opened

The defects found during the round have issues: axiam #1146 to #1177 and in the SDK repositories (Rust 186, TypeScript 211, Python 137, Java 169 to 172,
Kotlin 133 to 135, C# 146 and 147, Go 142, Swift 113 and 114, C 120). Still open after the round: #1163 to #1167, #1175, #1176 and the Java issue 172.

### Wave 7, end gate (2026-12-30)

| Check | Result |
|---|---|
| Server tests, whole workspace, 389 integration targets | 9,477 passed, 0 failed, 77 ignored |
| Real broker (`--ignored` tests CI runs) | 46 passed |
| fmt, clippy `--all-targets -D warnings` (Rust 1.101.0) | clean |
| Build without SAML, federation suite in it | builds, 73 passed |
| `--dump-openapi` against `sdks/openapi.json` | identical |
| Vitest, lint, type check | 2,887 passed, clean |
| Playwright against the production bundle and the final server | 238 passed, 1 skipped |
| Upgrade rehearsal 1.8.0 to the new state | full run before the three late server fixes; upgrade, rolling operation and `rekey` repeated with the final server: 23 of 23 checks, nothing lost |

Not run: `amqp_recovery_test` with a broker restart (it hung before, probably #1167), the "Account locked" notification with a real
broker and mail server, the two Keycloak suites (CI runs them), and anything on the real axiam.tech.
