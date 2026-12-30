# AXIAM security work, next development round: plan

Status: EXECUTED between 2026-12-22 and 2026-12-27, waiting for review and merge: one pull request per repository, #1135 here.
Superseded for new work by [`next-round-plan-2026-12-28.md`](next-round-plan-2026-12-28.md); this file stays as the record.
S6 is postponed by decision. Decisions: section 2.1; progress: section 9; what stays open: section 10.
Written 2026-12-21; amended 2026-12-22 with batch B11 (crypto-agility, section 4) and the H-009
note. Maintainer
decisions are quoted from the execution session's decision log ("HARDENING DECISIONS" and "ROUND CLOSE"
entries; the log is a session scratchpad and is not committed);
anything the log does not decide is marked **ask maintainer**. Model and test-tier assignments are
proposals (the log decided only the tiering scheme, D-SPEED-2).

## 1. Purpose and inputs

Purpose: carry the hardening work that the 2026-12-20 triage approved but the round close
(2026-12-20) deferred, plus the residual gaps this round left, into one plan, re-triaged against the
current branch (`claude/upbeat-albattani-c492rs`, HEAD `d6da6486a4`, which contains merged
`origin/main`) and against `origin/main` of all eleven SDK repositories (fetched 2026-12-21, read only).

Inputs:
- Audit report: [`security-audit-2026-12-16.md`](security-audit-2026-12-16.md) (the "Hardening notes (non-findings)"
  section is the source of the H-numbers). Not re-read for this draft; the triage quotes it.
- Fix plan: [`security-audit-2026-12-16-fix-plan.md`](security-audit-2026-12-16-fix-plan.md) (EXECUTED
  blocks, W5 gate, END GATE, the lead outcome table and the wrap-up record).
- Triage: [`security-audit-2026-12-16-hardening-triage.md`](security-audit-2026-12-16-hardening-triage.md)
  (160 rows, H-001..H-160), with a dated note recording the section 3 re-triage results.
- Decision log: the session's `executed/notes.md`. Session scratchpad, not committed; the maintainer's
  entries are quoted in section 2.
- Contract: `sdks/CONTRACT.md` (main is at 1.73; this branch is at 1.74 since `2d421b1`, which made this
  round's SDK-facing changes binding, §34.18; the draft was written when §38 still read "pending 1.74").
  The next contract version is therefore **1.75**, if 1.74 is released first. The triage and the
  2026-12-20 decision say "1.73": 1.73 went to main's TLS 1.3 floor (§6.3) and 1.74 to this round's
  changes, so every "1.73" in the quoted decisions now reads **1.75**. This is renumbering only; the
  maintainer's intent (which items ride the next contract bump) is unchanged.

## 2. Maintainer decisions (log entries dated 2026-12-20)

Recorded as logged:

1. HARDENING DECISIONS: "ALL FIX NOW batches approved: B1 B2 B4 B5 B9 (server), B10 reactor coverage,
   B6 CI/release, B7+B8 in SDK 1.73." (Read as 1.75; see section 1.)
2. "Into 1.73 contract too: H-131 sign webhook delivery id, H-034 restrict AMQP reply_to, H-059 guard
   audience default, H-134/H-136 linking re-auth gaps." (Read as: the next contract version, now 1.75.)
3. "Email: SCIM writes clear verification (+ verification mail); directory stays vouched (D-25)."
   Consequence: H-085 is FIX NOW; H-084 (directory sync keeps `email_verified_at`) is closed by this
   decision, no work.
4. "Promoted: H-105 deployment-operator for org creation, H-140 + H-135, H-051 + H-099 + H-056,
   H-003 + H-009 + H-092."
5. "PLUS: re-sync main into the branch first ... exclude items already done there." (Done in this
   round: merge `5fb4bb1`. This draft applies the exclusion, section 4.)
6. MAIN-SYNC note: "our contract bump becomes 1.74; H-051 likely done." ROUND CLOSE (2026-12-20):
   hardening batches NOT executed this round; contract 1.74 carries this round's changes only; the
   next-round document records "all HARDENING DECISIONS (batches B1-B10, contract items
   H-131/H-034/H-059/H-134/H-136, email rule, promoted items) + the gaps list, re-triaged against
   merged main"; "Maintainer releases, then resumes next round."
7. Earlier standing decisions that still bind: D-SPEED / D-SPEED-2 (FULL vs LIGHT tiering; no
   `cargo clean` between lead tasks unless disk < ~12 GB; per-wave review gates by diff, no build);
   D-PR (one axiam pull request, opened after the end gate and wrap-up); SDK-FANOUT (the SDK work
   implements every SDK-facing change, Sonnet by default, Opus only for new auth-flow design; each SDK
   branch fresh from its main); GAPS-ASK (ask the maintainer about every residual, one decision each).

8. CRYPTO-AGILITY (2026-12-22): the maintainer asked for a crypto-agility assessment, including the
   WebAuthn COSE algorithms and the `argon2` crate's verification behaviour, and for the resulting
   improvements to be added to this plan: batch B11, section 4. Open design points are marked
   **ask maintainer** there.
9. H-009 (2026-12-21): after the Keycloak CVE-2026-127227 review, "leave it for the next round".

### 2.1 Decisions at the start of execution (maintainer, 2026-12-22)

Asked one by one with the multiple-choice tool; every question was answered, so no default was
applied. These replace every "ask maintainer" mark in sections 4 and 5.

| Item | Decision |
|---|---|
| Release state | Contract 1.74 is released (axiam v1.7.1, all eleven SDKs tagged v1.7.1). The next contract version is **1.75** |
| Step 0 | Run all the tiers not run last round: SAML-on clippy, the full api-rest and server tiers with SAML on, Playwright e2e |
| Executor models | The subagent tool takes only the family names `sonnet` and `opus`; the 5.5 versions cannot be pinned. Accepted |
| H-105 | A deployment operator is a user id listed in server configuration, or the account created at bootstrap. No API grants it. Upgrade note |
| H-135 | Links of an Inactive directory account cannot sign in (suspended); they are deleted when the entry has vanished from the directory |
| H-140 | Signed AMQP control message on the cache-invalidation pattern that only says "reload" (each replica re-reads the database), plus a periodic re-read |
| H-099 | `cimd.allow_http` needs a server-level environment flag, **off** by default. Upgrade note |
| H-056 | Keep C on both custody paths. Keep O and OU only when they equal the AXIAM organization and tenant name; any other O/OU is 400 through Vault and dropped by local signing, as today. Reason: relying parties authorize on them (Kubernetes reads O as a group). Upgrade note |
| H-003 | A wrong current password counts toward the account lockout, as on the step-up routes (SB-08), with the per-IP limiter |
| H-059 | Guards **refuse to start** when no expected audience is configured, with an explicit, clearly named opt-out ("accept any audience of this tenant"). Breaking for SDK users: upgrade note |
| H-092 | Optional per-provider list of allowed clients (empty means any, as today) and a per-provider single-use switch, off by default. Additive fields |
| CA-02 | Move the pepper into Argon2's `secret` input under a new tagged format that names the pepper version. Old hashes verify and are upgraded at the next login. Upgrade note: 1.7 cannot read upgraded hashes |
| CA-04 | Old values stay readable; AAD is added on rewrite or by an operator-started rekey job. Additive migration only |
| CA-09 | Record each credential's COSE algorithm in a queryable column. No policy until upstream has a setter; no fork |
| RPT as `claim_token` / `subject_token` | Refuse both with `invalid_grant`. Upgrade note |
| F1 on gRPC and AMQP | Examine read-only first; fix this round with a regression test if an RPT is accepted. *Examined the same day:* every authenticated gRPC service accepts an RPT (`AuthInterceptor` never reads `permissions`); AMQP carries no token and is clean. Fix in S2 |
| H-132 | ACCEPT, by design |
| SKI rule on sign-csr | Keep (key-derived values only) |
| H-039 | ACCEPT the 5-second window |
| H-142 | Correct the response message (OpenAPI text only); document the re-read and the refusal to boot |
| H-145 | Compare the caps with the limits Okta and Entra publish; raise ours only if theirs are higher; document them. *Follow-up the same day:* neither vendor publishes an official figure; unofficially Okta sends 1,000 members per request, which with display names exceeds 64 KiB. Decision: raise the `/scim/v2` body limit to 256 KiB and the operation cap to 1,000, keep the 1,000-member cap, document |
| H-137 | Additive migration backfills the protected field from `metadata.provisioned_by`, then only that field counts. The legacy `state` field stays accepted, deprecated |
| H-138 | **Fix this round** (the signed-in SAML pair resolves inherited provider configs) |
| H-139 | Clear a stale `deleting_at` in the cleanup job; document the audit limit for tenants without a record |
| H-141 | DEFER to the next round |
| H-148 | **Fix the double count** (one typo counts once in optional mode) |
| H-146 | ACCEPT |
| H-149 | **Add an optional client IP** a backend may pass on a token exchange, marked unverified in audit and reactor events. Contract item |
| E2E-1 | Approved (outside the original plan): a throwaway PKI encryption key for the e2e stack, so that the four PKI e2e tests run in CI. Generated per run like the stack's other keys, so nothing is committed |
| E2E-2 | Approved (outside the original plan): a per-run MFA encryption key in the e2e stack, and the e2e setup fails in CI when a fixture could not be created, instead of letting the specs skip |
| PQ-1 | Approved (added to the plan): two more hybrid key-exchange groups, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` (RFC 10024), beside `X25519MLKEM768`. Reason: a peer limited to NIST curves falls back to classical P-256/P-384 today. Server (S4, Opus, FULL: core, api-grpc, server): order `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, X25519, P-256, P-384 in `axiam-core/src/tls.rs`; raise the rustls floor to a version that has both (0.23.49 does, 0.23.46 lacks the P-384 one); handshake tests per group on the REST and gRPC listeners. Contract 1.75 §6.2: `X25519MLKEM768` stays MUST and first, the two new groups are SHOULD where the TLS library supports them. SDKs in the fan-out. Pure `MLKEM768` / `MLKEM1024` stay out (no classical half) |
| PQ-1 (addition, 2026-12-23) | **Opt-in "prefer the strongest group"**: `SecP384r1MLKEM1024` first, `X25519MLKEM768` next, then the rest. In the SDKs where the TLS library allows it (optional item in contract 1.75, per client, default unchanged) and for AXIAM's own outgoing connections through a server setting, off by default. The listeners are not changed: rustls prefers any post-quantum group over a classical one and follows the client's order among the post-quantum ones, so a client that lists the stronger group first gets it |
| PQ-1 (outgoing order) | 2026-12-26: for outgoing connections only, `SecP384r1MLKEM1024` moves behind `X25519`, because rustls 0.23.49 otherwise sends its key share instead of the X25519 one. The listeners keep the decided order; the opt-in does not change. Batch S4e |
| RS-1 (added by the maintainer, 2026-12-23) | **One role on several scopes.** Today `idx_has_role_unique` is `(in, out)`, so a user, group or service account holds a role at most once; the engine and the unassign path already work per resource. Decided: (1) replace the index by one on subject, role and resource (a relaxed constraint, no data change; approved as a migration that is not purely additive); the same role on the same resource, or tenant-wide twice, stays 409, whatever `inherit` or `tenant_scope` say. (2) Admin UI: the dialog offers only free scopes and explains the 409. (3) Contract 1.75 §27.6.1: the natural key of a manifest binding becomes (subject, role, resource), and for a subject and role the manifest names, its list is **complete**: unlisted scopes are removed, so moving a role leaves nothing behind. SDKs in the fan-out. Closes D-3 of the dogfooding plan. Server (Opus, FULL) in S2 |
| RS-2 (added by the maintainer, 2026-12-23) | Admin UI: making a role global asks for confirmation whenever it has scoped assignments, and says how many would widen to the whole tenant. No server change |
| PC-1 (added by the maintainer, 2026-12-23) | **Run `user.pre_create` on every automatic account creation**: first SAML, OIDC, OAuth2/social and native sign-ins, and the external token exchange. Upgrade note: a fail-closed reactor that is down blocks first sign-ins. Server (Opus, FULL) in S2 |
| PC-1, SCIM | **SCIM account creation asks `user.pre_create` too** (2026-12-24): same payload, order and refusal rules as `POST /api/v1/users`; bootstrap stays exempt. In S2e |
| ORG-1 | **`GET /api/v1/organizations` honours `offset`** (2026-12-24): an empty page after the first, `total` unchanged; visibility and response shape stay as they are. Outside the original plan, approved by the maintainer. In S2e |
| FED-LOCK | **Browser sign-in through an external provider refuses a locked-out account** (2026-12-24), with the same shared check as H-091; no PendingVerification grace period. In S2e |
| WASM-1 | **The browser build of the Rust SDK (`axiam-sdk-wasm`) is fixed in the next round** (2026-12-24): sign-in and renewal read a cookie that browsers hide. This round only an issue on axiam-rust-sdk and a README notice |
| SDK-ISSUES | **The Go and TypeScript issues of the final session review are opened just before their pull requests** (2026-12-24), and closed by them **Changed 2026-12-24 (maintainer):** both branches pushed and the issues opened at once (axiam-go-sdk#137, axiam-typescript-sdk#202); the pull requests still come at the end and close them |
| S2-R1 | **Wrong passwords are not counted for an account that has no password of its own** (2026-12-24); a successful provider sign-in resets the counter of a linked account that has one. Corrects a side effect of FED-LOCK and H-091 |
| S2-R2 | **Only an administrator lifts a lock** (2026-12-24): over SCIM, `active:true` and a password write on a locked or reported account are a 409, `active:false` ends the sessions but keeps the lock |
| S2-R3 | **PAR with a demanded sign-in or consent and a live session works** (2026-12-24): the validated request is stored again under a new single-use `request_uri` for the return leg. Older functional defect, approved outside the plan |
| S2-R4 | **A certificate CN starting with `system:` is refused by default** (2026-12-24), with an operator setting to allow it |
| S2-R5 | **PUT on a service account refuses the statuses Deleted and Anonymized with 400** (2026-12-24), as for users |
| S2-R6 | **Removing a role that is not held on that scope answers 404** (2026-12-24). SDK manifests treat a 404 on removal as already removed. Contract 1.75 |
| S2 re-check | 2026-12-25: fix now the consent page for self-registered clients (#1055), the skipped consent question (#1056) and the SAML first sign-in with a taken name or address (#1057) |
| SCIM-1000 | 2026-12-25: SCIM group `PUT` and "remove all members" must remove every member that should go, not only the first 1,000; with H-145 in S3 |
| CONSENT-IP | 2026-12-25: erasure removes IP address and user agent from the consent rows that stay as proof |
| SESSION-SWEEP | 2026-12-25: fix now, the cleanup job deletes expired sessions in batches (older defect, outside the original plan) |
| H-148 (final) | 2026-12-25: the double count stays and is documented; the server cannot tell a repeated typo from a second guess, and every server-only fix gives a free guess. The refund defect found on the way is fixed (#1071) |
| OPAQUE-LEN | 2026-12-25: fix now, the start answer has one length for every account (older defect) |
| SCIM-SEARCH | 2026-12-25: fix now, `externalId` searches cover the whole tenant (older defect) |
| H-131 (design) | 2026-12-25: SDKs keep accepting deliveries that carry only `v1`; a strict switch, off by default, demands `v2` |
| H-134 (design) | 2026-12-25: the step-up is a fresh sign-in at a linked provider; a provider that cannot prove freshness is refused and the user is told to set a password first |
| H-134 (first password) | 2026-12-25: an account linked only to plain OAuth2 providers, with a verified address, may set a first password by reset mail; any OIDC or SAML link still excludes it |
| CA-02 (rollback) | 2026-12-25: 1.7 can neither verify nor reset a password stored in the new form, so a setting, off by default, keeps writing the 1.7 form until the operator switches it over; described in the upgrade note |
| LINK-AT-SIGN-IN | 2026-12-25 (maintainer proposal): a first browser sign-in at a provider whose email already belongs to an account no longer ends at the `409`. The person is asked to sign in to that account (password, plus its second factor when it has one) and the provider is linked to it in the same flow. Never linked by email alone. Planned in S5, after S5c, contract 1.75 |
| LINK-AT-SIGN-IN (SAML, Apple) | 2026-12-25: for this one case their return answers with a redirect to the sign-in page (`error=account_exists` and the offer) instead of the `409` JSON; upgrade note |
| LINK-AT-SIGN-IN (proof) | 2026-12-25: any complete local sign-in to the account made after the offer counts, a passkey included |
| PWD-NOTICE | 2026-12-26: every successful password change sends the account's owner a mail that names the linked providers (batch S5e; closes the S5c residual) |
| SCIM-NOTICE | 2026-12-26: an address change by SCIM or by the directory sync mails the previous verified address like any other change, with the link that locks the account. Replaces the O-7 rule that such changes send no notice. A provider sign-in changes no existing address; a test keeps it so. Batch S5f |
| LINK-MANAGED | 2026-12-27: a provider can be marked as managing its accounts (off by default). People linked to it can neither add nor remove sign-in providers themselves; an administrator still can. Found by the S5 review: a company account could otherwise link a private provider and outlive its removal at the company. Contract 1.75, upgrade note; batch S5g |
| VM-UPGRADE | 2026-12-26 (maintainer request): with the examples and benchmarks, after S5 and the contract bump, the scripts and documents of `infra/axiam-tech-vm` (and runbook §13.2, §13.3) explain and carry out the upgrade of the running 1.7.1 deployment to this round's release: backup first, the new settings, a truthful way back |
| H-140 (last CA on gRPC) | 2026-12-26: when the last CA is un-flagged or revoked, the gRPC listener follows the REST rule instead of keeping its previous set: under `required` it refuses every client until a CA is flagged again. An operator's own bundle is not affected. Upgrade note; batch S4d |
| S4-AB1 | 2026-12-26: importing a CA takes exactly one certificate (400 otherwise); from CAs already stored, only the certificate AXIAM shows is trusted. Upgrade note |
| S4-AB3 | 2026-12-26: a gRPC listener that reads the flagged CAs starts with an empty list and, under `required`, refuses every client until a CA is flagged. An operator's own bundle must still not be empty |
| S4-AB9 (H-105) | 2026-12-26: creating an organization needs a direct sign-in to AXIAM; OAuth2 and exchanged tokens are refused. Upgrade note |
| S4-AB8 (outbound consumers) | 2026-12-26: the consumers for mail, webhooks and security events get the same retry rule as the two repaired ones: the waiting time starts again only once the consumer is subscribed. Batch S4f |
| H-152 (design) | 2026-12-25: `token.pre_issue` also fires on console sign-in, refresh and device sign-in; a refresh does not ask `login.post_auth` |
| Older SDK defects, second list | **Fix this round** (2026-12-24): C++ exceptions leaving libcurl callbacks, C++ reactor nonce and Rust DPoP `jti` kept one second too short, C++ UMA ticket minted when AXIAM is unreachable, C# refresh guard reusing a settled result (contract §9 rule 6(d)), C# policy provider lost when `AddControllers()` or `AddAuthorization()` comes first (keep an application's own provider) |
| Older C# defects | **Fix this round** (2026-12-24): the policy check takes its user only from an identity AXIAM verified, a policy registered by the application wins, refresh works after the access cookie expired, passkey setup no longer mixes two sessions, and six small ones from the C# review |
| Older SDK defects, standing approval | (2026-12-24) Older defects found by this round's SDK reviews are fixed without asking, if the fix is contained and tested. Still ask before removing or renaming anything in a public API, changing the wire format, or needing more of users than an upgrade note. Every such fix is listed in the reports |
| **S6 postponed** (maintainer, 2026-12-23) | CA-03, CA-04, CA-05, CA-06 and CA-09 move to the **next round**; their decisions above stand. The end-of-round FULL gate over the workspace runs at the end of S5. CA-02 stays in S3 and CA-08 in S5. CA-07 stays in contract 1.75 for its SDK half only (allow-list keyed on the JWK's `alg`), which needs nothing from the server; dual publication and the per-client algorithm need CA-03 and move with it |
| Test cadence (maintainer, 2026-12-23) | Batches test what they touch; the FULL tier over the wave's crates runs once per wave, after the review fixes. Compiled dependencies stay between batches while free disk is above about 20 GB. SDK items that do not depend on the contract run beside the server work |
| S1 gate: Vault leaf subject | Refuse `serialNumber`, `UID`, `emailAddress` and `DC` with 400; still allow L, ST and street. Attributes on neither list are refused too (orchestrator's reading, told to the maintainer). Upgrade note |
| S1 gate: user status | `PUT /api/v1/users/{id}` refuses `Deleted` and `Anonymized` with 400; deletion only through `DELETE`. Contract 1.75, upgrade note |
| S1 gate: `system:` names | An O or OU starting with `system:` is never certified, whatever the organization or tenant is called. Names stay unrestricted |
| S1 gate: plain-HTTP clients | A client whose metadata came over `http://` cannot authorize while `AXIAM__OAUTH2__CIMD_ALLOW_HTTP` is off; its record stays |
| H-059 (all SDKs) | **The strict audience rule applies to all eleven SDKs** (2026-12-24), not only C#, PHP, Java and Kotlin: a guard refuses to start unless an expected audience or the explicit opt-out is set |
| RPT in SDK guards | **Refuse by default, opt-in** (2026-12-24): a guard answers 401 to a UMA permission token unless the application explicitly accepts them (UMA resource servers) |
| RS-1 move order | **Add first, then remove** (2026-12-24): a manifest that moves a role creates the new assignment before it removes the old one; needs a 1.75 server |
| Examples and benchmarks | **Maintainer's instruction (2026-12-24):** examples and benchmarks of every repository are updated to the changes of this round, built, and run where no server is needed; a final check per repository before its pull request |
| PHP gate and voter | **Fix now** (2026-12-24, outside the plan, approved): the Laravel `can:axiam` gate and the Symfony voter asked about the application's own account; they check the signed-in user and refuse when there is none. No opt-out |
| Python refresh hang | **Fix now** (2026-12-24, outside the plan, approved): a cancelled caller left the session refresh guard locked, and many callers starved each other |
| OIDC callback tenant | **Fix now** (2026-12-24, outside the plan, approved): an additive tenant option for the packaged callback handler in Go and Kotlin |
| Java session identity | **Fix now** (2026-12-24, outside the plan, approved): the Spring filter changed the identity stored in the application's own session |
| Small older SDK defects | **Fix all** (2026-12-24, outside the plan, approved): an ID token without `sub` is refused in all eleven SDKs; C number conversions, issuer copy and logout `iat`; Java forced logout; PHP tenant UUID fallback |
| UI-1 | The tenant's display name is not available to a tenant user without `tenants:list`. Approved: an optional `tenant_name` on `LoginUserInfo` (`/auth/me` and login), additive, in contract 1.75. Server half with S1; the UI falls back to the slug on an older server |

Placement of the items these decisions add to the wave order (section 6): H-142 with S4 (H-140, same
files); H-137, H-138 and the RPT refusal with S2; the F1 examination in Track P and its fix, if any,
with S2; H-145 with S3 (H-085, SCIM); H-139 with S3 (cleanup job); H-148 with S3 (H-003, lockout);
H-149's server half with S5 and its SDK half in the fan-out; CA-09 in S6. The admin UI tenant
indicator (maintainer request of 2026-12-22, item UI-1) is in Track P.

## 3. Result of the re-triage against merged main

Method: for each FIX NOW row and each promoted/contract row, the cited code was read or grepped on
the current branch (server) and on `origin/main` of the SDK repositories. Main's sonar work changed
many REST handlers (`handlers/*`, `cleanup.rs`, `mtls_anchors.rs`) but not the auth, authz, oauth2, pki,
federation or core crates the open items sit in, so line numbers in the triage may have drifted
slightly while the defects remain.

| Result | Items |
|---|---|
| DONE by main (SDK repos) | **H-051** C SDK TLS floor, **H-093** `AXIAM_OPAQUE_LIBRARY` via `getenv`, **H-119** C/C++ CI `contents: write` on every job, **H-120** `npm@latest` in OIDC publish jobs |
| DONE by this round (found while re-triaging; the triage said open) | **H-151** O-2 `dumpbin` check |
| DONE in part | **H-049** logout-token skew: the C part is clamped on main (`src/config.c:157`, `oidc_validate.c:233-234`); TS, Python, Swift remain |
| Closed by a maintainer decision | **H-084** (directory addresses stay vouched, D-25) |
| Still open | everything else in sections 4 and 5 |

Counts: FIX NOW rows 62 (B1 11, B2 7, B4 6, B5 8, B6 8, B7 13, B8 2, B9 5, B10 2). DONE: 4 (H-093,
H-119, H-120, H-151), one partial (H-049). Still open FIX NOW: **58** (B1 11, B2 7, B4 6, B5 8, B6 5,
B7 12 including H-049's remainder, B8 2, B9 5, B10 2). Plus open promoted or approved-by-decision
items: **9** (H-085, H-105, H-135, H-140, H-099, H-056, H-003, H-009, H-092) and open contract items
**5** (H-131, H-034, H-059, H-134, H-136). Total open work items: **72**, plus the 12 crypto-agility items of B11 (added 2026-12-22, not part of
the re-triage). H-051 is a promoted item
that is DONE.

Evidence for the DONE rows:
- H-051: `sdks/CONTRACT.md` §6.3 (contract 1.73, rule 1: "MUST set its minimum protocol version to TLS
  1.3", rule 3 no opt-out). C SDK `origin/main` (3a8da65): `src/transport_curl.c:290`
  `curl_easy_setopt(c, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_3)`; README section "TLS 1.3 minimum
  (§6.3, contract 1.73)". This also removes the "PHP is 1.2/1.3, decide one policy" question: the
  contract now fixes TLS 1.3 for all eleven. (Caveat: the PHP wave-7 branch commit set
  `TLS1.2|1.3`; PHP main `351ba21` carries the 1.3 minimum, so no work remains for the policy itself.)
- H-093: C `origin/main` `src/opaque.c:195-204` `loader_env()` uses `secure_getenv` / `issetugid`
  (commit `2517c33`); C++ `src/opaque.cpp:291-293` (commit `33fcf3c`).
- H-119: C `origin/main` `sdk-ci-c.yml:10` `contents: read` at workflow level, `contents: write` only on
  the release job (:386); C++ `sdk-ci-cpp.yml:12`, write only at :310 (commit `e7ae924`).
- H-120: TS `sdk-ci-typescript.yml:248` and Rust `release-wasm-npm.yml:99` now
  `npm install -g --ignore-scripts npm@12.2.3`.
- H-151: `.github/workflows/release-opaque.yml:419-441` ("Assert the Windows DLL does not import the C
  runtime": `dumpbin /dependents`, fails on vcruntime/msvcp/ucrtbase/api-ms-win-crt), added by
  `a137795` (O-2). The owner-side half stays: the check only runs on a Windows runner in a release.

## 4. Work list by batch

Legend. Model: S = Sonnet (default), O = Opus (design-heavy or security-critical; proposed). Tier:
FULL = every lib and integration test binary of each touched crate, one binary at a time, plus scoped
clippy and fmt; LIGHT = validation test on unfixed code, the fix's tests, the nearest binary, scoped
clippy and fmt (D-SPEED-2). Contract: C = changes CONTRACT/OpenAPI/proto/registry; T = OpenAPI text
only (regenerate spec, digest, registry, no SDK code). Open items are plain; done items are struck
through. "Dep" lists what must land first. All server items share one `target/`, so they run serially.

### B1 Server account/session admission, caches, internal consumers (server, approved)

| ID | Item | Files | Model | Tier | Dep / notes |
|---|---|---|---|---|---|
| H-001 | Setup-token completion (TOTP confirm, WebAuthn setup finish) skips the account status/lock re-check | `axiam-auth/src/service.rs` (`complete_setup_token_login` :2609; `create_session_and_tokens` :2770 checks tenant and credential version only) | S | FULL | still open |
| H-025 | Disabling/locking a user over REST revokes no session | `axiam-api-rest/src/handlers/users.rs` (only `invalidate_subject`, ~:540-557) | S | FULL | still open |
| H-026 | Disabled service account not read per request; token lives to exp | `axiam-api-rest/src/extractors/auth.rs` (machine branch ~:1967-2000, tenant binding only) | O if a cache design is needed, else S | FULL | still open; same extractor as H-041 |
| H-041 | Session admission not bound to the token `sub` | `axiam-db/src/session_validation_cache.rs` (:88-246), `extractors/auth.rs` | S | FULL | with H-026 |
| H-102 | `require_organization_principal_for_tenant` does not check the path tenant is in the caller's org | `axiam-api-rest/src/handlers/org_scope.rs` (:268-337; org compared only in the suspension check :331) | S | FULL | still open |
| H-104 | `max_failed_login_attempts = 0` locks known users on first failure, never unknown names | `axiam-auth/src/unknown_name_lockout.rs` (`lock_for` :98 returns None for 0), db `user.rs` | S | FULL | T: 400 on 0 |
| H-147 | Locked/Inactive accounts keep a pending reset token | `axiam-api-rest/src/handlers/users.rs`, password-reset repo | S | LIGHT | still open |
| H-036 | AMQP audit consumer runs no tenant admission | `axiam-amqp/src/audit_consumer.rs` (no `admit`; authz consumer has it) | S | FULL (amqp) | still open |
| H-040 | User writes outside `SurrealUserRepository` do not drop the record cache | `axiam-db/src/repository/account_deletion.rs`, `opaque_credential.rs`, `mail_cap.rs` (no cache use) | S | LIGHT | still open |
| H-042 | `evaluate_batch` ancestor lookup falls back to empty | `axiam-authz/src/engine.rs:1051-1054` | S | FULL (authz) | still open |
| H-053 | `*_finish` documented to consume state on any failure, NULL state/ksf returns early | `axiam-opaque-ffi/src/lib.rs:242-247, 330-335`, `include/axiam/opaque.h` | S | LIGHT | header text re-vendored by the 8 binding SDKs in the fan-out |

### B2 OAuth2 endpoints and DPoP (server, approved)

| ID | Item | Files | Model | Tier | Dep |
|---|---|---|---|---|---|
| H-008 | DB error at /oauth2/authorize redirects to the unvalidated `redirect_uri` with the error text | `axiam-oauth2/src/authorize.rs:322-331` (maps to `ServerError(e.to_string())`), `handlers/oauth2.rs` | S | FULL | still open |
| H-010 | Authorize Path 1 stores the code under `user.tenant_id` instead of `principal_tenant_id` | `handlers/oauth2.rs:668-677` | S | FULL | still open |
| H-013 | Public DPoP-bound client: replayed code revokes the session before `dpop_jkt` check | `axiam-oauth2/src/token.rs` (:2520 before :2609) | S | FULL | still open |
| H-014 | `JwksAssertionVerifier` built from a possibly-empty `oauth2_issuer_url` | `axiam-server/src/boot.rs:1499-1509` | S | LIGHT | still open |
| H-016 | DPoP `(iat - now).abs()` overflow | `axiam-oauth2/src/dpop.rs:523` | S | FULL | still open |
| H-019 | DPoP/assertion replay rows expire at the last valid second | `dpop.rs:367-369`, `axiam-db/src/helpers.rs:486,495` | S | FULL | with H-016 |
| H-121 | `oauth2_clients` update skips `reject_public_client_grants` | `handlers/oauth2_clients.rs` (:928 helper, :976 create only) | S | LIGHT | T: 400 |

### B4 PKI and SSRF (server, approved; W5-FIX has landed, so unblocked)

| ID | Item | Files | Model | Tier | Dep |
|---|---|---|---|---|---|
| H-055 | `migrate_key_custody` does not check CA status; a revoked CA can become a live Vault issuer | `axiam-pki/src/ca.rs:868-935` | S | FULL | T: 409 |
| H-109 | `sign_intermediate_csr` never checks the RSA modulus (`rsa_modulus_bits` exists from SB-21 but only `cert.rs:780` uses it) | `axiam-pki/src/ca.rs:615` | S | FULL | T |
| H-097 | `is_never_allowed` does not fold NAT64 / 6to4 / SIIT embedded IPv4 | `axiam-core/src/ip_class.rs:14` | S | FULL (core) | still open |
| H-101 | Azure WireServer 168.63.129.16 not in `is_never_allowed` | `ip_class.rs` | S | FULL (core) | with H-097 |
| H-098 | Stale doc: `allow_http` said to reach 169.254.169.254 | `axiam-oauth2/src/cimd.rs:835-840`, `settings.rs` | S | LIGHT | goes with H-099 |
| H-111 | sign-csr 400 description stale (P-384/P-521, SB-21 rules) | `handlers/certificates.rs:378-388` | S | LIGHT | T |

### B5 Federation, token exchange and directory (server, approved)

| ID | Item | Files | Model | Tier | Dep |
|---|---|---|---|---|---|
| H-155 | Apple-style config: moving `metadata_url` without re-supplying the key still sends the client-secret JWT | `handlers/federation.rs` (:240, :321, :1020; SB-19 rule `cc25f76`) | O | FULL | T: 400 |
| H-144 | Directory sync and JIT can update a locked account, incl. one with an open lock report | `axiam-federation`, `axiam-directory`, `UserRepository::update` | O | FULL | still open (open-report check exists in SCIM, `axiam-scim/src/users.rs`, and db `account_lock_report.rs`, not in sync/JIT) |
| H-083 | Directory `external_id` may map to any user-writable attribute | `axiam-directory/src/config.rs:346` | O | FULL | T: 400/warn |
| H-066 | Apple `form_post`: unsigned `user.email` fills email/username when the ID token has none | `handlers/federation_login.rs:1266-1275` | O | FULL | still open |
| H-065 | `resolve_workspace` accepts a tenant UUID of another organization | `federation_login.rs:138-175` | S | LIGHT | still open |
| H-089 | `nbf` not validated on external subject tokens | `axiam-federation/src/token_exchange.rs` (no `nbf`) | S | FULL | still open |
| H-091 | Exchange status gate ignores `locked_until` and the PendingVerification grace | `token_exchange.rs:527-548` | S | FULL | still open |
| H-087 | `RbacScopeAuthority` counts grants that do not reach the exchange tenant | `axiam-api-rest/src/token_exchange.rs` (no `reaches_tenant`) | S | FULL | still open |

### B6 CI / release supply chain (approved; workflows only, can run in parallel with server work)

| ID | Item | Files | Model | Tier | Dep |
|---|---|---|---|---|---|
| H-028 | Released image is a second build, not the scanned one | `.github/workflows/release.yml:191-272` (`cache-from` gha) | S | n/a (workflow) | still open |
| H-032 | OPAQUE C ABI libraries get SHA256SUMS only, no provenance attestation | `release-opaque.yml` (~:472) | S | n/a | still open; the 8 binding SDKs may later verify it |
| H-029 | Index digest re-resolved from the mutable version tag | `release.yml:436, 586` | S | n/a | still open |
| H-030 | Docker Hub moving tags pushed before signature verify | `release.yml:591-615` | S | n/a | still open |
| H-027 | `website-link-check.yml` checks out by tag (`actions/checkout@v7`) | `.github/workflows/website-link-check.yml:43` | S | n/a | still open: other workflows pin a commit SHA |
| ~~H-119~~ | ~~C/C++ CI write token on every job~~ | C `sdk-ci-c.yml:10`, C++ `sdk-ci-cpp.yml:12` on `origin/main` | | | **DONE by main** (`e7ae924` and the C equivalent) |
| ~~H-120~~ | ~~`npm@latest` in OIDC publish jobs~~ | TS `sdk-ci-typescript.yml:248`, Rust `release-wasm-npm.yml:99` | | | **DONE by main** (pinned `npm@12.2.3`) |
| ~~H-151~~ | ~~no `dumpbin` check for the Windows FFI DLL~~ | `release-opaque.yml:419-441` | | | **DONE** (O-2, `a137795`) |

### B7 SDK hardening ride-along (approved; folded into each SDK's next-contract task, Sonnet, tier n/a: SDK tests)

| ID | Item | SDKs | Evidence on `origin/main` | Notes |
|---|---|---|---|---|
| H-080 | Webhook verify returns `eventType` from an unsigned header | Kotlin | `AxiamWebhooks.kt:113` `eventType = eventHeader` | the signed delivery id is H-131 |
| H-075 | `ensure_amqps` echoes the full URL incl. broker password | Rust | `src/amqp/transport.rs:199` | |
| H-046 | Empty webhook secret accepted | C, Swift, Go, Rust | not individually re-read on main; C `webhook.c:115` checks NULL only | |
| H-043 | C++ cookie extractor has no §3a CSRF companion | C++ | `authenticator.cpp` has no CSRF handling | S-M |
| H-117 | `verifyAndDispatch` builds a fresh nonce store per call | TS | `src/amqp/consumer.ts:463` | |
| H-052 | PHP FFI `const char*` last_error to `FFI::string()` TypeError | PHP | `FfiOpaqueNative.php:105` | |
| H-079 | Spring fallback chain disables CSRF globally | Java | `AxiamAutoConfiguration.java:142` | S-M |
| H-045 | Guards do not refuse missing/empty `sub` | C, C++, Go | C `guard.c:200-210`; C++ `authenticator.cpp:255`; Go `middleware/nethttp.go:215` | |
| H-049 (remainder) | Logout-token skew unclamped; Swift accepts no `exp` | TS (`node/oidc.ts:2473`), Python, Swift | C part is DONE on main (`config.c:157`) | partial |
| H-054 | Embedded NUL truncates the password at the C ABI | Py, PHP, Java, Kotlin, C#, Swift | not individually re-read on main | |
| H-058 | Event consumer records the nonce before the handler | C#, PHP, Go, Python | not individually re-read on main | check CONTRACT §8 wording |
| H-047 | Swift accepts the tenant slug as a `tenant_id` comparand | Swift | not individually re-read on main (slug only found in account types) | |
| ~~H-093~~ | ~~`AXIAM_OPAQUE_LIBRARY` read with `getenv`~~ | C, C++ | `opaque.c:195-204`, `opaque.cpp:291` | **DONE by main** |

Items marked "not individually re-read on main" were verified on the SDK branches by the triage and
have had no main change touching them in the commit lists reviewed (sonar refactors, TLS 1.3, CI
hardening). The executor's first step for each is a one-line confirmation on a fresh branch from main.

### B8 Contract additions (approved; batched into the next contract version with section 5)

| ID | Item | Files | Model | Tier | Dep |
|---|---|---|---|---|---|
| H-063 | No revocation route for an initial access token | `axiam-api-rest/src/server.rs:1541-1543` (POST/GET only), `handlers/dcr.rs`, registry | S | FULL | C: new mgmt op; then all 11 SDKs |
| H-116 | SSF receivers bound `iat` only by type; captured SET replays | Python `ssf/_receiver.py`, TS `node/ssf.ts` | S | SDK tests | C: CONTRACT §32.7 step 8 |

### B9 GDPR retention (server, approved)

| ID | Item | Files | Model | Tier | Dep |
|---|---|---|---|---|---|
| H-072 | `export_job` never swept: a failed/expired export blocks Art. 15 with a permanent 409; Art. 17 purge leaves the export blob (the only real finding in the hardening set, M) | `axiam-db/src/repository/export_job.rs:100-128`, `axiam-server/src/cleanup.rs` (export sweep exists for queued jobs only), `cleanup.rs` purge | S | FULL | still open |
| H-143 | Reset and email-verification tokens never swept in production | `cleanup.rs` (no `delete_expired` for them) | S | LIGHT | with H-147 |
| H-071 | Purge step (b) swallows federation-link failures yet writes the proof | `cleanup.rs` purge | S | FULL | with H-072 |
| H-073 | Audit dead-letter file keeps un-pseudonymised rows; replay after erasure re-inserts them | `handlers/gdpr.rs`, `axiam-audit` `dead_letter.rs` | S | LIGHT | still open |
| H-074 | Consent/session_client rows with IP/UA not purged; inventory covers user-row columns only | `axiam-core/src/personal_data.rs` | S | LIGHT | doc plus inventory |

### B10 Reactor coverage (server, approved; Opus)

| ID | Item | Files | Model | Tier | Dep |
|---|---|---|---|---|---|
| H-152 | First-party `/auth/login`, `/auth/refresh` and mTLS device sign-in mint tokens without `token.pre_issue`; device sign-in runs no reactor; refresh continues after a `login.post_auth` veto | `handlers/auth.rs`, device-auth handler, `axiam-auth`; SB-18 `6c0a70a` covered OAuth2 grants and external exchange only | O | FULL | C: CONTRACT reactor table, `docs/admin/reactors.md`; do before the contract bump |
| H-153 | External exchange: JIT provisioning (and the `user.pre_create` bypass) runs before the `login.post_auth` veto | `axiam-federation/src/token_exchange.rs` | O | FULL | with H-152; pairs with H-092 |

### B11 Crypto-agility (added 2026-12-22 at the maintainer's request)

Source: [`crypto-agility-assessment.md`](crypto-agility-assessment.md) (inventory, verified WebAuthn and
`argon2` behaviour, maturity per area, ranked gaps). Ordered by impact if the primitive breaks × cost to
migrate today. CA-01 to CA-06 touch the server only and need no SDK release; CA-07 and CA-08 ride the
next contract version with the other contract items.

| ID | Item | Files | Model | Tier | Dep / notes |
|---|---|---|---|---|---|
| CA-01 | **Wrong documentation, harmful if followed**: the pepper-rotation procedure says "Password hashes are unaffected"; they are peppered with the same `AXIAM__AUTH__PEPPER` and verified with the current pepper only, so following it locks out every password account | `docs/deployment/README.md` (pepper rotation section) | S | n/a (doc) | do first; text must match CA-02 once it lands |
| CA-02 | Password migration: verify with current pepper then `pepper_previous`; rehash after a successful login when pepper, Argon2 parameters or algorithm differ from current; refuse hashes below a policy floor (the verifier accepts any `argon2i`/`argon2d` and any parameters it is given) | `axiam-auth/src/password.rs:85-150`, `service.rs:655-676`, `config.rs:295-304` | O | FULL (auth) | **ask maintainer**: keep concatenation or move the pepper into Argon2's `secret` input under a new tagged format |
| CA-03 | JWT signing keyring (pending / active / retired), JWKS publishes the next key ahead of use and retired keys until the longest token lifetime; verification by `kid`; `kid` on purpose tokens; rollover runbook | `axiam-auth/src/token.rs`, `axiam-oauth2/src/jwks_cache.rs`, `oidc.rs:547,720-737`, config, `docs/deployment/README.md` | O | FULL (auth, oauth2, server) | no contract change: SDKs already re-fetch on unknown `kid` (CONTRACT §12.4 rule 2) |
| CA-04 | Versioned at-rest envelope `axe1:<kid>:<alg>:b64(nonce‖ct)` with AAD (table, record id, field); keyring with previous keys; re-encrypt on read plus a background `rekey` job; one implementation in `axiam-core` replacing the three copies | `axiam-auth/src/crypto.rs`, `axiam-db/.../email_config.rs:34`, `axiam-pki/src/crypto.rs:166`, `axiam-federation/src/secrets.rs:26`, every caller | O | FULL (each touched crate) | additive migration (legacy blobs still read); **ask maintainer** whether AAD may be added on rewrite only |
| CA-05 | Central `CryptoPolicy` registry in `axiam-core` (allowed and current algorithm per use, deprecation flags), a test failing on direct primitive use outside it, CycloneDX CBOM generated in CI | `axiam-core`, new CI step | O | FULL (core) + workflow | after CA-03/CA-04 so it registers their keyrings |
| CA-06 | Algorithm-break runbook | `docs/security/algorithm-break.md` | S | n/a (doc) | after CA-02..CA-05 |
| CA-07 | JWT algorithm allow-list in CONTRACT §12.4 (algorithm taken from the matching JWK, checked against a compile-time SDK list, never from the header); ML-DSA-65 allowed but unused; later dual-publish and per-client `id_token_signed_response_alg` | `sdks/CONTRACT.md` §12.4, `oidc.rs`, all 11 SDK verifiers | O (contract), S (SDKs) | FULL + SDK tests | C: next contract version; needs CA-03 |
| CA-08 | Webhooks: `v2=` signature beside `v1=`; several `v1=` values during a secret-rotation grace window | `axiam-api-rest/src/webhook.rs:429-439`, CONTRACT §13, SDK verifiers | S | FULL + SDK tests | C: additive; pairs with H-131 (same header, same fan-out) |
| CA-09 | WebAuthn: store each credential's COSE algorithm in a queryable column; per-tenant allowed-algorithm policy for new registrations; track upstream EdDSA / ML-DSA. `webauthn-rs` 0.6.3 has no setter for the list (default ES384, RS256, ES256) | `axiam-auth/src/webauthn.rs:200-205`, db migration (additive) | O | FULL (auth) | the policy half needs an upstream setter or a patch: **ask maintainer** |
| CA-10 | OPAQUE second suite and automatic re-registration at the next successful login when the record's suite is deprecated | `axiam-opaque`, `axiam-auth/src/opaque.rs` | O | FULL | additive suite name; later round unless promoted |
| CA-11 | PKI post-quantum: `MlDsa65` / composite `KeyAlgorithm` behind a feature, schema migration on the `key_algorithm` assertion, ML-DSA in the TLS signature set | `axiam-core/src/models/certificate.rs:41`, `axiam-pki`, `axiam-core/src/tls.rs` | O | FULL | **gated on the ecosystem** (rcgen / aws-lc, browsers); not this round |
| CA-12 | Smaller: TOTP algorithm per enrolment; PGP v6 keys with SEIPDv2 / AEAD; LDAP TLS 1.3 option | `totp.rs:50`, `axiam-pki/src/pgp.rs`, `axiam-directory/src/tls.rs:82` | S | LIGHT | later round unless promoted |

### Promoted and decision-driven items (approved 2026-12-20)

| ID | Item | Decision | Files | Model | Tier | Open design point |
|---|---|---|---|---|---|---|
| H-085 | SCIM PUT/PATCH email write keeps `email_verified_at` | email rule: clear verification and send the verification mail | `axiam-scim/src/users.rs` (:839, :1090 per triage) reuse `enqueue_verification_email` from `handlers/email_verification.rs` | S | FULL (scim) | none; directory (H-084) unchanged |
| H-105 | `organizations::create` admits any organization's `super-admin` | promoted: "deployment-operator for org creation" | `handlers/organizations.rs` (`caller_is_super_admin`), bootstrap, docs | O | FULL | what a deployment-operator principal is (config-defined? bootstrap role?): **ask maintainer** at plan time; triage said "maybe" contract impact |
| H-135 | Directory account disabled after linking keeps its links (M1) | promoted with H-140 | federation link repo, directory sync | O | FULL | policy on when links drop (sync cadence); decide at plan time |
| H-140 | Trust-anchor reload reaches a single replica | promoted with H-135 | `axiam-server/src/mtls_anchors.rs`, `tls.rs`, AMQP control broadcast | O | FULL (+ amqp) | needs a control-message design (signing, tenant scope) |
| H-099 | `cimd.allow_http` has no operator veto | promoted (with H-051, H-056) | `axiam-oauth2/src/cimd.rs`, settings | S | LIGHT | triage default: gate behind an env flag; confirm |
| H-056 | vault_pki writes CSR O/OU/C verbatim (local path drops them) | promoted | `axiam-pki/src/ca.rs` (:1541-1562) | S | FULL | triage: refusing breaks `openssl -subj /O=...` CSRs; behaviour change needs an upgrade note |
| ~~H-051~~ | ~~C SDK TLS floor 1.2~~ | promoted | | | | **DONE by main** (CONTRACT §6.3, C SDK `transport_curl.c:290`) |
| H-003 | Wrong `current_password` on /auth/password/change not counted toward lockout | promoted (with H-009, H-092) | `axiam-auth/src/service.rs` (~:2251) | S | FULL (auth) | the SB-08 self-DoS trade-off the triage cited: count with the per-IP limiter, or other; confirm |
| H-009 | `axiam_login_hop` unbound (P23W1-08) | promoted; kept for this round by the maintainer on 2026-12-21 after the Keycloak CVE-2026-127227 review | `axiam-oauth2`, `handlers/oauth2.rs` | O | FULL | SAML-style first-leg record: a single-use row for the first leg, bound by a cookie, and admission only if `authenticated_at > row.created_at`; invert `oauth2_honour_lane_test.rs::d14_a_forged_marker_on_max_age_zero_cannot_make_an_old_session_look_reauthenticated` so it expects refusal. Context: the CVE class (a completion flag not bound to the subject) does not affect AXIAM, whose every step re-reads the user from the live session; H-009 only lets a holder of a live session skip `prompt=login` / `max_age=0` |
| H-092 | No subject-token `jti` single-use; no client-to-provider binding | promoted | `axiam-federation/src/token_exchange.rs`, provider config | O | FULL | possible config field (contract impact "maybe") |

### Contract items for the next contract version (approved)

All five ride the one contract bump (section 6). Server side first, then the SDK fan-out.

| ID | Item | Server | SDKs | Model | Tier |
|---|---|---|---|---|---|
| H-131 | Sign the `X-Axiam-Delivery` webhook delivery id (CONTRACT §13.3 r7) | `axiam-api-rest/src/webhook.rs:337` and the signed payload | all 11 (Kotlin's H-080 is the first step) | O (signing format) | FULL |
| H-034 | Restrict AMQP authz `reply_to` (CONTRACT §8; breaks named reply queues, upgrade note) | `axiam-amqp/src/authz_consumer.rs:307-340` | the 7 AMQP SDKs | S | FULL (amqp) |
| H-059 | Guards accept any same-tenant audience by default (CONTRACT §10.1 r6) | none | C#, PHP, Java, Kotlin | S each | SDK tests; triage default "a default/warning": the exact rule is **ask maintainer** at plan time |
| H-134 | Federated-only accounts cannot link a 2nd provider without a password | `handlers/federation` link step-up | clients (browser/native link) | O | FULL |
| H-136 | Native link has no re-auth parameter; OAuth2 providers give no `auth_time` (T-493) | native link endpoint | Swift, Kotlin, TS | O | FULL |

## 5. Session gaps and residuals from this round

Source: GAPS-ASK, W5-REVIEW "Gaps added", "NEXT-ROUND gaps add", the SB-18..22 notes, and the "Residual"
paragraphs in the fix plan (W5 gate, END GATE). "Covered" means a maintainer decision already routes it
into section 4; everything else is **ask maintainer** (one decision each, per GAPS-ASK).

| Gap | Triage row | Status |
|---|---|---|
| RPT usable as `claim_token` / `subject_token` (it carries `sid`) | H-015 related | **ask maintainer** (W5 residual) |
| F1 (RPT as user credential) not examined on gRPC and AMQP | none | **ask maintainer**; needs a read-only examination first |
| Exchanged tokens admitted on `/api/v1` like code-grant tokens | H-132 (ACCEPT by design) | **ask maintainer** (W5 residual; triage rec is ACCEPT) |
| Vault leaf profile unmeasured against a real Vault; SKI acceptance is key-derived only | H-157 | owner-side: W5-REVIEW "measuring Vault stays owner-side"; SKI acceptance **ask maintainer** |
| F7 doc corrections (reactors.md) not independently re-verified | H-152/153 | covered by B10 (docs rewritten there) |
| Federated-only accounts cannot link a 2nd provider until they set a password | H-134 | covered (contract item) |
| Directory account disabled after linking keeps its links | H-135 | covered (promoted) |
| Native link has no re-auth parameter; OAuth2 gives no `auth_time` | H-136 | covered (contract item) |
| mTLS device sign-in runs no reactor at all | H-152 | covered (B10) |
| External exchange creates the user before the `login.post_auth` veto | H-153 | covered (B10) |
| `/auth/refresh` continues after a `login.post_auth` veto | H-152 | covered (B10) |
| First-party `/auth/login`, `/auth/refresh`, device sign-in mint without `token.pre_issue` | H-152 | covered (B10) |
| Directory sync and JIT can update a locked account | H-144 | covered (B5) |
| Locked/Inactive accounts keep their pending reset | H-147 | covered (B1) |
| Reset and verification tokens never swept in production | H-143 | covered (B9) |
| Apple-style `metadata_url` move still sends the client-secret JWT; 400 not in the OpenAPI annotation | H-155 | covered (B5) |
| 5-second tenant cache window | H-039 (ACCEPT) | **ask maintainer** (listed in GAPS-ASK; triage rec ACCEPT) |
| Trust-anchor reload reaches a single replica | H-140 | covered (promoted) |
| SB-20: re-read instead of merge (deviation from plan wording); flag-CA message overstates under a curated path (needs a response change); un-flagging the last CA is refused but the next boot refuses to start | H-142 | **ask maintainer**; the default-path overwrite and required un-flag were fixed by W5 F4 |
| SB-21: sign-csr is 400 on any CSR extension except basicConstraints and SKI; BYOK tooling adding others needs a CHANGELOG/upgrade note | none | done: CHANGELOG (W5 F8) and the upgrade note in `docs/deployment/README.md` (wrap-up, 2026-12-21); no decision left |
| SB-22: SCIM caps (100 ops, 1000 members) chosen without checking Okta/Entra batch sizes; not advertised in ServiceProviderConfig | H-145 | **ask maintainer** |
| Legacy `metadata.provisioned_by` still counts; legacy `state` field ignored, not removed | H-137 | **ask maintainer** |
| Signed-in SAML pair resolves only the tenant's own config | H-138 | **ask maintainer** |
| M3 tenants with no deleted record; `deleting_at` stuck after a crash | H-139 | **ask maintainer** |
| New mail kinds have no tenant template override | H-141 | **ask maintainer** |
| SB-10: optional-mode double charge, refund race | H-148 | **ask maintainer** |
| SB-08: wrong step-up password counts toward lockout | H-146 (ACCEPT) | **ask maintainer** (triage rec ACCEPT, self-DoS needs a session) |
| ExchangeOrigin IP is the backend's | H-149 | decided in section 2.1: add the field |
| SB-11(b) directory matching rule | H-150 | owner-side (owner runs directory searches); item `blocked: directory matching rule` |
| O-2 dumpbin check | H-151 | **DONE** (`release-opaque.yml:419-441`); the log lists it as a gap only because the triage missed it |
| Pre-existing (O-7b wrap-up): SCIM `active:true` reactivation of a locked account | none | fixed by O-7c `c0c41f6` (no work) |
| End-gate "Not run": clippy and full api-rest/server tiers with SAML on; Playwright e2e | none | **ask maintainer** whether to run them as the first step of the next round (build needs libxml2 headers) |

## 6. Suggested wave order

Constraints: server tasks serial (shared `target/`, `cargo clean` only between plan steps or at
disk < ~12 GB, `protoc` and swagger-ui placeholder set up first); SDK and workflow tasks parallel;
contract changes batched into ONE contract version (1.75) with ONE SDK fan-out.

0. Preparation (read-only): confirm 1.74 is released and the next version number; run the SAML-on tiers
   not run at the end gate (if the maintainer agrees); fetch the SDK mains.
1. Track P (parallel with everything, no `cargo`): B6 (H-028, H-032, H-029, H-030, H-027) in
   `ilpanich/axiam` workflows; verify-then-fix on SDK-side CI is already done by main.
2. Server serial track, in this order (each ends with a diff-only review gate, D-SPEED):
   - S1 B1 (11 items), then B2 (7), then B4 (6) and the SSRF promoted items H-099 and H-056 (same
     files, `ip_class.rs`, `cimd.rs`, `ca.rs`);
   - S2 B5 (8, Opus), with H-135, H-009, H-092 and H-153 (same federation/exchange files);
   - S3 B9 (5) with H-143 and H-147 (cleanup.rs), then H-085 (SCIM email rule) and H-003;
   - S4 H-105 and H-140 (Opus designs; ask for the operator-principal and control-message design
     first);
   - S5 B10 (H-152) once S2 is in (H-153 already done in S2), then the server halves of the contract
     items (H-063, H-131, H-034, H-134, H-136);
   - FULL gate: workspace clippy, every touched crate's full tier.
3. Contract bump 1.75 (one commit set): CONTRACT text for B10, H-063, H-116, H-131, H-034, H-059, H-134,
   H-136 and the OpenAPI/registry text changes from the T items; regenerate spec, digest, registry,
   anchors, website index. Needs `protoc` (see CLAUDE.md).
4. SDK fan-out, all eleven repositories in parallel, each from a fresh branch off its main: the
   contract re-sync, the new/changed operations (H-063, H-131 delivery-id verification, H-034 reply-to,
   H-134/H-136 link flows), the B7 ride-along items for that SDK, and H-053's header re-vendor for the
   eight OPAQUE binding SDKs. Sonnet by default; Opus for the link-flow design (Swift, Kotlin, TS) and
   the webhook signature format.
   Crypto-agility (B11): CA-01 at once (documentation only, may go in Track P); CA-02 with S3 (same
   `axiam-auth` files as H-003); CA-03 and CA-04 as a new step S6 after S5, then CA-05 and CA-06;
   CA-07 and CA-08 join the contract bump (step 3) and the SDK fan-out (step 4); CA-09 after its
   decision; CA-10 to CA-12 stay for a later round unless promoted.
5. Wrap-up: upgrade notes (H-034 reply queues, H-056 behaviour, H-104 `0` now 400, sign-csr changes),
   threat-model entries, one axiam pull request plus SDK pull requests, per D-PR and section 6 of the
   fix plan.

## 7. Owner-side items known so far (hosted settings and actions outside the repository)

- H-150 / SB-11(b): the owner runs directory searches to settle the directory matching rule.
- H-157: measure the SB-21 leaf allow-list against a real Vault (maintainer decision W5).
- H-159: delete `/mnt_err.txt` on the audit host (1 831 bytes, no secrets).
- Protected `release` environment in the C and C++ SDK repositories (log "Hosted adds").
- Reviewers and a `v*`/`main` deployment rule on the `docs` environment of the C, C++, Kotlin and
  Swift SDKs (O-6); consider an environment or ruleset protecting `gh-pages` (the docs gate can be
  edited out by a writer on a branch).
- H-118: C# NuGet signing needs the owner's SignPath account (ACCEPT in the triage).
- Release of contract 1.74 and the SDK releases of this round (the maintainer releases before the
  next round starts; PHP's next release is a major version per the SB-30 decision).
- Windows release run to execute the H-151 `dumpbin` check for real (no Windows runner here).

## 8. Items not classified

None. Two classifications rest on partial evidence and are flagged inline: B7 items marked "not
individually re-read on main" (H-046, H-054, H-058, H-047), and H-049 (partial). The triage's
H-151 "open" status was wrong; it is corrected above.

## 9. Execution record

One `EXECUTED` block per task, in order of completion: what shipped, which tests went in, what the
plan did not anticipate.

> **STEP 0 EXECUTED (2026-12-22): baseline green.** On unmodified code: clippy `-D warnings` for
> axiam-api-rest and axiam-server with SAML on, clean; axiam-api-rest 2432 passed, 0 failed, 14
> ignored; axiam-server 399 passed; Playwright e2e 223 passed, 5 skipped; vitest 2594 passed.
> **Found, not caused by this round:** (a) the `#[ignore]`d
> `webhook_consumer_retries_then_dlqs_and_audits_end_to_end` fails against a live broker: it reads the
> dead-letter message as a bare `WebhookMessage`, but the publisher sends a sealed `InternalEnvelope`;
> CI never runs it (repaired with H-131, which touches the same message). (b) Four PKI e2e tests skip
> themselves because `docker/docker-compose.e2e.yml` sets no `AXIAM__AUTH__PKI_ENCRYPTION_KEY`; with
> the key they pass. (c) `crates/axiam-opaque-wasm/Cargo.lock` is stale (1.2.5). Differences from CI:
> debug build of the server, Chromium 1243 instead of the pinned 1260. Not run: the other crates and
> the SAML-off build.

> **B6 EXECUTED (2026-12-22): H-027, H-028, H-029, H-030, H-032 fixed**, issue
> [#968](https://github.com/ilpanich/axiam/issues/968). Confirmed by inspection (tag workflows cannot
> run outside a release). Each architecture is built once, pushed by digest, and that digest is what
> Trivy scans, `merge-images` assembles and cosign signs; the index digest comes from the `create`
> call and travels as an artifact; moving tags, on GHCR as well as Docker Hub, change only after
> `cosign verify`; the OPAQUE C ABI assets get build provenance; checkout is pinned. Checks:
> actionlint, YAML parse, the repository's own checks, and the create/move scripts against a local
> registry; GHCR's real answer for a missing tag matches the script. **Not anticipated:** the Windows
> leg could ship `opaque.h` with CRLF (normalised); a "Re-run all jobs" would have moved a published
> version tag, and is now refused. **Unverified until the next release:** the Trivy remote scan with
> GHCR credentials, cosign by digest, the attestation. **Residual:** an image that fails its scan stays
> in GHCR untagged; re-running an old release's image jobs moves `latest` back (documented).

> **CA-01 EXECUTED (2026-12-22).** `docs/deployment/README.md`, `vault.md`, the k8s secret comment, a
> doc comment in `config.rs` and the website now say that changing the pepper invalidates every
> password hash. **Not anticipated:** the k8s comment told operators to re-issue client secrets
> *before* the change, which would have broken them; OPAQUE accounts keep signing in but fail every
> current-password check, so assessment section 5 gap 2 understates the impact; password history stops
> matching; a SCIM password write does not clear a lockout. CA-02 revises this text.

> **UI-1 EXECUTED, frontend half (2026-12-22).** A tenant-level session with one tenant shows
> `org / tenant` as a non-focusable label with screen-reader text; several tenants and
> organization-level users keep the drop-down. Six vitest cases; 2598 pass; line coverage unchanged at
> 96.77 %. **Not anticipated:** the name was unavailable to users without `tenants:list`, hence
> `tenant_name` (section 2.1; server half in S1, until then the slug shows). Changed but not run:
> `mfa-setup.spec.ts` (needs a backend).

> **F1 EXAMINED (2026-12-22, read-only).** See section 2.1. Also to confirm with a test in S2: gRPC
> `strict_revocation` looks up `jti` as a session id and may refuse valid code-grant and machine tokens.

> **TRACK P REVIEW GATE (2026-12-22).** Independent review of the B6 and CA-01 diffs: nothing above
> low; five low findings, all fixed (GHCR tag order, re-run safety, artifact retention, SCIM lockout
> text, website text).

> **S1a EXECUTED (2026-12-22/23): B1 account items, all reproduced and fixed.** H-001 `7418ff0`
> ([#969](https://github.com/ilpanich/axiam/issues/969)): setup-token completion re-checks the account.
> H-104 `1bdb085` ([#970](https://github.com/ilpanich/axiam/issues/970)): writing 0 is 400; a stored 0
> counts as 1 for known and unknown names alike. H-025 `8344c65`
> ([#971](https://github.com/ilpanich/axiam/issues/971)): disabling or locking over REST ends sessions
> and refresh tokens. H-147 `ae45d67` ([#972](https://github.com/ilpanich/axiam/issues/972)): Locked and
> Inactive accounts lose their pending reset and cannot confirm one. H-040 `a4cff14`
> ([#973](https://github.com/ilpanich/axiam/issues/973)): the record cache is dropped by every user
> write. H-102 `6c190ef` ([#974](https://github.com/ilpanich/axiam/issues/974)): a tenant outside the
> organization is 404. UI-1 server half `e1efe82`: `tenant_name` on `LoginUserInfo`. **Before:** each new
> test failed on unfixed code. **After:** FULL tier over core, db, auth, api-rest and server, 5272 pass;
> the one failure was a test pinning the old behaviour, rewritten and re-run alone (17/17), the whole
> tier not repeated after it. **Rewritten tests:** `success_clears_and_a_zero_threshold_never_locks`
> (split in two), `a_locked_user_cannot_sign_in_or_unlock_through_a_password_reset`. **Residuals for the
> wave gate:** an organization with a stored 0 must save at least 1 before a tenant can set 1; unlocking an
> Inactive account through a lock report still answers `password_reset_sent: true`; `/auth/reset` still
> mails a link to a Locked or Inactive account. For S2: does directory deactivation end sessions?

> **E2E-1 and E2E-2 EXECUTED (2026-12-22).** Per-run PKI and MFA keys in both CI jobs that start the e2e
> stack (an unset key boots, an empty one does not); the matrix setup and every fixture-dependent skip now
> fail under CI and still skip locally. Local run with `CI=true`: 227 passed, 1 deliberate skip (223 and 5
> before); without the keys the setup fails and lists ten steps. Not run: `examples-smoke`, and the run
> had no OPAQUE WebAssembly client.

> **S1b EXECUTED (2026-12-23): both reproduced and fixed.** H-026 `2d2e661`
> ([#975](https://github.com/ilpanich/axiam/issues/975)): one admission rule (`axiam-auth/src/machine.rs`)
> asks per request that a machine token's service account is Active in its tenant, or its OAuth2 client
> still registered. Applied by the REST machine extractors, UMA Protection, SSF, the gRPC listener, REST and
> gRPC introspection, and token exchange (subject and actor); a lookup error never admits. Cost: a cached
> lookup, one read per principal, replica and TTL (`AXIAM__DB__RECORD_CACHE_TTL_SECS`, 5 s) on a miss.
> H-041 `7509426` ([#976](https://github.com/ilpanich/axiam/issues/976)): the session check requires the
> session to belong to the token's `sub`, on cache hit and miss, everywhere a session is validated.
> **Before:** the new tests failed on unfixed behaviour (the deleted-account steps were not separately seen
> failing). **After:** FULL tier over core, db, auth, oauth2, api-grpc, api-rest, scim and server: 6654
> passed, 0 failed, 24 ignored. **Rewritten test:**
> `the_session_check_with_the_account_answers_as_the_two_reads`. **Residuals for the gate or S2:** gRPC
> strict revocation reads only `jti`, so by reading it refuses code-grant and machine tokens (untested);
> the `SessionRevocationCheck` doc says fail open while the repository fails closed; tokens issued through
> a deleted client live as long as their session; `rotate-secret` ends no issued token; a disabled service
> account named as the *subject* of CheckAccess is still evaluated; `docs/admin/README.md` (about line 379)
> is out of date on tenant deletion.

> **S1c EXECUTED (2026-12-23).** H-036 `16a3884` ([#977](https://github.com/ilpanich/axiam/issues/977)):
> the audit consumer takes the authz consumer's tenant admission as a mandatory argument; an event for a
> suspended, deleted, unknown or unreadable tenant is dead-lettered. The server's own audit rows never use
> this queue. H-042 `000e524`: a missing ancestor entry is an internal error, never "no ancestors". It was
> **not reachable** (the engine fills the map itself), so the red test needed the lookup extracted first,
> and no issue was opened. H-053 `4e9a292` ([#978](https://github.com/ilpanich/axiam/issues/978)):
> `*_finish` takes the state before checking any other argument, as documented; by reading, none of the
> eight bindings passes a NULL `ksf`, so none can free twice. **After:** amqp and authz 568 passed, 0
> failed, 11 ignored (live broker); opaque-ffi 12 passed. **Not run:** the consumer against a real
> RabbitMQ, the axiam-server tests (three lines of wiring, compiled only), the bindings themselves.
> **Not anticipated:** a dead-lettered event cannot be replayed as is (nonce used, stale) and must be
> re-signed; the FFI fix reaches the SDKs only with a new axiam-opaque library release.

> **S1d EXECUTED (2026-12-23): batch B2, all seven reproduced and fixed.** H-008 `72e8572`
> ([#979](https://github.com/ilpanich/axiam/issues/979)): a failure before the client and redirect URI are
> validated is a direct 500; every `server_error` description is now generic. H-010 `e2a10e2`
> ([#980](https://github.com/ilpanich/axiam/issues/980)): authorize uses `principal_tenant_id` throughout.
> H-013 `150d631` ([#981](https://github.com/ilpanich/axiam/issues/981)): a public client's replayed code
> revokes only when it proves the PKCE verifier and `dpop_jkt` the code carries (PKCE had the same flaw).
> H-016 and H-019 `9fefef2` ([#982](https://github.com/ilpanich/axiam/issues/982),
> [#983](https://github.com/ilpanich/axiam/issues/983)): overflow-safe age arithmetic, also in
> `private_key_jwt`; replay rows outlive the window by 60 s. H-014 `ef40bc8`
> ([#984](https://github.com/ilpanich/axiam/issues/984)): without an absolute http(s) issuer every
> assertion is refused, with a startup warning. H-121 `223ea2b`
> ([#985](https://github.com/ilpanich/axiam/issues/985)): 400 on update, judged on the merged client.
> **Before:** each new test failed. **After:** FULL tier over core, db, oauth2 and api-rest: 5249 passed,
> 1 failed (its control case pinned H-121; rewritten, that binary then 46/46), 14 ignored. axiam-server
> compiled only. **For the wave gate (same defects elsewhere):** the JWKS handler still puts internal text
> in its error body; `axiam-federation` `check_age` has the H-016 overflow on an external `iat`; the CIBA
> signed-request replay row has the H-019 edge; discovery may advertise `private_key_jwt` with no issuer.

> **S1e EXECUTED (2026-12-23): batch B4, H-099 and H-056.** H-055 `0b23178`
> ([#986](https://github.com/ilpanich/axiam/issues/986)): custody migration is 409 unless the CA is Active
> and in its validity window, with a compare-and-set on the write. H-109 `7444a83`
> ([#987](https://github.com/ilpanich/axiam/issues/987)): the RSA-4096 floor applies to intermediate CSRs on
> both custody paths. H-097 and H-101 `c779ea0` ([#988](https://github.com/ilpanich/axiam/issues/988)):
> IPv4 embedded in 6to4, NAT64 and SIIT is classified as itself; 168.63.129.16 is never allowed; Teredo is
> not folded (already refused). H-099 and H-098 `84865bf`
> ([#989](https://github.com/ilpanich/axiam/issues/989)): `AXIAM__OAUTH2__CIMD_ALLOW_HTTP`, off by default;
> turning `allow_http` on without it is 400, a stored `true` stays readable and writable. H-111 `8d4074b`:
> text only. H-056 `9952ed8` ([#990](https://github.com/ilpanich/axiam/issues/990)): C kept on both paths,
> O and OU only when they equal the organization's and tenant's name. **Before:** new tests failed, except
> an HTTP test for matching names written after the fix. **After:** core 609, pki 407, oauth2 933, db 1258,
> api-rest 2452, server 400 passed; 0 failed. **Not verified:** a live Vault (that `sign-intermediate`
> takes `country`, `organization` and `ou`), a matching O/OU on the Vault leaf path, a repeated OU, the
> organization-scope rule. **Finding, unchanged:** the Vault leaf path still copies the other subject
> attributes (L, ST, serialNumber, UID, emailAddress, DC); local signing drops them.

> **S1 GATE (2026-12-23): two independent reviews of `7418ff0^..7780375`, no high finding, no cross-tenant
> hole. Part A (accounts, sessions, gRPC, AMQP, FFI) fixed, every finding confirmed first.** `0922443`
> ([#991](https://github.com/ilpanich/axiam/issues/991), medium): gRPC strict revocation looked every
> token's `jti` up as a session and so refused machine, code-grant, CIBA and exchanged tokens; it now uses
> `session_reference()` as REST does (device-grant tokens stay refused, as on REST). `e43ed3c`
> ([#992](https://github.com/ilpanich/axiam/issues/992)): the account is re-read after a session commits, so
> a concurrent disable wins; directory deactivation revokes again after the status change; MFA enrolment
> checks the account. `498f9d0` ([#993](https://github.com/ilpanich/axiam/issues/993)): a failed revocation
> no longer loses the events; SCIM answers an error so the IdP retries; Deleted and Anonymized also end
> sessions. `e0ba791` ([#994](https://github.com/ilpanich/axiam/issues/994)): no reset link for a locked or
> disabled account, and the hash write re-checks the status. `b0b3fd3`: a stored threshold of 0 reads as 1,
> so tenants can set 1 without the organization re-saving. `4a74666`: tenant before nonce in the audit
> consumer. `23c1f28`: C ABI out-parameters are NULL on failure. `849997f`: the gRPC machine check is a
> constructor argument. `8403884`: documentation. **After:** 6409 passed, 0 failed, 35 ignored over core,
> db, auth, api-grpc, api-rest, scim, directory, amqp, opaque-ffi and server. **Not run:** oauth2,
> federation and pki suites (part B runs them). **Left for part B:** native sign-in
> (`provider_id_token.rs`) has the same in-flight race.

> **S1 GATE, part B (2026-12-23): OAuth2, PKI, network; every finding confirmed, then fixed.** `d7b91e4`
> ([#995](https://github.com/ilpanich/axiam/issues/995), medium): DN metacharacters in a CSR forged an exact
> `tls_client_auth` match; C is two capital letters, a CN with `=` is refused, the comparison is RFC 4514
> aware; Vault leaves refuse the identity attributes; `system:` names are never certified. `c7c4d25`
> ([#996](https://github.com/ilpanich/axiam/issues/996), medium): a custody migration that fails or crashes
> no longer leaves an unrecorded Vault issuer, and can be resumed. `1338dc4`
> ([#997](https://github.com/ilpanich/axiam/issues/997)): spent codes are kept until 5 minutes past expiry.
> `b619f72` ([#998](https://github.com/ilpanich/axiam/issues/998)): JWKS error text, `check_age` and
> `auth_time` arithmetic, CIBA replay grace, CIBA audience. `195ca06`: `private_key_jwt` accepts the
> client's own tenant issuer and agrees with discovery. `0ec1828`: AWS and Google IPv6 metadata addresses.
> `5bfa3e2`: plain-HTTP clients refused while the flag is off. `b08dc08`: PUT refuses Deleted and
> Anonymized. `917fb99`: native sign-in re-reads the account. `f30b756`: documentation. **After:** 7112
> passed, 0 failed, 16 ignored over core, pki, oauth2, federation, db, auth, api-rest and server. **Not
> verified:** a real Vault (new policy paths `pki_int/keys/import` and `pki_int/key/+`). **Residuals:** a
> name that itself contains `=` is still certified; `CN=system:...` is not covered; two concurrent
> migrations of one CA can release a copy in use; a CA whose row creation fails leaves an orphan key; does
> the service-account update accept the terminal statuses? **S1 is closed.**

> **S2a EXECUTED (2026-12-23).** RPT and F1 `aa61dc8` ([#999](https://github.com/ilpanich/axiam/issues/999),
> medium): an RPT is refused on gRPC, as `claim_token`, and as subject or actor token. H-153 `9e7337d`
> ([#1000](https://github.com/ilpanich/axiam/issues/1000), medium): an external exchange asks
> `login.post_auth` before it writes a new account; a veto leaves nothing. H-092 `5f5a39e`:
> `token_exchange.allowed_client_ids` and `single_use` on the provider, migration v129, admin UI fields; a
> field omitted on update keeps its value. **Before:** the new tests failed (the actor-token half was not
> separately seen failing). **After:** lib and integration suites of core, db, auth, oauth2, federation,
> api-grpc, api-rest and server pass except one: `the_route_map_admits_a_service_account_exactly_on_the_d5_families`
> gets 400 instead of 401 on `POST /api/v1/network/decide`, because the body extractor can answer before
> authentication. Older than this batch (400 of 400 probes on `e33a6f6`); fixed in the next batch.
> **Not anticipated:** no just-in-time path runs `user.pre_create`, only `POST /api/v1/users`; put to the
> maintainer. First SAML, OIDC, OAuth2 and native sign-ins still create the account before the veto
> (documented).

> **RS-1 frontend EXECUTED (2026-12-23).** The Assign Role dialog and the role page offer a held role on
> free scopes only, the 409 is a sentence, every row acts on its own scope; the unlock message for an
> Inactive account and two false texts about roles are corrected. vitest 2624 passed, line coverage 96.8%.
> Not tried in a browser; ships with the server half.

> **RS-1 server half EXECUTED (2026-12-23).** `d159bed`: a role is unique per subject, role and scope.
> SurrealDB exempts any tuple with `NONE` from a composite unique index, so the key is a derived column
> `has_role.scope_key` (resource id, or `''` for tenant-wide). **Two migrations, not one**: v130 adds the
> column and the new unique index, v131 backfills and drops the old index; one of the two indexes enforces
> at every point, an interrupted upgrade resumes, no row is deleted. No reader needed a change; role
> listings return one row per assignment. **Rewritten test:** `a_subject_holds_a_role_at_most_once` is now
> `a_subject_holds_a_role_once_per_scope`. `d0804be`
> ([#1001](https://github.com/ilpanich/axiam/issues/1001)): `network/decide` judges the caller before the
> body, so 401 and 403 come before 400. **After:** 7,498 passed, 0 failed, 15 ignored over db, authz, auth,
> core, api-rest, scim, directory, federation, oauth2 and server. **Not verified:** a real 1.7 binary in a
> rolling upgrade or rollback (emulated). **Residuals:** unassign answers 204 when nothing matched; about
> 105 handlers can answer a body error before a refusal that needs the datastore (schema detail that
> OpenAPI publishes; belongs in a shared extractor).

> **RS-2 EXECUTED (2026-12-23).** `feat(frontend)` and `fix(frontend)` (RS-2): making a role global asks
> whenever assignments widen, with counts per kind, at organization scope too. vitest 2637 passed, line
> coverage 96.82%. Not tried in a browser; done with the S2 gate.

> **SDK early items EXECUTED locally (2026-12-23), before the contract fan-out.** Go, C, C++, TypeScript,
> Python, PHP, C# and Swift: H-043, H-045, H-046, H-047, H-049, H-052, H-054, H-058 and H-117, one signed
> commit per item, each SDK's own suite green
> ([#1002](https://github.com/ilpanich/axiam/issues/1002) to
> [#1009](https://github.com/ilpanich/axiam/issues/1009),
> [#1012](https://github.com/ilpanich/axiam/issues/1012)). H-053 needed no binding change. H-043 breaks C++
> cookie users on purpose (approved 2026-12-23): the one-argument extractor returns nothing. **For the
> fan-out:** an empty AMQP signing key is accepted by C#, Go and Swift; Python's skew clamp lets NaN
> through.

> **S2b EXECUTED (2026-12-23).** H-144 `53336d2` ([#1014](https://github.com/ilpanich/axiam/issues/1014)):
> directory sync no longer writes username or email on a locked, inactive or reported account; the skip is
> audited and the run continues. H-083 `a67fde6` ([#1015](https://github.com/ilpanich/axiam/issues/1015)): a
> new `external_id` mapping to a well-known user-writable attribute is a 400, any other that is not a known
> immutable identifier a warning; stored configs keep working. H-066 `a87ee56`
> ([#1016](https://github.com/ilpanich/axiam/issues/1016)): only a display name is taken from Apple's unsigned
> `user` field (rewritten test: `apples_one_shot_user_field_becomes_a_name_claim`). H-135 `68ed83c`
> ([#1017](https://github.com/ilpanich/axiam/issues/1017)): links of a vanished entry are deleted at the next
> full run after the deactivation, behind the existing safety valve; suspension already held on every path
> (rewritten test: `an_inactive_account_is_never_acted_on_only_reported`). H-137 `895ec06`
> ([#1018](https://github.com/ilpanich/axiam/issues/1018)): migration v132 backfills the protected marker once
> for accounts with a corroborating link (rewritten test:
> `unlinking_the_last_way_in_is_refused_and_otherwise_allowed`). **H-155 already fixed on main**: a probe got
> 400 for every moved endpoint of an Apple config; the SB-19 rule has no Apple exception.
> **After:** batch-end suites of core, directory, federation, db and api-rest, 0 failed, 0 ignored; clippy,
> fmt and layering clean. **Residuals:** SCIM can still write email or username on a locked account; clearing
> the Apple team and key IDs would send the stored `.p8` as a plain secret (both go into S2c); an entry
> hidden by an ACL change below the valve reads as vanished.

> **SDK early items, second half, EXECUTED locally (2026-12-23).** Java, Kotlin and Rust: H-079
> ([#1010](https://github.com/ilpanich/axiam/issues/1010)), H-075
> ([#1011](https://github.com/ilpanich/axiam/issues/1011)), H-080
> ([#1013](https://github.com/ilpanich/axiam/issues/1013)), H-054, H-046; suites green. H-131 must also sign
> the webhook event type: user event bodies do not carry it.

> **S2c EXECUTED (2026-12-24).** H-138 `5e9f857` ([#1021](https://github.com/ilpanich/axiam/issues/1021)):
> linking resolves an inherited SAML provider as sign-in does, at the start and again when the assertion
> returns. H-155 follow-up `082e315` ([#1022](https://github.com/ilpanich/axiam/issues/1022),
> [#1023](https://github.com/ilpanich/axiam/issues/1023)): switching a provider between a minted and a stored
> secret needs a new `client_secret` (400), and URL and secret are one write (rewritten test:
> `an_explicit_null_clears_the_apple_identifiers_as_a_pair`). H-144 follow-up `0666ebb`
> ([#1024](https://github.com/ilpanich/axiam/issues/1024),
> [#1025](https://github.com/ilpanich/axiam/issues/1025)): SCIM cannot change username or email of a locked or
> reported account (409), nor can PUT /users reopen one. PC-1 `09b440a`: `user.pre_create` runs before every
> just-in-time account (SAML, OIDC, Apple, OAuth2, native, token exchange, directory sign-in), then
> `login.post_auth`, both before any write. `4031673`: a hanging test was a harness fault (wiremock's drop
> blocks once tokio's cooperative budget is spent), not a product deadlock.
> **After:** batch-end suites of eight crates and seven server binaries, 0 failed, 8 ignored (6 need Keycloak);
> clippy, fmt and layering clean. **Residuals:** SCIM create and bootstrap do not ask `user.pre_create`;
> `active:false` over SCIM turns a lock without a report into Inactive, after which identity can be written; a
> SCIM password write on a locked account is not covered; creating a provider still takes two writes; a
> `pre_create` mutation can set `metadata.provisioned_by`; `saml_metadata` finds only the tenant's own
> providers; other test files keep the raw mock server. OpenAPI is regenerated at the contract bump.

> **S2d EXECUTED (2026-12-24).** H-065 `c0a784c` ([#1034](https://github.com/ilpanich/axiam/issues/1034)):
> a tenant is resolved only inside the named organization; before, organization A plus a tenant of B listed
> B's provider and started its sign-in. H-089 `bc53ad9`
> ([#1031](https://github.com/ilpanich/axiam/issues/1031)): `exp`, `nbf` and `iat` of presented tokens must be
> numbers from 0 to 253402300799, fractions allowed, and an `nbf` more than 60 s ahead is refused; the native
> ID token path got the same `nbf` rule and `exp` bound. H-091 `205b035`
> ([#1032](https://github.com/ilpanich/axiam/issues/1032)): a locked-out account gets no token from the
> external or same-domain exchange, the native grant or CIBA, through one shared check. H-087 `87948ca`
> ([#1033](https://github.com/ilpanich/axiam/issues/1033)): only assignments that reach the tenant support a
> scope in the exchange.
> **Not done, with reason:** the PendingVerification grace period is not applied to exchanges or the native
> grant, because federated accounts stay PendingVerification for life and would all be refused after 24 h
> (P23W1-03); H-087's network condition does not exist, since no grant or assignment has such a field.
> **After:** all lib and integration tests of auth, federation and oauth2, the api-rest lib and 15 of its
> binaries: 0 failed, 1 ignored; clippy, fmt and layering clean. No OpenAPI change. Two documents that denied
> the exchange's session check are corrected. **Residuals:** browser federation sign-in (SAML, OIDC, OAuth2)
> ignores `locked_until`; the browser OIDC sign-in ignores `nbf` on ID tokens.

> **S2e EXECUTED (2026-12-24).** H-009 `c1e1894` ([#1035](https://github.com/ilpanich/axiam/issues/1035)): a
> demanded sign-in (`prompt=login|consent|select_account`, `max_age=0`) is recorded in the new table
> `oauth2_login_hop` (migration v133, additive, 10 minutes, single use) and bound to the browser by a cookie; the
> return leg gets a code only for a live record of the same tenant, client and browser whose
> `authenticated_at` is strictly later, otherwise `login_required`, never a second hop (rewritten tests: `d14_...`,
> `a_forged_return_leg_marker...`, `t1_5`, `t2_1` and three more that now drive the real return leg). PC-1, SCIM
> `1382f07`: `POST /scim/v2/Users` asks `user.pre_create`; a refusal is a SCIM 403 and leaves no account. ORG-1
> `f4e8fce` ([#1036](https://github.com/ilpanich/axiam/issues/1036)): an empty page after the first; no other
> list endpoint ignores `offset`. FED-LOCK `b34c53d`
> ([#1037](https://github.com/ilpanich/axiam/issues/1037)): OIDC, OAuth2, SAML, Apple and the handoff refuse a
> locked-out account in the one shared gate, before any write; directory and passkey sign-in already did.
> **After:** lib tests of seven crates 2615 passed, 1 ignored; 37 integration binaries 848 passed; clippy, fmt,
> layering, doc links, digest and registry clean. **Residuals:** PAR with a live session and `prompt=login`
> spends the `request_uri` on the first leg; a provider clock that lags can end an honest sign-in in
> `login_required`; the organization list ignores `search`; `metadata.provisioned_by` can still be set but nothing
> reads it; the threat model is updated at the wrap-up.

### EXECUTED S2 review and batch S2f (2026-12-24)

**Review.** Two independent reviewers, reading only: no sign-in without permission, no reach into another tenant. One high finding
(SSO-only accounts could be kept locked out by strangers, a side effect of FED-LOCK), one medium (SCIM lifts a lock), the rest low.
Decisions S2-R1 to S2-R6 in section 2.1. **Browser tests** (state before these fixes): 228, 226 passed, 1 flaky (an outdated
selector, fixed in `2ca36db`), 1 skipped in the source; the role screens, the tenant label and `max_age=0` were also checked by hand.

| Commit | What | Issue |
|---|---|---|
| `0d9190d` | S2-R1: no failure counted for an account without a password of its own; a provider sign-in resets a linked account's counter; the check after the session commit also sees a lockout | #1038, #1042 |
| `9705f7f` | S2-R2: only an administrator lifts a lock, never SCIM | #1039 |
| `24b9deb` | S2-R1 for SCIM accounts created without a password (beyond the brief, kept) | #1038 |
| `a0653e4` | S2-R5: 400 instead of 500 | #1040 |
| `067b2dd` | `nbf` and fractional dates in every ID-token check | #1041 |
| `bc3bb22` | audit row for an exchange refused for the account's status | #1043 |
| `ac6e9ed` | S2-R4: no `system:` common name by default, no `=` in CN, O or OU | #1044 |

**Tests.** Lib tests of nine crates and about 80 integration binaries passed, clippy, fmt, layering and the config-key check too.
Five tests that pinned the old SCIM and federation behaviour were rewritten.
**Not anticipated.** The premise of S2-R5 was wrong: the schema already refused both statuses, so the only defect was a 500 (issue
corrected). Two tests of `vault_pki_test` can hang in the mock server's teardown, with or without these fixes; S2g repairs the harness.
**Residual.** SCIM accounts created without a password before the upgrade, and old federated accounts that v132 cannot recognise,
stay lockable by guesses. Equal timing rests on equal writes and was not measured.

### EXECUTED batch S2g (2026-12-25)

| Commit | What | Issue |
|---|---|---|
| `54462a9` | The fake Vault of three PKI test files is dropped on its own thread; the hang came from tokio's cooperative budget | #1053 |
| `1d12ebc` | One custody migration per CA at a time (10-minute lease); two at once could lose the signing key | #1051 |
| `22a4357`, `93b154c` | "Unassign" label on the group page; the dialogs say what an unassign and an `inherit` change do | #1052 |
| `45b8f16` | S2-R6: 404 when no role assignment was removed, and no audit row for it | #1050 |
| `bb6b077` | A login-hop record carries a digest of its authorization request | #1046 |
| `337c79e` | At most ten login-hop cookies | #1049 |
| `9a09d77` | S2-R3: a pushed request that sends a signed-in user away finishes, under a new single-use `request_uri` bound to tenant, client and browser | #1048 |
| `b267ebe` | An accepted re-authentication is dated no earlier than the start of that sign-in | #1047 |

**Schema.** v133 changed in place (unreleased, additive): `oauth2_login_hop.request_digest`,
`pushed_auth_request.browser_binding_hash`, `ca_certificate.custody_lease_holder` and `custody_lease_expires_at`.
**Tests.** All workspace lib tests, about 35 integration binaries, workspace clippy, fmt, layering; frontend 2643 tests, coverage not
lower. Tests that pinned the 204 or the free custody migration were rewritten; none skipped.
**Residual.** A user who is not signed in still has 60 s under PAR. `sdks/openapi.json` waits for the contract bump.
**Not verified.** A real Vault, two server processes, these flows in a browser.

### EXECUTED S2 re-check and batch S2h (2026-12-25)

**Re-check** of S2f and S2g by an independent reader: nothing high. Six findings (N1 to N6) and one left open from the first review (A-O4);
the maintainer approved the three older ones, N5, N6 and A-O4, on 2026-12-25.

| Commit | What | Issue |
|---|---|---|
| `a542366` | N1: a revoking write that is retried after a failed cache flush flushes again, then answers 404 or 409 | #1054 |
| `dfd416c` | N5: the consent page serves clients that registered themselves (frontend only) | #1055 |
| `ccf9687` | N6: a failed client read asks for consent instead of skipping the question | #1056 |
| `b3630f4` | A-O4: a first SAML sign-in answers like OIDC when the user name or address is taken; the code is shared | #1057 |
| `f85e88c` | N3: an account that signs in with its own password is counted by the lockout again | #1058 |
| `a0ea2e3` | N4: the directory sync keeps an administrator's lock (completes S2-R2) | #1059 |
| `2f1f506` | N2: documented that `auth_time` can look up to 60 s too young after a re-authentication | - |

**Schema.** v134, additive: `user.directory_withdrawn_at`.
**Tests.** Two tests that pinned the loss of the lock and three consent expectations were rewritten; the old behaviour was seen failing first.
**Not anticipated.** The build without SAML was broken by S2e (`login_hop_record.rs` imported from a SAML-only module); found here.
**Residual.** The consent page can show a self-registered client's id only, since a name needs a server change. Not tried with a real
LDAP server, two replicas or in a browser.

**Follow-up.** `7bce5e2` builds the login hop without the `saml` feature again (#1060). `01854e3` flushes cached decisions on the revoking
writes #1054 had missed: SCIM group `PUT` and "remove all members", deleting a service account or a network segment, UMA resource set
`PUT` and `DELETE`, and a user delete that fails half way (#1061). Those deletes can now answer 503 while the broadcast is not confirmed.
**Residual.** Every SCIM group `PUT` flushes the tenant's decision cache; directory sync and erasure only log a failed broadcast.

> **S2 GATE CLOSED (2026-12-25, state `839a754`).** FULL tier over the S2 crates: lib and all integration binaries of db, auth, federation,
> directory, pki, scim, api-grpc (feature `client`), api-rest and server, about 6,450 tests, 0 failed; clippy `--all-targets` and fmt
> clean. oauth2 (249) and core (23) ran on `93b154c`; oauth2 has not changed since, core has had its lib tests run after its change.
> The browser suite ran on `fcc97d4`, before S2f to S2h; it runs again at the end of S5.

### EXECUTED batch S3a (2026-12-25)

| Item | Commit | What | Issue |
|---|---|---|---|
| H-072 | `cde814d` | Only a queued export, or a ready one whose link is still valid, blocks a new one; finished jobs are swept; erasure deletes the account's exports | #1062 |
| H-074 | `df04f22` | Session participations are erased; stores holding addresses outside the user row are declared and gated by a test | #1065 |
| H-143 | `16a237e` | Dead reset and e-mail verification tokens are swept | #1063 |
| H-147 | `13b7281` | Already done by `ae45d67` (#972) except the directory deactivation, now closed | #972 |
| H-071 | - | Already done: the erasure stops before the proof when the links cannot be deleted; no test injects that failure | - |
| H-073 | `558ccb4` | The documented replay of the audit dead-letter file filters rows of erased users | #1064 |
| H-139 | `8638d4f` | A running organization delete renews its mark every 5 minutes; a mark older than one hour is cleared | #1066 |

**Schema.** Unchanged. **Tests.** Lib tests of four crates, all db and server binaries, directory, scim and 16 api-rest binaries; one test
that pinned "a failed export blocks" was rewritten.
**Residual.** Participation rows of accounts erased earlier are not backfilled; audit lines replayed earlier are not repaired; an admin
delete leaves the address in the audit rows until audit retention.

### EXECUTED batch S3b (2026-12-25)

| Item | Commit | What | Issue |
|---|---|---|---|
| SCIM-1000 | `e84d2f4` | Group `PUT` and "remove all" remove every member that should go, 500 per statement; a failure half way is an error | #1069 |
| H-145 | `557e905` | 256 KiB and 1,000 operations, user `PATCH` too; at most 1,000 members per request over all operations, checked before any write | #1068 |
| H-085 | `dcdd735` | A changed SCIM address is unverified and gets the verification mail | #1067 |
| H-003 | `b87beb1` | Wrong current passwords count toward the lockout; a locked account gets 401 even for the right one | #1070 |
| H-148 | `4b6da2c` | A refund applies only while its own charge is the account's last failure | #1071 |

**Schema.** Unchanged. **Tests.** 21 added; two that pinned 64 KiB and 100 operations rewritten; the attacks on a shared charge are pinned.
**Residual.** `PUT` and `POST` with more than 1,000 members are refused (use `PATCH`); group answers list the first 1,000 members; a SCIM
address change sends no notice to the old address.

### EXECUTED batch S3d (2026-12-25)

| Item | Commit | What | Issue |
|---|---|---|---|
| CONSENT-IP | `2cca6bf` | Erasure clears the IP address and user agent of the consent rows it keeps; the cleanup job does it for earlier erasures | #1072 |
| SESSION-SWEEP | `8c4e466` | The cleanup job deletes expired sessions in bounded batches | #1073 |

**Tests.** Lib tests of core, db and server, 8 db and 4 server binaries, clippy, fmt and layering pass.

### EXECUTED batch S3e (2026-12-25)

| Item | Commit | What | Issue |
|---|---|---|---|
| H-148 | `f43d8c5` | Documentation: a typo counts twice while OPAQUE is optional, with the advice on the threshold; two website pages corrected | #1071 |
| OPAQUE-LEN | `894c24e` | Every OPAQUE start answer has the same size and costs the same three reads | #1074 |
| SCIM-SEARCH | `65975c2` | `externalId eq` searches the whole tenant in the database, through an index | #1075 |
| CONSENT-IP, rest | `bbae24a` | The job also covers accounts deleted by an administrator or no longer present; one full pass, then 24 hours of rest | #1072 |

**Schema.** v135, additive: one index each on `user` and `group`. **Tests.** 3,208 passed, 0 failed (lib tests of seven crates, all scim
and auth tests, 19 db, 15 api-rest and 6 server binaries). The consent test was rewritten, because its living accounts had no user row.
**Residual.** After a change of `opaque_ksf`, a record made before it still names the old parameters and so shows that the account exists,
until that user sets a password again (documented). Equal reads are not exactly equal time. The index build was not timed on a real
SurrealDB server. `externalId` has no length limit of its own.

### EXECUTED batch S3c (2026-12-25)

| Item | Commit | What | Issue |
|---|---|---|---|
| CA-02 | `45be80c` | The pepper is Argon2's `secret` input; stored form `v2.<pepper version>$argon2id$...`; the previous pepper is tried by every password check; hashes are upgraded after a successful check by compare-and-set; weaker hashes than the floor are refused; `auth_pepper_previous` in every secret provider | #1076 |

**Schema.** Unchanged. **Tests.** Main run 3,722 passed, 0 failed, plus core 586 and the Vault scripts. Seen failing first: a sign-in with the
old pepper configured as previous. Two mutations failed the intended tests. Rewritten tests changed signatures and fixtures only.
**Not anticipated.** 1.7 cannot read any hash 1.8 writes under a pepper, new ones included, and answers such a sign-in with 500. The Vault
seeder would have dropped the previous pepper during a rotation; fixed.
**Residual.** The tag shows which hashes share a pepper; password-history entries are never rewritten; a pepper rotated after a leak does not
protect hashes already copied. No real 1.7 replica was run beside this version.

### REVIEW of S3a, S3b, S3d, S3e (2026-12-25, diff `3261652..439fc6d`)

No high finding. Medium M1: every session sweep page scans the whole table. Low L1 to L6: a test that cannot fail for its reason, a missing
lock recheck in the step-up (older), a gap in the audit replay recipe, a narrow race of the participant sweep with a refresh, `externalId`
as an unbounded index key, a stale read in the SCIM address change. Fixed in batch S3f, except the `externalId` length, which is measured first.

### REVIEW of S3c (2026-12-25, diff `45be80c`)

The code passes. P1 (medium): no way back to 1.7 for an account that has the new password form, because 1.7's password reset fails on it too;
answered by the setting of batch S3g. P2 to P4 (low): two gaps in the rotation guide, and a skipped rewrite that left no trace; fixed in S3f.
Checked afterwards: all 137 published tags hash with `m=19456, t=2, p=1`, so the new parameter floor refuses no released hash.

### EXECUTED batch S3f (2026-12-26): findings of both S3 reviews

- **M1, L4** `cc21717` (#1073): worse than reported. Besides the full scan per page, lookups by a closure or `FOR` variable matched only
  `tenant_id` of a compound index, so each expired row read every refresh token of its tenant. Pages are now record-key ranges, lookups bind both
  index columns, and each check and its delete are one statement. A participation goes 10 minutes after it was first found unused (was 2 s).
- **L1, L2** `b4937a8` (#1070, [#1077](https://github.com/ilpanich/axiam/issues/1077)): the check of the current password asks for the lock
  again after the hash; the lock now lands deterministically in the test, which fails without the recheck.
- **L3** `913dcb5` (#1064): the audit replay recipe scrubs the same role-assignment fields as the erasure. Migration v136, additive index.
- **L6** `b01101e` (#1067): SCIM decides inside the write whether the address changed.
- **CA-02 P2 to P4** `6339cf2` (#1076): rotation guide, drain query, debug log for a skipped rewrite, hash-cost test over gRPC.
- **L5, measured, no change:** `externalId` of 1,000 to 600,000 characters is stored and found on SurrealDB 4.0.0, also after a restart
  (user table, sequential writes; groups and concurrent writes not measured).

**Measured on SurrealDB 4.0.0, about 100,000 rows.** Page read 257-378 ms before, 28-31 ms after. A full pass over 87,580 sessions with 7,580
removals took 87 s in ticks of about 10 s. The old row lookups were stopped after 10 minutes at about half of 20,000 removals.

**Tests.** Final run 0 failed: lib tests of db, auth, core and server, the scim suite and 31 integration binaries. The index-plan and
rest-period tests were written with the fix and not seen failing first.

**Not anticipated.** `verify_directory_password` lacks the same lock recheck as L2; added to S3g. Other queries that use closure or `FOR`
variables on compound indexes may have the slow path too; not searched, listed for the residuals.

### EXECUTED batch S3g (2026-12-26)

- **S3-L2, directory accounts** `877b960` (#1077): a directory step-up asks for the lock again after a successful bind.
- **CA-02, way back to 1.7** `3035033` (#1076): `AXIAM__AUTH__PASSWORD_HASH_1_7_COMPAT`, off by default. While on, every writer stores the
  1.7 form, and a hash already in the new form is rewritten back when its owner next enters the password. The server warns at start and
  refuses to start together with a previous pepper. All writers share one function; a source-scanning test fails on a writer that hashes
  another way. It does not notice a writer built on a user repository without a pepper (older gap).

**Tests.** Nine seen failing first (one for the lock, eight for the setting); two guard tests passed from the start.
**Checked with the published 1.7.1 image** on one datastore, versions run in turn: setting on, 1.7.1 signs in and resets; setting off, both
answer 500 and the reset link is spent; turned on late, the next sign-in on 1.8 repairs the account.
**Not checked.** Both versions serving at once; whether anything besides password hashes prevents a rollback.

### RE-CHECK of S3f and S3g, and S3 GATE (2026-12-26)

Independent re-check of `1888483..3035033`, diff only: every finding closed, nothing new above note level. Four notes go to the start of S4: the
administrator's address change over REST compares before the write (sibling of L6), the source scan misses writers without a pepper, two
sentences in the guides. The reviewer had also written the review of S3c.

> **S3 GATE CLOSED (2026-12-26, state `3035033`, one group on `29169fb`).** FULL tier over the S3 crates (core, db, auth, authz, directory,
> scim, api-grpc, api-rest, server): 6,502 passed, 0 failed, 15 ignored; clippy with `-D warnings` and fmt clean.

One api-rest group first ran into its time limit: `reauthentication_refuses_an_auth_time_from_before_the_start` hung after its assertions, every
time. Cause in the test setup, confirmed by experiment: wiremock's `MockServer::drop` blocks the thread on a tokio lock, and with the task's
cooperative budget nearly spent the wake-up waits for the blocked scheduler. Fixed in that file by `29169fb` (test only), 20 of 20 runs
clean; the group was then run in full on `29169fb`. **Residual:** 96 further `MockServer::start` calls in 26 other files can hang the same way; a shared
wrapper in `axiam-test-support` would cover them.

### EXECUTED batch S4a (2026-12-26)

- **Notes of the S3 re-check** `ec55330` (#1067), `e039276` (#1076): `PUT /users/{id}` decides inside the write whether the address changed; the
  source scan also finds user repositories built without the peppers, and the one in `boot.rs` now gets them; three sentences in the guides,
  both statements about 1.7 checked against tag `v1.7.1`.
- **H-105** `3666f36` (#1078): only a deployment operator creates an organization, on top of the permission and organization-scope checks. An operator
  is the bootstrap account or a user ID in `AXIAM__DEPLOYMENT_OPERATORS`, and must still be a usable account. Migration v137 (additive) adds the
  read-only `bootstrap_lock.admin_user_id`, written by the bootstrap transaction only. A malformed entry stops the start; an unknown or
  unusable ID is logged as a warning.

**Not anticipated.** A deployment set up before 1.8 holds no trustworthy record of its bootstrap account. Nothing is guessed: until the list is
set, nobody creates an organization there (upgrade note in `docs/deployment/README.md`).
**Tests.** Seen failing first: the address race, the source scan, and a foreign organization's `super-admin` (201 instead of 403). Two tests that
pinned the old rule now list the caller as operator. Executor's run: 2,173 passed, 0 failed, 1 ignored, and 91 more in the affected files.
**Not checked.** FULL tier (S4 gate); a real SurrealDB server; that RPTs and sessionless exchanged tokens are refused here was read, not tested.
**Residual.** An operator's token held by a relying party works here as on the rest of the admin API. User administrators of the operator's own
organization can disable that account or take over its recovery. `GET /organizations` still shows only the caller's own organization; a view
across organizations would be new API.

### EXECUTED batch S4b (2026-12-26)

- **H-140** `19bd9e5` (#1079): a change of the trust anchors sends a signed "read again" message on its own exchange
  (`axiam.mtls.trust_anchors.reload`), and every replica reads the database itself. A periodic read
  (`AXIAM__SERVER__TLS__TRUST_ANCHOR_RELOAD_INTERVAL_SECS`, 60 s by default, cannot be turned off) covers a lost message and a deployment
  without a broker. A failed read keeps the installed set and is retried; reads are limited to one per second and never overlap.
- **H-140, resumed sessions** `ba97334` (#1080, found on the way): resuming a TLS session skipped the certificate check, so a client of a removed
  CA could keep coming back. When an anchor leaves the set, the listener forgets its sessions and offers none for 30 seconds.
- **H-142** `c916168` (#1081): the answer of the flag operation says what it changes under an operator's own bundle; documentation and UI text too.

**Tests.** All three seen failing first. Executor's run: 53 passed in the nine affected integration binaries on the final commit, all library tests of
the touched crates before it. Two real server processes with one database and one broker: un-flag, re-flag and revoke on the first were
followed by the second on REST and gRPC.
**Not checked.** A real 1.7 replica beside 1.8, a broker outage in the running server, a broker user with restricted permissions, SAML off, FULL tier.
**Residual.** Open connections stay authenticated until they close. A 1.7 replica follows a change made on 1.8 only when it restarts.
**Open.** When the *last* CA is un-flagged or revoked, the gRPC listener keeps its previous set (older, documented rule). Decided 2026-12-26: same rule as REST, batch S4d.

### REVIEW of S4a and S4b (2026-12-26)

Independent, diff only (`593860d..1a6062e`), nothing built. H-105 and the signed message hold, and session resumption is really ended. Findings: one
high (older): an imported CA followed by a second, malformed certificate blocks every change of the trust anchors and the next start, for all
organizations (AB-1). Three medium: an unwritable bundle file keeps a removed CA trusted (AB-2), the last CA's expiry leads to a server that
does not start (AB-3, new), a stale bundle file is trusted at start (AB-4). Four low and four notes. All go to batch S4d, except AB-7, AB-10 and
AB-12, which are accepted and documented.

### EXECUTED batch S4c (2026-12-26)

- **PQ-1, listeners and default order** `37b651d` (#1082): `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` beside `X25519MLKEM768`, in the decided order. The
  rustls floor is 0.23.49; the lock file did not change. A client limited to NIST curves now gets a hybrid group.
- **PQ-1, opt-in** `3499a67` (#1082): `AXIAM__OUTBOUND_TLS__PREFER_STRONGEST_KEX`, off by default, puts `SecP384r1MLKEM1024` first on outgoing connections.
  Read before the first connection is made; a value that is not a boolean stops the start. The listeners do not change with it.

**Not anticipated.** rustls 0.23.49 counts `SecP384r1MLKEM1024` as classical when a *client* chooses its key shares. With the decided order, outgoing
clients therefore send its share instead of the one for X25519: about 3 KB instead of 1.5 KB, and one more round trip with a server that
has no ML-KEM. LDAP avoids it with a selector of its own; the other libraries offer no place for one. Decided 2026-12-26: batch S4e.
**Tests.** They assert the negotiated group and fail without the change. Executor's run: 2,722 passed, 0 failed, 2 ignored.
**Not checked.** FULL tier; any peer other than rustls; `cargo deny` and `cargo audit` (not installed here; the lock file is unchanged).
**Residual.** `axiam-server healthcheck` still offers classical groups only.

### EXECUTED batch S4d (2026-12-26): findings of the first S4 review, and the last CA on gRPC

- **S4-AB1** `ceb3d2a` (#1083): a CA import takes exactly one certificate, `400` otherwise. Of a stored CA only the certificate AXIAM shows is
  trusted, and a row that cannot be read no longer blocks the others or the start.
- **S4-AB2, S4-AB5** `5804fc1`, `ccf290b` (#1084): the listeners take a changed trust set in memory before any file is written. Writing is by
  rename, 5 seconds at most, and repeated after a failure. Kubernetes and the production compose file have a writable place for the bundle.
- **H-140 (last CA), S4-AB3, S4-AB4** `94155cf` (#1085): gRPC gives up the last CA as REST does, live and at start. With nothing flagged the server
  starts and gRPC refuses every client under `required`. A bundle the operator wrote is neither emptied nor overwritten while nothing is flagged.
  The log warns once a day from 30 days before the last flagged CA expires.
- **S4-AB6** `62db213` (#1086): the answer to a flag change states what happened on each listener. Fields are unchanged.
- **S4-AB8** `749d7be` (#1087): both cache and trust-anchor consumers wait longer between attempts until they are subscribed.
- **H-105, S4-AB9, S4-AB11** `e9ae850` (#1088): creating an organization needs a direct sign-in to AXIAM; tokens issued to an OAuth2 client or by
  token exchange get `403`.
- **S4-AB7, S4-AB12** `a5af465`: two accepted limits documented.

**Not anticipated.** Version 1.7 did not mark the bundle files it wrote. Whose file it is follows from the CAs on record; the two cases in which
that goes wrong are in the upgrade notes. `ccf290b` repairs a defect that `5804fc1` had introduced within this batch.
**Tests.** Red first for every item, with one exception: one of the four S4-AB6 cases was seen red only with the new check removed, and the
broker test of S4-AB8 was a one-off that is not committed. Tests that pinned the old rule for the last CA were rewritten.
**Found red.** `the_provisioning_sink_reaches_every_repository_that_writes_a_provisioned_field` has failed since `e039276` (S4a): its filter does not know the
constructor that commit introduced. Repaired with S4e.
**Not checked.** FULL tier, the e2e mTLS scripts, a real Kubernetes or compose deployment, a 1.7 replica beside a 1.8 one.
**Residual.** Connections opened before a CA was un-flagged stay open.
**Open.** The outbound consumers (mail, webhooks, SSF) reset their waiting time as early as the two repaired ones did. Decided 2026-12-26: batch S4f.

### EXECUTED batch S4e (2026-12-26)

- **PQ-1, outgoing order** `417abd9` (Refs #1082): outgoing connections offer `X25519MLKEM768`, `SecP256r1MLKEM768`, X25519, `SecP384r1MLKEM1024`, P-256, P-384. The first
  message is 1,461 bytes again (3,094 before) and a server without ML-KEM needs no extra round trip. Listeners and the opt-in are unchanged.
  LDAP no longer needs a selector of its own; it is removed.
- **Stale test** `643bc14`: the source scan sees both constructors of the user and group repositories and pins which one may lack the provisioning sink.

**Known limit, accepted with the decision.** A server whose only post-quantum group is `SecP384r1MLKEM1024`: rustls and Go ask for it with one more round trip.
OpenSSL 3.5 with X25519 in the same plain list takes X25519, which is classical. The deployment guide names two ways out: `/` between the
two groups in the server's list, or the opt-in.
**Tests.** Red first. Executor's run: 2,757 passed, 0 failed, 2 ignored. The Go and OpenSSL measurements came from a temporary test.
**Not checked.** The first message of AMQPS, SMTP and datastore connections separately; `cargo deny` and `cargo audit`.

### REVIEW of S4c, S4d and S4e (2026-12-26)

Independent, by reading only: 0 high, 1 medium, 6 low, 3 notes. The findings of the first review are closed, except S4-AB4 in two rare cases (CD-1, CD-2).
Found sound: gRPC with an empty trust set, simultaneous changes, CA import, who may create an organization, the key-exchange orders, and the
rewritten tests.

### EXECUTED batches S4f and S4g (2026-12-26)

- **S4f, outbound consumers** `f0eb94a` (#1089): the consumers for webhooks, SSF push, SCIM push and CIBA ping wait longer after every failed attempt, up to
  30 seconds, and start again at one second only once they are subscribed. Acknowledgement, retry count and dead letters are unchanged. The test needs no broker.
  The mail consumer never had the flaw: it has no loop of its own and stops the server when it ends.
- **S4g, CD-1, CD-2, CD-3, CD-5** `c99571b` (Refs #1085): one rule for all. A bundle file whose owner cannot be determined is never read into the gRPC
  listener. A 1.7 file recognised as AXIAM's is replaced by a marked, empty one about 5 seconds after the start.
- **S4g, CD-4, CD-6, CD-8** `9af883f` (Refs #1084): a file without AXIAM's mark is copied to `<name>.replaced` before it is overwritten; the upgrade note and a
  warning at start say that the gRPC setting has to move with the file; no write overtakes one that boot gave up on.
- **S4g, CD-7, CD-9, CD-10** `d12404f` (Refs #1086): texts. REST does not start under `required`, `optional` or `optional_self_signed` with nothing flagged; that is
  unchanged and now documented and held by tests.

**Residuals.** If the flagged CAs cannot be read at start, gRPC uses the file until the first read that works. An import in any organization can make AXIAM take a
hand-written file at the managed path for its own (gRPC then refuses clients, the copy remains); such a file belongs at a path of its own. An outbound
queue deleted while the server runs is not declared again before the next start.
**Found, not repaired here.** The ignored test `webhook_consumer_retries_then_dlqs_and_audits_end_to_end` fails against a real broker, because it reads the signed
message as plain JSON. Planned with S5b.
**Not checked.** A volume that hangs at a real start; a 1.7 replica beside a 1.8 one; a real compose or Kubernetes start.

### EXECUTED batch S4h, and the S4 gate (2026-12-26)

- **CD-11, CD-12, CD-13** `2808644` (Refs #1084, #1085), found by the re-check of S4f and S4g. The client-CA bundle at the managed path is read once: the text
  whose owner was decided is the text the gRPC listener gets. An I/O error other than "not found" means that the owner is unknown, so the file is not used and
  the sync tries again. The copy of a replaced file holds the bytes that were judged, under `<name>.replaced-<12 hex of their SHA-256>` (this replaces the
  single `<name>.replaced` of S4g), so two replicas on one volume cannot overwrite the only copy. Each new test failed on the unfixed code.
- **Not anticipated.** Copies are never removed; the docs tell operators to delete those they do not need. A managed file that stays unreadable no longer stops
  the start when nothing is flagged: gRPC refuses every client under `required`, and an error is logged at each try.
- **S4 gate: closed.** FULL tier over ten crates on `d12404f`: 6,924 passed, 0 failed, 28 ignored; clippy and fmt clean. After it, for S4h: the library tests of
  the seven affected crates and the eight mTLS and gRPC test binaries of `axiam-server`, all green.
- **Not checked.** Two real server processes on one volume, and I/O errors of a real network volume (simulated with pipes and constructed errors). The browser
  suite last ran before S4; it is repeated at the end of S5.

### EXECUTED batch S5c (2026-12-26): changing sign-in providers without a password

- **H-134, first password** `db7561c` (#1090): "Forgot password" works for an account linked only to plain OAuth2 providers, with an address that
  AXIAM's own mail verified. An OIDC, SAML or directory account stays excluded. The rule is checked at the request and again when the link is used.
- **H-134, new sign-in at a linked provider** `fa8c90b`: an account without a password confirms a link or unlink that way and gets a proof for one
  change, valid five minutes and bound to the session. A provider that states no usable sign-in time, or an earlier one, is refused with
  a reason. Migration v138 (additive).
- **H-134, SAML and Apple** `9aa97fd`: their form return goes back to the profile with a one-time code of 60 seconds.
- **H-136** `35e129a` (#1091): `native/start` gives a mobile app a `state` and a nonce for one attempt. `state` stays optional, so released
  apps keep working and gain nothing until they send it.
- **Admin UI for H-134**: "Confirm with <provider>" on the profile page.

**Not anticipated.** AXIAM sends no "password changed" mail today, so the notice naming the linked providers after a reset is left out: somebody who opened an
account at a provider with another person's address keeps that link after the owner sets a password. A SAML provider that offers only HTTP-POST
is refused at the start, although the list shows it as usable. Three more routes need an exclusion in the management registry at the contract bump.

**Tests.** Seen failing first: six for the first password, two rewritten tests for the dead end, one for the native link. The new endpoints and
the SAML and Apple return had no failing run first. Executor's run: lib tests of core, db, auth, federation, api-rest and server, and the affected integration
binaries, 0 failed; clippy and fmt clean on the six crates. Admin UI: vitest passed on its own branch.
**Not checked.** A real identity provider, in particular whether Apple states `auth_time` and how SAML providers treat `ForceAuthn`; server and UI
together; the tests of the build without SAML; FULL tier (S5 gate).

### EXECUTED batch S5d (2026-12-26): linking a provider during sign-in (LINK-AT-SIGN-IN)

- **Server** `71d31cc`, `41d1468`, `f7bdcf1` (#1092): when somebody signs in through a provider and the address already has an account, the refusal now carries an offer. After a
  complete local sign-in to that account, passkeys included, the provider is linked. The offer is valid for 15 minutes and once, and bound to the browser.
  Nothing is joined by address alone. SAML and Apple return to the sign-in page (`303`) instead of a page of JSON. Migration v139 (additive).
- **Admin UI**: the offer on the sign-in page, the password or provider confirmation where it is needed, and "Continue without linking".

**Not anticipated.** The page needs two more answers than the design had: `current_password` for an account that has a password but signed in another way, and
`link_offer_invalid` to tell a lost offer from a wrong password. The address of a deleted account is free, so a new account is created there as before.

**Tests.** Three seen failing first (`409` instead of `303`); one of them pinned the old answer for Apple. The new endpoints had no failing run first. Executor's run: the lib tests
of six crates and the affected integration binaries, 0 failed; clippy and fmt clean on the six crates. Admin UI: vitest and mocked browser tests on its own branch.
**Not checked.** Server and UI together; a passkey sign-in from end to end; a real provider; FULL tier (S5 gate).
**Residual.** "After the offer" compares the clocks of two replicas. Whoever accepts an offer in a browser where another person's provider account is signed in links that
account; the description before the sign-in and the mail to the owner are the safeguards. 15 tests in `federation_test` fail in a build without SAML, at `c92ee7f` too:
they call SAML routes without the feature gate, and CI does not run them.

### EXECUTED batch S5e (2026-12-26): mail after a password change (PWD-NOTICE)

- **Server** `28637a7` (#1093): one mail to the account's verified address after a change while signed in, a reset by mail, the lock through the "this wasn't me" link, a reviewer's
  unlock, and a SCIM `PATCH` with a password. It names when, how and the linked providers. A failed mail, or one not queued within five seconds, is logged and the change stands.
- **Admin UI, LINK-AT-SIGN-IN**: five cases in which the page dropped or lost an offer that was still valid.

**Tests.** With the mail switched off, the eight tests that expect it failed. A source-scanning test pins the list of password writers; one written in an unknown way escapes it.
Executor's run: 0 failed in the affected lib tests and binaries, clippy and fmt clean. Admin UI: vitest 2,789 passed, seven mocked browser tests passed.
**Not checked.** A real broker or SMTP server; the mail when revoking the sessions fails after the write (read, not tested).
**Residual.** (1) No route stores a tenant's own mail template, although the resolver reads one, and the schema refuses five of the newer kinds. Widening that list is an `OVERWRITE` and
belongs to a feature that edits templates; the guide that promised it is corrected. (2) SCIM may set a password and an address in one `PATCH`: neither the old address nor
the unverified new one gets the notice (closed by batch S5f). (3) `docs/api/asyncapi.yml` lists five of eleven mail types, in the wrong case; goes to the contract bump.

### EXECUTED batch S5a (2026-12-26): reactor events on first-party tokens (H-152), client address on token exchange (H-149)

- **H-152** `771742a` (#1094): `token.pre_issue` is asked before a console sign-in's session exists, before a refresh consumes its token and in `POST /auth/device`, which asks `login.post_auth` first.
  A refused refresh leaves the session and its token usable. Tenant and account are read again after the wait. A tenant without an interceptor pays no extra call.
- **H-149** `e358528` (#1095): `axiam_client_ip` on a token exchange is recorded as stated by the backend and never used for a decision.

**Tests.** With the old call sites restored, eleven of the thirteen new service tests and all six new HTTP tests failed; the other two hold on both versions. H-149 is a feature and had no red run.
Executor's run: 0 failed after one test that pinned the old event list was corrected; clippy, fmt and layering clean. Console sign-in and refresh also ran once against a real RabbitMQ over TLS.
**Not anticipated.** A lockout that starts while a reactor is asked also refuses the sign-in. The stated address is personal data, so audit minimisation and erasure cover it.
**Not checked.** A device sign-in or token exchange against a real broker; the gRPC crate's own tests (final gate).
**Residual.** (1) A `fail_closed` reactor that is down ends console work within one access-token lifetime (intended, upgrade note). (2) A veto after the TOTP step uses up that code.
(3) Older: gRPC `CreateReactor` accepts an enabled `listen` registration that REST refuses. (4) Older: a sign-in refused right after an MFA setup stores the factor without its SSF event.

### EXECUTED batch S5f (2026-12-27): mail to the previous address after a change by SCIM or the directory (SCIM-NOTICE)

- **SCIM** `5ef968f` (#1096): PUT and PATCH tell the previous verified address, with the link that locks the account. If the same `PATCH` set the password, the mail says so.
- **Directory sync** `3ced3ed` (#1096): the same mail, sent beside the run. A changed address is now unverified and gets a verification mail; it used to inherit the old address's verification.
- The replaced address is read in the write's own transaction, so each change is told once, also with two replicas.

**Tests.** On the old behaviour seven SCIM tests and five directory tests failed; the repository test needs the new method and had no red run. Eight crates in full: 6,070 passed, 0 failed, 26 ignored.
**Not anticipated.** Relying parties are told `email_verified: false` until the person confirms the synced address. Signing in is not affected (upgrade note).
**Not checked.** A real OpenLDAP or Samba, a real SMTP server, a directory change through a booted server. That a provider sign-in changes no address is tested for OIDC in the browser and only read for the others.
**Residual.** (1) Directory notices still waiting when the server stops are lost. (2) Older: queuing the verification mail has no time limit on the SCIM and REST paths.
(3) Addresses the sync changed before this release stay marked as verified.

### EXECUTED batch S5b (2026-12-27): webhook signature v2 (H-131, CA-08), reply queues (H-034), token revocation (H-063)

- **H-131, CA-08** `61c357d` (#1097): deliveries carry `v2` (HMAC-SHA-512) beside `v1`; it covers the delivery id and the event type. After a secret change the old secret keeps signing for
  `secret_grace_secs` (default 24 hours, at most 7 days, 0 for none). Vectors in `sdks/webhook-signature-vectors.json`. Migration v140.
- **H-034** `b360144` (#1098): a decision is sent to a queue the broker named, to direct reply-to, or to a queue listed in `AXIAM__AMQP__AUTHZ_REPLY_QUEUES`; otherwise to `axiam.authz.response`. Breaking for fixed names.
- **H-063** `5a66cda` (#1099): `DELETE /api/v1/oauth2-clients/registration-tokens/{token_id}`. Migration v141.
- **Admin UI**: the grace period beside a new webhook secret, a revoke button for unused registration tokens.

**Tests.** Red first: six webhook, four registration, two reply-queue tests, and the ignored broker test, which is repaired. The repository, boot and later webhook tests came with the fix and had no red run.
Executor's run: six crates in full, 5,513 passed, 0 failed, 29 ignored; 16 broker tests against a real RabbitMQ passed. Rotation and revocation races ran 20 rounds over HTTP and 40 on threads. Admin UI: vitest 2,806 passed.
**Not anticipated.** The webhook `PUT` answers `409` when the secret keeps changing at the same moment. SurrealDB reads every right-hand side of an `UPDATE` from the row as it was, so the order of the columns does not matter.
**Not checked.** An SDK verifier against this server; a rolling upgrade with an older replica (the note says: change no webhook secret until all replicas are upgraded).
**Residual.** (1) A repeated revocation answers `204` only until the cleanup deletes the row, then `404`. (2) A registration that fails after spending its token leaves it used, so the text of the `409` can be wrong.

### EXECUTED batch S5g (2026-12-27): findings of the S5 review, and accounts managed by a provider (LINK-MANAGED)

- **LINK-MANAGED** `620bb2d`, `a2afcc9`, UI `f293f93`, `22ddead` (#1100): `manages_accounts` on a federation configuration, off by default. People linked to such a provider can neither add nor remove
  providers, nor get a first password by mail; an administrator can remove a link or send an invitation, and the invitation works. Migration v142.
- **Step-up rows from 1.7.1** (F1) `31a62bc`: open rows survive the upgrade. Migration v143.
- **Lock reports** (F2) `d7e4672` (#1101): an unlock restores the status from before the report, `Inactive` while an erasure is pending. Migration v144.
- **Reactors** (B1, B2, B3, B7) `45c5cfa`, `b01d638`, `7d62697`, `cc35234`, `a2dffc6`, `416b900` (#1094): at most four open sign-in and four open refresh questions per account and process; a second refresh with the same
  token waits for the first (at most 6 s, four waiters); the device certificate is read again after the answer; audit rows name the account, and an erasure clears it.
- **Lock and unlock** (M2) `00c1db0` (#1103): the random hash they write no longer counts as the person's own password. Before, the unlock mailed a first password to an account that never had one, and strangers could lock such
  an account by wrong attempts. By reading, 1.7.1 has the defect too. Migration v145.
- **Webhooks, queues, registration** (B4 to B11) `23b49af`, `214d648`, `78b2267`, `7a363de`, `e0390de`: `secret_grace_secs: 0` with the current secret ends an open window; unread authorization answers expire after 60 seconds.
- **SCIM** `202a8ee`: at most five seconds for queuing a verification mail. The guides say what to know before a move to a new mail domain (`67cde61`).
- **Second review** of these fixes: no finding above low. `72de92c` (#1101): a cancelled erasure tells connected applications that the account is enabled again when a lock report had announced the opposite. `e0911e2` (#1094): a datastore error is no longer
  audited as a changed certificate. `cb7e945` (#1100): the end of a provider's management is read from the deleted row. `ae69e0d` (#1094): both limits tested under `fail_open`.

**Tests.** After the first half: eight crates 7,410 passed, 0 failed, 15 ignored, and `axiam-amqp` in full with a live RabbitMQ. After the second half: core, amqp, auth, db and api-rest 5,624 passed, 0 failed, 31 ignored.
Red first for M1, M2, L1, L2, L3, L5 and N2. Never seen red: the veto case for waiting refreshes, the offer race, the 1.7.1 cases that were already right, N1, and the dead-letter recipe; N4 has no test for a failing write.
Admin UI: vitest 2,836 passed.
**Not anticipated.** The first version refused a second refresh at once, which signed a second browser tab out; a test pinned that and is replaced. The admin UI first hid every provider from a managed account, invitations included.
**Residual.** (1) A lock report can be resolved wrongly in one case (#1102, open). (2) Accounts locked and unlocked by an earlier release cannot be told apart and still count as having a password.
(3) Whoever took over an account can request its erasure; only the mailed link cancels it. (4) A managing flag or link committed at the same instant as a person's link is not seen. (5) Waiting and limits are per process.
(6) An administrator can invite a managed account that has no way to confirm a sign-in; the invitation then cannot be used (documented).
(7) An account that was already `Locked` before a lock report: connected applications hear that it is disabled, but not that an administrator activates it later. Workaround in the guide; an exact fix needs a marker on the report (v146).

### EXECUTED contract bump 1.75 (2026-12-27), with the server half of CA-08

- `sdks/CONTRACT.md` 1.75, spec, digest and registry regenerated: 207 management operations in 29 namespaces, 309 operations in all. AXIAM 1.8.0 is the first server release that implements it.
- `asyncapi.yml` lists all eleven mail types. The website samples check webhook signature `v2`. The webhook vectors have 40 cases.
- An independent review of the text against the code found 1 high, 7 medium and 16 low points, all corrected before the SDKs followed it. The high one: an SDK was told to report a sign-out as successful when the server refuses the refresh before it, although the session may be alive.

**Checks.** Architecture Invariants scripts, website build, frontend vitest (2,836), type check and lint, clippy of `axiam-api-rest` and fmt pass.
**Not anticipated.** All eleven SDKs had that sign-out behaviour; it is corrected in the fan-out.

### The S5 gate: full server tier (2026-12-27)

- On `8d12116`, every crate except db, scim, api-rest and server in its final state: 6,586 passed, 0 failed, 23 ignored (this count includes an earlier db and scim run).
- On `8c7bacc`, the final server code: db, scim, api-rest and server 4,761 passed, 1 failed, 14 ignored; unit tests of all crates 3,913 passed, 0 failed, 2 ignored; doc tests 12 passed, 11 ignored. Clippy and fmt clean.
- The failure: `bearer_route_patterns_test` took the new parameter `token_id` for a bearer value. It is the row id and registers nothing. Entered in the test's reviewed list (`d5b0dd3`); the test passes.

### EXECUTED after the S5 gate (2026-12-27): defects found by hand, all older than this round

The maintainer decided: fix all three, fix the backup script, update `CLAUDE.md`, one issue per gap of section 10.

- **Admin UI, reload (#1130).** A reload or a new tab after the access cookie had expired sent a refresh without `tenant_id` and signed
  the user out. The browser now keeps the tenant's UUID (no token) and names it. Without it or without the CSRF cookie nothing is sent.
- **Admin UI, two tabs (#1131).** Renewals take turns across tabs (Web Locks, bounded), ask `/auth/me` first, and after a refusal wait up
  to 1.5 s for the other tab's cookies.
- **Admin UI, small.** Single-use completions of a link or step-up are never replayed; the session is renewed before they are sent. Buttons
  and breadcrumb of the consent page.
- **Origin lists (#1134).** `AXIAM__AUTH__SSO_SPA_ORIGINS` and, found with it, `AXIAM__SERVER__CORS_ALLOWED_ORIGINS` stopped the server at
  start. Both take origins separated by commas; the TOML array still works. An invalid entry is not reported at start.
- **Raspberry Pi backup (#1132).** The export needed a shell the image lacks, and the script still ended with 0. It exports to stdout,
  checks the dump, and ends with an error and an `.INCOMPLETE` archive if a part is missing. The guide has a restore section. Export and
  restore were run with the real images in Docker, not on a Pi. A dump cut between two record batches of its last table is not noticed.
- **Drift check.** It covers the webhook vectors, each SDK at its own path. The daily run stays red until the SDK pull requests are merged.

Vitest: 2,861 passed, lines 96.99 %, branches 91.48 %. Server: unit tests of the touched crates, 75 federation sign-in tests, clippy, fmt.

### EXECUTED SDK fan-out for contract 1.75 (2026-12-27)

- All eleven SDKs implement the SDK-facing changes of 1.75 with tests, carry the re-synced contract files, and got their B7 items, examples
  and benchmarks. The OPAQUE bindings have the new header. Each repository has one pull request, which lists its issues, tests and notes.
- **Run against a real server.** Ten SDKs (not Swift) ran against the 1.8.0 server of this branch: sign-in, TOTP, OPAQUE, roles, manifests,
  and gRPC except in PHP. Webhooks were not part of it. Defects it found, all also in 1.7.1:
  - TypeScript sent JSON instead of protobuf over gRPC, could not load OPAQUE in Node, and refused two gRPC calls of a service account
    before sending them.
  - Java and PHP sent a tenant UUID as a slug, so the sign-in failed.
  - The result of an OPAQUE enrolment could not be passed to the user requests without a conversion.
  - In C, a resource description the manifest does not state counted as drift.
- **Contract text.** §5.2.3 rule 1 was clarified without a new version (`c230b50`). An SDK whose TLS stack cannot name the key exchange group
  reports `"unknown"` (§6.2 rule 5); several reported nothing.
- **Not anticipated.** The reviews and the live run found many defects older than this round. The maintainer gave a standing approval to fix
  them; each has an issue in its repository.

### EXECUTED checks of the pull request (2026-12-27)

The first run on GitHub used Rust 1.101.0, which was newer than the toolchain here.

- **Formatting and lints** of 1.101.0. No rule was switched off.
- **RUSTSEC-2026-0716.** `ammonia` 4.2.7. It comes in through SurrealDB only, and AXIAM does not call its HTML functions.
- **CodeQL.** Assertion messages no longer print whole responses or rows, literal test passwords are generated, and the generator of the
  webhook vectors writes its file instead of printing it. A second pass generated the remaining keys, nonces and tokens in tests.
  In server code, the in-memory cache of pepper versions no longer takes a SHA-256 digest of the pepper; the versions are unchanged.
- **SonarCloud.** Blocking calls in async code: `jq` in tests, and the read of the trust anchor bundle at start.
- **Admin UI.** On the account-linking step of the sign-in page the focus is set together with the text, so a screen reader cannot miss it on a slow machine.
- **`tools/db-query-bench`** compiles again.

## 10. Residuals for the next round

Collected on 2026-12-27 from the EXECUTED blocks above and the running notes of the round. The blocks hold the detail.
**Issue** says what exists: a number, or `-` (documented behaviour or a test gap; no issue proposed). The maintainer decided on
one issue per gap; #1104 to #1129 were opened for this list on 2026-12-27.

### 10.1 Postponed work with a decision

| Item | What | Issue |
|---|---|---|
| CA-03 (S6) | JWT signing keyring, next key published ahead of use, `kid` on purpose tokens. With it the missing runbooks for a JWT key rotation | #1104 |
| CA-04 (S6) | Versioned at-rest envelope with AAD, keyring, `rekey` job; old values stay readable, additive migration only | #1105 |
| CA-09 (S6) | COSE algorithm of each credential in a queryable column; no policy until upstream has a setter | #1106 |
| CA-05 (S6) | Central `CryptoPolicy` registry and a CycloneDX CBOM, after CA-03 and CA-04 | #1107 |
| CA-06 (S6) | Runbook for the break of an algorithm, last | #1108 |
| CA-07, server half | Dual publication and `id_token_signed_response_alg` per client; needs CA-03 | #1109 |
| CA-10, CA-11, CA-12 | Second OPAQUE suite; post-quantum PKI (waits for the ecosystem); TOTP, PGP and LDAP details | - (later round) |
| H-141 | Tenant templates for the newer mail kinds. No route stores tenant templates today, and the schema refuses five kinds | #1110 |
| WASM-1 | The browser build of the Rust SDK can neither sign in nor renew a session | axiam-rust-sdk#180 |
| S5-F5 | A report about an address change shows only that change, not the ones before it | #1102 (open) |

### 10.2 Server

| Area | Residual | Issue |
|---|---|---|
| Lock reports | An account that was already `Locked` before a report: applications hear that it is disabled, not that an administrator activates it later. Needs a marker on the report (a migration) | #1111 |
| Lock reports | Accounts locked and unlocked by an earlier release cannot be told apart and still count as having a password | - |
| Lockout | Accounts without a password that SCIM or a provider created before the upgrade and that v132 cannot recognise stay lockable by wrong attempts | - |
| Tokens | A deleted OAuth2 client's tokens live as long as their session; `rotate-secret` ends no issued token | #1112 |
| Tokens | A disabled service account named as the subject of a check is still evaluated | #1113 |
| Tokens | gRPC `ValidateToken` answers `valid: true` for an RPT without saying that it is one | - (documented) |
| Tokens | `auth_time` can be up to 60 seconds too young; a user who is not signed in has 60 seconds under PAR | - |
| Consent | The consent page shows only the client id | #1114 |
| Errors | About 105 handlers report a body error before a refusal that depends on the datastore | - |
| Discovery | `private_key_jwt` may be advertised on a deployment without an absolute issuer, where it cannot work | #1115 |
| Organizations | The organization list ignores `search`; an operator has no overview over all organizations | #1116 |
| Operators | An operator's account can be disabled or taken over by the user administrators of its own organization | - (documented) |
| Federation | Creating a provider takes two writes; `saml_metadata` finds only the tenant's own providers | #1117, #1118 |
| Federation | A native link without `state` behaves as before; a SAML provider that only speaks HTTP-POST cannot confirm a change; the comparison "signed in after the offer" uses the clocks of the replicas | - (documented) |
| Federation | A managed account without any way to confirm a sign-in cannot use an invitation; a flag or link committed in the same instant is not seen | - (documented) |
| Directory, SCIM | Addresses synced before the upgrade stay verified; the notices of a directory sync are lost at a shutdown; `externalId` has no length limit of its own; group answers list the first 1,000 members | - |
| Directory, SCIM | A second unlock of an `Inactive` directory account activates it until the next sync; accounts already turned `Inactive` do not get their lock back | - |
| Caches | Every SCIM group `PUT` empties the tenant's decision cache; the directory sync and an erasure only log a broadcast that failed | #1119, #1120 |
| SSF | An entry hidden by an access change just below the valve reads as vanished; no event after a sign-in refused at MFA setup | #1121 (the first half belongs to the directory sync), #1122 |
| Audit | Dead-lettered audit events must be signed again before a replay; already replayed lines are not repaired; a failed append spends the nonce | - |
| Errors, SCIM | `active: false` over SCIM turns a lock without a report into `Inactive`; `metadata.provisioned_by` can be set, but nothing reads it any more | - |
| Retention | Records of accounts erased earlier are not filled in; an administrator's delete leaves the address in audit rows until their retention ends | - |
| Reactors | gRPC `CreateReactor` accepts `listen` combinations that REST refuses | #1123 |
| Reactors | Limits and waiting are per process; a veto after TOTP has used the code | - (documented) |
| Queues | A queue deleted while the server runs is not declared again before a restart; the outbound consumers reset their retry delay too early | #1124; the retry delay is #1089, closed in this round |
| PKI | A CA whose row cannot be written leaves its key without a row; Vault still copies `L`, `ST` and `street` from a CSR | #1125, #1126 |
| PKI | Connections opened before a CA is un-flagged stay authenticated; old bundle copies are never removed; an import can make AXIAM take over a bundle file written by hand | - (documented) |
| TLS | The health check offers classical groups only, and panics in a debug build | #1127 |
| OAuth2 | `prompt=login` under PAR with a live session spends the `request_uri` on the first leg; a provider whose clock lags can end an honest sign-in in `login_required` | - |
| OAuth2 | Revoking a registration token twice answers 204, and 404 after the cleanup; the text of the 409 can be wrong | - |
| Passwords | The pepper tag shows which accounts share a pepper; the password history keeps its old hashes; changing `opaque_ksf` shows that an account exists; equal timing was reasoned, not measured | - (documented) |
| Mail | The two ways to send a verification mail again have no time limit for queuing it; every other path has five seconds | - |

### 10.3 Delivery, tests, benchmarks

| Residual | Issue |
|---|---|
| `k8s/vault/statefulset.yml` probably does not start with its image under the restricted settings (seen in Docker, not on a cluster) | #1133 |
| An image that fails its scan stays untagged in the registry; running the image jobs of an old release again moves `latest` back | - (documented) |
| The benchmark cell `grpc_admin_validate.js` signs in as a user, but the RPC answers service accounts with `users:validate_credentials` only: it measures a refusal. Older than this round | #1128 |
| The mock HTTP server of the tests can hang when it is dropped: 96 calls in 26 files still lack the shared wrapper | #1129 |
| 15 tests in `federation_test` are not gated for a build without SAML; the test that searches the sources has known limits; other `FOR` loops on compound indexes were not searched for the slow path | - |
| The coverage tables and section texts of `claude_dev/threat-modeling-and-security.md` describe an earlier model | - |
| SDKs: the C library's changed restore error waits for a version bump of the shared object; an empty AMQP key is accepted by C#, Go and Swift; gRPC client credentials and TLS settings in TypeScript | to be recorded in the SDK repositories |

### 10.4 Never checked for real

A Vault, an LDAP server or Active Directory, an SMTP server, Apple or a SAML provider against the changed flows; 1.7 beside 1.8 under
load; a broker account with restricted rights; the Kubernetes and Compose files; two replicas that share a volume; the webhook verifiers of
the SDKs against this server, and Swift against any real server; the first run of the new release workflow (scan in the registry, signing by digest, attestation).

### 10.5 Decided against, or accepted

H-132 (exchanged tokens on `/api/v1`), H-146 (a wrong step-up password counts), H-039 (the five-second tenant window), H-084 (directory
addresses stay vouched for), H-148's double count in `optional` mode, the SKI rule of a CSR, key exchange groups without a classical part,
S4-AB7, S4-AB10 and S4-AB12, the notes N3, N6 and S1 of the S3 re-check, the grace period of an unconfirmed address on exchanges (it would lock out every
federated account), and the network condition of H-087, which does not exist.

### 10.6 The owner's side

Section 7 stands. In addition: the hosted settings of T-557, the operator decisions of the VM, one approval in the `production`
environment for each axiam-opaque release, and advisories on GitHub for the PHP gate and the cookie defect in the Go and PHP SDKs.
Findings of SonarCloud in the SDK pull requests that were traced and look like false positives wait for the owner's decision; each pull
request names them with the reason.
