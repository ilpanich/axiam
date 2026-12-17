# Fix plan — security audit of 2026-12-16

> **Status: IN PROGRESS (started 2026-12-17).** Source report:
> [`security-audit-2026-12-16.md`](security-audit-2026-12-16.md). As each task
> lands, add an `EXECUTED` block at the head of its section (what shipped, which
> tests went in, what the plan did not anticipate), in the form
> [`security-audit-2026-11-14-fix-plan.md`](security-audit-2026-11-14-fix-plan.md)
> uses.

The audit produced **6 confirmed findings** (C1–C6), 27 leads that need
validation (N1–N27) and 8 deferred coverage units. This plan covers both sets
of records, as 31 tasks:

- **SB-01 … SB-07** fix the six confirmed findings (one task each, plus the
  contract correction C4 and C5 depend on). Each has a GitHub issue. §2–§4.
- **SB-08 … SB-31** validate the 27 leads and fix those that reproduce. They
  have no GitHub issue until they reproduce. §5.

§7 lists what the plan leaves out.

The plan is written to be executed in a new session **orchestrated by Opus 5.5**,
which dispatches each task to the executor model named in §2.

## 1. Ground rules for every task

These are the rules of the previous fix plan, kept unchanged so that both plans
are executed the same way.

1. **Regression test first.** For the confirmed findings (SB-01 … SB-07; the
   leads follow §5.1): write the
   regression test, watch it **fail** on unfixed code, fix, watch it pass.
   Record the failing observation in the `EXECUTED` block. If a test passes on
   unfixed code, stop and report "not reproduced" with the evidence; do not
   invent a fix.
2. **Tests that pin today's behaviour** are rewritten to the secure
   expectation. Never delete or `#[ignore]` a test to get green.
3. **Repositories and commits.** Server tasks in `ilpanich/axiam`, Go tasks in
   `ilpanich/axiam-go-sdk`, on the branch the executing session designates. One
   **signed** commit per task: `fix(security): <summary> (SB-NN, <finding>)`.
   One pull request per repository, referencing the issues in §2 with
   `Closes #NNN`; issues close only when the pull request merges. Never commit
   to `main`.
4. **Build hygiene (server).** Follow *Build & Disk Hygiene* in `CLAUDE.md`
   exactly: `cargo clean` between tasks, narrowly scoped
   `cargo test -p <crate> --test <name>`, the swagger-ui placeholder after every
   `target/` wipe, `protobuf-compiler` before anything that builds
   `axiam-server`, cargo's exit code taken from a log. Run server tasks
   **sequentially**: they share one `target/`.
5. **OpenAPI.** If a task changes a REST request or response type, regenerate
   `sdks/openapi.json` and `sdks/management-registry.json` in the same commit
   (procedure in `CLAUDE.md`).
6. **Definition of done.** Regression test observed failing then passing;
   `cargo fmt -p <crate> -- --check` and `cargo clippy -p <crate> -- -D warnings`
   clean for each touched crate (Go: `gofmt`, `go vet`, `go test ./...`); no
   unrelated refactoring; `EXECUTED` block written.
7. **Review gate.** After each wave the orchestrator runs a security review of
   the wave's diff (the `security-review` skill or an independent reviewer
   agent) and fixes what it finds before the next wave starts.

## 2. Task overview

Model choice: the cheaper of Sonnet 5.5 and Opus 5.5 that can carry the task
safely. Sonnet 5.5 gets the tasks with a precise specification, a narrow blast
radius and a reference implementation to follow. Opus 5.5 gets the two tasks
where the executor must reason about authorization semantics across many call
sites and a mistake fails open or locks operators out.

| Task | Finding | Severity | Repository | Issue | Executor | Wave |
|---|---|---|---|---|---|---|
| SB-01 | C1 org-scope guards check the permission in the header tenant | medium | `axiam` | [#929](https://github.com/ilpanich/axiam/issues/929) | **Opus 5.5** | 1 |
| SB-02 | C2 organization CA list/get expose sibling signing CAs | low | `axiam` | [#930](https://github.com/ilpanich/axiam/issues/930) | **Sonnet 5.5** | 1 |
| SB-03 | C3 tombstoned tenant admits service-account tokens | low | `axiam` | [#931](https://github.com/ilpanich/axiam/issues/931) | **Opus 5.5** | 1 |
| SB-04 | C6 RFC 7592 update adds CIBA without an IAT | low | `axiam` | [#932](https://github.com/ilpanich/axiam/issues/932) | **Sonnet 5.5** | 1 |
| SB-05 | CONTRACT §12.8 scope sentence (prerequisite of C4, C5) | — | `axiam` + 11 SDKs | no issue of its own; tracked under go-sdk #125 and #126 | **Sonnet 5.5** | 2 |
| SB-06 | C4 Go login glue: callback not bound to the browser | low | `axiam-go-sdk` | [go-sdk #125](https://github.com/ilpanich/axiam-go-sdk/issues/125) | **Sonnet 5.5** | 2 |
| SB-07 | C5 Go login glue: unvalidated `return_to` | low | `axiam-go-sdk` | [go-sdk #126](https://github.com/ilpanich/axiam-go-sdk/issues/126) | **Sonnet 5.5** | 2 |

**Order.** Wave 1 runs sequentially in the order SB-01 → SB-02 → SB-03 → SB-04:
SB-02 reuses the reach helper SB-01 touches, and all four share `target/`.
Wave 2 runs SB-05 first, then SB-06 and SB-07 in one Go session (same file),
then the downstream re-sync that closes SB-05. Wave 2 does not depend on
wave 1 and may run in parallel with it, in a different repository checkout.

**Escalation rule.** A Sonnet 5.5 executor that finds the task larger than
described (for example SB-04 needing a non-additive schema migration, or SB-02
needing a change to the reach model) stops and reports to the orchestrator,
which re-dispatches the task to Opus 5.5. It does not widen the task on its own.

---

## 3. Wave 1 — server (`ilpanich/axiam`)

### SB-01 — Ask the organization permission where the act lands (C1, medium)

- **Issue:** [#929](https://github.com/ilpanich/axiam/issues/929) · **Executor: Opus 5.5**
- **Why Opus:** the fix changes the signature and semantics of the two guards
  every organization-level handler calls (about 20 call sites in
  `organizations.rs`, `tenants.rs`, `settings.rs`, `email_config.rs`,
  `ca_certificates.rs`, `audit.rs`, `mds.rs`). The executor must reason about
  `SubjectScope`, the engine's step 1b filter and global roles, and must not
  lock out legitimate organization operators or the bootstrap super-admin.

**Defect.** `RequirePermission` is evaluated in `user.tenant_id`, which
`X-Axiam-Tenant` sets to any tenant the caller reaches. The guards then test only
the union reach of all assignments (`org_scope.rs:118`, `:241`;
`role.rs:288-299`). A grant restricted to tenant A therefore authorizes acts on
tenant B, and with any unscoped assignment, on the organization.

**Steps.**

1. Regression tests in `crates/axiam-api-rest/tests/tenant_test.rs` (next to the
   test at `:2467`), failing first:
   - `super-admin[A] + viewer[B]`, header A: `POST …/tenants/{B}/audit-export`
     and signing-CA creation for B → 403;
   - `super-admin[A]` + unscoped `viewer`, header A: `POST …/tenants` and the
     org settings PUT → 403;
   - controls that must stay 200: unscoped super-admin with and without the
     header; `super-admin[B]` with header B acting on B.
2. Change `require_organization_principal(user, state, authz, action)` to
   re-check `action` in the organization scope (acting tenant =
   `user.principal_tenant_id`, `SubjectScope::Tenant`), after the residence and
   reach checks.
3. Change `require_organization_principal_for_tenant(…, tenant_id, action)` to
   re-check `action` with acting tenant = the path tenant and
   `SubjectScope::Organization { tenant_id: user.principal_tenant_id }`.
4. Pass the action at every call site. Enumerate them with
   `grep -rn "require_organization_principal" crates/axiam-api-rest/src` and
   leave none on the old form (make the parameter mandatory so the compiler
   finds them).
5. Extend `organization_scope_consistency_test.rs` so that a guard call without
   the handler's own action cannot compile or fails the test.
6. Update `docs/admin/organization-scope.md` (§ on `tenant_scope`) and add a
   threat-model entry.

**Watch for.** The decision cache key must include the acting tenant used by
the re-check. The org email-config action is deliberately shared between tenant
and organization level: keep that behaviour and pin it. Handlers that take the
tenant from the body and not the path (tenant create) are organization acts.

### SB-02 — Bind the organization CA list and get to the caller's tenant (C2, low)

- **Issue:** [#930](https://github.com/ilpanich/axiam/issues/930) · **Executor: Sonnet 5.5**
- **Why Sonnet:** one handler file and one repository query, with the S-5
  pattern at `ca_certificates.rs:921` as the model to copy.

**Steps.**

1. Regression test next to
   `signing_cas_are_listed_only_for_a_tenant_the_caller_reaches`: tenant A's
   viewer lists `…/ca-certificates` and does **not** receive tenant B's signing
   CA; `GET …/ca-certificates/{B's id}` → 404; organization CAs and A's own
   signing CAs remain visible; an organization principal still sees every CA it
   reaches.
2. Add `list_visible_to(org_id, principal_tenant_id)` in
   `crates/axiam-db/src/repository/ca_certificate.rs`
   (`tenant_id = NONE OR tenant_id = $tenant`), and use it in `list` when the
   caller is not an organization principal. For an organization principal,
   filter by reach (reuse the helper from SB-01).
3. In `get`, answer `NotFound` for a CA that fails the same visibility rule.
4. Check `frontend/src/services/certificates.ts:258-264`: the issuer picker must
   still work for a tenant admin with the narrower list.
5. Update `docs/admin/organization-scope.md:118` to name both routes.

### SB-03 — Refuse credentials of a tenant that no longer exists (C3, low)

- **Issue:** [#931](https://github.com/ilpanich/axiam/issues/931) · **Executor: Opus 5.5**
- **Why Opus:** `TenantAdmission::admit` is shared by every credential door
  (REST user and machine branches, gRPC, device, UMA PAT, SSF receiver). The
  one-line change is easy; proving it safe for every caller, including
  bootstrap and tenant creation where the tenant legitimately does not exist
  yet, is the work.

**Steps.**

1. Regression tests, failing first:
   - REST: issue a service-account token, delete its tenant, expect 401 on
     `GET /api/v1/service-accounts`; repeat after suspend-then-delete;
   - gRPC (`crates/axiam-api-grpc/tests`): the same token on `CheckAccess` is
     refused.
2. List every caller of `TenantAdmission::admit` and `admit_principal_tenant`.
   For each, record in the `EXECUTED` block whether the tenant id comes from a
   verified credential (must refuse NotFound) or from a creation flow (must not
   call `admit` at all).
3. In `crates/axiam-core/src/models/tenant.rs:176`, map `NotFound` to
   `AuthenticationFailed { reason: "tenant no longer exists" }`. If step 2 finds
   a caller that needs the old behaviour, give that caller a separately named
   method and leave `admit` strict.
4. Correct the doc comments at `tenant.rs:152-154`, `extractors/auth.rs:343-345`
   and the gRPC `tenant_admission.rs` module doc.
5. Check the tenant caches added since the first audit: a tombstone must
   invalidate the cached tenant row on every replica, or the refusal is delayed
   by the cache TTL. Add a test or state the bound.

**Watch for.** The error must not distinguish "deleted" from "never existed" to
an unauthenticated caller; the token is already verified at this point, so a
uniform 401 is correct.

### SB-04 — Bound an RFC 7592 update by the registration's provenance (C6, low)

- **Issue:** [#932](https://github.com/ilpanich/axiam/issues/932) · **Executor: Sonnet 5.5**
- **Why Sonnet:** the report gives the exact rule and both code sketches; the
  change is additive (one boolean on the client row).

**Steps.**

1. Regression test in the DCR integration tests, failing first: register a
   client in `anonymous` mode, set the tenant to `initial_access_token`, PUT the
   full metadata adding `urn:openid:params:grant-type:ciba` with
   `backchannel_token_delivery_mode: "poll"` → 400 `invalid_client_metadata`.
   Controls: a client registered with an IAT can add CIBA; a row that already
   holds CIBA can be updated without losing it.
2. Add `registered_with_initial_access_token: bool` (default `false`) to the
   OAuth2 client model, the SurrealDB schema (`DEFINE FIELD … DEFAULT false`, an
   additive migration) and `create_with_registration_access_token`.
3. In `register_inner` step 5 (`handlers/dcr.rs`), set the flag once
   `consume_by_token_hash` succeeds.
4. In `validate_update` (`axiam-oauth2/src/dcr.rs:941`), refuse a request that
   holds the CIBA grant when the stored row does not hold it and the flag is
   false.
5. Do not expose the flag in the RFC 7591/7592 response bodies. If any admin
   response type changes, follow ground rule 5.
6. Update `docs/admin/dynamic-client-registration.md` (§ on PUT and on the mode
   ladder).

---

## 4. Wave 2 — contract and Go SDK

### SB-05 — Correct the CONTRACT §12.8 scope sentence (prerequisite of C4, C5)

- **Issues:** referenced by [go-sdk #125](https://github.com/ilpanich/axiam-go-sdk/issues/125)
  and [#126](https://github.com/ilpanich/axiam-go-sdk/issues/126) · **Executor: Sonnet 5.5**

**Steps.**

1. In `sdks/CONTRACT.md` §12.8 (`:4056-4058`), list Go among the SDKs that ship
   login glue. Before editing, check each SDK the sentence excludes (Rust,
   Swift, C, C++) for exported login-glue handlers; the audit found none, so
   this is a confirmation, not a hunt.
2. Bump the contract to **1.72**, with a changelog entry: "§12.8 now binds the
   Go SDK; no new rule".
3. After SB-06 and SB-07 land, re-sync `CONTRACT.md` into all eleven SDK
   repositories (the vendored copy and the version each SDK names). Only the Go
   SDK changes behaviour.

### SB-06 — Bind the Go OIDC callback to the browser that started the login (C4, low)

- **Issue:** [go-sdk #125](https://github.com/ilpanich/axiam-go-sdk/issues/125) · **Executor: Sonnet 5.5**
- **Why Sonnet:** §12.8 rules 1–2 are a complete specification, and six SDKs
  already implement them (C#: `OidcLoginBinding.cs` is the closest shape).

**Steps.**

1. Tests in `middleware/oidc_login_test.go`, failing first (CONTRACT §12.8
   rule 4): a callback with a valid state and no binding cookie → 401, zero
   code exchanges, no `OnSuccess`; the same with a wrong cookie; the
   same-browser flow succeeds and the cookie is cleared.
2. Add `BindingDigest string` to `OidcStateEntry` (`oidc_state.go`).
3. `OidcLoginHandler`: draw 32 bytes from `crypto/rand`, set
   `__Host-axiam_oidc_bind` (HttpOnly, Secure, SameSite=Lax, Path=/; the name
   `axiam_oidc_bind` without Secure only when `RedirectURI` is an http loopback
   address), store the SHA-256 on the entry.
4. `OidcCallbackHandler`: consume the entry first, clear the cookie on every
   response, compare digests with `subtle.ConstantTimeCompare`, and answer the
   existing uniform 401 on a mismatch, a missing cookie or a digest-less entry,
   before any exchange.
5. Update the README (`:1138-1144`), `examples/oidc-login/main.go` and the
   changelog. A custom `OidcStateStore` implementation must persist the new
   field: say so in the release notes.

### SB-07 — Validate `return_to` in the Go login glue (C5, low)

- **Issue:** [go-sdk #126](https://github.com/ilpanich/axiam-go-sdk/issues/126) · **Executor: Sonnet 5.5**
- Run in the same session as SB-06, as a second commit: both edit
  `middleware/oidc_login.go`.

**Steps.**

1. Tests, failing first: `return_to` = `https://evil.example/x`,
   `//evil.example/x`, `/\evil.example`, a value with a control character → not
   followed (the handler falls back to `SuccessRedirect` or `/`);
   `/dashboard?x=1` → followed.
2. Add `safeReturnTo` (single leading `/`; not `//` or `/\`; no `\`; no
   U+0000–U+001F or U+007F) and an optional `ReturnToAllowed func(string) bool`
   option, consulted only for values `safeReturnTo` refuses.
3. Apply the check when the entry is built (`:118`) and again before
   `http.Redirect` (`:197-202`).
4. Replace the doc comment at `:87` ("never validated here") and update the
   README.

---

## 5. Leads that need validation (N1–N27)

The 27 leads have **no GitHub issue**: none is an established defect yet. They
become 24 tasks (SB-08 … SB-31); leads that share a root cause share a task.
Each task's source trace, blockers and *Validation plan → Local* are in the
report under the same N number, and are not repeated here.

### 5.1 Validate first, then fix

For every lead task:

1. Write the regression test described under *Validation plan → Local* in the
   report section for that lead. Assert the **secure** behaviour.
2. Run it against the unfixed code. It must **fail**. Record the observed
   result in the task's `EXECUTED` block.
3. If it **passes** on unfixed code, the lead did not reproduce. Stop. Change no
   production behaviour, keep the test as a pin, and record "not reproduced"
   with the evidence.
4. Otherwise implement the fix, re-run, and confirm the test passes.
5. A lead that reproduces becomes a finding: open a GitHub issue for it then
   (labels as in §2), and reference it from the pull request.

The audit could not build the workspace because fetching dependencies was
forbidden by the audit method. The execution session is not under that rule: it
may fetch crates, Go modules and Composer packages, so steps 1–2 are expected to
run for every server, Go and PHP lead.

### 5.2 Outcomes when validation cannot run here

- **Needs a host this session lacks** (macOS or Windows for N26/N27, a Swift
  toolchain for N21, a Vault binary for the end-to-end half of N7): write the
  test so that it runs in the repository's CI on the right runner, and let CI
  be the observation. If CI cannot observe it either, record
  `blocked: <missing capability>` and change no behaviour, unless the task
  says the fix restores a documented guarantee (marked **doc-backed** below).
- **Decided by a hosted setting** (N8–N11: rulesets, roles, environments): the
  repository-side change is made; the hosted half is listed in §5.4 for you.

### 5.3 Decisions needed from you before the task starts

The orchestrator asks these once, at the start of the session, and records the
answers here. The default in the last column applies if you do not answer.

> **Answered 2026-12-17** by the maintainer, at the start of the execution
> session. All five were answered explicitly; no default was applied by
> omission. D-1 **extends** the default: besides step-up, a changed email
> address must be verified with the same rule as the first email verification
> before it takes effect. D-2 to D-5 are the defaults.
>
> | ID | Answer |
> |---|---|
> | D-1 | Yes, the same rule as `change_password`, **and** the new email address must be verified (same rule as the first email verification) before it is used. |
> | D-2 | Refuse with 409 while any tenant exists. |
> | D-3 | Yes: `token.pre_issue` on every grant that mints an access token; `login.post_auth` on external exchange. |
> | D-4 | Yes, as hardening: resolve an absolute path, or require `AXIAM_OPAQUE_LIBRARY`. |
> | D-5 | Yes, so MFA must be enforced on the local path. |

| ID | Task | Question | Default |
|---|---|---|---|
| D-1 | SB-08 (N1) | Should changing email, recovery address or an MFA method require step-up (current password or a fresh second factor)? | Yes, the same rule as `change_password`. |
| D-2 | SB-13 (N2) | Should deleting an organization **refuse** while tenants exist, or **cascade** through the tenant-delete lifecycle? | Refuse with 409 while any tenant exists. |
| D-3 | SB-18 (N17) | Are `login.post_auth` and `token.pre_issue` meant to gate external token exchange (and the device and uma-ticket grants)? | Yes: `token.pre_issue` on every grant that mints an access token; `login.post_auth` on external exchange. |
| D-4 | SB-31 (N26, N27) | If no macOS or Windows runner can observe the loader behaviour, should the SDKs still stop loading the OPAQUE library by bare name? | Yes, as hardening: resolve an absolute path, or require `AXIAM_OPAQUE_LIBRARY`. |
| D-5 | SB-09 (N4) | Is a provisioned local password on a federation-linked account a supported configuration? | Yes, so MFA must be enforced on the local path. |

### 5.4 Hosted settings only you can change

The executor cannot see or change these; they decide N8–N11 as much as the code.

- Tag rulesets on every repository: restrict `v*` tag creation to maintainers,
  and forbid tags and branches named `origin/*`.
- A protected `production` environment with required reviewers on
  `release.yml`, and `DOCKERHUB_TOKEN` moved into that environment.
- GHCR package settings: immutable tags; write access only from the release
  workflow.

### 5.5 Lead task overview

| Task | Lead(s) | Summary of the fix if it reproduces | Repository | Executor | Wave |
|---|---|---|---|---|---|
| SB-08 | N1 | Step-up for email, recovery-address and MFA-method changes; refuse reset mail to an unverified address | `axiam` | **Opus 5.5** | 3 |
| SB-09 | N4 | Key the MFA carve-out on the current sign-in being federated | `axiam` | **Sonnet 5.5** | 3 |
| SB-10 | N5 | Meter OPAQUE `login/start` per account; check the lock before answering with the real record | `axiam` | **Opus 5.5** | 3 |
| SB-11 | N23 | One normalised lockout key for the stored-account and unknown-name paths | `axiam` | **Sonnet 5.5** | 3 |
| SB-12 | N24 | Run the dummy Argon2id on neither or both branches of `initiate_reset` | `axiam` | **Sonnet 5.5** | 3 |
| SB-13 | N2 | Organization delete per D-2 | `axiam` | **Opus 5.5** | 4 |
| SB-14 | N12, N13, N14 | One "end every credential of this subject" routine, called by admin delete, Art. 17 purge and SCIM DELETE | `axiam` | **Opus 5.5** | 4 |
| SB-15 | N15 | Pseudonymise the actor in every tenant of the organization | `axiam` | **Sonnet 5.5** | 4 |
| SB-16 | N3 | uma-ticket: check the `claim_token`'s session and `ensure_account_may_act`; carry `sid` into the RPT | `axiam` | **Sonnet 5.5** | 5 |
| SB-17 | N16 | Record the DPoP proof `jti` in the UMA PAT and SSF receiver extractors | `axiam` | **Sonnet 5.5** | 5 |
| SB-18 | N17 | Reactor gates on external token exchange per D-3 | `axiam` | **Sonnet 5.5** | 5 |
| SB-19 | N18 | Refuse a moved `metadata_url` or `token_endpoint` unless the secret is re-supplied | `axiam` | **Sonnet 5.5** | 5 |
| SB-20 | N19 | Trust-anchor reload merges with, and never replaces, the operator's `client_ca_path` and `client_auth` | `axiam` | **Opus 5.5** | 5 |
| SB-21 | N7 | `inspect_csr` allow-lists CSR extensions; assert the issued leaf's profile after `sign-verbatim` (**doc-backed**) | `axiam` | **Sonnet 5.5** | 5 |
| SB-22 | N25 | 64 KiB body limit on `/scim/v2`; cap and deduplicate member operations | `axiam` | **Sonnet 5.5** | 5 |
| SB-23 | N9 | `refs/remotes/origin/main` in every `verify-tag-on-main` gate | `axiam` + SDKs | **Sonnet 5.5** | 6 |
| SB-24 | N8 | `environment: production` on the signing and publishing jobs; exact `--certificate-identity` in the docs | `axiam` | **Sonnet 5.5** | 6 |
| SB-25 | N10 | Correct the workflow comments and release docs that present the gate as a release control | go, php, swift SDKs | **Sonnet 5.5** | 6 |
| SB-26 | N11 | Exact identity in `RELEASING.md`; no keyless signing in pull-request jobs | java, kotlin SDKs | **Sonnet 5.5** | 6 |
| SB-27 | N20 | C guard: request method in the guard API and the §3a double-submit check | `axiam-c-sdk` | **Sonnet 5.5** | 7 |
| SB-28 | N21 | Swift guards: the same §3a check (**doc-backed**: CONTRACT §3a) | `axiam-swift-sdk` | **Sonnet 5.5** | 7 |
| SB-29 | N6 | PHP `DpopVerifier`: strip or pin the JWK `alg`; require header `alg` to equal the derived one | `axiam-php-sdk` | **Sonnet 5.5** | 7 |
| SB-30 | N22 | PHP AMQP consumer: enforce `amqps://`, as the PHP reactor transport does (**doc-backed**: CONTRACT §8b) | `axiam-php-sdk` | **Sonnet 5.5** | 7 |
| SB-31 | N26, N27 | OPAQUE native library loaded by absolute path in the eight binding SDKs, per D-4 | 8 SDKs | **Opus 5.5** | 7 |

**Why these models.** Opus 5.5 gets the six lead tasks where the fix is a
design decision with a security trade-off and no reference implementation:

- SB-08: what counts as step-up, without locking out users who lost a factor;
- SB-10: metering a PAKE's first message without handing attackers an account
  lockout;
- SB-13 and SB-14: lifecycle changes that touch every credential store, and
  the erasure proof;
- SB-20: composing rustls client-certificate verifiers at runtime;
- SB-31: loader semantics on three operating systems across eight languages.

Every other lead task has a sibling in the codebase that already does the right
thing, named in its report section, and goes to Sonnet 5.5. The escalation rule
of §2 applies.

**Order and dependencies.**

- Waves 3–5 are server waves and run sequentially after wave 1, in the order of
  the table.
- SB-13 runs after SB-03: both change what a tenant-less credential means.
- SB-14 runs before SB-15; N12 and N13 must be validated separately even
  though one routine fixes both.
- SB-16 and SB-17 touch `extractors/` after SB-01 and SB-03 did: rebase on
  wave 1.
- Wave 6 touches only workflows and docs; wave 7 only SDK repositories. Both
  may run in parallel with the server waves.
- SB-23 through SB-31 open one pull request per affected repository.

### 5.6 Notes per lead task

Only what the report does not already say.

- **SB-08 (N1).** Validate the whole chain: email change, reset to the new
  address, TOTP replacement, all with one session. The fix has three parts and
  each needs its own test: step-up on the write, no reset mail to an address
  whose `email_verified_at` is unset, re-authentication on MFA enrolment when a
  confirmed method exists. Update the console flows in `frontend/`.
- **SB-09 (N4).** The test must set the password through SCIM PATCH, the only
  path that gives a linked account a known password. Federated sign-ins must
  keep skipping the setup token.
- **SB-10 (N5).** Applies only with `opaque_mode` optional or required. Observe
  first that `failed_login_attempts` stays at 0 over a loop of `login/start`
  calls, and that a locked account still receives its real record. A locked or
  unknown account must get an indistinguishable fake record (RFC 9807 §10.9).
- **SB-11 (N23).** Half (b) of the lead depends on the directory's matching
  rule; validate and fix half (a) (case and edge whitespace) and record (b) as
  `blocked: directory matching rule`.
- **SB-12 (N24).** Measure both branches with the server built in release
  mode; the lead reproduces if the difference is stable across 200 samples.
- **SB-13 (N2).** Whatever D-2 says, the organization's CA rows must leave the
  mTLS trust store when the organization goes.
- **SB-14 (N12, N13, N14).** The routine must cover: OPAQUE record, SCIM
  tokens, passkeys, federation links, password history, role and group edges,
  certificates (revoked before the tombstone). The erasure proof is written
  only after the routine succeeds. Add a test that a status write on a Deleted
  or Anonymized row cannot re-enable a credential.
- **SB-15 (N15).** Bound the scrub to tenants of the subject's organization.
- **SB-16 (N3).** Narrowed in validation to the revoked-session case; locked
  accounts already introspect inactive.
- **SB-18 (N17).** If D-3 limits the gates, correct CONTRACT §22.5 and its doc
  comment instead, and close the lead as "by design, documented".
- **SB-20 (N19).** Shipped profiles default `client_auth` to off: the test must
  set `required` with a curated bundle.
- **SB-21 (N7).** The local half (a CSR carrying CRLDP, AIA or a private OID
  passes `inspect_csr` today) is the validating test. The Vault half runs only
  if a `vault` binary is available; otherwise record it as
  `blocked: no Vault binary`.
- **SB-23 (N9).** Also covers `docs-publish.yml` and `release-opaque.yml` on
  the server. Reproduce with the audit's local recipe: a tag named
  `origin/main` on an off-main commit.
- **SB-27 (N20).** Adding the method to the guard API is an API change:
  provide new entry points, keep the old ones refusing cookie credentials on
  their own, and bump the SDK's minor version.
- **SB-28 (N21).** The SDK's own test asserts that cookie-only authentication
  succeeds: rewrite it (ground rule 2).
- **SB-29 (N6).** Install `firebase/php-jwt` and observe whether a proof with
  `"alg":"HS256"` in the JWK, MACed with the public key, verifies. Pin the
  derived algorithm whatever the result; change nothing else if it does not
  verify.
- **SB-31 (N26, N27).** Covers C, C++, Python, PHP, Swift, Java, Kotlin and
  C#. Linux is not affected.

## 6. Wrap-up

1. Review gates passed for every wave (ground rule 7).
2. Pull requests: one in `ilpanich/axiam` (`Closes #929, #930, #931, #932`), one
   in `ilpanich/axiam-go-sdk` (`Closes #125, #126`), and one contract re-sync
   pull request in each of the other ten SDK repositories.
3. Threat model: one new or amended entry per finding and per lead that
   reproduced.
4. Upgrade notes in `docs/deployment/README.md`:
   - SB-01 can turn a request that worked into a 403 for an operator whose
     grant was only ever valid in another tenant;
   - SB-03 ends service-account tokens at tenant deletion;
   - SB-06 requires custom Go state stores to persist `BindingDigest`.
5. Leads: an outcome table at the head of this document, one row per lead:
   fixed, not reproduced, blocked (with the missing capability) or by design.
   Each lead that reproduced has its issue and is referenced from a pull
   request.
6. Set this document's status to `EXECUTED` and mark C1–C6 as fixed in the
   report's §3 by a dated note (do not rewrite the report).

## 7. Out of scope

- **The eight deferred coverage units** (report §6): audit work, not
  development.
- **Hardening notes.**
