# Fix plan — security audit of 2026-12-16 (confirmed findings)

> **Status: NOT STARTED.** Source report:
> [`security-audit-2026-12-16.md`](security-audit-2026-12-16.md). As each task
> lands, add an `EXECUTED` block at the head of its section (what shipped, which
> tests went in, what the plan did not anticipate), in the form
> [`security-audit-2026-11-14-fix-plan.md`](security-audit-2026-11-14-fix-plan.md)
> uses.

The audit produced **6 confirmed findings** (C1–C6), 27 leads that need
validation (N1–N27) and 8 deferred coverage units. **This plan covers the six
confirmed findings only**, as seven tasks: one per finding, plus the contract
correction that C4 and C5 depend on. §6 lists what it leaves out.

The plan is written to be executed in a new session **orchestrated by Opus 5.5**,
which dispatches each task to the executor model named in §2.

## 1. Ground rules for every task

These are the rules of the previous fix plan, kept unchanged so that both plans
are executed the same way.

1. **Regression test first.** Every finding here is confirmed: write the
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

## 5. Wrap-up

1. Review gates passed for both waves (ground rule 7).
2. Pull requests: one in `ilpanich/axiam` (`Closes #929, #930, #931, #932`), one
   in `ilpanich/axiam-go-sdk` (`Closes #125, #126`), and one contract re-sync
   pull request in each of the other ten SDK repositories.
3. Threat model: one new or amended entry per finding.
4. Upgrade notes in `docs/deployment/README.md`:
   - SB-01 can turn a request that worked into a 403 for an operator whose
     grant was only ever valid in another tenant;
   - SB-03 ends service-account tokens at tenant deletion;
   - SB-06 requires custom Go state stores to persist `BindingDigest`.
5. Set this document's status to `EXECUTED` and mark C1–C6 as fixed in the
   report's §3 by a dated note (do not rewrite the report).

## 6. Out of scope

- **N1–N27.** They need the validate-first procedure and a decision from you on
  several intents (organization delete, session-only MFA changes, reactor
  scope). They deserve their own plan.
- **Related leads that share a root cause with a task here.** Do not fold them
  in silently, but note in the `EXECUTED` block if a fix closes one:
  - SB-03 may also close the tombstoned-tenant half of N2;
  - SB-06 and SB-07 have C and Swift siblings in the CSRF class (N20, N21),
    which are different defects.
- **The eight deferred coverage units** (report §6): audit work, not
  development.
- **Hardening notes.**
