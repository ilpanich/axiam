# Fix plan — security audit of 2026-12-16

> **Status: EXECUTED (2026-12-21; started 2026-12-17).** Source report:
> [`security-audit-2026-12-16.md`](security-audit-2026-12-16.md). Every task
> has an `EXECUTED` block at the head of its section (what shipped, which tests
> went in, what the plan did not anticipate), in the form
> [`security-audit-2026-11-14-fix-plan.md`](security-audit-2026-11-14-fix-plan.md)
> uses. The wrap-up (§6) is recorded at the end of §6; the work this round
> deferred is in [`security-next-round-plan.md`](security-next-round-plan.md).

### Lead outcomes

One row per lead task. "Fixed" means the regression test was observed failing
on the unfixed code and passing after the fix (§5.1), unless the row says the
lead was confirmed by inspection (the workflow and documentation leads, which
have no executable test). Issues in `ilpanich/axiam` unless another repository
is named; commits are on this branch for `axiam` and on each SDK repository's
remediation branch otherwise. Commits after the first are review-gate
follow-ups.

| Task | Lead | Outcome | Issue | Commits |
|---|---|---|---|---|
| SB-08 | N1 | Fixed (D-1: step-up and verified address); wave-3 H1 and O-7/O-7b/O-7c follow-ups | [#939](https://github.com/ilpanich/axiam/issues/939) | `1c3c6d7`, `4c82ca1`; O-7 `30c6f9b`, `be2fde8`, `c0c41f6` |
| SB-09 | N4 | Fixed (D-5) | [#940](https://github.com/ilpanich/axiam/issues/940) | `212af81` |
| SB-10 | N5 | Fixed | [#941](https://github.com/ilpanich/axiam/issues/941) | `a7618af`, `4c82ca1` |
| SB-11 | N23 | Half (a) fixed; half (b) **blocked: directory matching rule** — whether AD or OpenLDAP treat ignorable, width-variant or combining spellings as the same name is decided outside the repository; the owner-side directory searches of the report's validation plan have not been run | [#942](https://github.com/ilpanich/axiam/issues/942) | `385083f`, `4c82ca1` |
| SB-12 | N24 | Fixed | [#943](https://github.com/ilpanich/axiam/issues/943) | `ef2ffe7` |
| SB-13 | N2 | Fixed (D-2: refuse with 409 while tenants exist) | [#947](https://github.com/ilpanich/axiam/issues/947) | `54bdb72`, `ba3d2dd` |
| SB-14 | N12, N13, N14 | Fixed, all three reproduced separately | [#948](https://github.com/ilpanich/axiam/issues/948), [#949](https://github.com/ilpanich/axiam/issues/949), [#950](https://github.com/ilpanich/axiam/issues/950) | `64e3f35`, `ba3d2dd` |
| SB-15 | N15 | Fixed | [#951](https://github.com/ilpanich/axiam/issues/951) | `5141e02`, `ba3d2dd` |
| SB-16 | N3 | Fixed; wave-5 F1, F2 and F5 extend it | [#952](https://github.com/ilpanich/axiam/issues/952) | `e61fd71`, `5e43ea3` |
| SB-17 | N16 | Fixed (validated at the extractor, not by an end-to-end HTTP replay) | [#953](https://github.com/ilpanich/axiam/issues/953) | `c6feec2` |
| SB-18 | N17 | Fixed (D-3); first-party `/auth/*` and mTLS device sign-in carried to the next round | [#954](https://github.com/ilpanich/axiam/issues/954) | `6c0a70a`, `5e43ea3` |
| SB-19 | N18 | Fixed; wave-5 F6 adds `userinfo_endpoint` | [#955](https://github.com/ilpanich/axiam/issues/955) | `cc25f76`, `5e43ea3` |
| SB-20 | N19 | Fixed, both halves; wave-5 F4 follow-ups | [#956](https://github.com/ilpanich/axiam/issues/956) | `5ed892c`, `5e43ea3` |
| SB-21 | N7 | Local half fixed; Vault half **blocked: no Vault binary** — no `vault` binary here, so whether Vault's `sign-verbatim` copies CSR extensions into the leaf, and whether real Vault output fits the inferred leaf-profile list, is unmeasured (owner-side, maintainer decision of 2026-12-20) | [#957](https://github.com/ilpanich/axiam/issues/957) | `1c940c1`, `5e43ea3` |
| SB-22 | N25 | Fixed | [#958](https://github.com/ilpanich/axiam/issues/958) | `41aee5a`, `5e43ea3` |
| SB-23 | N9 | Fixed (repository side, 18 gates in 12 repositories); hosted half: a tag ruleset forbidding `origin/*` names, the maintainer's | [#933](https://github.com/ilpanich/axiam/issues/933) | axiam `4e59e19` (cherry-pick of `6ab5990`), `49e1d19`; c `724eef4`, cplusplus `9806956`, csharp `5cb3c2c`, go `5739b65`, java `6b4139d`, kotlin `be0307a`, php `9c9c565`, python `f675055`, rust `ccc75c6`, swift `b4a3b8b`, typescript `4dd585c` |
| SB-24 | N8 | Fixed (repository side, confirmed by inspection); hosted half: required reviewers and a `v*` rule on the `production` environment, `DOCKERHUB_TOKEN` moved into it, the maintainer's | [#934](https://github.com/ilpanich/axiam/issues/934) | axiam `2c956b2` (cherry-pick of `12363b0`), `49e1d19` |
| SB-25 | N10 | Confirmed by inspection; fixed in the workflow comments only — publication on tag push is how the Go proxy, Packagist and SwiftPM work (by design), so the hosted `v*` tag ruleset is the control | [#935](https://github.com/ilpanich/axiam/issues/935) | go `c37557e`, php `1318f73`, swift `607b1cc` |
| SB-26 | N11 | Fixed (repository side, confirmed by inspection); hosted half: the `v*` tag ruleset | [#936](https://github.com/ilpanich/axiam/issues/936) | java `663521d`, kotlin `d98a71a`; `49e1d19` (T-148) |
| SB-27 | N20 | Fixed | [c-sdk #99](https://github.com/ilpanich/axiam-c-sdk/issues/99) | c `818f106` |
| SB-28 | N21 | Fixed (doc-backed, CONTRACT §3a) | [swift-sdk #99](https://github.com/ilpanich/axiam-swift-sdk/issues/99) | swift `0a91214` |
| SB-29 | N6 | Fixed | [php-sdk #101](https://github.com/ilpanich/axiam-php-sdk/issues/101) | php `d2e1315` |
| SB-30 | N22 | Fixed (doc-backed, CONTRACT §8b); breaking signature kept by maintainer decision | [php-sdk #102](https://github.com/ilpanich/axiam-php-sdk/issues/102) | php `6e6d806`, `e383797` |
| SB-31 | N26, N27 | macOS/Windows half **blocked: no macOS or Windows runner** (here or in any repository's CI), so the dyld and `LoadLibrary` working-directory resolution was not observed; fixed as hardening per D-4. A related relative-path case reproduced on Linux in six SDKs and is fixed | [#937](https://github.com/ilpanich/axiam/issues/937) | c `467b39f`, cplusplus `f9c64cc`, python `89afa53`, php `17ffea0`, swift `05e8275`, java `0651554`, kotlin `a8871a2`, csharp `7c6556d` |

No lead was "not reproduced", and every lead task has an `EXECUTED` block. The
confirmed findings C1–C6 (SB-01 … SB-07) are fixed: C1 `85814d8`; C2 `9266445`,
`d313943`; C3 `0a2ffa6`, `d313943`; C4 go-sdk `054c2c8`; C5 go-sdk `a45a0e8`;
C6 `bff6d26`; SB-05's contract correction `fee27d2` (contract 1.72).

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

> **EXECUTED (2026-12-17, commit `85814d8`). C1 reproduced and fixed.** Both scope guards now take the handler's own action as a mandatory parameter and ask it again where the act lands:
> - `require_organization_principal` asks in the organization scope: acting tenant = `principal_tenant_id`, `SubjectScope::Tenant`, so no `tenant_scope` assignment applies.
> - `require_organization_principal_for_tenant` asks in the path tenant with `SubjectScope::Organization { principal_tenant_id }`, after the reach check and before the suspension check. Its existing `TenantAction` parameter is renamed `access`.
>
> All 24 call sites pass their handler's own `RequirePermission` action: organizations ×3, tenants ×5, settings ×2, email_config ×4, ca_certificates ×8, audit ×1, mds ×1. The decision cache already keys on the acting tenant and subject scope, and a unit test now pins it. No API type or OpenAPI change; no migration. Docs: `docs/admin/organization-scope.md` gains "A grant answers only where it applies". Threat model: T-204 is amended (Axiam.json, threat-model-stride.md, regenerated website/src/threatModel.ts); entry counts are unchanged.
>
> **Tests.** In `tenant_test.rs`:
> - `a_grant_restricted_to_tenant_a_does_not_act_on_tenant_b_through_the_header`
> - `a_grant_restricted_to_tenant_a_does_not_act_on_the_organization_through_the_header`, which includes the shared `email_config` pin: A's own tenant email config stays reachable.
> - `organization_operators_keep_their_acts_after_the_c1_fix`: the bootstrap super-admin with and without the header, and super-admin[B] acting on B.
>
> In `organization_scope_consistency_test.rs`: `every_scope_guard_re_asks_its_handlers_own_action` and `the_handler_scan_reads_the_action_each_guard_passes`. In `axiam-authz`: `decision_cache::tests::the_acting_tenant_and_the_subject_scope_are_part_of_the_key` (pin). Twenty further org-route integration binaries pass unchanged.
>
> **Observed on unfixed code.**
> - super-admin[A] + viewer[B], header A: exported B's audit (200, receipt written) and minted B's signing CA (201).
> - super-admin[A] + unscoped viewer, header A: created a tenant (201), rewrote the org settings (200), and passed every guard on the org email config (404).
>
> All of these are 403 after the fix.
>
> **Not anticipated by the plan.**
> - The name clash on the existing `action: TenantAction` parameter, renamed `access`.
> - 24 call sites, not about 20.
> - Each api-rest integration binary is about 2 GB, and `surrealdb-core` was OOM-killed under parallel builds, so tests ran one binary at a time at `-j 1`/`-j 2`.
> - The threat-model change is an amendment of T-204, not a new entry.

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

> **EXECUTED (2026-12-17, commit `9266445`).** Added `CaCertificateRepository::list_visible_to(org_id, visible_tenants, pagination)` (`tenant_id = NONE OR tenant_id IN $tenants`, on both the count and the data query), `CaService::list_visible_to`, and a `CaVisibility` resolver in `handlers/ca_certificates.rs`. `GET /organizations/{org}/ca-certificates` returns the organization's CAs plus the signing CAs of the tenants the caller reaches: an ordinary principal gets its own tenant, a restricted organization principal gets its reach via `principal_tenant_reach`, and an unrestricted organization principal gets everything. `GET …/{id}` answers 404 (not 403) for a CA outside that visibility, so the id is not an oracle. `docs/admin/organization-scope.md` names both routes. The console issuer picker needed no change, because a tenant can issue only under organization and own-tenant CAs. No OpenAPI change. Tests: `tenant_test::organization_ca_list_and_get_are_bound_to_the_callers_tenant` and `axiam-db ca_certificate_repository_test::list_visible_to_returns_org_cas_and_the_named_tenants_only`. **Observed on unfixed code:** tenant A's viewer got 200 with `total:3`, including `CN=B Signing`, failing "tenant B's signing CA is visible to tenant A's viewer". **After the fix:** `tenant_test` 34/34, `ca_certificate_test` 17/17, `certificate_test` 17/17, `organization_scope_consistency_test` 10/10, axiam-db `ca_certificate_repository_test` 22/22. fmt and clippy (`-D warnings`) clean. **Not anticipated by the plan:** the repository method takes a tenant slice rather than a single `principal_tenant_id`, so it also serves the restricted organization principal; a fresh build here takes about 40 minutes and about 18 GB.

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

> **EXECUTED (2026-12-17, commit `0a2ffa6`).** `TenantAdmission::admit` (`axiam-core/src/models/tenant.rs`) now maps `NotFound` to `AuthenticationFailed { "tenant no longer exists" }`, so a tombstoned tenant and a never-created one get the same answer. REST refuses `401 authentication_failed`. The gRPC admission layer decides on unverified claims, so it answers `UNAUTHENTICATED "invalid or expired token"`, the interceptor's exact wording, and leaks no tenant existence. The AMQP authz consumer publishes a signed denial and adds no new `reason_code`. Doc comments are corrected on `TenantAdmission`, `tenant_accepts_principals`, `admit_principals`/`admit_principal_tenant` and the gRPC `tenant_admission` module. No caller needed the old behaviour, so `admit` stays strict.
>
> **Callers (step 2).** Every caller takes the tenant id from a verified credential, so every one must refuse `NotFound`:
> - REST `admit_credential` (user branch, console and device/CIBA approval pages);
> - REST `AuthenticatedServiceAccount` and the `AuthenticatedPrincipal` machine branch (the audit's sink);
> - REST UMA PAT (`handlers/uma.rs:66`) and SSF receiver (`handlers/ssf.rs:279`), via `admit_token_tenant`;
> - gRPC `GrpcTenantAdmissionService` (`server.rs:333`);
> - AMQP `process_authz_request`;
> - `AuthService::admit_tenant`, reached from directory login, `complete_authenticated_login`, `refresh`, `create_session_and_tokens` and `provision_directory_account`;
> - federation `oidc::admit_tenant`, reached from OIDC, OAuth2 and SAML.
>
> Bootstrap, tenant creation, organization creation and the CLI never call `admit`. The OAuth2 token endpoint uses `live_tenant`, which already refused `NotFound`.
>
> **Caches (step 5).** `admit` reads `TenantRepository::get_by_id` uncached, so the refusal applies at the next request on every replica. A test pins this: `the_admission_refuses_a_deleted_tenant_on_a_replica_that_cached_it` uses two repositories with separate `RecordCache`s. Token issuance through `live_tenant` can still mint on another replica for up to `record_cache_ttl_secs` (default 5 s) after a delete. `admit` refuses such a token at its first use.
>
> **Tests.**
> - `tenant_suspension_test` (4 new): deleted tenant (never-created tenant gets an identical body), suspend-then-delete, UMA and SSF extractors, the cached-replica case.
> - `grpc_authz_test` (2 new): `CheckAccess` refuses a deleted tenant's user and machine tokens, and refuses after suspend-then-delete.
> - `authz_consumer_test`: `a_deleted_tenants_request_is_denied`.
> - The gRPC unit test `a_call_naming_no_stored_tenant_falls_through` pinned the vulnerable behaviour. It is rewritten as `a_call_with_no_credential_falls_through` and `a_call_naming_no_stored_tenant_is_refused_alike`.
> - Green after the fix: `tenant_suspension_test` 24, `m2m_management_test` 16, `tenant_test` 11, `org_scope_gaps_test` 4, `sec095_federated_login_gate_test` 15, `tenant_scoped_roles_test` 34, `grpc_authz_test` 14, axiam-api-grpc lib 54, `authz_consumer_test` 14, axiam-core lib 580.
> - fmt and clippy `-D warnings` are clean on the four crates touched.
>
> **Observed on unfixed code.**
> - REST: a deleted tenant's machine token got `200` on `GET /api/v1/service-accounts`. After suspend-then-delete it got 403, then 200.
> - REST UMA `resource_set` answered `200 []`.
> - gRPC: a deleted tenant's user token still got `CheckAccess allowed: true`.
> - AMQP: a request for the deleted tenant was published `"allowed":true`.
>
> **Not anticipated by the plan.**
> 1. The gRPC layer decides on unverified claims, hence the copied 401 wording.
> 2. gRPC session checking is opt-in, so a deleted tenant's *user* tokens were also admitted there.
> 3. The AMQP authz consumer was a third affected door.
> 4. A federation callback for a tenant deleted mid-login now fails closed as a 500 (`FederationError::Internal`) rather than a 401. Before the fix, it would have provisioned a user into the deleted tenant.
> 5. The 5 s issuance window through the record cache, described above.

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

> **EXECUTED (2026-12-17, commit `bff6d26`).** Added `oauth2_client.registered_with_initial_access_token: bool` to the `OAuth2Client` model and to `CreateOAuth2Client` (both `#[serde(default)]`). Schema v123 is strictly additive: `DEFINE FIELD IF NOT EXISTS … TYPE bool DEFAULT false`, with no backfill. `create_with_registration_access_token` persists the flag. `register_inner` step 5 sets it only after `consume_by_token_hash` succeeds, and the `UPDATE` in `replace_dcr_registration` does not touch it. `validate_update` refuses a request that holds the CIBA grant when the stored row lacks it and the flag is false (`400 invalid_client_metadata`). The flag appears in no RFC 7591/7592 response and no request body can set it. No admin response type changed, so ground rule 5 does not apply. `docs/admin/dynamic-client-registration.md` was updated (the PUT section and the mode ladder). **Existing rows** read `false`: a client registered through an IAT before this change cannot newly add CIBA through a PUT; an administrator can still grant it through the admin API, and a CIBA-holding row keeps its grant across updates. **Tests:** `dynamic_registration_test` `sb04_*` (the audit case, two controls, a legacy-row case), the `axiam-oauth2` unit test `sb04_an_update_is_bounded_by_the_registrations_provenance`, and the `axiam-db` repository round-trip and v123 schema tests. **Observed on unfixed code:** the audit test failed with `left: 200, right: 400`; the PUT body came back with `urn:openid:params:grant-type:ciba` and `backchannel_token_delivery_mode: poll`. Both controls passed. After the fix: `dynamic_registration_test` 46/46, lib tests `axiam-core` 580, `axiam-oauth2` 679, `axiam-db` 368, plus `cimd_test`, `ciba_test` and `oauth2_client_test`; fmt and clippy (`-D warnings`) are clean on the five touched crates. **Not anticipated by the plan:** the flag is a required field of two struct literals, so about 40 test and source files needed a one-line edit. The legacy-row, repository and unit tests go beyond the plan's list.

> **WAVE 1 REVIEW GATE (2026-12-17).** An independent review of `85814d8`, `9266445`, `0a2ffa6` and `bff6d26` found SB-01 and SB-04 clean, and three items in SB-02 and SB-03, all fixed in commit `d313943`. **R1 [low]:** `CaVisibility::of` in `ca_certificates.rs` derived CA visibility from the union reach of all assignments, not from the grant that answered. `All` now requires the action in the organization scope (SB-01's check). Otherwise only the tenants named in a `tenant_scope` where the action is allowed with `SubjectScope::Organization` are visible. Test `tenant_test::organization_ca_visibility_follows_the_grant_that_answered`; on unfixed code the list returned B's CA (3 ids instead of 2) and get returned 200 instead of 404. **R2 [low]:** a federation callback for a tenant deleted during the upstream exchange answered 500. `admit_tenant` now maps it to `FederationError::TenantGone`, which becomes 401 "invalid federation request", the answer `workspace_for_tenant` already gives. This covers the OIDC, OAuth2 and SAML callbacks. Test `oidc::tests::a_callback_for_a_deleted_tenant_is_refused_as_an_invalid_federation_request`, with the real tenant repository; on unfixed code it returned `Internal`. **R3 [nit]:** the gRPC admission comment no longer calls verified claims "unverified". The pre-existing heading of the same kind in that module was left unchanged. **Accepted as documented:** the 5-second cross-replica issuance window through `live_tenant`. Tests after the fix: tenant_test 35, ca_certificate_test 17, organization_scope_consistency_test 10, federation_first_time_sso_test 11, federation lib 209, secrets_and_errors 13, api-grpc lib 54; fmt and clippy are clean. SAML code is not compiled locally (no libxml2); CI's SAML-on job covers it.

---

## 4. Wave 2 — contract and Go SDK

### SB-05 — Correct the CONTRACT §12.8 scope sentence (prerequisite of C4, C5)

> **EXECUTED (2026-12-17, steps 1–2 in `ilpanich/axiam` commit `1acc57d` (worktree; cherry-picked onto the session branch)).** §12.8's scope sentence now lists seven SDKs that ship login glue; Go is the addition. A read of Rust, Swift, C and C++ confirmed none of them exports login-glue handlers: Rust has only `OidcStateStore`, and the others match only in examples. Contract bumped to **1.72**: Breaking Changes Log entry "§12.8 now binds the Go SDK; no new rule", new §34.16, footer version line. Tests: none (documentation only). Not anticipated by the plan: `website/src/contractAnchors.ts` (`CONTRACT_VERSION` and the 34.16 anchor) and the root `CHANGELOG.md` also carry the contract version and were updated. The 1.68 conformance table in §34.15 still says "six with login glue" and was left as is, because it is historical. Step 3 (re-sync) is recorded below.
>
> **Step 3 (re-sync), 2026-12-17.** `CONTRACT.md` 1.72 was re-vendored byte-identical into all eleven SDK repositories: rust `13828c1`, typescript `f04a477`, python `072b809`, java `b262ed9`, kotlin `5a463aa`, csharp `4228f70`, php `c9baf6c`, go `e6ff1db`, swift `1dc107d`, c `3f4fc4e`, cplusplus `e574384`. Each repository's CHANGELOG has an Unreleased line. README version headlines were bumped where the 1.71 re-sync had touched them (python, java, go, php; plus typescript and swift, which name the vendored version). Before the re-sync, axiam commit `a73517e` corrected CONTRACT §8b's PHP row to name `Consumer::consume` and `AmqpLibAuthzTransport::connect`, after the SB-30 decision. This is a documentation correction within 1.72.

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

> **EXECUTED (2026-12-17, `ilpanich/axiam-go-sdk` commit `054c2c8`).** Added `OidcStateEntry.BindingDigest`. `OidcLoginHandler` draws 32 bytes from `crypto/rand` and sets them as `__Host-axiam_oidc_bind` (HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age 600; no Domain). It falls back to `axiam_oidc_bind` without Secure only when `redirect_uri` is an http loopback address. It stores the SHA-256 digest of the value on the entry. `OidcCallbackHandler` clears the cookie on every response, consumes the entry first, and compares digests with `subtle.ConstantTimeCompare`. A missing cookie, a wrong cookie or a digest-less entry gets the uniform 401 (byte-identical to an unknown state), with no code exchange and no `OnSuccess`. Tests (`middleware/oidc_login_test.go`): `TestOidcCallback_{NoBindingCookieIs401,WrongBindingCookieIs401,FallbackNameIgnoredOnHTTPS,EntryWithoutDigestIs401,RefusalConsumesTheEntry,RefusalBodyIsUniform,SameBrowserSucceedsAndClearsCookie,LoopbackUsesFallbackName}`, `TestOidcLoginHandler_SetsBindingCookieAndDigest`. Five existing callback tests were rewritten to present a bound cookie. Observed on unfixed code: a callback with no cookie or a wrong cookie got `status = 200, want 401, body={"authenticated":true,…}`, ran the code exchange and called `OnSuccess`; the login route set no cookie. README, example and CHANGELOG updated, including that a custom `OidcStateStore` must persist `BindingDigest`. Not anticipated by the plan: the 400 and IdP-error callback responses also clear the cookie (§12.8 rule 1d); logins in flight across an upgrade carry no digest and are refused, which the CHANGELOG records.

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

> **EXECUTED (2026-12-17, `ilpanich/axiam-go-sdk` commit `a45a0e8`).** `return_to` is honoured only as a same-origin path (`safeReturnTo`: one leading `/`, not `//` or `/\`, no `\`, no U+0000–U+001F or U+007F). It is checked when the entry is built, where a refused value is dropped, and again before `http.Redirect`. New optional `OidcLoginOptions.ReturnToAllowed` is consulted only for values the default rule refuses; a predicate that panics counts as a refusal. The "never validated here" doc comment is replaced, and README, example and CHANGELOG are updated. Tests: `TestOidcLoginHandler_DropsUnsafeReturnTo`, `TestOidcCallbackHandler_DoesNotFollowUnsafeStoredReturnTo`, `TestOidcReturnToAllowed_WidensOnlyRefusedValues`. Refused: `https://evil.example/x`, `//evil.example/x`, `/\evil.example`, `/a\b`, CR, LF, NUL, DEL, `relative/path`, `javascript:alert(1)`. Followed: `/dashboard?x=1`. Observed on unfixed code: every unsafe value was stored verbatim and followed (`status=302 Location="https://evil.example/x"`). Not anticipated by the plan: a refused value falls back to `SuccessRedirect` or the handler's existing default (a 200 JSON summary, per CONTRACT §12.8 rule 3), not to `/`.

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

### 5.7 Executed lead tasks

EXECUTED blocks for the lead tasks, in task order. Server leads (SB-08 to SB-22) are added as they run.

#### SB-23

> **EXECUTED (2026-12-17). Lead N9: REPRODUCED and fixed.** Commits: axiam `6ab5990` (cherry-picked); c `724eef4`; cplusplus `9806956`; csharp `5cb3c2c`; go `5739b65`; java `6b4139d`; kotlin `be0307a`; php `9c9c565`; python `f675055`; rust `ccc75c6`; swift `b4a3b8b`; typescript `4dd585c`. Every `verify-tag-on-main` gate (18 sites in 12 repositories, including axiam's `docs-publish.yml` and `release-opaque.yml` and the SDKs' own docs-publish gates) now fetches `+refs/heads/main:refs/remotes/origin/main --no-tags` and runs `git merge-base --is-ancestor "$GITHUB_SHA" refs/remotes/origin/main`. The Swift gate (`git branch -r --contains | grep 'origin/main$'`) is rewritten to the same form. Validation: the audit's local recipe (a bare origin, an off-main commit carrying the release tag and a tag named `origin/main`, checkout emulated with all heads and tags). Observed on unfixed code: `warning: refname 'origin/main' is ambiguous.` and the old gate exited 0, so the off-main tag passed. The fixed gate exits 1. actionlint is clean on every touched workflow. Not anticipated by the plan: the Swift gate used a different construct; the C/C++ `--depth` fetches were dropped (not needed after a full checkout). Hosted half (§5.4): a tag ruleset forbidding tags and branches named `origin/*`.

#### SB-24

> **EXECUTED (2026-12-17, axiam commit `12363b0` (cherry-picked)). Lead N8: repository-side half fixed; hosted half is the maintainer's.** `release.yml` declares `environment: production` on `build-images` (reads DOCKERHUB_TOKEN), `merge-images` (cosign keyless sign and attest), `publish-dockerhub`, `attest-artifacts` and `release`. The documented verification (`claude_dev/publishing-and-secrets.md` §4.1, the axiam.tech runbook, `docs/deployment/README.md`) now uses an exact `--certificate-identity …/release.yml@refs/tags/vX.Y.Z` (or a regexp anchored on `refs/tags/v<semver>`) and `gh attestation verify --signer-workflow … --source-ref refs/tags/vX.Y.Z`. Validation: by inspection and actionlint; there is no executable test. The observation that the old documented regexp accepts `release.yml` at any ref is the report's source trace. Not anticipated by the plan: five jobs are gated rather than two, so a release run may need several approvals. Hosted half: the `production` environment needs required reviewers and a `v*` deployment-ref rule, with DOCKERHUB_TOKEN moved into it. Until then GitHub auto-creates the environment without protection. `release-opaque.yml` already uses an environment of the same name.

#### SB-25

> **EXECUTED (2026-12-17, commits go `c37557e`, php `1318f73`, swift `607b1cc`). Lead N10: confirmed by inspection; documentation corrected, no behaviour change.** In all three SDKs the tag push is the release: the Go proxy and sum DB, Packagist's webhook, SwiftPM resolving the tag. The `verify-tag-on-main` job runs after publication and cannot withdraw a version. Its workflow comments presented it as a release control. They now describe it as a detective check and name the hosted `v*` tag ruleset as the only pre-publication control. None of the three repositories has a RELEASING.md or other doc that mentions the gate, so only workflow comments changed. Validation: inspection and actionlint. Hosted half: a `v*` tag-creation ruleset on axiam-go-sdk, axiam-php-sdk and axiam-swift-sdk.

#### SB-26

> **EXECUTED (2026-12-17, commits java `663521d`, kotlin `d98a71a`). Lead N11: confirmed by inspection and fixed on the repository side.** RELEASING.md in both repositories now verifies with an exact `--certificate-identity 'https://github.com/ilpanich/axiam-<lang>-sdk/.github/workflows/sdk-ci-<lang>.yml@refs/tags/v<version>'`, and `gh attestation verify` with `--signer-workflow … --source-ref refs/tags/v<version>`. The same-repo pull-request jobs (java `verify-sigstore`, kotlin `sigstore-sign-gate`) lose `id-token: write` and no longer sign keyless (java `-Dsigstore.skip=true`, kotlin drops `-Psigstore.enabled=true`). They keep ephemeral PGP signing, and their job ids are unchanged, so required checks still match. Only the tag-triggered `publish` jobs (environment `maven-central`) sign keyless. Validation: inspection and actionlint. Not anticipated by the plan: the pull-request dry run of the keyless chain is gone, so RELEASING.md says to treat the first release after a plugin change as a dry run. The python, rust, csharp, c and cplusplus RELEASING docs still document `gh attestation verify --repo` only; they are outside this task's scope and are left for a follow-up. Hosted half: the `v*` tag ruleset.

#### SB-27

> **EXECUTED (2026-12-17, `ilpanich/axiam-c-sdk` commit `818f106`). Lead N20: REPRODUCED and fixed.** The C SDK guard now applies CONTRACT §3a. New method-aware entry points `axiam_require_{auth,role,access,access_uma,auth_mcp,access_mcp}_ex(client, method, …)` record where the credential came from. For a cookie credential on a method other than GET/HEAD/OPTIONS, they require `X-CSRF-Token` to equal the `axiam_csrf` cookie (compared in constant time); otherwise they answer 403 before verification and before any authz call. Bearer is exempt. The original entry points delegate with method NULL and refuse every cookie credential with 403. Cookie names are now matched exactly on a pair boundary, not by substring. The SDK is bumped 1.5.7 → 1.6.0 (CMake/CPACK, `AXIAM_VERSION` macros, vcpkg, conan, Doxyfile). Tests: new `tests/test_guard_csrf.c` runs the §3a four-case vector on all six guards, plus old-entry-point, exact-name and empty-token cases. Rewritten (ground rule 2): `test_guard.c::test_cookie_sourced_token` and two cookie tests in `test_guard_branches.c`, which pinned cookie-only success. Observed on unfixed code: `test_guard_csrf.c:66: FAIL: Expected 200 to be not equal to 200` (a cookie-only POST was admitted). After the fix, all 93 ctest tests pass. Not anticipated by the plan: existing tests pinned the vulnerable behaviour; libcurl dev headers had to be installed; the vendored `openapi.json` and `management-registry.json` still carry spec 1.5.7 (server-synced, not regenerated here); SOVERSION is unchanged because the change is additive.

#### SB-28

> **EXECUTED (2026-12-17, `ilpanich/axiam-swift-sdk` commit `0a91214`). Lead N21: REPRODUCED and fixed (doc-backed, CONTRACT §3a).** Swift 6.3 was installed locally from download.swift.org, so the failure was observed here and not left to CI. On unfixed code, a cookie-only state-changing request through `requireAuth()` with no `X-CSRF-Token` was admitted. `AxiamRequestContext` gains an additive `method: String?`. `AxiamRequestAuthenticator.authenticate`, which every guard reaches, now applies §3a: a cookie-sourced credential on a method other than GET/HEAD/OPTIONS needs `X-CSRF-Token` equal to `axiam_csrf` (compared in constant time), otherwise `AuthzError` (403). An unknown (nil) method is treated as state-changing and fails closed. The check runs before verification and before any authz call. Bearer is exempt. Tests: `GuardTests.testAuthenticateFromCookie` asserted cookie-only success; it is rewritten as `testAuthenticateFromCookieOnSafeMethod` (ground rule 2). Five new §3a tests cover all four guards with POST/PUT/PATCH/DELETE/lowercase/nil (0 authz calls, 0 JWKS fetches), matching/mismatched/missing CSRF, the Bearer exemption and safe methods. About 40 existing cookie-only test sites now declare `method: "GET"`. After the fix, `swift test` ran 1595 tests with 0 failures. CI observes it in the Linux `build-test` job of `sdk-ci-swift.yml`. Not anticipated by the plan: adapters that build a context without the method now get 403 on cookie credentials (behaviour change, documented in README and CHANGELOG). No version bump, because this repository records versions in its release commits.

#### SB-29

> **EXECUTED (2026-12-17, `ilpanich/axiam-php-sdk` commit `d2e1315`). Lead N6: REPRODUCED and fixed.** With firebase/php-jwt v7.3.1, two forged DPoP proofs verified on unfixed code. Each carried `"alg":"HS256"` in its jwk and was MACed with that jwk's public key as the HMAC secret. The first used an OKP jwk with the padded base64 text of `x` as the secret. The second used an EC P-256 jwk. Both passed `verifyProof` and the `cnf.jkt` check (`Failed asserting that exception of type AuthError is thrown`). Raw-byte and base64url secrets were refused. Fix: `DpopVerifier::verifyProof` pins the algorithm to the key type (EdDSA, ES256 or PS256). A jwk `alg` that is present and contradicts the key type is refused. The header `alg` must equal the algorithm derived from the key type. `alg` is stripped before `JWK::parseKey`, and the parsed key's algorithm is asserted. Tests (`tests/DpopProofTest.php`): `testCheck2JwkAlgHs256WithPublicKeyAsHmacSecretIsRefused` (3 encodings), `testCheck2EcJwkAlgHs256WithPublicKeyAsHmacSecretIsRefused`, `testCheck2JwkAlgThatContradictsKeyTypeIsRefused`, `testCheck2HeaderAlgThatDiffersFromKeyTypeIsRefused`, `testCheck2JwkAlgMatchingKeyTypeIsAccepted`. Full PHPUnit suite: 2525 tests pass, 2 skipped (skipped before the change too). Not anticipated by the plan: the OKP secret that works is the padded base64 text of `x`, not the raw bytes. Composer here needs `--prefer-source` because GitHub dist downloads get 403. phpstan and php-cs-fixer could not be installed, so CI runs them.

#### SB-30

> **EXECUTED (2026-12-17, `ilpanich/axiam-php-sdk` commit `6e6d806`; review follow-up `e383797`). Lead N22: REPRODUCED and fixed (doc-backed, CONTRACT §8b rules 1 and 7).** On unfixed code, a loopback listener received the plaintext AMQP protocol header (`414d515000000901`) from `Consumer::consume()`, which opened php-amqplib's plain-TCP `AMQPStreamConnection`.
>
> **Fix.** `Consumer::consume(string $url, string $queue, callable $handler, ?string $caFile = null)` connects through the new `Amqp\AmqpsConnection::open()`. That validates the URL with `AmqpLibReactorTransport::parseAmqpsUrl` before any socket opens and always connects with `setIsSecure`, `setSslVerify` and `setSslVerifyName`. After the review gate it also pins the TLS 1.2|1.3 client crypto method, so the "TLS 1.2 floor" holds. `amqp://` is refused, loopback included. The reactor transport has no insecure opt-in, so none was added. `AmqpLibAuthzTransport::connect($url, $caFile)` is the new rule-7 constructor. The worker reads `AMQP_URL` and `AMQP_CA_FILE`.
>
> **Breaking public signature change.** The old `consume(host, port, user, pass, vhost, queue, handler)` is gone, and so are the worker's `AMQP_HOST/PORT/USER/PASS/VHOST` variables. The maintainer approved this on 2026-12-17 ("keep breaking signature") over an additive alternative. The CHANGELOG marks it **Breaking**, and the next PHP SDK release needs a major version.
>
> **Tests:** `tests/AmqpsEnforcementTest.php` (9 tests) plus a crypto-method config test. Before the fix they failed with `TypeError` against the old signature; after the fix they pass. Full suite: 2549 tests OK.
>
> **Not anticipated by the plan:** `AuthzRequester`/`AmqpLibAuthzTransport` also needed an amqps constructor. CONTRACT §8b's rule-7 index row for PHP names only the reactor transport; it is updated in the axiam contract re-sync.

#### SB-31

> **EXECUTED (2026-12-17; commits c `467b39f`, cplusplus `f9c64cc`, python `89afa53`, php `17ffea0`, swift `05e8275`, java `0651554`, kotlin `a8871a2`, csharp `7c6556d`). Leads N26/N27: macOS/Windows half BLOCKED (no macOS or Windows runner, here or in any repository's CI); fixed as hardening per D-4. A related relative-path case REPRODUCED on Linux.**
>
> **What changed.** None of the eight binding SDKs hands the OPAQUE library to the platform loader by a bare or relative name on macOS or Windows any more. Resolution is a pure function with the platform injected:
> - C/C++: `axiam_opaque_library_path` / `detail::library_path`
> - Python: `_candidate_names`
> - PHP: `candidatePathsFor`, a new public static method (additive)
> - Swift: `candidatePaths(platform:…)`
> - Java/Kotlin: `libraryTarget`
> - C#: `Choose`
>
> **The rule.** `AXIAM_OPAQUE_LIBRARY` (or Java/Kotlin `-Daxiam.opaque.library`) must be absolute on every platform; on Windows that means drive-qualified or UNC. When it is set it is the only candidate, and a relative value is refused. When it is unset, macOS and Windows load only by absolute path from a location the SDK controls:
> - C, C++ and Swift look beside the image that holds the SDK (dladdr + realpath).
> - C# looks in `AppContext.BaseDirectory`, loading with `NativeLibrary.TryLoad(…, SafeDirectories | UseDllDirectoryForDependencies)`. Its resolver throws instead of returning `Zero`, so the runtime does not fall back to bare-name probing.
> - Python, PHP, Java and Kotlin require the variable.
>
> Otherwise OPAQUE reports itself unavailable with an error that names the variable. Linux keeps the loader's own search: `LD_DEBUG=libs` showed the bare name never searches the working directory, and a planted copy was not loaded. A failing override no longer falls back to default probing.
>
> **Tests.** Every SDK gained relative-override, per-platform candidate and absent-message tests. Tests that pinned bare names were rewritten (ground rule 2): Python `test_candidate_names_are_platform_specific`, PHP and Swift `testThePlatformDefaultNamesTheLibrary`. All touched suites pass:
> - C ctest 93/93
> - C++ 1735 cases
> - Python 2800
> - PHP 2547
> - Swift opaque filter 58
> - Java `mvn verify` 1790
> - Kotlin test + koverVerify
> - C# 1827 on net10.0
>
> **Observed on unfixed code.**
> - The dyld/LoadLibrary working-directory resolution itself was not observable (plan §5.2).
> - On Linux, C, C++, PHP, Java, Kotlin and C# loaded a real stub library from a *relative* `AXIAM_OPAQUE_LIBRARY`, resolved against the working directory. The report did not anticipate this.
> - Python's injected-platform test failed with `['libaxiam_opaque_ffi.dylib'] == []`.
> - Swift's failed with `["./libaxiam_opaque_ffi.so"] != []`.
>
> **Not anticipated by the plan.**
> 1. The relative-override case reproduces on Linux in six SDKs.
> 2. The C and C++ SDKs are dlopen-only, so LoadLibraryEx flags apply only to C#.
> 3. For Java and Kotlin, the real exposure is the JVM's default `java.library.path`, which includes `.` on macOS and Windows.
> 4. Swift's Linux Glibc module does not export `dladdr`, so the Darwin directory lookup will first compile on a macOS build.
> 5. Three checks are left to CI: PHPStan, C# net11.0, and that Swift Darwin branch.

#### SB-08 (N1)

> **EXECUTED (2026-12-17, commit `1c3c6d7`). Lead N1: REPRODUCED and fixed (issue [#939](https://github.com/ilpanich/axiam/issues/939)).** Per D-1, these actions now require the current password, re-verified by the same Argon2id check `change_password` uses (`AuthService::verify_current_password`): a self email change, TOTP confirm or WebAuthn register/finish once the account holds a confirmed factor, self MFA-method delete, and self reset-mfa. A missing password answers 400 `validation_error`. A wrong one answers 401 and counts against the tenant lockout policy, since these routes have no password-change rate limit. The first factor needs no step-up. The admin paths on another user are unchanged and remain the way out for a user who lost a factor. A self email change sends the first-verification mail to the new address. `initiate_reset` answers an unverified address exactly as it answers an unknown one. The console's ProfilePage and MfaManagementPage now ask for the password. OpenAPI and the management registry were regenerated (additive `current_password` member; a new optional `StepUpRequest` body). CONTRACT §5.2 rule 4 gained a step-up paragraph; the version bump and SDK re-sync are batched at the end of the server leads. **Tests:** `self_service_step_up_test.rs` (the whole chain, plus one test per part), a `password_reset` unit test, and frontend tests. Tests that pinned session-only self changes, and reset fixtures with unverified addresses, were rewritten (ground rule 2). FULL tier passes: axiam-auth, all binaries; axiam-api-rest, all binaries (`federation_test`'s 15 SAML tests pass with SAML enabled); frontend `tsc`, 2513 vitest tests and oxlint. **Observed on unfixed code:** one session completed the whole chain: `email change 200, TOTP replacement 200, reset mails to the attacker 1, reset confirm / login / mfa verify Some((200, 202, Some((200, true))))`. **Not anticipated by the plan:** active accounts that never verified their address get no reset mail until they verify (upgrade note). Directory and federated-only accounts cannot step up, so once they hold a factor their factor and email changes go through an administrator. The registry lists the new optional body as `untyped`. The per-account TOTP replay guard can hide the replacement within one 30-second step.

#### SB-09 (N4)

> **EXECUTED (2026-12-17, commit `212af81`). Lead N4: REPRODUCED and fixed (issue [#940](https://github.com/ilpanich/axiam/issues/940)).** `complete_authenticated_login` no longer waives the enforced-MFA setup token for accounts that have a federation link. Every caller is a local credential sign-in (password, OPAQUE, directory bind). A linked account whose password was set through SCIM PATCH is therefore held at MFA setup, or challenged if enrolled, exactly like any local account (D-5). Federated OIDC and SAML callbacks never pass through this function, so they keep skipping the setup token. **Tests:** `axiam-scim/tests/federated_account_local_mfa_test.rs` (the password is set through SCIM PATCH; a local login then gets 403 `mfa_setup_required`, or 202 `mfa_required` when enrolled, compared against an unlinked account); `sec095_federated_login_gate_test::an_oidc_sso_sign_in_of_a_linked_account_skips_the_mfa_setup_token` (the federated pin: 200 with a session in an organization that enforces MFA); `auth_service_test::login_mfa_enforced_local_password_of_federated_user_is_held_at_mfa_setup`, rewritten from the test that pinned the vulnerable behaviour. FULL tier on the touched production crate: axiam-auth lib plus 18 integration binaries; axiam-scim lib plus 15 binaries. axiam-api-rest, where only a test file changed: the auth, federation, MFA, OAuth2, OPAQUE and WebAuthn binaries. fmt and clippy are clean. **Observed on unfixed code:** the linked account's local login returned 200 with a full session; 403 was expected. **Not anticipated by the plan:** the federated skip needed no code, because federated sign-ins never reach this function. The validation test creates the link through the repositories rather than a full JIT flow. No change to OpenAPI, docs or frontend.

#### SB-10 (N5)

> **EXECUTED (2026-12-17, commit `a7618af`). Lead N5: REPRODUCED and fixed (issue [#941](https://github.com/ilpanich/axiam/issues/941)).** `login/start` now counts each exchange against a real record as one failed attempt, through the same helper and tenant lockout policy as `/auth/login`, and seals the count into the exchange. A valid KE3 refunds it through a conditional `UserRepository::refund_failed_login`, a new trait method with a default implementation. A bad KE3 on a charged exchange is not charged again. An account that is already locked gets a fake record (RFC 9807 §10.9), and nothing is counted. The fake keeps the account's own credential identifier, so the OPRF output is unchanged, and its own KSF parameters. The request that trips the lock is still served, as on `/auth/login`. A parallel burst gets at most one real record. Unchanged: behaviour with OPAQUE off, the OPAQUE messages and the REST schemas. The `opaque_session` token gains one optional field that only the server reads. **Tests:** `opaque_login_test` n5_* (7), `axiam-auth` opaque n5_* (2), `axiam-db` `refund_failed_login_takes_back_only_its_own_charge`. FULL tier ran every binary of axiam-core, axiam-auth, axiam-db and axiam-api-rest: 4,608 tests pass. The 15 SAML-off `federation_test` failures were already there before SB-10. fmt and clippy are clean. **Observed on unfixed code:** 10 abandoned starts left `failed_login_attempts = 0`, and the right password opened the KE2 served to a locked account. **Not anticipated by the plan:** counting at start alone would refuse the right password at the threshold and make every expired lock permanent, so a refund at finish is needed. The fake record must keep the real credential identifier, or the change in OPRF output reveals that the account exists. Under `optional`, the browser's fallback to password login charges a typo twice; this trade-off is accepted and documented in the code. Threat-model T-178 is updated in the wrap-up.

#### SB-11 (N23)

> **EXECUTED (2026-12-17, commit `385083f`). Lead N23: half (a) REPRODUCED and fixed (issue [#942](https://github.com/ilpanich/axiam/issues/942)); half (b) `blocked: directory matching rule`.** Before any directory bind, the unknown-name path now probes the typed name with the case-folded `find_identity_collision`, the D-28 probe. If the name spells an existing locked account, the path refuses it as an unknown user: dummy verify, no bind. The lockout key is not changed and no data is migrated. Display and login matching are unchanged. The locked account's own counter is not charged for a variant spelling. Half (b) depends on whether the directory treats ignorable, width-variant or combining spellings (U+00AD, fullwidth, U+200B, U+0301) as the same name. That is decided by the AD or OpenLDAP matching rule, outside the repository. Its behaviour is unchanged, and the `unknown_name_lockout` module docs record the limit. The owner-side directory searches from the report's validation plan remain to be done. **Tests:** `n23_a_case_and_edge_space_variants_of_a_locked_account_never_reach_the_directory`, and the pin `n23_a_variants_of_an_unlocked_account_are_still_decided_by_the_directory`. LIGHT tier: `directory_provisioning_test` 29/29; fmt and clippy are clean. **Observed on unfixed code:** 5 directory binds for 5 spellings of a locked account (`BOB`, ` bob`, `bob `, `Bob@Example.com`, ` BOB@example.com `), where 0 were expected. **Not anticipated by the plan:** the gap was that the unknown-name path never consulted the stored account. The fix is therefore a pre-bind probe rather than a re-keying.

#### SB-12 (N24)

> **EXECUTED (2026-12-17, commit `ef2ffe7`). Lead N24: REPRODUCED and fixed (issue [#943](https://github.com/ilpanich/axiam/issues/943)).** `initiate_reset` now runs the T-24-91 dummy Argon2id verify once, at the start, on every outcome: unknown, federated, directory, unverified (since SB-08) and the branch that mints a token. Before, only the refusal branches ran it. No outcome can now be told apart by whether it paid that cost. "Both" was chosen over "neither" because removing the verify would leave unknown addresses faster than valid ones, the gap running the other way. The response body, the semaphore-timeout behaviour, and the SB-08 and SB-11 changes are unchanged. **Tests:** `password_reset::tests::initiate_reset_runs_one_dummy_verify_on_every_branch`, a structural count through a `#[cfg(test)]` counter. Wall-clock timing is deliberately not asserted; the pre-existing ignored `reset_timing_indistinguishable` was left as it was apart from its comment. LIGHT tier: lib `password_reset` 16 passed, `directory_account_test` 12, `mail_cap_race_test` 2; fmt and clippy are clean. **Observed on unfixed code:** `[("unknown", 1), ("unverified", 1), ("verified", 0)]`. **Not anticipated by the plan:** SB-08's unverified branch made three branches to equalise, not two. A single call at the top of the function was simpler and more robust than adding one to the branch that mints a token.

#### WAVE 3 REVIEW GATE

> **WAVE 3 REVIEW GATE (2026-12-17/18).** An independent review of `1c3c6d7` (SB-08), `a7618af` (SB-10) and `385083f` (SB-11) found one high, three low and one nit; SB-09 and SB-12 were clean. H1, L3, L4 and the nit are fixed in commit `4c82ca1`; L2 is handled by O-7 (maintainer decision, §5.8); L1 is accepted. **H1 [high]:** a hijacked console session of a victim without MFA could register a first passkey with no step-up (201). A discoverable credential signs in on its own and survives a password reset; a first TOTP planted the same way holds the victim at a factor they lack. `POST /auth/mfa/confirm` and `/auth/webauthn/register/finish` now require the current password for every factor, the first included (`require_enrolment_step_up`). Exempt: the setup-token forced-enrolment endpoints (no session; single-use token minted after the primary credential, first factor only) and a directory account's first factor (no local password; documented residual). Federated JIT accounts have no server-trusted marker (their metadata is self-editable), so they fail closed: their first factor goes through forced enrolment, an administrator, or a password reset. MfaManagementPage always shows the password field and clears it on error. CONTRACT §5.2 rule 4 and the OpenAPI descriptions are updated, descriptions only. Tests `self_service_step_up_test::first_passkey_requires_the_current_password` (rewritten from `first_passkey_needs_no_step_up`) and `first_totp_requires_the_current_password`, plus the pin `directory_account_first_factor_needs_no_step_up`; on unfixed code they returned 201 and 200 where 400 was expected. **L2 [low]:** no notice to the old address on an email change; handled by O-7. **L3 [low]:** OPAQUE `login/start`'s decoy and withheld branches now make the same counter write and re-read as the real branch, against a random id that matches no row. Test `opaque::tests::l3_every_login_start_branch_makes_the_same_database_calls`; on unfixed code the withheld branch made (0, 0) calls where (1, 1) was expected. **L4 [low]:** a variant spelling of an unlocked account that the directory refuses now charges that account's own counter under the tenant policy. Test `directory_provisioning_test::l4_failed_variant_spellings_of_an_unlocked_account_lock_it`; on unfixed code `failed_login_attempts` was 0 where 3 was expected. **Nit:** UserDetailPage tells an administrator acting on their own account to use the profile pages. **Accepted:** L1 (a wrong step-up password counts toward lockout). Tests after the fix: FULL tier, axiam-auth lib and 18 binaries, axiam-api-rest lib and 120 binaries (the 15 SAML-off `federation_test` failures are environmental); fmt and clippy clean; frontend `tsc`, oxlint and vitest on the touched pages (47) pass.

#### O-7 (wave-3 review L2, maintainer request)

> **O-7 EXECUTED (2026-12-18).** Commit `30c6f9b` (Refs #939). An email change through `PUT /api/v1/users/{id}` (self or admin) now mails the previous verified address an `email_change_notice` (new MailType/TemplateKind) with a single-use, 7-day "this wasn't me" link (256-bit secret, hash-only storage, constant-time compare, bound to user, old and new address and change id). The public landing page asks for confirmation; `POST /api/v1/auth/email-change/report` (CSRF-exempt, login-rate-limited, constant `200 {"received":true}`) locks the account (`Locked`), restores and verifies the old address, revokes all sessions and refresh tokens, invalidates authz, emits SSF account-disabled and files an `account_lock_report`. Reviewers with the new `users:review_lock_reports` (seeded to admin and super-admin; tenant-scoped) list, read and unlock via `/api/v1/account-lock-reports[/{id}[/unlock]]`. The unlock resolves the report once (409 after), scrambles the password, reactivates the account and sends the standard reset mail to the restored address (no temporary-password mechanism exists). Mail-consumer SEC-055 exception `recipient_for` applies to that one type only, with a test that every other type still goes to the record address. Migration v124 adds the two tables (additive). SCIM, directory and JIT changes are not covered (the upstream source is authoritative). Admin page and public page added; spec, registry, CONTRACT §27 (no bump) and docs updated. On unfixed code the REST test observed `(0, 403)` where `(1, 200)` was expected (no notice, no endpoint). Full crate suites green with `--no-default-features`, apart from the known 15 SAML failures and three axiam-server integration failures (`audit_wraps_routes`, `grpc_client_auth`, `req7_session_lifecycle::mfa_reset_revokes_sessions`) that also fail on base f3041fb and are triaged separately. Residual: the legacy `POST /users/{id}/unlock` does not resolve reports; `email_template.kind` ASSERT not widened (no custom template of the new kind).

#### axiam-server integration-test alignment (wave-3 follow-up)

> **EXECUTED (2026-12-18, commit `4523c84`).** Test-only change; no production code changed. Three axiam-server integration binaries failed on the branch and passed at the main merge-base 9cccbf67a. `audit_wraps_routes` (1 test) and `grpc_client_auth` (5 tests) minted tokens for tenant UUIDs with no row, which SB-03's `TenantAdmission::admit` has refused since 0a2ffa6 (REST 401, gRPC UNAUTHENTICATED); both now create a real organization and tenant. `req7_session_lifecycle::mfa_reset_revokes_sessions` reset the caller's own MFA without the step-up password SB-08 (1c3c6d7) requires (400); it now sends `current_password`. After the fix: axiam-server lib 186 and all 30 integration binaries green; fmt and clippy clean. Not anticipated: the SB-03 and SB-08 executors did not run the axiam-server integration tests; from now on every FULL-tier task also runs them.

#### O-7b (O-7 review follow-ups)

> **O-7b EXECUTED (2026-12-18).** Commit `be2fde8` (Refs #939). An independent review of O-7 (`30c6f9b`) found two high (H1: a passkey or TOTP the attacker enrolled survived lock and unlock; H2: stacked notices or a taken old address could send the unlock's reset to an attacker mailbox), two medium (M1: the legacy unlock re-enabled the known password; M2: the holder of a lost old address had a one-outcome lock-and-revert power), six low and a nit. Maintainer decisions: wipe at lock, reviewer chooses the reset target, any admin email write clears verification. Redeeming a link now locks and wipes the account in the same flow: the password is replaced (drops OPAQUE, moves the epoch), every TOTP secret and WebAuthn credential is removed through `reset_mfa`, and sessions and refresh tokens are revoked; the report stays `lock_incomplete` until the wipe succeeds (audited `account.lock_incomplete`). In the same transaction, sibling notices are voided, redemption is refused while a report is open, and the tenant must be admitted. An old address now held by another account is not restored: the current address is unverified and its tokens deleted; `previous_address_restored` and `current_email` are stored and shown. The unlock requires `outcome` (`restore_previous` | `reject_report`), mails the reset only to the report's old or new address, answers 409 when that address is taken, and resolves the report last. While a report is open, `POST /users/{id}/unlock` and `PUT /users/{id}` with status=Active answer 409. An admin email change clears verification and mails a verification link. The mail-consumer exception is bound to an unused notice record of the same account whose `old_email` is the recipient. Notices dead for 30 days are swept (job `email_change_notice`). The link token moved to the `#token=` fragment (`?token=` still accepted). Migration v125 is additive. Spec, registry and CONTRACT §27 updated (no bump). On unfixed code 9 of 17 REST tests failed, among them discoverable passkey sign-in after unlock returning 200 and the stacked-notice account ending on the B address; the L4 test and 5 of 7 page tests failed too. After the fix: the lib and every integration binary of core, db, amqp, api-rest and server pass (apart from the 15 known SAML-off failures); fmt, clippy, tsc, oxlint and vitest clean. Residuals (documented): an admin victim's artefacts, directory passwords, certificates, and upstream-managed accounts, including a SCIM PUT with `active:true`, which can still reactivate a locked account. Found along the way: reset and verification tokens are never swept in production (`delete_expired` is not wired into cleanup).

#### SB-13 (N2)

> **EXECUTED (2026-12-18, commit `54bdb72`). Lead N2 REPRODUCED and fixed (issue [#947](https://github.com/ilpanich/axiam/issues/947)).** Per D-2, `DELETE /api/v1/organizations/{org_id}` answers `409 conflict` while any tenant of the organization is live, apart from its own scope tenant; a tombstoned tenant awaiting its purge does not count. The handler checks before revoking anything, and the repository checks again inside the delete's transaction. When only the scope is left, the delete ends it the way `tenants::delete` ends a tenant: sessions through the revocation feed, refresh tokens, certificates, signing CAs. Every active organization-level CA is revoked through `CaService::revoke`, subordinates first, which releases its key at its custodian and forwards the revocation to Vault. One transaction then tombstones the scope (the tenant tombstone statements, now shared as `TOMBSTONE_STATEMENTS`), deletes the organization-level CA rows (plan §5.6: out of the database and the mTLS trust store) and the organization's email config, templates and security settings, then the organization row. The live listener's anchors are reloaded when one of the CAs was an anchor. A `tenants.deleted` system record is written for the scope. The scope's principals are refused by `TenantAdmission` like those of any deleted tenant (SB-03). The console's delete dialog shows the 409 sentence. The OpenAPI spec gains the 409 response; spec and registry regenerated (SDK re-sync needed). **Tests:** `organization_delete_test` (new, 4): `n2_deleting_an_organization_with_a_live_tenant_is_refused`, `n2_deleting_an_organization_ends_its_scope_and_its_cas`, `a_deleted_tenant_does_not_hold_the_organization_delete_back`, `the_repository_refuses_to_delete_an_organization_with_a_live_tenant`, plus a vitest case for the dialog. FULL tier: axiam-core, axiam-db, axiam-api-rest (121/122 binaries; `federation_test`'s 15 SAML-off failures are environmental) and axiam-server (lib 186, 28 binaries) green; fmt and clippy clean. **Observed on unfixed code:** `DELETE` answered `204`; afterwards the tenant's user signed in (200), her token read `/auth/me` (200), her refresh token rotated (200), `client_credentials` issued a token (200), and the CA was still an mTLS anchor. With only the scope left, the admin's token, refresh token and password and a scope machine token all still worked (200); the CA row and anchor remained and the scope tenant stayed live. **Not anticipated by the plan:** (1) the organization's own scope is a tenant holding every organization principal, the caller included, so D-2 excludes it and the delete ends it; (2) the organization-level email config holds a mail-provider credential and was also left behind; (3) a tenant created between the pre-check and the transaction gets a 409, but the organization CAs and scope credentials are already revoked (fail-safe); tenant creation does not check that the organization exists; (4) the anchor reload reaches only the replica that served the request, as with flagging a CA; (5) not changed here: the scope tenant can itself be deleted through the tenant route, the CA revoke handler never reloads the anchors, CQ-B16 is still marked OPEN.

#### O-7c (SCIM reactivation, maintainer request)

> **O-7c EXECUTED (2026-12-18).** Commit `c0c41f6` (Refs #939). SCIM no longer reactivates an account that has an open account-lock report. `PUT /scim/v2/Users/{id}` with `active:true` and any `PATCH` that sets `active` true (path form with add or replace, and the path-less value object) now call `AccountLockReportRepository::has_open_report` after parsing and before any write. If the account is not Active and a report is open, they answer `409` in the RFC 7644 §3.12 error envelope with no `scimType` (RFC 7644 defines only `uniqueness` for 409; `mutability` is a 400 value for read-only attributes) and apply nothing, so the rest of the request is dropped too. `active:false`, writes that do not touch `active`, users with no report and users with a resolved report are unchanged. SCIM has no bulk path (`/Bulk` is a 501, pinned by a test), and no other SCIM route sets a status. `docs/admin/account-lock-reports.md` now describes this in place of the residual; directory sync and federation just-in-time updates remain unguarded. SCIM is not in the OpenAPI spec. Tests: `axiam-scim/tests/scim_open_lock_report_test.rs` (6). Observed on unfixed code: PUT and PATCH `active:true` returned 200 where 409 was expected; the Locked account became active and the PUT's name change was applied. After the fix: 6 of 6 pass, all 16 axiam-scim test binaries and the lib (95) pass, the three axiam-server `scim_*` binaries pass, and fmt and clippy are clean.

#### SB-14 (N12, N13, N14)

> **EXECUTED (2026-12-18/19, commit `64e3f35`). Leads N12, N13, N14: all REPRODUCED and fixed (issues [#948](https://github.com/ilpanich/axiam/issues/948), [#949](https://github.com/ilpanich/axiam/issues/949), [#950](https://github.com/ilpanich/axiam/issues/950)).** One routine, `axiam_core::subject_credentials::end_subject_credentials`, ends every credential of an account in order: sessions and refresh tokens, federation links, passkeys, password history, OPAQUE record, SCIM tokens, group memberships, role assignments, and `User` certificates (revoked while the names are still on the row). Each step stops on the first error and is safe to retry. Each path supplies the stores through `SubjectCredentialStores`: `AppState` for the administrator's `DELETE /users/{id}` and SCIM `DELETE /Users/{id}`, `ErasureUnit` for the Art. 17 purge (which keeps its own refresh-row deletion, network-role audit rows and certificate-metadata clearing). All three run the routine before the tombstone or anonymization; the purge writes the erasure proof only after it succeeds. In the repository, the tombstone and anonymization transactions also delete `opaque_credential` and `scim_token`; `update()` refuses any status write that would move a `Deleted` or `Anonymized` row (409), which covers `PUT /users/{id}`, `POST /users/{id}/unlock` and SCIM; `clear_deletion_pending` no longer reactivates a tombstone. OpenAPI changed in descriptions only; spec and registry regenerated. Docs: gdpr-compliance.md, scim-provisioning.md. **Tests:** `opaque_login_test::n12_an_admin_delete_retires_the_opaque_record_and_the_tombstone_stays_dead`, `cleanup::…::n13_the_erasure_proof_is_written_only_once_every_credential_is_gone`, `axiam-scim/tests/scim_delete_ends_credentials_test.rs` (N14), `axiam-db/tests/tombstone_credentials_test.rs` (2); the `network_gate_enumeration_test` exemption moved with the role unassignment. FULL tier: axiam-core, axiam-db, axiam-scim, axiam-server (lib 187, 28 binaries) and axiam-api-rest (lib, 122 binaries; 15 known SAML-off failures) green; fmt, clippy and layering clean. **Observed on unfixed code:** N12 `(record left, unlock, put, status, OPAQUE finish, session) = (true, 200, 200, Active, 200, true)`: the deleted person's password signed in as `deleted-<id>`. N13 `(purged, proof, OPAQUE left, SCIM tokens left, status write accepted, status) = (1, true, true, 1, true, Active)`. N14: after a 204 SCIM delete the certificate was still Active and off the CRL, and groups, roles, a passkey, a link, history, the OPAQUE record and a SCIM token remained. **Not anticipated by the plan:** admin and SCIM deletes now stop on any credential failure before the tombstone (they were best effort); the purge stops if a federation-link delete fails; the guard refuses every status change away from a tombstone; a cancelled erasure request could reactivate a Deleted row (closed).

#### SB-15 (N15)

> **EXECUTED (2026-12-19, commit `5141e02`). Lead N15 REPRODUCED and fixed (issue [#951](https://github.com/ilpanich/axiam/issues/951)).** `SurrealAuditLogRepository::pseudonymize_actor` now scrubs every tenant of the subject's organization, tombstoned ones included, and none of another organization's. The actor, resource_id and network-role grantee scrubs filter `tenant_id IN <org tenants>`, resolved by a private helper with a fallback to the home tenant. The trait signature is unchanged. Tests: new `pseudonymize_actor_reaches_every_tenant_of_the_organization_only` in `crates/axiam-db/tests/audit_repository_test.rs`; LIGHT tier: `audit_repository_test` 18/18 and axiam-db audit lib tests 11/11 pass; fmt and clippy clean. Docs: `docs/compliance/gdpr-compliance.md` and the trait doc comment. **Observed on unfixed code:** a sibling tenant's audit row kept the erased subject's actor_id and IP (`left: c0cc30d0-… right: 0000…`). Not anticipated: nil-tenant system rows cannot carry a user actor_id and are out of scope.

> **U-5 EXECUTED (2026-12-19).** Commit `7b37047`. Locked, Inactive, Deleted, Anonymized and PendingVerification are now answered as a wrong credential on password, OPAQUE, directory/JIT, WebAuthn (discoverable and second factor), MFA verify ("invalid MFA code") and federated sign-in: 401 `authentication_failed` "invalid credentials", via `AuthError`'s `From` mapping and `AuthService::refuse_account_status`. Refresh answers the same. The status judgement runs before `admit_unless_locked`, so a refused status no longer clears the failure counter. The real reason goes to a tracing event and an audit row `login.refused_account_status` (`metadata.status`, `metadata.path`; no secret or address) through the new `SignInRefusalSink` port (`RepositorySignInRefusalSink`, wired in `boot.rs` and `AppState::for_test`). A pending account is silently sent a fresh verification mail to its own address from a spawned task, using the resend endpoint's limiter (2 a day) plus a 15-minute per-account in-process cooldown; the response is identical either way. `tenant_suspended` (SA-13) unchanged; native ID-token sign-in was already generic. Tests: `account_status_refusal_test` in axiam-auth (12) and axiam-api-rest (2), a new OPAQUE case in `opaque_login_test`, and four `auth_service_test` cases rewritten to the secure expectation. Observed on unfixed code: wire left "account is locked" vs right "invalid credentials", MFA "account is locked" vs "invalid MFA code", counter 0 vs 2; the audit, mail and cooldown tests could not run unfixed (new API). Full tier: axiam-auth 568 passed; axiam-api-rest 2255 passed and 15 failed (the known SAML failures); axiam-server 383 passed; fmt and clippy clean. Not anticipated: a Deleted account is a tombstone that login already treats as an unknown user; Deleted and Anonymized cannot be reactivated (tests use a fresh account per status); disk was far below the stated 27 GB.

> **WAVE 4 REVIEW GATE (2026-12-19).** Commit `ba3d2dd` (Refs #947, #948, #949, #950, #951, #939). **Findings fixed (8):** M1 the organization scope tenant could be deleted through `tenants::delete`, leaving nobody able to delete the organization or revoke its CAs; it now answers 409 (pointing to `DELETE /organizations/{org_id}`), with the same refusal inside the repository transaction, and the organization delete still works. M2 the tombstone guard covered only status writes: `update()` now refuses every write to a Deleted or Anonymized row; `create_with_pending_flag` and `mark_deletion_pending` refuse tombstones (before: a Deleted row went Inactive, then Active); the tombstone and anonymization delete reset and verification tokens; a reset confirmed after the delete now answers like an invalid link (before: a separate crypto error). M3 `pseudonymize_actor` missed the organization's system rows and its purged tenants (located through the system log's `tenants.deleted`/`purged` records). L1 a tenant could be created under a missing organization or during the organization delete: creation is now one transaction (404 / 409), and the delete sets a `deleting_at` mark it clears on failure (additive migration v126). L2 a CA revoke and tenant or organization deletes did not reload the mTLS trust store; they now do whenever the organization's active anchors change, tenant signing CAs included. L3 sessions, refresh tokens, SSO handoff codes, passkeys and federation links created after the credential sweep outlived the tombstone and are now ended in its transaction; a handoff code for a Locked, Inactive or deleted account no longer signs in (before: 200 with a session), with the U-5 generic refusal kept. L4 the open-lock-report check now runs inside `update()`'s transaction (409), only the reviewed unlock passes, and SCIM no longer skips it when the row read was already Active. **Before:** every new test failed on 9398eee. **After:** the lib and all 287 integration binaries of db, core, auth, scim, api-rest (SAML off) and server pass (5312 passed), apart from the 15 known SAML-off `federation_test` failures; fmt, clippy `-D warnings`, the layering check, the spec digest and the registry check are clean. The OpenAPI spec changed only in 409 descriptions; re-sync it to the SDK repos. **Found sound:** the SB-13 organization delete itself, the SB-14 tombstone and anonymization transactions apart from the rows above, U-5's generic sign-in refusals, and the O-7b unlock flow. **Residuals:** a tenant removed without a `tenants.deleted`/`purged` record is not found by the M3 scrub; a process crash mid-delete leaves `deleting_at` set until the delete is retried; the anchor reload reaches only the serving replica; tenant signing CAs may still be flagged as anchors (documented behaviour, now counted); Locked and Inactive accounts keep their password reset.

> **U-4 EXECUTED (2026-12-19).** Commit `5fadfee`. Editing a saved OIDC federation provider answered 500 whenever the token-exchange max lifetime was empty (the default). `SurrealFederationConfigRepository::update()` bound `trust.max_lifetime_secs: None` as a JSON null, which the `option<int>` column `token_exchange_max_lifetime_secs` refuses. It now writes `NONE` when unset and binds the value only when set. This was the only Option bind in `update()` with the problem. No API or wire change, and no OpenAPI change. The diagnosis's PKCE mapping was not a defect: the API returns only the effective `pkce_required`, and the form sends it back as `require_pkce`, which is harmless (for OAuth2 it is already forced on). A vitest pins the round trip. Tests: `federation_login_providers_test::u4_editing_a_saved_oidc_provider_with_an_empty_max_lifetime_succeeds`, `uncovered_repos_test::federation_config_update_with_none_options_succeeds`, and the PKCE round-trip test in `FederationPage.test.tsx`. Observed on unfixed code: the PUT answered 500 `{"error":"internal_error"}` where 200 was expected. After the fix, all axiam-db and api-rest federation binaries pass except the 15 known SAML failures in `federation_test`. axiam-server lib and all 28 integration binaries pass. fmt and clippy are clean, and `tsc`, `oxlint` and the full vitest suite (2539 tests) pass. Not anticipated by the plan: the stored `require_pkce` flag cannot be recovered from the API response, so a full fix of that mapping would be a wire change and was left out. The disk filled twice during the axiam-server integration builds, so those binaries were run one at a time with each executable deleted afterwards.

> **U-1 EXECUTED (2026-12-19, commit `d3324e8`).** `GET /api/v1/users/{user_id}/roles` now returns, per item, `source: "direct" | "group"` and, for group rows, `group_id` and `group_name`. This is an additive OpenAPI change: new `UserRoleAssignment` and `UserRoleSource` schemas, nothing removed or renamed. `sdks/openapi.json` and `sdks/management-registry.json` are regenerated in the same commit, so the SDKs need a re-sync. The route's authz and tenant isolation are unchanged. The repository and the authz engine are untouched: the handler derives the split from each of the user's groups' own assignments, subtracted from the combined list. A role held both ways appears as two rows. The user page's Role Assignments section now lists both kinds. Unassign (with a confirm dialog) appears on direct rows only, and inherited rows link to `/groups/{id}`. The new `["user-roles", userId]` query key is in the invalidation graph (role, group, user and `role-users` mutations), so assigning or unassigning refreshes the list. Tests: `role_assignment_scope_test::user_roles_say_whether_each_assignment_is_direct_or_through_which_group`, plus three vitest cases in `UserDetailPage.test.tsx`. Observed on unfixed code: the API row had no `source` (`left: Null, right: "direct"`), and all three page tests failed to find the role or its Unassign button. Passing after: api-rest lib and role/user binaries, axiam-server lib and all 28 integration binaries, full vitest (2542), tsc, oxlint, fmt and clippy. Not anticipated by the plan: no frontend consumer of `listByUser` existed, so the page change is a new section rather than a fix to an existing one. The sandbox disk nearly filled during the axiam-server binaries; `cargo clean` between tasks matters.

> **U-2a EXECUTED (2026-12-19, commit `90f8177`).** Shipped: new additive `GET /api/v1/federation-configs/callback-urls` (permission `federation:create`, falling back to `federation:update`; no secrets). It returns the server-built `spa_callback_urls` (the issuer origin first, then each `SSO_SPA_ORIGINS` origin), `oidc_form_post_url` (Apple) and `saml_acs_url`. The provider form shows the matching URL with a copy button, live by provider type and protocol, before save and on edit. A first federated sign-in whose verified email belongs to a local account now answers 409 with a fixed, non-enumerating message (was 500). The message is only reachable after the provider authenticated the caller and vouched for the email, and it does not echo the address. The SPA callback page shows it naming the provider. The token-exchange "Refuse" option is relabelled and explained as token-exchange only. New doc `docs/admin/federation-providers.md`. OpenAPI and management registry regenerated (the operation is excluded from SDK management surface); SDK re-sync of `sdks/openapi.json` is needed. Tests: `federation_first_time_sso_test::a_first_federated_sign_in_for_an_existing_local_email_is_a_409_not_a_500` and `::the_callback_urls_are_built_by_the_server_from_issuer_and_spa_origins`; 2 unit tests in `federation_login.rs`; a mapping row in `secrets_and_errors.rs`; 3 vitest tests (create form shows the URL by type, Refuse label, 409 callback message). Observed on unfixed code: the 409 test returned `500 {"error":"internal_error"}`; the 3 vitest tests failed before the fix. After the fix: `axiam-api-rest --no-default-features` federation, `bearer_route_patterns_test`, `csrf_crud_test`, `rate_limit_bucket_names_test` and `role_permission_test` binaries and lib pass (`federation_test` has its 15 known SAML failures); `axiam-federation` lib and test binaries pass; `axiam-server` lib and all 28 integration binaries pass; full vitest 2545 pass; tsc, oxlint, fmt and clippy clean. Not anticipated by the plan: no federation admin doc existed (created one); the registry check required an `EXCLUDED_OPERATIONS` entry; `queryInvalidationCoverage.test.ts` needed the new key declared standalone; disk quota caused two linker bus errors, resolved by deleting incremental data and finished executables; the 409 text points to "link it from your profile", which is the separate feature U-2b.

> **U-2b EXECUTED (2026-12-19).** Commit `c5043be`. Reproduced: the authenticated `POST /api/v1/federation/oidc/authorize` + `/callback` "account linking" pair ignored the caller and provisioned or linked whichever account the provider vouched for (`newly_provisioned: true`, no step-up); 18/18 new tests failed on base 51c3dc3. Fix: three link flows bound to the signed-in account — browser link (`/api/v1/users/me/federation-links` GET/start/complete/DELETE: current-password step-up, PKCE + server nonce, single-use 10-minute state row carrying `link_user_id`, browser binding; link rows and sign-in rows can't stand in for each other; unlink refused for the last way in), admin invitation (`POST /api/v1/users/{id}/federation-link-invitations`, `users:update`, 7 days, single use, hashed token in the URL fragment, spent only by the invitee at start), native ID-token link (`…/native`, the native sign-in checks plus step-up); 409 if linked elsewhere, idempotent for the same user, 5 audit actions, 2 new mails. Legacy pair fixed in place (optional `current_password`, required in practice; links to the caller only). Migration v127 is additive (`federation_login_state.link_user_id`, `federation_link_invitation`). Frontend: Profile section, `/link-provider`, SSO callback link branch, "Invite to link". CONTRACT §38 (pending 1.73, no version bump); docs/admin + docs/api; spec + registry regenerated (new ops excluded until 1.73). Tests: new `federation_account_link_test` 18/18, `federation_first_time_sso_test` 13/13 (legacy pins rewritten), frontend vitest 2561/2561 + tsc + oxlint, clippy/fmt/layering clean. FULL tier incomplete at the time of this record (container restart): core, email, federation green; amqp green except 2 failures in `mail_consumer_test` that are already present at base 51c3dc3; `federation_test` not re-run after its last fix; axiam-db, axiam-server and most axiam-api-rest binaries not yet run. Residuals: signed-in SAML ACS still provisions regardless of caller; unlink has no step-up; directory accounts without MFA exempt from step-up; SAML/Apple browser link not supported; the two new mail kinds have no tenant template override (the `email_template.kind` ASSERT was not widened).

> **U-BUNDLE TIER (2026-12-19).** Full tier for U-2b (`c5043be`), run on the U-bundle HEAD plus fix commit `c5961e6`. axiam-db: lib and 93 test binaries, 1247 passed, 0 failed. axiam-api-rest (`--no-default-features`): 2240 passed, 15 failed, all 15 in `federation_test`, SAML routes answering 404 with the `saml` feature off (environmental); `oauth2_login_hop_test` was rerun after a disk cleanup interrupted its build: 44 passed. axiam-server (`--no-default-features`): lib and 28 test binaries, 383 passed, 0 failed. axiam-amqp `mail_consumer_test`: 17 passed, 0 failed after the fix. fmt and clippy `-D warnings` clean on axiam-auth and axiam-amqp. Two regressions found and fixed in `c5961e6`: since U-5 (`7b37047`) moved the activation-mail builder to `axiam_auth::verification::verification_mail`, `mail_consumer_test`'s `publisher_site` table still pointed EmailVerification at the REST handler, so `each_mail_type_has_exactly_one_production_publisher` and `every_publisher_still_sends_the_keys_it_is_credited_with` failed. The table now names `crates/axiam-auth/src/verification.rs`, and that file uses the short `MailType` path the source scan looks for (behaviour-neutral). No assertion was weakened. All nine `MailType` variants have exactly one production publisher.

> **U-BUNDLE REVIEW GATE (2026-12-19).** All review findings are fixed in signed commit `4103e61` (`fix(security): U-bundle review follow-ups (U-1, U-2a, U-2b)`), each test-first with the failure observed on the unfixed code. Maintainer decisions applied: directory accounts link only after a directory-bind password check; the signed-in SAML ACS links to the caller; group names are gated on `groups:get`.
>
> - **H1/M1:** every link path (legacy OIDC pair, `/start`, `/native`, signed-in SAML pair) requires a console sign-in (client and device tokens get 403) and a link step-up: password for local accounts, a directory bind for directory accounts (no MFA exemption), 403 for federated-only accounts until they set a password. That a directory account disabled after linking keeps its links is a documented residual.
> - **M2:** forced re-authentication at the provider (`max_age=0`, plus an account chooser for Google and GitHub) and a fresh-upstream check at completion. The linked external account is returned, shown, mailed and audited.
> - **L1:** direct and inherited assignments are read separately (`get_user_role_assignments_by_source`).
> - **L2:** `group_id`/`group_name` only for callers holding `groups:get`.
> - **L3:** unlink requires the step-up and sends a `federation_unlinked` mail; the federated-only marker is the server-written `user.federation_provisioned_at` (migration v128, additive, in the personal-data inventory, erased); the admin unlink is audited.
> - **L4:** SPA-origin check; the server generates and returns the state, and the caller's `state` is ignored.
> - **L5:** the signed-in SAML ACS links to the caller only, with a single-use InResponseTo issued to that caller, ForceAuthn, 409 if linked elsewhere, and never provisions.
> - **L6:** a unique fallback username on a username-only collision. **L7:** the invitation is consumed after a successful start. **L8:** 5 invitations per target per day (429); earlier unused ones are revoked.
>
> FULL tier: core, db (lib + 92), auth, federation (both feature sets), email, amqp all pass; api-rest `--no-default-features` lib + 124 binaries pass except the 15 known `saml_*` failures in `federation_test`; axiam-server with default features (SAML on, libxml2 present) lib + 28 binaries pass; SAML-feature api-rest runs: account-link 35/35, `federation_test` 87/87, `rate_limit_principal_test` 22/22, `sec095` 10/10. fmt, clippy `-D warnings` (both feature sets), layering, spec digest and management registry, vitest 2564/2564, tsc and oxlint pass. Tests rewritten to the secure expectation: two `rate_limit_principal_test` cases (now 403), the `federation_test` empty-state case (now 400), three SAML authn-request tests (now send `current_password`), the personal-data fragment snapshot. OpenAPI regenerated (additive) and CONTRACT §38 updated; the SDK re-sync follows in the 1.73 bump. Residuals: see above, plus no re-auth parameter on the native link, no `auth_time` from OAuth2 providers (T-493), the legacy `metadata.provisioned_by` marker still counts (stricter only).

#### SB-16

> **SB-16 EXECUTED (2026-12-20).** Commit `e61fd71`, issue [#952](https://github.com/ilpanich/axiam/issues/952). **Reproduced.** Observed on unfixed code (`uma_test`, 4 failed, 25 passed): the uma-ticket grant returned 200 instead of 400 for a `claim_token` whose session was invalidated, for a locked account's token, and for a client-credentials token whose `sub` is a user UUID; the minted RPT carried no `sid`. Shipped: `handle_uma_ticket`, after the tenant check and before the ticket is consumed, refuses with `invalid_grant` a `claim_token` that is not a user token, whose session (`sid`, else `jti`) is not live per `session_validator`, or whose account fails `account_may_act` (other read errors give `server_error`). `issue_rpt` takes the session id and stamps it as `sid`, so the RPT introspects inactive as soon as the session ends. Docs: `docs/api/uma.md`, CHANGELOG. OpenAPI unchanged. Tests: four new in `uma_test` plus an axiam-auth unit test; none rewritten. After the fix `uma_test` 29/29. FULL tier: axiam-auth lib 304 and 19 binaries pass; axiam-api-rest `--no-default-features` lib and 124 binaries pass except the 15 known SAML-route failures in `federation_test` (feature off in this run); axiam-server lib 187 and 28 binaries pass; fmt and clippy `-D warnings` clean. Not anticipated by the plan: `issue_rpt` needed a new parameter (internal signature, no wire field); sessions are invalidated, not deleted; disk pressure during the api-rest tier.

#### SB-17

> **SB-17 EXECUTED (2026-12-20).** Commit `c6feec2`, issue [#953](https://github.com/ilpanich/axiam/issues/953). **Reproduced.** Observed on unfixed code: the new test panicked with "UMA PAT: a replayed proof must be refused", because `ProtectionApiToken` admitted a proof whose `jti` the replay guard had already seen. Shipped: `ProtectionApiToken::from_request` (`handlers/uma.rs`) and `SsfReceiverToken::from_request` (`handlers/ssf.rs`) await a new `extractors::auth::record_pending_dpop_proof`, which wraps the existing `record_verified_proof` and the registered `DpopReplayGuard`; it runs after token extraction and before the tenant check, fails closed when no guard is registered, and is a no-op for unbound tokens. Test: `extractors::auth::tests::a_dpop_proof_is_single_use_on_the_uma_pat_and_ssf_receiver_extractors` (replay refused with a `Refused` verdict, first use admitted and second refused, no guard refused, unbound token unaffected). None rewritten. LIGHT tier (`--no-default-features`): axiam-api-rest lib 346 passed, `ssf_test` 60, `uma_test` 29, scoped fmt and clippy clean; the wider binaries run in the end gate. OpenAPI unchanged. Not anticipated by the plan: the validation is extractor-level rather than an end-to-end HTTP replay, because `uma_test` and `ssf_test` have no DPoP proof infrastructure; the extractor test drives the real extractors with a stashed proof and the real replay contract.

#### SB-18

> **SB-18 EXECUTED (2026-12-20).** Commit `6c0a70a`, issue [#954](https://github.com/ilpanich/axiam/issues/954). **Reproduced**, fixed per D-3. Observed on unfixed code (10 new tests failed across `external_token_exchange_test`, `token_exchange_test`, `device_flow_test`, `uma_test`): each vetoing reactor still got 200 with a token (the device grant also issued a refresh token), the gate saw no event (`[]` instead of `["login.post_auth","token.pre_issue"]` on the external exchange), and enrichment claims never reached the token. Shipped: `token.pre_issue` now runs on every OAuth2 grant that mints an access token; token exchange (both paths), the device grant and the UMA ticket grant were added (authorization_code, refresh, client_credentials, CIBA and provider-id-token already had it). `login.post_auth` also fires on the external exchange, after the partner token verifies and the user resolves and before any token exists; a `require_mfa` demand is refused. A veto answers the generic `invalid_grant` and is audited (`oauth2.token_exchange.reactor_refused`); the caller's IP and user agent reach the reactor (`ExchangeOrigin`). One shared function per hook (`run_pre_issue_gate`, `login_post_auth_verdict`). Docs: CONTRACT §22.5 (informative paragraph, no version bump), `docs/admin/reactors.md`, four API docs, the website integrate section. No OpenAPI change. Tests: 10 new, none rewritten; after the fix the four binaries pass (32, 33, 47, 31). FULL tier: axiam-auth 570, axiam-oauth2 925, axiam-federation 222, axiam-api-rest 2313 across 125 binaries (only the 15 known SAML-route failures in `federation_test`, feature off), axiam-server 383; fmt and clippy clean. After a late clippy-driven refactor of the RPT builder (`rpt_spec`), only axiam-auth lib, the four touched REST binaries, fmt and clippy were re-run. Not run: axiam-api-grpc tests, frontend and website tests (the website edit is a string). Not anticipated by the plan: the exchange service has no `AuthService`, so the login hook became free functions and the resolver carries `username` and `mfa_enabled`; the UMA ticket and device code are already spent when the veto runs; first-party `/auth/login`, `/auth/refresh` and the mTLS device sign-in mint tokens outside the OAuth2 grants and still do not fire `token.pre_issue` (documented, left for the maintainer).

#### SB-19

> **SB-19 EXECUTED (2026-12-20).** Commit `cc25f76`, issue [#955](https://github.com/ilpanich/axiam/issues/955). **Reproduced.** Observed on unfixed code (`federation_test n18_`, 2 of 4 failed): a PUT moving an OIDC config's `metadata_url`, and one moving an OAuth2 config's `token_endpoint`, to `https://attacker.example.net/...` without `client_secret` both returned 200, storing the new URL and keeping the secret. Shipped: `handlers/federation.rs` `update` answers 400, naming the field, when a non-SAML config's `metadata_url` or `token_endpoint` changes to a different non-null value and `client_secret` is not in the same request; an unchanged re-sent value, clearing a field, and updates moving neither endpoint still work without it. The admin edit form (`FederationPage.tsx`) enforces the same rule client-side. No OpenAPI, CONTRACT or SDK change (the 400 is not yet in the utoipa annotation). Tests: four `n18_*` tests in `federation_test.rs` and one in `FederationPage.test.tsx`; none rewritten. LIGHT tier (`--no-default-features`): `federation_test` 73 passed and the 15 known SAML-route failures; `federation_login_providers_test` 58, `federation_account_link_test` 29, `federation_first_time_sso_test` 14; scoped fmt and clippy clean; vitest 2565/2565, tsc and oxlint clean. Not anticipated by the plan: Apple-style configs that mint their client-secret JWT from a stored key are not specially handled; the OIDC token endpoint comes only from discovery, so `token_endpoint` matters only for OAuth2 configs.

#### SB-20

> **SB-20 EXECUTED (2026-12-20).** Commit `5ed892c`, issue [#956](https://github.com/ilpanich/axiam/issues/956). **Reproduced (both halves).** Observed on unfixed code (`client_auth = required`, curated `client_ca_path`, real in-memory TLS 1.3 handshakes): after `reload_trust_anchors(<flagged CA>)` the curated leaf failed with `InvalidCertificate(UnknownIssuer)` and the flagged CA's leaf was admitted; after `reload_trust_anchors("")` (`Ok(Some(0))`) an anonymous client completed the handshake. Shipped (`tls.rs`, `mtls_anchors.rs`): the live verifier records at build time whether the listener uses an operator-curated `client_ca_path` (set, and not `mtls_anchors::bundle_path`); a reload re-reads that file, as boot and the gRPC listener do, instead of installing the database set; an empty or unreadable file is refused and the anchors kept. `ReloadableClientCertVerifier::replace` refuses an empty set under `Required`. Listeners on the flagged-CA bundle behave as before. **Deviation from the plan's wording:** the plan says "merges with"; the executor re-reads instead, because a runtime-only merge diverges from what the next boot loads, and a boot-time merge would add database rows to a bundle the config docs say is kept exactly as configured. The plan's requirement "never replaces" is met. Docs: `docs/pki/README.md` and doc comments. No OpenAPI, CONTRACT or config-format change. Tests: new binary `tests/mtls_anchor_reload_operator_bundle.rs` (own process, because `LIVE_VERIFIER` is a set-once global), plus two lib tests; none rewritten. FULL tier (`--no-default-features`): axiam-server lib 189 and all 30 integration binaries pass; fmt and clippy `--all-targets -D warnings` clean. Not run: the SAML-feature build, doctests. Residuals: with a curated path the flag endpoint's "now in the trust store" message can overstate; under `required` without an operator path, un-flagging the last CA is now refused, but the next boot still refuses to start (older behaviour); an operator `CLIENT_CA_PATH` equal to the default bundle path is still overwritten (older behaviour). The single-replica reload residual is not worsened.

#### SB-21

> **SB-21 EXECUTED (2026-12-20).** Commit `1c940c1`, issue [#957](https://github.com/ilpanich/axiam/issues/957). **Local half reproduced; Vault half `blocked: no Vault binary`.** Observed on unfixed code (fix stashed): `sign_csr_test::a_csr_carrying_any_extension_outside_the_allow_list_is_refused` failed with `authorityInfoAccess (1.3.6.1.5.5.7.1.1): a CSR carrying it was signed`; the loop stops at the first failure, so the CRLDP, AD SID and private-OID cases were not individually observed failing. Whether Vault `sign-verbatim` copies such extensions into the leaf is unmeasured (no emulation, no guess). Shipped: `inspect_csr` (`ca.rs`) allow-lists requested extensions to `basicConstraints` (neutralised by both custodians), reads every `extensionRequest` attribute (`x509-parser` reads only the first), and names each refused extension. `parse_issued_leaf` (`cert.rs`) refuses an issued certificate that is a CA or carries an extension outside {BC, KU, EKU, SAN, SKI, AKI, CRLDP, AIA, certificatePolicies}, on both custodians; this leaf-profile list is inferred, not measured against Vault, so it fails closed if real Vault output carries another extension. Docs: `docs/pki/README.md`, the `sign_csr` doc comment. No OpenAPI or CONTRACT change; behaviour change: `sign-csr` answers 400 for any CSR extension other than `basicConstraints`. Tests: the new `sign_csr_test` case (AIA, AD SID, private OID, CRLDP; hand-built DER because rcgen cannot emit CRLDP or AIA in a CSR) and a `cert.rs` unit test; none rewritten. LIGHT tier: axiam-pki lib 155 passed (1 previously ignored), `sign_csr_test` 33, `vault_pki_test` 34; fmt and clippy clean. Owner-side: measure Vault's `sign-verbatim` output and confirm the leaf-profile list.

#### SB-22

> **SB-22 EXECUTED (2026-12-20).** Commit `41aee5a`, issue [#958](https://github.com/ilpanich/axiam/issues/958). **Reproduced.** Observed on unfixed code (`scim_group_patch_bounds_test`, 3 of 5 failed): a ~100 KiB Group PATCH (2,000 member removes), 1,001 member removes and 101 operations were all accepted with 200 (the 101st operation applied, displayName "n100"). Shipped (`axiam-scim`): a 64 KiB JSON limit on `/scim/v2`, matching `/api/v1` (413, `scimType: tooLarge`, SCIM envelope via a custom `JsonConfig` error handler); a Group PATCH cap of 100 operations and 1,000 member changes counted before deduplication (400 `tooMany`, nothing applied); deduplication of member ids before database work (last action wins, a bare remove/replace resets earlier member actions). Documented under "Request limits" in `docs/api/scim-provisioning.md`; not advertised in ServiceProviderConfig, which has no standard field for it. No OpenAPI or CONTRACT change. Tests: new `scim_group_patch_bounds_test` (5) and 2 unit tests in `patch.rs`; none rewritten. Bounds asserted by body size and counts, not by a counting double. LIGHT tier (`--no-default-features`): axiam-scim lib 97, bounds 5, `scim_open_lock_report_test` 7, `scim_groups_cache_flush_test` 4, `contract_test` 37, `scim_rate_limit_test` 3; fmt and clippy clean. The caps were not checked against Okta's or Entra's actual batch sizes.

> **WAVE-5 REVIEW GATE (2026-12-20).** EXECUTED in 5e43ea3 (one signed commit). F1–F9 closed test-first; every new or rewritten test was observed failing on the unfixed code:
> - **F1:** an RPT is refused as a REST user credential by both extractors and `admissible_session`; it keeps `sid`, and introspection ends with the session.
> - **F2:** same-domain token exchange applies N3 to user subject and actor tokens (user kind → live session → `account_may_act`, one generic `invalid_grant`, audited); the exchanged token carries the subject's `sid` and stays refused by ConsoleSignIn. New internal seam `axiam_oauth2::token_exchange::SubjectLiveness` (no wire change).
> - **F3 / SB-21:** the CSR allow-list adds a key-bound SKI (SHA-1 or SHA-256/160 of the key; template OIDs still refused); the leaf profile stays strict and adds Freshest CRL; a refused Vault leaf is revoked through the existing `revoke_signed`; the local paths assert the profile.
> - **F4 / SB-20:** an operator `CLIENT_CA_PATH` at the default bundle path is never written (`ClientCaOrigin`, `build_rustls_server_config_with_origin`); an empty set under `required` installs reject-all at runtime (boot still refuses to start, documented); a gRPC reload runs regardless of REST, with errors combined.
> - **F5:** one claim_token `error_description`, each refusal audited, no repository text echoed.
> - **F6 / SB-19:** moving `userinfo_endpoint` requires `client_secret` (API and admin form); the 400 is in OpenAPI (spec, digest and registry regenerated).
> - **F7:** reactors.md corrected. **F8:** CHANGELOG entries for SB-19 to SB-22. **F9:** the SCIM 413 has no scimType.
>
> FULL tier: scim 258; pki 392 with 1 failure, `crl_test::a_deleted_tenants_certificates_stay_on_the_crl_until_they_expire`, caused by this round's wave-4 follow-up ba3d2dd (tenant creation now requires a saved organization; the fixture never saves one) — to be fixed in the end gate; oauth2 925; api-rest 2327 (15 known SAML-off route failures); server lib 190 plus 30 binaries; frontend 2566; fmt and clippy clean. Not run: SAML-on build, doctests, untouched crates (covered by the end gate).
>
> Residuals carried to the next round: exchanged tokens are admitted on /api/v1 like code-grant tokens; an RPT can still be a claim_token or subject_token (it carries `sid`); SKI acceptance is key-derived only; the Vault leaf profile is unmeasured against real Vault; F1 not examined on gRPC and AMQP; F7 doc corrections not independently re-verified.

> **END GATE (2026-12-21).** Merge `5fb4bb1` brings origin/main (contract 1.72/1.73, SonarQube handler and purge-unit refactors) into the branch. CONTRACT and contractAnchors conflicts were resolved by keeping main's 1.73 text, §6.3 and §34.17 alongside every section this branch added; main renumbered no existing section. §38 is relabelled "pending 1.74" (contract, docs, CHANGELOG, registry reasons); the contract anchors and the website API index were regenerated (the index had been stale on this branch). One semantic conflict was fixed: main's `enabled_opaque` dropped the effective settings that SB-10's OPAQUE lockout metering reads, so it now returns the whole `SecuritySettings` (one read serves both uses, as before main's extraction). A per-file check of auth, ca_certificates, email_config, federation, mod, oauth2, oauth2_clients, opaque, organizations, roles, settings, tenants, users, cleanup.rs, mtls_anchors.rs and six workflows found every line this branch added still present and no removed handler or check reintroduced. Spec unchanged, digest `sha256:95142398…a785`; registry (205 operations), layering, website lint/tsc/`docSectionsAreComplete` pass.
>
> Full tiers pass: core 606, db 1248, auth 571, authz 223, oauth2 925, federation 435, scim 258, pki 393, email 72, audit 102, directory 291, amqp 340, api-grpc 136 plus the client-feature tests, api-rest without default features 2327 across 126 binaries (the 15 known `saml_*` cases fail only with SAML off; with SAML on, `federation_test` 92/92 and account-link 35/35), server without default features (lib, doc and 30 binaries). Workspace clippy `-D warnings` and fmt pass; frontend vitest 2566/2566, tsc and oxlint pass. Not run: clippy and full api-rest/server tiers with SAML on, Playwright e2e.
>
> Fixes in `4a95b43` are test fixtures only, made stale by this branch's own SB-13 L1, SB-03 and SB-14 M2a changes: `crl_test` saves its organization; the gRPC message-cap test names a seeded tenant; the gRPC UserInfo status test checks each tombstone status on its own account. No assertion weakened, no production code changed.

### 5.8 Out-of-plan items (approved 2026-12-17)

The review gates of waves 6 and 7 found five items outside the plan. The maintainer approved fixing them in this session:

- **O-1:** a tag-on-main gate on the docs workflows of the C, C++, Kotlin and Swift SDKs; manual runs from `main` only.
- **O-2:** a static C runtime for the Windows OPAQUE FFI DLL, scoped to the Windows MSVC target, with a CI step that fails the build if the DLL imports the VC++ runtime (axiam `a137795`, `46e729a`).
- **O-3:** the Swift release job never prints the CocoaPods token (hardening; it was never echoed). The C and C++ attestation jobs run under a `release` environment.
- **O-4:** the Java and Kotlin PR signing gate no longer makes assertions that check nothing.
- **O-5:** the Python OPAQUE loader treats Cygwin and MSYS like Windows.

**SB-30 decision (2026-12-17):** the maintainer chose to keep the breaking `Consumer::consume` signature. The next PHP SDK release is a major version.

**O-6 (2026-12-17, maintainer request):** the docs publish job of the C, C++, Kotlin and Swift SDKs runs under a `docs` environment (c `66c6acf`, cpp `7022398`, kotlin `ccf0d24`, swift `d18c4bb`). Reviewers and the `v*`/`main` deployment rule are hosted settings.

**Execution decisions (2026-12-17, maintainer):**

- **D-SPEED:** no `cargo clean` between lead tasks SB-08 to SB-22 unless free disk drops below about 12 GB. Every lead still runs its validation test on unfixed code.
- **Tiered testing.** FULL (every lib and integration test binary of each touched crate, scoped clippy and fmt): SB-08, SB-09, SB-10, SB-13, SB-14, SB-16, SB-18, SB-20. LIGHT (validation test, the fix's tests, the nearest test binary, scoped clippy and fmt): SB-11, SB-12, SB-15, SB-17, SB-19, SB-21, SB-22. After SB-22, an end gate runs the full tests of crates touched only by LIGHT tasks, plus workspace clippy.
- **One pull request for `ilpanich/axiam`,** opened after SB-22, the end gate and the wrap-up. The session branch is pushed after each task; review gates stay per wave.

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

> **WRAP-UP EXECUTED (2026-12-21), items 3–6.**
> - **Item 3, threat model (model 2.48.0).** T-530 … T-555 enter Mitigated, one per confirmed finding C2–C6, per server lead that reproduced (SB-08 … SB-22; SB-14 has one entry per lead, N12, N13 and N14) and per out-of-plan security item (O-7/O-7b/O-7c together, U-5, the U-bundle account linking, wave-5 F1 and F2). C1 is the amendment of T-204 made in `85814d8`; N5 amends T-178. Each entry names the fix, the test that failed on the unfixed code, and the residual. Written to `ThreatDragonModels/Axiam/Axiam.json`, `threat-model-stride.md` (sections, §7 coverage and a 2.48.0 pass paragraph) and `threat-modeling-and-security.md` (a dated note); `website/src/threatModel.ts` and `threatModelSummary.ts` regenerated: 555 threats, 524 mitigated, 21 open, 10 not applicable. The release-pipeline and SDK leads (N6, N8 to N11, N20 to N22, N26, N27) got no new entry at 2.48.0; the wave-6 follow-up amended T-148 for N11. **Completed at model 2.49.0 (2026-12-21, follow-up commit):** T-556 (N9), T-557 (N8, **Open** until the hosted `production` environment protection, the moved `DOCKERHUB_TOKEN` and a `v*` tag ruleset are confirmed), T-558 (N20), T-559 (N21), T-560 (N6), T-561 (N22) and T-562 (N26/N27) enter, and T-148 is amended for N10 and N11 without a status change: 562 threats, 530 mitigated, 22 open, 10 not applicable. The same commit adds the round's `CHANGELOG.md` entries and commits the hardening triage as [`security-audit-2026-12-16-hardening-triage.md`](security-audit-2026-12-16-hardening-triage.md).
> - **Item 4, upgrade notes.** `docs/deployment/README.md` gains "Upgrading to the release with the 2026-12 security-audit fixes": the three notes listed above and every other behaviour-breaking change of the round, by area, among them the contract 1.74 items and the wave-5 notes (an RPT is `401` on `/api/v1`; exchange of a logged-out or locked user's token is refused; the sign-csr SKI rule; a refused `vault_pki` leaf is revoked; a `CLIENT_CA_PATH` at the default path is no longer overwritten; `required` with the last CA un-flagged refuses every client; moving `userinfo_endpoint` needs `client_secret`; the SCIM 413 has no `scimType`). No earlier executor had added a note to that section; the round's earlier edits to that file (Docker Hub credential, gRPC reload) stay where they were.
> - **Item 5.** The lead outcome table is at the head of this document.
> - **Item 6.** Status set to `EXECUTED`; the report's §3 carries a dated note marking C1–C6 fixed, with commits.
> - **Item 2** is open at the time of this record: the `ilpanich/axiam` pull request closes #929–#937, #939–#943 and #947–#958; the Go SDK issues #125 and #126 and the SDK lead issues (c-sdk #99, swift-sdk #99, php-sdk #101, #102) are already closed by their repositories' merged pull requests.

## 7. Out of scope

The hardening batches the maintainer approved on 2026-12-20, the contract items for the next contract version (1.75) and this round's residual gaps are planned in [`security-next-round-plan.md`](security-next-round-plan.md), a draft for the maintainer to review.

- **The eight deferred coverage units** (report §6): audit work, not
  development.
- **Hardening notes.**
