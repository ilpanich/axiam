# Second security audit: AXIAM server and the eleven client SDKs (2026-12-16)

**Method.** This run follows the security-audit skill in full audit mode, a defensive audit grounded in source code:
- reconnaissance;
- three coverage-led hunting waves over a deterministic coverage ledger, each followed by a post-wave coverage critic;
- a distinct final-clean coverage critic;
- independent Phase 3 validation of every candidate by a verifier that did not hunt it;
- schema-validated findings (`validate-findings.cjs`, `validate-coverage-ledger.cjs`);
- Phase 5: a second, fresh verifier re-checked every retained record against current source.

The first audit (`security-audit-2026-11-14.md`) stopped before the final-clean critic and Phase 5. This run completed all six phases.

**Execution policy.** The run was *sandboxed source-and-local-only*:
- No deployed endpoint, registry, IdP, broker, Vault or shared service was contacted.
- Target code ran only inside `bin/sandbox.sh`:
  - user, network, mount and PID namespaces, loopback only;
  - read-only root with `/root` and `/dev/shm` masked;
  - a 512 MiB tmpfs scratch per agent as the only writable path;
  - an `env -i` allowlist;
  - `prlimit` limits: 4 GiB address space, 256 processes, 64 MiB file size, CPU equal to wall time;
  - a wall clock of at most 600 s.
- Evidence was promoted by a parent-side, descriptor-based, no-follow helper, limited to 1 MiB per file and 4 MiB per agent.
- All data was dummy: dummy principals, keys and tenants.

**Run artifacts.** All run artifacts live outside the repository, in `/root/security-audit-skill/axiam/run-1/`. That container path is ephemeral and is not committed. It holds:
- `findings.json`: 34 records, schema-valid;
- `coverage-ledger.json`: 62 units, valid;
- `run-metadata.json` and `architecture.md`;
- `REPORT.md`, `FINDINGS-DETAIL.md` and `NEEDS-VALIDATION.md`;
- `agents/*/artifacts/evidence/`: the local reproductions.

This document is the human-readable report. Everything below the summary sections is derived mechanically from the final records and the ledger.

> **Run status: `complete`, with a disclosed coverage gap.**
>
> **What is complete:**
> - Every candidate has a final disposition.
> - Every retained record passed **two** independent verifications: Phase 3 and Phase 5.
> - One Phase 5 change was material: the Go login-CSRF severity went from medium to low. A third, fresh verifier confirmed it before it was applied.
>
> **What is not covered:** eight ledger units are **deferred** and carry **no coverage claim**.
> - Five were accepted by the post-wave-3 critic and three by the final-clean critic.
> - The 72-invocation budget could not fund another hunter wave together with the critics and validation it requires.
> - They are listed in §6 and are the first thing to audit next.

## 1. Scope, sources and limits

| Item | Value |
|---|---|
| Profile | `standard`. The budget started at 48 agent invocations and was raised to 72 with your approval; 63 were used. Breakdown: 4 recon, 30 hunters (20 + 6 + 4 in three waves), 4 critics (three post-wave and one final-clean), 9 Phase 3 verifiers, 15 Phase 5 verifiers, and 1 fresh re-verifier for the material Phase 5 change. |
| Server | `ilpanich/axiam` @ `4833ffd` (clean): 19 crates plus `frontend/`, `website/`, `.github/workflows`, `docker/` and `k8s/`. That is 519 files and about 68 k lines changed since the first audit's `45851a3`. |
| SDKs (all clean) | rust `341e65f`, go `0d7ba75`, typescript `c81efa2`, python `86f8954`, java `1a65374`, kotlin `541f9b9`, csharp `5892986`, php `4e6cc66`, swift `c6fc6c6`, c `f782017`, cplusplus `6c0cef5` |
| Prior runs | The first audit's ledger and `findings.json` were in another container and are not available, so every unit starts with `prior_status: none`. The prose report and the executed fix plan (SA-01…SA-50) were used as priority input. All 28 prior records (C1–C7, N1–N21) and the 14 units deferred in that run were seeded as current revalidation work; §2a gives the result. |
| Biggest evidentiary limit | The limit is unchanged from the first audit. There is no cargo registry, and fetching dependencies is prohibited, so **no workspace crate can be built or tested end to end**. The same applies to SurrealDB, Vault, RabbitMQ and the SDKs' third-party packages (php-jwt, php-amqplib, jwx, Swift). A server-side claim therefore becomes `confirmed` only when the decisive logic could be extracted verbatim into a std-only harness; otherwise it is `needs_validation` with a concrete local test plan. |
| Execution incident | One wave-1 hunter ran `go version` outside the sandbox, inside the Go SDK checkout. That triggered the Go command's automatic toolchain download (official go1.26.0). No target code ran outside the sandbox and no AXIAM or target service was contacted. The sandbox already forces `GOTOOLCHAIN=local`. |

## 2. Security posture in one paragraph

The fix plan from the first audit has landed:
- All 28 earlier records were revalidated against current source. Every one is fixed on the path that was reported; see §2a.
- The server's core controls held under a second, more targeted look and were closed as **covered** without findings:
  - the edge middleware;
  - the authorization decision path and its caches;
  - the OAuth2 token, browser and UMA endpoints;
  - the outbound SSRF guard;
  - federated sign-in;
  - the AMQP and gRPC transports;
  - the deployment profiles and the admin console.

**What remains on the server** falls into four groups:
1. **What a grant authorizes**, rather than whether a guard is present. The X-Axiam-Tenant header selects the tenant in which an organization operator's permission is checked, not the tenant it acts on (C1, medium). An organization-wide CA list bypasses the per-tenant binding added by SA-02 (C2).
2. **Lifecycle residue after a delete or erasure:**
   - tombstoned tenants re-admit service-account tokens (C3);
   - organization delete removes only the row (N2);
   - OPAQUE records and SCIM tokens survive user deletion and Art. 17 erasure (N12–N14);
   - audit pseudonymisation is limited to the home tenant (N15).
3. **Secondary credential and assurance paths** that do not apply the main control:
   - recovery-address change and MFA replacement need only a session (N1);
   - uma-ticket ignores session revocation (N3);
   - the federated MFA carve-out also applies to local login (N4);
   - OPAQUE `login/start` lets guesses be tested without counting (N5);
   - DPoP proofs are not single-use on two extractors (N16).
4. **Release-pipeline identity:** a signing identity not bound to a protected ref, and a shadowable `origin/main` gate (N8–N11).

**In the SDKs**, the primitives are sound everywhere. The remaining defects are in glue code that the 1.68 contract fix did not reach:
- the Go login glue (C4, C5);
- the C and Swift guards, which lack §3a CSRF (N20, N21);
- PHP's DPoP `alg` handling and its plaintext AMQP consumer (N6, N22);
- bare-name loading of the OPAQUE native library on macOS and Windows (N26, N27).

### 2a. Revalidation of the first audit's records

| Prior record | Status now | Where checked |
|---|---|---|
| C1 bootstrap email replaces setup token | **Fixed.** The token is always required and the email is an additional restriction (`bootstrap.rs:326-334`). | h09 |
| C2 Go AMQP case-fold HMAC differential | **Fixed.** The handler sees only the verified bytes. The Java parallel and the server side also hold. | h16, h18, h11 |
| C3 dummy Argon2 parameters on login | **Fixed** for `/auth/login` (production parameters). A new sibling on password reset is N24 (inverted equalisation). | h09, v6 |
| C4 C++ `try_authenticate` throws | **Fixed.** 16 hostile headers gave no escaped throw. | h20 |
| C5 PHP/C# unknown-`kid` refetch | **Fixed.** A 60 s window, with failed refreshes counted. | h19 |
| C6 open `return_to` (Py/PHP/C#) | **Fixed** in those SDKs. The Go glue was outside contract 1.68's scope sentence and is now **C5**. | h17, h19, h16 |
| C7 login CSRF (six SDKs) | **Fixed** in the six SDKs. The Go glue is now **C4**. | h17–h19, h16 |
| N1 system audit partition | **Fixed.** Filtered by organization. | h02 |
| N2 shared unsigned authz response queue | **Fixed.** Signed, tenant-bound and correlation-bound (SA-15). | h11, h19 |
| N3 unsigned mail/webhook/SSF queues | **Fixed.** `InternalQueueGate` on every delivery (SA-14). | h11 |
| N4 gRPC `GetUser`/`ValidateCredentials` without RBAC | **Fixed** (SA-12). | h11 |
| N5 disabled service account on `/auth/device` | **Fixed** (SA-05). | h05, h12 |
| N6 `/oauth2/authorize` accepts client-minted token | **Fixed** (SA-04). | h07 |
| N7 OPAQUE record survives password reset | **Fixed** inside `update()`. The same omission on delete and erasure is N12/N13. | h09, h05, w2 |
| N8 org baseline writable by tenant admins | **Fixed.** Tenant overrides are ordered against the baseline. See C1 for the header-tenant variant. | h02 |
| N9 sibling-tenant audit export | **Fixed** on the reported path. It is still reachable through C1 when an operator holds tenant-scoped grants. | h02, v4 |
| N10 WebAuthn state JWT as access token | **Fixed.** Typed tokens and refusal of purpose tokens on every REST and gRPC decode path (SA-03). | h01, h11 |
| N11 erasure cancel re-activates | **Fixed.** The previous status is restored (SA-09). | h05 |
| N12 Kotlin guard without §3a CSRF | **Fixed** in Kotlin, TS, Python and Go. **Still open in C and Swift:** N20, N21. | h18, h20 |
| N13 SSRF pin bypassed via env proxy | **Fixed.** No environment proxy (SA-10). | h08 |
| N14 Rust SDK accepts purpose JWTs | **Fixed** (also checked in Go). | h16 |
| N15 `require_role` checks scopes | **Fixed** in Java, Kotlin and PHP. Go and C# also hold. | h16, h18, h19 |
| N16 tenant suspension not enforced | **Fixed** at every door (SA-13). Tombstoning re-admits service-account tokens: see C3. | h05 |
| N17 `release-opaque.yml` mutable refs, `npm@latest` | **Fixed** (SA-16). Residue: `website-link-check.yml:43` still uses a tag ref, with read-only scope and no secrets (hardening). | h14 |
| N18 dev compose pulls `ghcr.io/axiamhq` | **Fixed.** `ghcr.io/ilpanich/axiam/server:${AXIAM_IMAGE_TAG:-1.6.0}`. | post-wave-1 critic, parent |
| N19 SurrealDB root password in argv | **Fixed.** `SURREAL_USER`/`SURREAL_PASS` in every compose file and in the k8s StatefulSet. | h14, parent |
| N20 group member count without tenant predicate | **Fixed.** Both count queries bind `in.tenant_id` and `out.tenant_id` (`group.rs:626-630`, `:917-921`). | w3, parent |
| N21 SAML audience/recipient not mandatory | **Fixed** (SA-11). | h10 |

The first audit deferred 14 units:
- the Swift, C and C++ units;
- OAuth2 client authentication and DPoP replay;
- tombstoned-tenant credentials;
- client-minted tokens;
- pre-auth work balance;
- the Java AMQP consumer;
- the admin configuration handlers;
- SCIM token scope;
- the role-assignment ceiling.

All of them were hunted in wave 1 of this run. Their results are among the covered units and records below.

## 3. Confirmed findings

Each confirmed record has three things:
- a complete source trace;
- a bounded local observation, made by running the target's own logic verbatim inside the sandbox on dummy data;
- two independent verifications (Phase 3 and Phase 5).

| # | Severity | Title | Boundary | Observed result (local, dummy data) |
|---|---|---|---|---|
| C1 | **medium** | Org-scope guards check the permission in the `X-Axiam-Tenant` tenant, so a grant restricted to one tenant authorizes acts on other tenants and on the organization | Org operator with a tenant-scoped grant → sibling tenant and organization | `super-admin[A] + viewer[B]` with header A: `export_audit(B)` and a signing CA for B are **allowed**; with header B both are denied. Adding an unscoped viewer, header A also allows tenant create and the org settings PUT. |
| C2 | low | The organization CA list and get routes expose sibling tenants' signing CAs to any tenant principal of the organization | Tenant A viewer → tenant B's signing-CA metadata (subject, chain, Vault `key_locator`) | `GET …/tenants/B/signing-cas` → 403, but `GET …/ca-certificates` → 200 with tenant B's signing CA. No private key is exposed. |
| C3 | low | A deleted tenant's service-account access tokens keep working, though suspending the tenant stops them | Service-account token of a tombstoned tenant → M2M management routes | `TenantAdmission`: suspended → `TenantSuspended`; tombstoned (from Suspended or Active) → **admitted**. The window ends at token expiry (900 s by default) or at purge. |
| C4 | low | Go SDK login glue does not bind the OIDC callback to the browser that started the login (login CSRF, as in the first audit's C7) | Attacker's own AXIAM account → victim's browser signed in as the attacker | The cookie-less victim callback → 200, one code exchange, `OnSuccess` for the attacker's sub. Reproduced twice, with independent harnesses. Rated low after Phase 5, matching the calibration of the six sibling SDKs. |
| C5 | low | Go SDK login glue redirects to an unvalidated `return_to` after sign-in (open redirect, as in the first audit's C6) | Phishing link → off-origin redirect after a genuine sign-in | 302 to `https://evil.example/x`, `//evil.example/x` and `/\evil.example`. The control redirects to `/dashboard`. |
| C6 | low | RFC 7592 update lets an anonymously registered client add the CIBA grant after the tenant tightens to `initial_access_token` mode | Holder of an anonymous-era registration access token → CIBA channel against any tenant user | A verbatim `grant_refusal` and `gate` harness: a POST naming CIBA without an IAT is refused, but a PUT with only the RAT adding CIBA (poll mode) → `Ok`, and the stored grants include CIBA. |

Where a record title or text mentions C6, C7, N7 or N12 *of the first audit*, those are the 2026-11-14 identifiers (for example C4's title ends “login CSRF, C7”); this report's own numbering is C1–C6, N1–N27 and R1.

> **Fixed (note added 2026-12-21; the records above are unchanged).** All six
> confirmed findings are fixed, each with a regression test observed failing on
> the unfixed code; the record per finding is the `EXECUTED` block in
> [`security-audit-2026-12-16-fix-plan.md`](security-audit-2026-12-16-fix-plan.md).
> - **C1** (ilpanich/axiam#929): `85814d8`.
> - **C2** (#930): `9266445`, wave-1 review follow-up `d313943`.
> - **C3** (#931): `0a2ffa6`, wave-1 review follow-up `d313943`.
> - **C4** (ilpanich/axiam-go-sdk#125): go-sdk `054c2c8`, after the contract 1.72 correction of §12.8 in axiam `fee27d2`.
> - **C5** (ilpanich/axiam-go-sdk#126): go-sdk `a45a0e8`.
> - **C6** (#932): `bff6d26`.
>
> The lead outcomes (N1–N27) are tabulated at the head of the fix plan.

## 4. Needs validation (no severity)

Each lead below has a source trace that was verified twice and an exact blocker. Most are blocked because the Rust workspace, SurrealDB or a third-party package cannot be built or run here, or because a hosted or deployment fact decides the outcome. The order is my suggested priority for you: how much the boundary is worth, and how much of the chain is already established. It is not a severity.

| Priority | Lead | Why it matters | Decisive blocker |
|---|---|---|---|
| N1 | **A console session alone can redirect password recovery to an unverified address and replace TOTP** | A hijacked session (the T-04-21 threat) becomes durable account takeover, although `change_password` requires the current password for exactly this reason. | End-to-end run, and your stance on session-only email and MFA changes. |
| N2 | **Deleting an organization removes only its row** | Its tenants, users, service accounts, mTLS devices and CA trust anchors stay live, while the console stops showing them. | The intended semantics of organization delete (refuse, or cascade), plus an integration run. |
| N3 | **uma-ticket accepts a `claim_token` whose session is revoked**, and the RPT introspects active | Logout, password reset or admin revocation does not stop RPT minting for up to 15 minutes, and the RPT carries no `sid`. | Resource-server reliance on RPTs, plus an end-to-end run. |
| N4 | **Enforced MFA is waived for local password login of any federation-linked account** | The carve-out depends on the account having a federation link, not on the current sign-in being federated, so a provisioned password gives a single-factor session. | Whether deployments set passwords through SCIM PATCH. |
| N5 | **OPAQUE `login/start` lets guesses be tested with no lockout** | The client learns the result from KE2 alone, and failures are counted only at `finish`. A locked account still gets its record. | Build of the OPAQUE stack. Applies only when OPAQUE is enabled. |
| N6 | **PHP SDK DPoP: the proof's `jwk.alg` may select HS256** | Would defeat the DPoP sender constraint with public key material. | php-jwt ^7.2 behaviour (not installable offline). |
| N7 | **vault_pki `sign-verbatim` may copy CRLDP, AIA and private OIDs from a tenant admin's CSR** | Revocation pointers and identity extensions chosen by the attacker, in a leaf under the organization root. The two custodians produce different certificates. | Vault 1.18 behaviour (dev-server test). |
| N8 | **Release signing identity and Docker Hub secret are not bound to a protected ref** | Anyone who can push a branch or tag with `release.yml` changes gets the documented signing identity and the packages token. | Hosted rulesets, roles and package settings. |
| N9 | **The `verify-tag-on-main` gate resolves the ambiguous ref `origin/main`** | A tag named `origin/main` lets an off-main release tag pass. Reproduced locally on the gate scripts. | Whether GitHub accepts such a tag; hosted rulesets. |
| N10 | **Go, PHP and Swift publish on tag push, whatever `verify-tag-on-main` says** | A red gate cannot withdraw a Packagist, proxy.golang.org or SwiftPM version. | Hosted tag rulesets. |
| N11 | **Documented Java and Kotlin provenance check accepts any workflow and ref, including same-repo PR jobs** | A keyless PR signature passes the consumer check. | Sigstore SAN format; hosted roles. |
| N12 | **Admin user delete leaves the OPAQUE record**, which a later status write re-enables | A password equivalent survives deletion; this is a sibling of the first audit's N7. | Integration run. |
| N13 | **The Art. 17 purge writes the erasure proof while OPAQUE and SCIM-token rows survive** | The erasure proof overstates what was erased. | Integration run. |
| N14 | **SCIM DELETE skips the native-delete cleanup** | Certificates stay unrevoked, and passkeys, federation links and role edges remain. | Integration run; whether relying parties check the CRL. |
| N15 | **Art. 17 audit scrub covers only the home tenant** | An organization operator's actor id and IP survive in other tenants' audit logs. | Integration run; audit retention. |
| N16 | **DPoP proofs are not single-use on the UMA PAT and SSF receiver extractors** | A captured proof can be replayed with any body within the ±60 s window. | Integration run. |
| N17 | **External token exchange skips the `login.post_auth` and `token.pre_issue` reactors** | A user that a reactor vetoes at every sign-in door still gets an AXIAM token. | Your intent (CONTRACT §22.5 scope). |
| N18 | **Federation config update lets the stored upstream secret follow a moved endpoint** | A `federation:update` holder exfiltrates the organization's upstream IdP client secret; four sibling handlers refuse this. | Integration run with a mock IdP. |
| N19 | **Flagging an mTLS trust anchor replaces the operator's curated client-CA bundle** | Can drop a configured `required` client-certificate policy at runtime. | rustls build; deployments that use `client_auth=required`. |
| N20 | **C SDK guard: cookie credential without the §3a CSRF check** | A cookie-only POST is admitted by all three guards (reproduced on unmodified `guard.c`). | Integration topology (no framework adapter is shipped). |
| N21 | **Swift SDK guards: cookie credential without the §3a CSRF check** | The same defect in Swift; the SDK's own test asserts that cookie-only authentication succeeds. | No Swift toolchain here. |
| N22 | **PHP SDK AMQP consumer connects over plaintext AMQP** | Broker credentials and message bodies travel in cleartext, contrary to CONTRACT §8b. | php-amqplib; a broker with a plaintext listener. |
| N23 | **Directory login-name variants escape the T-302 and T-332 lockouts** | Case and confusable spellings bind the same directory entry under separate lockout keys. | The directory's attribute matching rule. |
| N24 | **Password-reset timing equalisation is inverted** | Unknown addresses pay an extra Argon2id (about 25 ms median), so registered emails can be enumerated. | The valid branch's real cost on a deployment. |
| N25 | **SCIM Group PATCH is unbounded** (2 MiB body, no op cap) | One request drives 43 k to 127 k sequential database queries. | Database latency and gateway limits. |
| N26 | **Managed SDKs load the OPAQUE native library by bare name** | macOS dyld or Windows `LoadLibrary` may load a library from the working directory. | A macOS or Windows host. |
| N27 | **C and C++ SDKs `dlopen` a bare dylib name on macOS** | Same as N26, for the C and C++ loaders. | A macOS host. |

One candidate was **rejected** after validation: a resource re-parent that names another tenant's child (R1 below). The `child_of` edge is written, but no tenant-B read, decision or listing can observe it. It is kept as a hardening note.

## 5. Positive source patterns worth keeping

These units were checked and **held**; they are closed as covered, with no record.
- **Edge:** exact public-path and CSRF matchers with bounded percent-decoding; the `/t/{tenant}` prefix fails closed.
- **Authorization:**
  - one decision path for REST `RequirePermission`, gRPC `CheckAccess` and AMQP authz, with deny-override at every depth;
  - the new decision, session, tenant, client and user caches are keyed by tenant and invalidated on every write path checked.
- **OAuth2 AS:**
  - token, revoke, introspect, PAR, CIBA, device, authorize, consent, `end_session` and UMA;
  - code, PKCE, DPoP and `redirect_uri` binding, refresh reuse, and narrowing of client-minted tokens.
- **Outbound SSRF:** resolve once and pin, no environment proxy, every redirect hop re-guarded. This covers webhooks, SSF, CIBA ping, back-channel logout, CIMD, DCR, federation and SAML metadata.
- **Federation:**
  - SAML SP with mandatory audience, recipient and InResponseTo;
  - OIDC and OAuth2 callbacks; the native provider ID-token grant; account linking; the SAML IdP.
- **Transports:**
  - AMQP consumers and producers, all signed, tenant-bound and replay-guarded;
  - gRPC services with typed tokens and per-call RBAC.
- **Deployment and frontend:**
  - credentials passed through the environment;
  - pinned images and actions, apart from one read-only link checker;
  - no `pull_request_target`;
  - no DOM XSS sink in the console.
- **SDKs:**
  - resource-server guards in Rust, Go, TS, Python, Java, Kotlin, C# and C++: EdDSA pinned, `kid` required, purpose tokens refused, unknown-`kid` cooldown, sender constraints;
  - login glue, webhook and SSF receivers, and AMQP clients in every SDK except Go (C4, C5) and PHP (N22);
  - the C SDK's parsers of attacker-supplied bytes (fuzzing and valgrind found nothing).

## 6. Coverage summary (from `coverage-ledger.json`)

There are 62 units in total, across three hunter waves plus the critic additions.

| Status | Units | Notes |
|---|---|---|
| Covered | 29 | Listed in §5. |
| Candidate | 25 | They carry the 34 final records: 6 confirmed, 27 needs-validation and 1 rejected. |
| Deferred | 8 | Listed below. They carry **no coverage claim**. |

The eight deferred units, all deferred with reason `budget_cannot_reserve_critics_and_validation`:

- **Authenticated authorization batch checks: REST batch check, gRPC BatchCheckAccess, AMQP authz requests** (Database and downstream query amplification; from the post-wave-3 critic). no primary unit for query amplification (h15 covered pre-auth only); REST batch has no item cap beyond 64 KiB body (authz_check.rs:261), gRPC batch none beyond 4 MiB messages (server.rs:87), each item a hierarchy walk plus audit row; AMQP fan-out unchecked.
- **RADIUS live network placement: POST /api/v1/network/decide and the FreeRADIUS rlm_rest/exec recipe** (Peer identity to application-principal confusion; from the post-wave-3 critic). fingerprint lookup is global (network_decide.rs header); tenant/site binding of the certificate, revoked/expired certificates, profile write authority and reply-attribute injection into RADIUS/exec unchecked; models/network.rs, radius_reply.rs, repository/network.rs in no reviewed_paths.
- **Reactor (X1) gate hooks grant.pre_assign, user.pre_create/pre_update, login.post_auth, token.pre_issue across every door that performs the gated operation** (Step-up binding and bypass; from the post-wave-3 critic). grant_pre_assign is called only from roles.rs:606/:798/:1068; not from permissions.rs:282 grant_to_role, groups.rs:225 add_member, SCIM group PATCH or directory/federation group mapping; user_pre_create/pre_update only at users.rs:210/:433; login.post_auth door coverage unchecked. Only external token exchange is an existing candidate (exchange-skips-reactor-gates).
- **SDK TLS transport construction for CONTRACT 6.1 mTLS and 6.2 post-quantum key exchange in the 11 SDKs** (API-key exposure and unsafe transport; from the post-wave-3 critic). no ledger check mentions 6.2/MLKEM; whether each SDK PQ path keeps hostname verification, caller CA/pins and client certificates and never falls back to an unverified context on REST/gRPC/AMQP is unchecked (e.g. pqkex.go:141 probe clears VerifyPeerCertificate).
- **WebAuthn registration attestation policy enforcement and FIDO MDS3 BLOB verification** (WebAuthn and passkey verification; from the post-wave-3 critic). no primary unit for the WebAuthn class (h09 checked challenge/user binding, h08 MDS fetch SSRF only); intermediate validity/EKU/basicConstraints in the hand-rolled MDS3 chain, nextUpdate/serial rollback, AAGUID trust for none/self attestation and policy application to existing credentials unchecked.
- **Reactor (X1) AMQP transport isolation on the shared broker: the axiam.reactor.events topic exchange, the server-declared per-reactor queues axiam.reactor.q.<tenant>.<reactor>, and the broker permissions given to tenant reactor runtimes** (Topic, routing-key, and subscription scope gaps; from the final-clean critic). Every tenant's reactor events go to one durable topic exchange (protocol.rs:22) with routing key <tenant>.<event> (protocol.rs:25). Each tenant has a server-declared queue axiam.reactor.q.<tenant>.<reactor> (protocol.rs:32-33). The events carry login, user and issuance data (protocol.rs:42-60). The HMAC gives integrity only, not confidentiality. transport.rs header and protocol.rs:29-31 rest tenant isolation on 'an actor declares nothing'. Only broker permissions can enforce that. docs/admin/reactors.md gives no broker-permission guidance. docs/deployment/README.md:2356-2365 says publish cannot be denied per queue. A runtime with broad read or configure rights could bind *.token.pre_issue or drain another tenant's queue. That reads the events, and the drained tenant's fail_open gates skip while fail_closed gates deny. h11 checked reply correlation only (transport.rs:702-731). The prior report flagged this as a hardening note (h09-grpc-amqp), and no unit revalidated it. The deferred reactor unit covers gate parity across doors, not transport isolation.
- **Revocation and deprovisioning propagation to external parties: OIDC back-channel logout fan-out, SSF CAEP/RISC event emission (ssf_emitter, SessionRevocationSink), and outbound SCIM push/reconcile deprovisioning (ProvisioningSink, scim_target links), across every door that ends a session or an account** (Stale authorization and derived copy use; from the final-clean critic). No unit checks whether ending access inside AXIAM reaches the parties that hold derived copies. The OIDC back-channel logout fan-out (dispatch_backchannel_logout, handlers/oauth2.rs:6945) has two callers only: RP-initiated end_session (oauth2.rs:6507, call at :6563) and SAML SLO (saml_idp_slo.rs:600). Console logout (handlers/auth.rs:692-745) and the other session-ending doors do not call it. The outbound SCIM ProvisioningSink and the SSF SessionRevocationSink fire only from repository methods (axiam-db user.rs:488-515, group.rs:166-187; ssf_emitter.rs header). The tenant tombstone transaction (axiam-db tenant.rs:1253-1275) deletes session, ssf_stream, scim_target and scim_target_link rows in raw SurrealQL. It sends no downstream DELETE and emits no event, so the link rows that reconcile uses to deprovision are destroyed. provisioning.rs, scim outbound reconcile.rs/provisioner.rs/wire.rs and ssf_emitter.rs are in no unit's reviewed_paths. h08 reviewed scim outbound client.rs/deliverer.rs and backchannel_logout.rs for SSRF only. h07 checked end_session's redirect allow-list, not fan-out completeness. h05 checked AXIAM-internal revocation only. This is distinct from the candidates on SCIM-delete residue, org delete and tombstoned-tenant admission, which concern AXIAM-side state.
- **Server AMQP consumers (authz request, audit ingestion, mail) and the FatalStop escalation: inputs or broker reactions reachable by a tenant-subkey publisher that end a consumer stream and so stop the whole multi-tenant server** (Reachable fatal error or deadlock; from the final-clean critic). start_authz_consumer consumes and publishes on the same channel (authz_consumer.rs:338-370 basic_consume, :432 basic_publish). Its loop (:372-491) returns when the consumer stream ends, which happens on any channel close. The composition root then raises FatalStop: boot.rs:2299-2311 for authz, :2329-2341 for audit, :2599 for mail. fatal_stop.rs:1-15 and :39-49 turn that into an orderly stop of the whole process. The publish target is the requester's reply_to, honoured for any name not starting 'axiam.' (authz_consumer.rs:303-314), including amq.* pseudo-queues. No unit asked whether a signed request, reply_to or broker action can raise a channel exception on that shared channel, or end it otherwise. Examples are a reply_to that names direct reply-to with no consumer, or a deleted or cancelled queue. Such a request would take the server down for every tenant. h11 checked routing and authenticity of reply_to only. h15 checked pre-verification work only. The deferred batch unit covers query amplification, not liveness. No unit selected the Failure and recovery classes.

The first audit had no final-clean critic. This run's final-clean critic accepted the three units above and then marked every prior lead (C1–C7, N1–N21) as resolved. A clean-coverage claim is still **not** made, because of the eight deferred units.

## 7. Recommended next steps

1. **Fix C1 first.**
   - Evaluate the permission that `require_organization_principal(_for_tenant)` relies on in the tenant actually being acted on, or for organization acts, in the organization tenant.
   - Never evaluate it in the header-selected tenant.
   - In the same change, bind the organization CA list and get routes to the caller's own tenant rows unless the caller is an organization principal (C2).
2. **Close the lifecycle gaps together.** They share one missing primitive: a single "end every credential of this subject" routine, called by user delete, SCIM delete, erasure, tenant tombstone and organization delete. It covers C3, N2 and N12–N15.
   - Make `TenantAdmission` refuse NotFound for non-bootstrap principals (C3).
   - Make organization delete either refuse while tenants exist, or cascade through the tenant-delete lifecycle (N2).
3. **Bring the Go login glue up to CONTRACT §12.8** (C4, C5), and correct the §12.8 scope sentence in both CONTRACT copies. Add §3a CSRF to the C and Swift guards (N20, N21) and re-sync the contract downstream.
4. **Require step-up** (current password or a fresh second factor) for email, recovery-address and MFA-method changes (N1). Key the MFA carve-out on the current sign-in being federated (N4). Count OPAQUE `login/start` toward lockout (N5).
5. **Release pipeline.** Bind signing to a protected ref through an `environment:` with required reviewers and tag rulesets. Use `refs/remotes/origin/main` explicitly in every gate. Document exact `--certificate-identity` values (N8–N11).
6. **Run the `validation_plan.local` tests** from `findings.json` in an environment with the cargo registry. Each is written as an integration test that should fail today and pass after the fix.
7. **Audit the eight deferred units next.** The reactor gate parity, reactor transport isolation and FatalStop liveness units are the most likely to yield records. After that, run Phase 5 on any new record.

---

## Confirmed findings — detail

### C1. Org-scope guards accept a permission checked in the X-Axiam-Tenant tenant, so a grant restricted to one tenant authorizes acts on other tenants and on the organization

- **Fingerprint:** `axiam-api-rest/handlers/org_scope/permission-asked-in-header-tenant`
- **Severity:** medium (likelihood low: Needs an authenticated org-scope operator with mixed-scope assignments. The header is caller-controlled, and the admin UI already sends it.; impact high: Defeats the documented tenant_scope restriction. It allows cross-tenant audit export and signing-CA issuance, and, with any unscoped weak assignment, organization administration (tenant create/delete, baseline weakening, CA and mTLS trust anchors).)
- **Confidence:** medium: Every link is visible in source, and the decisive composition was reproduced in a sandboxed port of the verbatim reach and engine logic. The server could not be built here to run it end to end.

Organization-level and per-tenant organization handlers check their permission with RequirePermission in user.tenant_id, which the X-Axiam-Tenant header sets to any tenant the caller reaches. require_organization_principal and require_organization_principal_for_tenant then test only the reach of the caller's whole assignment set, not whether the grant that satisfied the permission reaches the act. Example: an org-scope operator holding super-admin restricted to tenant A plus viewer on tenant B sends header A. It can then export tenant B's full audit trail and mint a signing CA for tenant B. If the operator also holds any assignment without tenant_scope (for example an org-wide viewer), header A also passes require_organization_principal. The A-only super-admin grant then authorizes organization acts: create/update/delete tenants, rewrite the org security baseline and email config, CA and mTLS trust-anchor operations, system audit, and organization delete. The same requests without the header, or with header B, are refused.

**Root cause.** The permission and the scope guard are evaluated over different subsets of the caller's assignments. RequirePermission::check uses the header-selected acting tenant (authz.rs:270), and the engine keeps the [A]-restricted assignment there (engine.rs:585) and, across the boundary, keeps global roles (engine.rs:612-613). The guards then compute tenant_reach_of over all assignments (org_scope.rs:182-191; role.rs:288-299). That is a union, and it becomes Unrestricted if any one assignment lacks tenant_scope. Neither guard re-asks the permission in the tenant actually acted on (the path tenant) or in the organization scope.

**Intended behaviour.** A tenant_scope assignment applies only while acting on its named tenants and nowhere else, including the organization's own scope (docs/admin/organization-scope.md:102-105). Organization-level acts and per-tenant org endpoints must require the permission to be held where the act lands: in the organization scope, or for the path tenant.

**Source trace.**

1. *entrypoint* `axiam/crates/axiam-api-rest/src/extractors/auth.rs:737` (`RequestScopeHandles::apply / act_on_requested_tenant`): Header X-Axiam-Tenant: A (in the union reach, auth.rs:858-861) sets user.tenant_id = A and organization_level = true.
1. *propagation* `axiam/crates/axiam-api-rest/src/authz.rs:270` (`RequirePermission::check`): The permission (tenants:export_audit, ca_certificates:generate, tenants:create, organizations:update_settings) is evaluated with acting tenant A and SubjectScope::Organization.
1. *propagation* `axiam/crates/axiam-authz/src/engine.rs:585` (`AuthorizationEngine::evaluate step 1b`): Filtering by reaches_tenant(A) keeps the super-admin[A] assignment, a global role, so the action is allowed.
1. *propagation* `axiam/crates/axiam-api-rest/src/handlers/org_scope.rs:241` (`require_organization_principal_for_tenant`): Checks only that the union reach includes path tenant B, which the unrelated viewer[B] assignment satisfies.
1. *propagation* `axiam/crates/axiam-api-rest/src/handlers/org_scope.rs:118` (`require_organization_principal`): Checks only !is_restricted() over the whole set. Any assignment without tenant_scope makes it pass, even though the permission came from the [A]-restricted grant.
1. *sink* `axiam/crates/axiam-api-rest/src/handlers/tenants.rs:1004` (`export_audit`): Streams tenant B's complete audit trail and writes a receipt. The same pattern applies at ca_certificates.rs:790 (signing CA for B), tenants.rs:257 (create), tenants.rs:789 (delete) and settings.rs:455 (org settings).

**Supporting evidence.**

- `axiam/crates/axiam-core/src/models/role.rs:288`: tenant_reach_of is a union of scopes, and returns Unrestricted if any assignment has none.
- `axiam/crates/axiam-api-rest/src/handlers/org_scope.rs:182`: principal_tenant_reach reads every assignment in the home tenant, regardless of which grant satisfied the permission.
- `axiam/crates/axiam-api-rest/tests/tenant_test.rs:2467`: An existing test shows the pattern: the permission is answered in header tenant A while the path names the tenant acted on. B is refused only because no assignment names B.
- `axiam/docs/admin/organization-scope.md:102`: Documented control: a scoped assignment applies only while acting on its tenants, nowhere else, including the org scope.
- `axiam/crates/axiam-api-rest/src/handlers/settings.rs:447`: set_org_settings checks the permission via the user (header tenant), then require_organization_principal at line 455. Every org-level handler uses the same composition.
- `axiam/crates/axiam-api-rest/src/handlers/ca_certificates.rs:790`: generate_intermediate: ca_certificates:generate is checked in the acting tenant, then only the union reach covering the path tenant.
- `axiam/crates/axiam-db/src/seeder.rs:565`: The seeded viewer holds only :list/:get actions, so viewer[B] alone cannot export or mint for B. The grant used comes from super-admin[A].

**Conditions.**

- *authentication_level*: An authenticated user whose record lives in the organization's scope tenant (an organization-level operator).
- *authorization_role*: Holds an org-scope role that grants the target action, restricted by tenant_scope to tenant A, plus a second assignment that reaches the target: one naming tenant B (per-tenant acts), or any assignment without tenant_scope (org-wide acts).
- *data_state*: Tenant A is active, and target tenant B is in the same organization.

**Bounded local reproduction** (attacker perspective: An org-scope operator delegated to administer tenant A with read-only access elsewhere, sending its own bearer token with a chosen X-Axiam-Tenant header.).

- Ported to a std-only Rust harness: role.rs tenant_scope_reaches, TenantReach and tenant_reach_of verbatim; types.rs assignment_tenant_id and crosses_tenant_boundary; engine.rs steps 1, 1b and 3 with global_role_ids and applicable_role_ids; RequirePermission's acting tenant; act_on_requested_tenant; and both org_scope guards, composed as the handlers compose them.
- Ran it in the sandbox: bin/sandbox.sh v4-tenancy 120 -- bash -c 'cd /mnt/c2 && rustc -O orgscope.rs && ./orgscope && rustc --test orgscope.rs && ./orgscope_test' (agents/v4-tenancy/artifacts/evidence/org-scope-header-tenant-permission.txt).

Inputs:

- `POST /api/v1/organizations/{org}/tenants/{B}/audit-export with X-Axiam-Tenant: {A}`
- `POST /api/v1/organizations/{org}/tenants with X-Axiam-Tenant: {A} (the caller also holds an unscoped viewer assignment)`

*Observed:* super-admin[A]+viewer[B]: with header A, export_audit(B) and signing CA(B) are ALLOWed; with header B both are DENYed. super-admin[A]+unscoped viewer: with header A, tenant create and org settings PUT are ALLOWed; with no header both are DENYed. super-admin[A] alone stays refused for B and for org-level acts, matching the tenant_test.rs baseline. The test passed.

**Remediation.** Make each guard ask the permission where the act lands. require_organization_principal takes the action and re-checks it in the organization scope (acting tenant = principal_tenant_id, SubjectScope::Tenant), where restricted assignments never apply. require_organization_principal_for_tenant re-checks the action with acting tenant = path tenant and SubjectScope::Organization{home}. Add regression tests: super-admin[A]+viewer[B] with header A is refused export and signing CA on B; super-admin[A]+unscoped viewer with header A is refused tenant create and org settings.

Sketch for `axiam/crates/axiam-api-rest/src/handlers/org_scope.rs`:

```
// require_organization_principal(user, state, authz, action): after residence + reach checks
RequirePermission::new(action, Uuid::nil())
    .check_subject_from(user.principal_tenant_id, SubjectScope::Tenant, user.user_id, authz).await?;
// require_organization_principal_for_tenant(..., tenant_id, ...): after the reach check
RequirePermission::new(action, Uuid::nil())
    .check_subject_from(tenant_id, SubjectScope::Organization { tenant_id: user.principal_tenant_id }, user.user_id, authz).await?;
```


### C2. The organization CA list and get routes expose sibling tenants' signing CAs to any tenant principal of the organization

- **Fingerprint:** `axiam-api-rest/handlers/ca_certificates/org-list-exposes-sibling-signing-cas`
- **Severity:** low (likelihood medium: Any tenant viewer in a multi-tenant organization can call it, and the console calls it by default.; impact low: Discloses sibling tenants' ids, CA subjects, public certificates, chains and Vault key locators across the tenant boundary. No private key is exposed, and issuance under a sibling CA is refused elsewhere.)
- **Confidence:** high: The handler and query predicate are fully visible in source and reproduced in a harness. The seeded viewer permission and the console usage were verified.

GET /api/v1/organizations/{org}/ca-certificates and GET .../ca-certificates/{id} require only ca_certificates:list or ca_certificates:get, which are seeded to every ordinary tenant's viewer and are not organization-level actions, plus org_id == user.org_id. The repository returns every CA of the organization, including other tenants' signing CAs with their tenant_id, subject, public certificate, chain, fingerprint, key_custody and key_locator (Vault path). SA-02 S-5 bound GET .../tenants/{tenant}/signing-cas to the caller's own tenant, and the docs state that any other tenant's list is 403. The organization-wide routes are an unbound sibling path to the same rows. The console calls this list for every tenant admin's issuer picker (frontend/src/services/certificates.ts:258-264), so sibling rows reach ordinary tenant users. No private key is exposed (encrypted_private_key is skip_serializing), and issuing a leaf under a sibling's CA is refused separately.

**Root cause.** list and get in ca_certificates.rs bind only the organization. list_by_organization filters on organization_id alone, with no tenant_id filter for a principal that is not organization-level.

**Intended behaviour.** An ordinary tenant principal may see the organization-level CAs and its own tenant's signing CAs only. Any other tenant's signing CA must be refused, as on the S-5-bound signing-cas route (docs/admin/organization-scope.md:118).

**Source trace.**

1. *entrypoint* `axiam/crates/axiam-api-rest/src/server.rs:1035` (`register_api_v1_routes`): GET /organizations/{org_id}/ca-certificates, and the /{id} sibling route.
1. *propagation* `axiam/crates/axiam-api-rest/src/handlers/ca_certificates.rs:262` (`list`): Checks ca_certificates:list, then only org_id == user.org_id (275). There is no tenant binding and no org-principal guard.
1. *propagation* `axiam/crates/axiam-pki/src/ca.rs:1089` (`CaService::list`): Delegates to list_by_organization.
1. *sink* `axiam/crates/axiam-db/src/repository/ca_certificate.rs:470` (`list_by_organization`): SELECT * FROM ca_certificate WHERE organization_id = $org_id returns sibling tenants' signing CA rows.

**Supporting evidence.**

- `axiam/crates/axiam-api-rest/src/handlers/ca_certificates.rs:921`: S-5 on list_intermediates: a tenant other than the caller's own requires the org-principal guard. The org-wide list skips it.
- `axiam/crates/axiam-api-rest/src/handlers/ca_certificates.rs:329`: get binds only org_id, so a sibling's signing CA is readable by id.
- `axiam/docs/admin/organization-scope.md:118`: Documented: an ordinary tenant principal may list its own tenant's signing CAs only; any other tenant's is 403.
- `axiam/crates/axiam-db/src/seeder.rs:565`: The viewer gets every :list/:get action. ca_certificates:list/get are not in ORGANIZATION_LEVEL_ACTIONS (permission_scope.rs:55-60).
- `axiam/crates/axiam-core/src/models/certificate.rs:256`: tenant_id, subject, public_cert_pem, chain_pem and key_locator (308) are serialized; only encrypted_private_key is skipped.
- `axiam/frontend/src/services/certificates.ts:261`: The console fetches the org-wide list for tenant admins, filtering by status only.

**Conditions.**

- *authentication_level*: Any authenticated principal of an ordinary tenant in the organization.
- *authorization_role*: Holds ca_certificates:list or ca_certificates:get, for example through the seeded viewer role.
- *data_state*: A sibling tenant of the same organization has a signing CA.

**Bounded local reproduction** (attacker perspective: Tenant A's seeded viewer, using its own bearer token.).

- Ported to a std-only Rust harness the authorization decisions of list (ca_certificates.rs:262-291), get (305-331) and the S-5-bound list_intermediates (902-937), the organization_id-only repository predicate (ca_certificate.rs:470-474), and the viewer's seeded permissions.
- Ran it in the sandbox: bin/sandbox.sh v4-tenancy 120 -- bash -c 'cd /mnt/c3 && rustc -O calist.rs && ./calist && rustc --test calist.rs && ./calist_test' (agents/v4-tenancy/artifacts/evidence/org-ca-list-sibling-signing-cas.txt).

Inputs:

- `GET /api/v1/organizations/{org}/ca-certificates`
- `GET /api/v1/organizations/{org}/ca-certificates/{tenantB_signing_ca_id}`

*Observed:* Tenant A's viewer gets 403 on GET .../tenants/B/signing-cas, but GET .../ca-certificates returns 200 with 3 rows, including tenant B's signing CA (tenant_id 20, subject, key_locator). GET .../ca-certificates/120 returns that row. The test passed.

**Remediation.** For a caller that is not an organization principal, return only CAs with tenant_id NONE or tenant_id == principal_tenant_id, in both list (repository filter) and get (refuse otherwise). For an organization principal, filter by reach. Add a test next to signing_cas_are_listed_only_for_a_tenant_the_caller_reaches.

Sketch for `axiam/crates/axiam-api-rest/src/handlers/ca_certificates.rs`:

```
let visible = |ca: &CaCertificate| ca.tenant_id.is_none() || ca.tenant_id == Some(user.principal_tenant_id) || org_principal_reaches(ca.tenant_id);
// list: filter items with `visible` (better: list_visible_to(org_id, principal_tenant_id) in the repository)
// get: if !visible(&result) { return Err(AxiamError::NotFound { entity: "CaCertificate".into(), id: id.to_string() }.into()); }
```


### C3. A deleted tenant's service-account access tokens keep working, though suspending the tenant stops them

- **Fingerprint:** `axiam-core/tenant/admit-tombstoned-tenant-ok`
- **Severity:** low (likelihood low: Needs an unexpired service-account token of the deleted tenant, used within at most min(exp, next purge pass), about 5 minutes by default.; impact low: Defeats the immediate cut-off of tenant deletion, and re-opens access a prior suspension had closed, for M2M reads and writes on data that is about to be purged. No cross-tenant reach.)
- **Confidence:** high: The predicate was extracted verbatim and reproduced. Source shows that no other tenant read happens on the machine branch or in authorization_inputs, and the composition root registers SurrealTenantRepository as the resolver (boot.rs:813-814).

TenantAdmission::admit is the only per-request lifecycle check that the REST service-account (machine) branch and the gRPC listener run. It returns Ok when the tenant row is NotFound. A tombstoned tenant reads as NotFound everywhere, because get_by_id filters on deleted_at = NONE. So after DELETE /api/v1/organizations/{org}/tenants/{t}, an unexpired service-account token of that tenant still passes AuthenticatedPrincipal. It can keep using the M2M management routes (service accounts, roles, groups, certificates, webhooks) on the tenant's not-yet-purged rows. A suspended tenant's same token is refused with TenantSuspended, so suspending and then deleting a compromised tenant re-admits tokens the suspension had cut off. User tokens are refused only because the delete removes sessions; service-account tokens have no session. The window ends at the token's exp (default 900 s) or at the next tenant_purge pass (cleanup interval, default 300 s, clamped to 60-3600 s), which removes the tenant's roles and service accounts, whichever comes first.

**Root cause.** axiam-core/src/models/tenant.rs:176 maps Err(NotFound) to Ok(()). Its doc comment (tenant.rs:152-154, and auth.rs:343-345) assumes a tombstoned tenant's credentials are refused elsewhere. That holds for session-backed tokens and for issuance (live_tenant), but not for sessionless service-account JWTs: their only per-request lifecycle check is this predicate (extractors/auth.rs:2003-2011; gRPC tenant_admission.rs:154). The authz path (role.rs authorization_inputs) reads only role assignments, never the tenant row.

**Intended behaviour.** Per the tenant delete contract (tenants.rs:766-768: the tenant 'is gone from every read and sign-in at once') and SA-13, a deleted tenant must refuse its principals at every door at least as strictly as a suspended one. A token naming a tenant that no longer exists must be refused.

**Source trace.**

1. *entrypoint* `axiam/crates/axiam-api-rest/src/extractors/auth.rs:1981` (`AuthenticatedPrincipal::from_request`): A service-account token (aud axiam:m2m, sub_kind service_account) of the deleted tenant is presented on an M2M route such as GET /api/v1/service-accounts.
1. *propagation* `axiam/crates/axiam-api-rest/src/extractors/auth.rs:2009` (`AuthenticatedPrincipal::from_request (machine branch)`): No session check (2003-2005). admit_principal_tenant is the only lifecycle check.
1. *propagation* `axiam/crates/axiam-db/src/repository/tenant.rs:950` (`live_tenant_by_id_sql`): get_by_id selects WHERE deleted_at = NONE, so the tenant tombstoned by tenants::delete (tenants.rs:877) reads as NotFound.
1. *propagation* `axiam/crates/axiam-core/src/models/tenant.rs:176` (`TenantAdmission::admit`): Err(NotFound) => Ok(()): the tombstoned tenant is admitted, while Suspended (line 175) is refused.
1. *sink* `axiam/crates/axiam-api-rest/src/handlers/service_accounts.rs:149` (`service_accounts::list (and the other M2M management handlers)`): RequirePermission reads only role assignments. The handler then reads and writes the deleted tenant's rows by principal.tenant_id until the purge.

**Supporting evidence.**

- `axiam/crates/axiam-core/src/models/tenant.rs:176`: NotFound is admitted; the doc at 152-154 assumes the door's own lookups refuse a tombstoned tenant, which the machine branch never does.
- `axiam/crates/axiam-api-rest/src/extractors/auth.rs:2003`: Machine branch comment: no session check; revoking a machine means disabling the account, which only the issuing paths check.
- `axiam/crates/axiam-api-rest/src/extractors/auth.rs:343`: Resolver doc: a tenant that is not stored is Ok because 'its sessions are gone and its clients refused elsewhere'. Service-account tokens are neither.
- `axiam/crates/axiam-api-rest/src/handlers/tenants.rs:857`: Delete revokes sessions, refresh tokens, certificates and signing CAs, then tombstones (877). Nothing revokes a service-account access token.
- `axiam/crates/axiam-oauth2/src/token.rs:2121`: Issuance refuses a tombstoned tenant through live_tenant, so the intended policy is refusal. Already-issued tokens are not covered.
- `axiam/crates/axiam-api-rest/src/handlers/tenants.rs:766`: API contract: the deleted tenant 'is gone from every read and sign-in at once'.
- `axiam/crates/axiam-api-grpc/src/middleware/tenant_admission.rs:154`: The gRPC listener uses the same predicate; a tombstoned tenant falls through (module doc 25-27).
- `axiam/crates/axiam-db/src/repository/tenant_purge.rs:413`: The purge removes the tenant's roles and service accounts (413-417), which bounds the window to the next tenant_purge pass.

**Conditions.**

- *authentication_level*: The caller holds an unexpired service-account access token of the tenant, for example a compromised automation credential.
- *data_state*: An org principal has deleted the tenant, optionally after suspending it, and the cleanup job's tenant_purge has not yet run for it.
- *timing_dependency*: The window lasts until the token's exp (default 900 s) or the next purge pass (default 300 s cleanup interval), whichever comes first.

**Bounded local reproduction** (attacker perspective: Holder of a service-account token of a tenant that the organization has just deleted, or suspended and then deleted.).

- Extracted tenant_accepts_principals and the TenantAdmission::admit match arms verbatim, plus the deleted_at = NONE read with take_first_or_not_found, admit_principal_tenant, the REST machine and user branches, and the state changes of tenants::delete, into a std-only Rust harness.
- Ran it in the sandbox: bin/sandbox.sh v4-tenancy 120 -- bash -c 'cd /mnt/c1 && rustc --edition 2021 -O admit.rs && ./admit && rustc --test admit.rs && ./admit_test' (agents/v4-tenancy/artifacts/evidence/tombstoned-tenant-sa-admit.txt).

Inputs:

- `Dummy tenant 7 with session 42. States: Active -> Suspended -> tombstoned (deleted_at set, sessions removed), and Active -> tombstoned.`

*Observed:* [suspended] machine: Err(TenantSuspended). [tombstoned, was Suspended] machine: Ok(ADMITTED). [tombstoned, was Active] machine: Ok(ADMITTED). The user token is refused only by the deleted session. Test tombstoned_tenant_sa_token_admitted_suspended_refused passed.

**Remediation.** Refuse a credential whose tenant no longer exists. Make admit return an error for NotFound (every caller passes a tenant id taken from a verified credential or about to be looked up), or add a token-door predicate used by the REST machine branch, the gRPC layer, the UMA PAT extractor and the SSF receiver. Regression test: issue a service-account token, delete its tenant, then expect 401/403 on GET /api/v1/service-accounts and on gRPC CheckAccess. Repeat after suspend-then-delete.

Sketch for `axiam/crates/axiam-core/src/models/tenant.rs`:

```
match self.get_by_id(tenant_id).await {
    Ok(tenant) if tenant_accepts_principals(&tenant) => Ok(()),
    Ok(_) => Err(AxiamError::TenantSuspended),
    // A tombstoned or unknown tenant admits nobody.
    Err(AxiamError::NotFound { .. }) => Err(AxiamError::AuthenticationFailed { reason: "tenant no longer exists".into() }),
    Err(other) => Err(other),
}
```


### C4. Go SDK login glue does not bind the OIDC callback to the browser that started the login (login CSRF, C7)

- **Fingerprint:** `axiam-go-sdk/middleware/oidc_login/callback-not-bound-to-browser`
- **Severity:** low (likelihood medium: The attack needs only an attacker account for the same AXIAM client and tenant and one victim navigation to a crafted callback URL within the 10-minute state TTL. The glue is the documented integration and hands OnSuccess the request and response writer, so the application session lands on the victim's browser without ambient context.; impact low: Login CSRF: the victim's browser is signed in to the relying application as the attacker, so data the victim then enters lands in the attacker's account. The victim's own account is not taken over and no victim credential, token or code is disclosed. This is the same demonstrated result the 2026-11-14 audit rated low impact for the identical root cause (C7) in the six sibling SDKs.)
- **Confidence:** high: The original reproduction ran the verbatim target code in the sandbox with only the AXIAM client faked at the interface the glue declares. A Phase 5 re-run with an independently written harness and fake AS (codes bound to their own request's PKCE verifier digest, nonce and redirect_uri) reproduced it: the cookie-less victim callback returned 200 with one exchange and OnSuccess for attacker-sub, while unknown-state and cross-request-code controls returned 401 (agents/p5-c1/artifacts/evidence/go-oidc-glue-p5-recheck.txt).

middleware.OidcCallbackHandler looks up the parked login state by the state query parameter alone. It does not tie the callback to the browser that called /login. An attacker starts a login at the relying application, signs in to AXIAM as themself and stops before the callback. The attacker then makes a victim's browser load callback?state=S&code=C. The victim's request exchanges the attacker's code with the stored PKCE verifier and nonce, and OnSuccess creates the application session for the attacker's account in the victim's browser. CONTRACT 1.68 §12.8 fixed this in six SDKs. Its scope sentence says Go ships no login glue, but Go exports and documents one.

**Root cause.** OidcLoginHandler (oidc_login.go:113-126) sets no per-browser binding cookie, and OidcStateEntry (oidc_state.go:25-41) has no binding digest. OidcCallbackHandler (oidc_login.go:165-194) treats possession of state, an unauthenticated URL value, as proof that the request comes from the browser that started the login.

**Intended behaviour.** Per CONTRACT §12.8 rules 1-2, the login route sets __Host-axiam_oidc_bind (32 CSPRNG bytes; HttpOnly; Secure; SameSite=Lax; Path=/) and stores its SHA-256 on the entry. The callback consumes the entry, then answers the uniform 401 with no code exchange and no success callback unless the presented cookie's digest matches. Every callback response clears the cookie.

**Source trace.**

1. *entrypoint* `axiam-go-sdk/middleware/oidc_login.go:113` (`OidcLoginHandler`): Builds the state entry from OidcBegin with no browser-binding value. The login response sets no cookie.
1. *propagation* `axiam-go-sdk/middleware/oidc_login.go:120` (`OidcLoginHandler`): Saves the entry in the store keyed by state only.
1. *propagation* `axiam-go-sdk/middleware/oidc_login.go:165` (`OidcCallbackHandler`): Consumes the entry by the state query parameter alone, with no cookie or digest comparison.
1. *propagation* `axiam-go-sdk/middleware/oidc_login.go:172` (`OidcCallbackHandler`): Exchanges the URL code with the stored PKCE verifier and nonce. These are the values of the attacker's own authorization request, so the attacker's code succeeds.
1. *sink* `axiam-go-sdk/middleware/oidc_login.go:194` (`OidcCallbackHandler`): OnSuccess runs on the victim's request with the attacker's token set. The README says the application establishes its own session here.

**Supporting evidence.**

- `axiam-go-sdk/oidc_state.go:25`: OidcStateEntry holds State, Nonce, CodeVerifier, RedirectURI and ReturnTo. It has no binding digest.
- `axiam-go-sdk/CONTRACT.md:4058`: The §12.8 scope sentence says Go ships no login glue. The same text is at axiam/sdks/CONTRACT.md:4058. As a result, the C7 obligations were never applied to the Go glue.
- `axiam-go-sdk/README.md:1144`: The glue is a documented public API: mux.Handle("/login", middleware.OidcLoginHandler(opts)), with OnSuccess establishing the application session. examples/oidc-login/main.go:90 uses the same pattern.
- `axiam/sdks/CONTRACT.md:4038`: §12.8 rule 4 lists the required tests: a callback with a valid state and no binding cookie must answer 401 with no exchange and no success callback.

**Conditions.**

- *system_configuration*: The application mounts middleware.OidcLoginHandler and OidcCallbackHandler, as the README and examples/oidc-login show.
- *authentication_level*: The attacker holds an account that can sign in to the same AXIAM client and tenant.
- *user_interaction*: The victim's browser loads an attacker-supplied callback URL within the 10-minute state TTL.

**Bounded local reproduction** (attacker perspective: An attacker with their own AXIAM account. The victim is any user of the relying application.).

- Copy verbatim axiam-go-sdk middleware/oidc_login.go, oidc_state.go and sensitive.go (HEAD 0d7ba752) into a scratch module. Add type-shape stubs and a fake AS whose codes are bound to the PKCE verifier, nonce and redirect_uri of the authorization request they were issued for.
- Serve /login on one httptest request. Sign the attacker in for that state. Serve /auth/callback on a separate request that carries no cookies.
- Run go test inside bin/sandbox.sh with no network and a read-only target. Evidence: agents/v1-sdk-web/artifacts/evidence/go-oidc-glue-c6-c7.txt

Inputs:

- `attacker GET https://app.test/login (no cookies) -> 302 .../authorize?state=state-1`
- `victim GET https://app.test/auth/callback?state=state-1&code=attacker-code (no cookies)`

*Observed:* The attacker's /login returned 302 with Set-Cookie=[]. The victim's /auth/callback returned 200 with exchanges=1 and OnSuccess sessions=[attacker-uuid]. The response set app_session=session-for-attacker-uuid and the body carried sub=attacker-uuid.

**Remediation.** Implement CONTRACT §12.8 rules 1-2 in the Go glue. Add BindingDigest to OidcStateEntry. At login, draw 32 bytes from crypto/rand, set __Host-axiam_oidc_bind (axiam_oidc_bind without Secure only for an http loopback redirect_uri) and store its SHA-256. At the callback, consume the entry first, then compare the presented cookie's digest with subtle.ConstantTimeCompare. On a mismatch, a missing cookie or a digest-less entry, answer the uniform 401 with no exchange and no OnSuccess. Clear the cookie on every callback response. Correct the §12.8 scope sentence in both CONTRACT copies and add the rule 4 tests.

Sketch for `axiam-go-sdk/middleware/oidc_login.go`:

```
entry, ok := opts.Store.Consume(state)
clearBindCookie(w, opts.RedirectURI)
c, err := r.Cookie(bindCookieName(opts.RedirectURI))
if !ok || err != nil || entry.BindingDigest == "" || subtle.ConstantTimeCompare([]byte(sha256Hex(c.Value)), []byte(entry.BindingDigest)) != 1 {
	writeOidcError(w, opts.Logger, http.StatusUnauthorized, "authentication_failed", "unknown, expired, or already-used login state")
	return
}
```


### C5. Go SDK login glue redirects to an unvalidated return_to after sign-in (open redirect, C6)

- **Fingerprint:** `axiam-go-sdk/middleware/oidc_login/return-to-open-redirect`
- **Severity:** low (likelihood medium: Only a crafted link to the real login route is needed, and SuccessRedirect is unset in the documented setup.; impact low: After authentication the user lands on an attacker origin, which enables phishing. The redirect carries no token or code.)
- **Confidence:** high: I ran the verbatim glue code in the sandbox and observed the Location headers.

OidcLoginHandler stores the raw return_to query value. When SuccessRedirect is unset, OidcCallbackHandler redirects to that value after a genuine sign-in. A link to the application's real /login?return_to=https://evil.example therefore ends, after the user authenticates at AXIAM, on an attacker origin. The source comment says the URL is never validated. CONTRACT 1.68 §12.8 rule 3 requires a same-origin relative-path check when the value is stored and again before the redirect.

**Root cause.** return_to is not validated when it is stored (oidc_login.go:118) or before the redirect (oidc_login.go:197-202). http.Redirect passes absolute, scheme-relative and backslash forms through unchanged.

**Intended behaviour.** return_to is honoured only when it starts with a single '/', does not start with '//' or '/\', and contains no '\' or control character. Any other value is dropped at login and not followed at the callback. An integrator predicate may widen the rule.

**Source trace.**

1. *entrypoint* `axiam-go-sdk/middleware/oidc_login.go:118` (`OidcLoginHandler`): ReturnTo is taken verbatim from r.URL.Query().Get("return_to").
1. *propagation* `axiam-go-sdk/middleware/oidc_login.go:165` (`OidcCallbackHandler`): The entry carrying the attacker-chosen ReturnTo is consumed after the genuine sign-in.
1. *propagation* `axiam-go-sdk/middleware/oidc_login.go:199` (`OidcCallbackHandler`): destination = entry.ReturnTo when SuccessRedirect is empty.
1. *sink* `axiam-go-sdk/middleware/oidc_login.go:202` (`OidcCallbackHandler`): http.Redirect(w, r, destination, 302) to the unvalidated value.

**Supporting evidence.**

- `axiam-go-sdk/middleware/oidc_login.go:87`: The doc comment says 'that URL is never validated here'.
- `axiam-go-sdk/CONTRACT.md:4058`: The §12.8 scope sentence, which covers rule 3 (return_to validation), excludes Go although Go ships login glue.
- `axiam-go-sdk/README.md:1138`: The README example sets no SuccessRedirect, so ReturnTo decides the destination.

**Conditions.**

- *system_configuration*: The application mounts the Go glue with SuccessRedirect unset, as in the README example.
- *user_interaction*: The victim follows a link to the application's login route and signs in.

**Bounded local reproduction** (attacker perspective: An unauthenticated attacker crafting a link to the legitimate application).

- Use the same sandboxed verbatim-glue harness as the C7 check (agents/v1-sdk-web/artifacts/evidence/go-oidc-glue-c6-c7.txt).
- For each payload, call /login, sign the victim in for the issued state, then call the callback with that state and the valid code. /dashboard is the control.

Inputs:

- `GET /login?return_to=https%3A%2F%2Fevil.example%2Fx`
- `GET /login?return_to=%2F%2Fevil.example%2Fx`
- `GET /login?return_to=%2F%5Cevil.example`

*Observed:* The callback answered 302 with Location=https://evil.example/x, Location=//evil.example/x and Location=/\evil.example respectively. The control answered 302 with Location=/dashboard.

**Remediation.** Add safeReturnTo(v string) bool implementing §12.8 rule 3: a single leading '/', not '//' or '/\', no '\', and no U+0000-U+001F or U+007F. Add an optional integrator predicate, consulted only for refused values. Apply the check when building the entry and again before http.Redirect, and add the rule 4 return_to tests.

Sketch for `axiam-go-sdk/middleware/oidc_login.go`:

```
func safeReturnTo(v string) bool {
	if !strings.HasPrefix(v, "/") || strings.HasPrefix(v, "//") || strings.ContainsRune(v, '\\') {
		return false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 0x20 || v[i] == 0x7f {
			return false
		}
	}
	return true
}
```


### C6. RFC 7592 update lets an anonymously registered client add the CIBA grant after the tenant tightens to initial_access_token mode

- **Fingerprint:** `axiam-oauth2/dcr/rfc7592-update-ciba-grant-without-initial-access-token`
- **Severity:** low (likelihood low: Needs a tenant that ran anonymous DCR and later tightened to initial_access_token, and an attacker who kept a live RAT from the anonymous period.; impact medium: Defeats the D-62/T-438 control. A stranger's client gets the CIBA channel and can push sign-in requests, with binding messages it chooses, at any tenant user. Tokens still need user approval, and per-user notification limits apply.)
- **Confidence:** medium: The gating functions were extracted verbatim and run, and the full source trace shows no other layer checks provenance (bc-authorize checks only holds_ciba_grant). The server was not built end to end because no dependency cache exists.

D-62 allows the CIBA grant only on a registration an administrator authorised by minting a single-use initial access token (IAT). PUT /oauth2/register/{client_id} authenticates only the registration access token (RAT) and re-validates the body against the tenant's current dynamic_registration mode. A client registered while the tenant was in anonymous mode keeps its RAT after the operator tightens the tenant to initial_access_token. Its holder can then PUT its complete metadata with urn:openid:params:grant-type:ciba added to grant_types and backchannel_token_delivery_mode "poll" (poll needs no notification endpoint or signing keys; the stored token_endpoint_auth_method must be sent back unchanged) and is accepted without ever presenting an IAT. The client can then call /oauth2/bc-authorize against any user of the tenant. Tightening the mode therefore widens what earlier anonymous registrants can obtain, which contradicts the documented rule that a PUT cannot widen a client's grants.

**Root cause.** grant_refusal admits CIBA whenever the mode passed in is InitialAccessToken (dcr.rs:97). On update, validate_update calls validate with the tenant's current policy (dcr.rs:941), and validate passes Some(policy.dynamic_registration) to grant_refusal (dcr.rs:506). The handler checks only the RAT and refuses only Disabled mode (handlers/dcr.rs:843-859). The fact D-62 depends on, that this row was registered with an IAT, is never recorded (used_by_client_id is reserved and never written, and the client row has no provenance field). validate_update bounds only token_endpoint_auth_method by the stored row, not the grants.

**Intended behaviour.** Only a registration authorised by an IAT or by an administrator may hold the CIBA grant. An RFC 7592 update must not add a grant that the row's original registration could not have obtained (docs/admin/dynamic-client-registration.md: a PUT cannot widen its grants).

**Source trace.**

1. *entrypoint* `axiam/crates/axiam-api-rest/src/handlers/dcr.rs:796` (`update_registration`): PUT /oauth2/register/{client_id}: no user session, only the RAT; tenant comes from the query or path
1. *propagation* `axiam/crates/axiam-api-rest/src/handlers/dcr.rs:844` (`update_inner`): authenticate_management: the only credential checked is the RAT digest on the managed_by=dcr row
1. *propagation* `axiam/crates/axiam-api-rest/src/handlers/dcr.rs:854` (`update_inner`): Reads the tenant's current policy and refuses only Disabled, so initial_access_token mode proceeds with no IAT
1. *propagation* `axiam/crates/axiam-api-rest/src/handlers/dcr.rs:861` (`update_inner`): dcr::validate_update(tenant_id, client_id, &json, &stored, &policy)
1. *propagation* `axiam/crates/axiam-oauth2/src/dcr.rs:941` (`validate_update`): validate(tenant_id, &req, policy) with the current policy; only the auth method is compared with the stored row (942)
1. *propagation* `axiam/crates/axiam-oauth2/src/dcr.rs:506` (`validate`): grant_refusal(g, Some(policy.dynamic_registration)) for each requested grant
1. *propagation* `axiam/crates/axiam-oauth2/src/dcr.rs:97` (`grant_refusal`): CIBA admitted whenever mode == InitialAccessToken, however this row was registered
1. *sink* `axiam/crates/axiam-db/src/repository/oauth2_client.rs:1758` (`replace_dcr_registration`): UPDATE writes grant_types (and backchannel_* at 1764-1766) onto the row; bc-authorize then admits the client (handlers/ciba.rs:205 checks only holds_ciba_grant)

**Supporting evidence.**

- `axiam/crates/axiam-oauth2/src/dcr.rs:92`: G-7/D-62 comment: CIBA is a grant 'only one an administrator authorised ... which a stranger must not be able to do'
- `axiam/claude_dev/competitor-gap-remediation-plan-2026-10-02.md:2496`: D-62: CIBA is allowed only in initial_access_token mode; anonymous CIBA clients are explicitly rejected
- `axiam/crates/axiam-api-rest/src/handlers/dcr.rs:1071`: used_by_client_id is 'Reserved; always absent': IAT spend is never linked to the client, so the row carries no provenance
- `axiam/crates/axiam-api-rest/src/handlers/dcr.rs:275`: register_inner spends an IAT only on POST; nothing comparable runs on PUT
- `axiam/crates/axiam-oauth2/src/dcr.rs:427`: An absent token_endpoint_auth_method defaults to client_secret_basic, so an ordinary anonymous registration is confidential and passes the CIBA public-client refusal (ciba.rs:336)
- `axiam/docs/admin/dynamic-client-registration.md:309`: Documented: an update is validated against current policy 'so a PUT cannot ... widen its grants'
- `axiam/docs/admin/dynamic-client-registration.md:64`: The mode ladder anonymous -> initial_access_token is a supported tighten-only transition; no hook revokes or re-marks existing dcr rows
- `axiam/crates/axiam-oauth2/src/ciba.rs:366`: A registration or update naming the CIBA grant must also name backchannel_token_delivery_mode (DeliveryModeRequired); poll mode refuses a notification endpoint and needs no signing keys
- `axiam/crates/axiam-oauth2/src/ciba.rs:615`: bc-authorize requires the openid scope, which the client must hold within the tenant's dcr_allowed_scopes

**Conditions.**

- *authentication_level*: The attacker holds the RAT of a managed_by=dcr client it registered anonymously, and no other credential.
- *system_configuration*: The tenant ran dynamic_registration=anonymous when the client was registered and was later tightened to initial_access_token.
- *data_state*: The client row still exists (it was authorised once, or it is inside dcr_unused_client_ttl_days, because the 1-hour sweep of never-authorised rows applies only in anonymous mode) and is confidential. Ping mode also needs an endpoint that passes the push-endpoint policy; poll mode needs nothing more.
- *system_configuration*: For /oauth2/bc-authorize to succeed afterwards, the tenant's current dcr_allowed_scopes must include openid and the PUT must keep it: CIBA requires the openid scope (ciba.rs:615), and a dcr client's scopes are re-validated against that list on PUT and bounded by it at bc-authorize (apply_scope_ceiling).

**Bounded local reproduction** (attacker perspective: An unauthenticated party that registered a code-flow client while the tenant allowed anonymous DCR and kept the returned registration_access_token.).

- Extract grant_refusal (axiam-oauth2/src/dcr.rs:90-115) and gate (dcr.rs:657-665) verbatim into a std-only rustc --test harness. Model register_inner's order (gate, then grant validation, then IAT spend in IAT mode) and update_inner's order (RAT check, current-mode read, Disabled-only refusal, then grant validation with the current mode).
- T1: an anonymous-mode POST naming CIBA. T2a: an anonymous-mode POST of a code-flow client. T2b (control): a PUT adding CIBA while the mode is still anonymous.
- Set the mode to InitialAccessToken. T3a: a POST without an IAT naming CIBA. T3b: a PUT adding CIBA with only the RAT.

Inputs:

- `bin/sandbox.sh v8-oauth-config 300 -- bash -c 'rustc --edition 2021 --test /mnt/c1/h1.rs -o /mnt/c1/h1 && /mnt/c1/h1 --nocapture --test-threads=1'`
- `PUT body grant_types: ["authorization_code","refresh_token","urn:openid:params:grant-type:ciba"] with current mode InitialAccessToken and only the RAT`
- `agents/v8-oauth-config/artifacts/evidence/dcr-put-ciba-mode-tighten.txt`

*Observed:* T1 returned InvalidClientMetadata (CIBA needs an IAT). T2a returned Ok. T2b (control) returned InvalidClientMetadata. T3a returned InitialAccessTokenRequired. T3b returned Ok(()), with stored grant_types=[authorization_code, refresh_token, urn:openid:params:grant-type:ciba]. Exit 0. Evidence: agents/v8-oauth-config/artifacts/evidence/dcr-put-ciba-mode-tighten.txt

**Remediation.** Bound an RFC 7592 update by the stored row. Refuse a PUT that adds the CIBA grant to a row that does not already hold it, unless the row records that it was registered with an IAT. To do that, add a registered_with_initial_access_token flag, set when register_inner spends the IAT, and persist it with the row. Add a regression test: register anonymously, tighten the tenant to initial_access_token, PUT adding CIBA, and expect 400 invalid_client_metadata.

Sketch for `axiam/crates/axiam-oauth2/src/dcr.rs`:

```
// validate_update, after `let validated = validate(tenant_id, &req, policy)?;`
if crate::ciba::holds_ciba_grant(&validated.create.grant_types)
    && !crate::ciba::holds_ciba_grant(&stored.grant_types)
    && !stored.registered_with_initial_access_token
{
    return Err(DcrError::InvalidClientMetadata(format!(
        "the {CIBA_GRANT_TYPE} grant cannot be added through the client configuration \
         endpoint; register a new client with an initial access token"
    )));
}
```

Sketch for `axiam/crates/axiam-api-rest/src/handlers/dcr.rs`:

```
// register_inner step 5: once consume_by_token_hash succeeds, set
// validated.create.registered_with_initial_access_token = true so that
// create_with_registration_access_token persists it on the row.
```

## Needs validation — detail

Each record below has a verified source trace and an exact blocker. They carry **no severity**. The numbering matches the priority table in §4.

### N1. A console session alone can redirect password recovery to an unverified address and replace the TOTP factor, giving durable account takeover

- **Fingerprint:** `axiam-auth/password-reset/unverified-recovery-address`

change_password requires the current password so that a hijacked session cannot become a permanent credential (T-04-21). A parallel path needs only a console session. (1) PUT /api/v1/users/{self} sets email to an attacker address. SEC-050 clears email_verified_at, but nothing that consumes the address checks that field. (2) POST /api/v1/auth/reset with the new address: initiate_reset finds the account by exact email with no verification predicate, mints a token and mails the link to that address. (3) Where the account has TOTP, POST /auth/mfa/enroll and /auth/mfa/confirm with the same session replace the confirmed secret with the attacker's; only a code from the new secret is required. Where MFA is not enforced, self reset_mfa removes every factor instead. (4) Confirming the reset sets a new password and revokes all sessions, including the victim's. confirm_reset leaves mfa_secret alone, so the attacker signs in with the new password and their own TOTP. The victim's old address receives no notice.

**Claimed root cause.** Password reset delivers recovery tokens to an address whose ownership has not been re-verified after a self-service change (axiam-auth/src/password_reset.rs:173; axiam-db/src/repository/user.rs:739-741). The self email change, TOTP re-enrolment and self MFA reset require only ConsoleSignIn (users.rs:381-387; auth.rs:852-906; auth.rs:1488-1492), with none of the current-credential re-verification that change_password enforces.

**Source trace.**

1. *entrypoint* `axiam/crates/axiam-api-rest/src/handlers/users.rs:368` (`PUT /api/v1/users/{user_id} self-update`): Self path only calls require_console_sign_in (387), then writes the new email and clears email_verified_at (418-420); no password or factor is asked
1. *propagation* `axiam/crates/axiam-api-rest/src/handlers/auth.rs:852` (`enroll_mfa / confirm_mfa (883)`): ConsoleSignIn only; confirm verifies a code against the new pending secret and promotes it over the confirmed one (service.rs:1553)
1. *propagation* `axiam/crates/axiam-api-rest/src/handlers/password_reset.rs:208` (`request_reset`): Unauthenticated; passes the request email to initiate_reset
1. *propagation* `axiam/crates/axiam-auth/src/password_reset.rs:173` (`PasswordResetService::initiate_reset`): get_by_email exact match succeeds for the unverified address; no email_verified_at check; a token is minted (216-238)
1. *sink* `axiam/crates/axiam-api-rest/src/handlers/password_reset.rs:242` (`request_reset mail message`): to_address is the attacker-set email; action_url carries the raw reset token

**Supporting evidence.**

- `axiam/crates/axiam-api-rest/src/handlers/auth.rs:1592`: change_password re-verifies the current password: T-04-21 guards against a session-hijack pivot
- `axiam/crates/axiam-api-rest/src/handlers/users.rs:395`: SEC-050 intent: a self-changed address is marked unverified so it cannot be used until re-verified
- `axiam/crates/axiam-api-rest/src/handlers/users.rs:382`: SR5-1 says the email is the reset address, but the only guard is console sign-in, not re-authentication
- `axiam/crates/axiam-db/src/repository/user.rs:740`: get_by_email matches tenant_id and email only, with no verification predicate
- `axiam/crates/axiam-auth/src/service.rs:1416`: enroll_mfa stages a new secret for an authenticated user with no proof of the current factor or password
- `axiam/crates/axiam-auth/src/password_reset.rs:441`: confirm_reset writes password_hash, OPAQUE record and lockout fields only; mfa_secret is untouched, so the swapped TOTP survives

**What blocks confirmation.**

- The server cannot be built here (no crate cache), so the four-request chain cannot be run end to end against an in-memory datastore
- Requires a stolen console session, the threat T-04-21 already assumes. Whether the owner accepts session-only email or MFA changes is not documented; SR5-1 chose console sign-in as the guard

**Validation plan.**

- *Local:* Integration test in axiam-api-rest/tests (mem SurrealDB, recording mail publisher). Sign in user U, who has TOTP, and keep its bearer token. Then: PUT /api/v1/users/U {email: attacker@example.test}; POST /auth/mfa/enroll; POST /auth/mfa/confirm with a code from the returned secret; POST /auth/reset {tenant_id, email: attacker@example.test}. Assert the publisher captured a PasswordReset message to attacker@example.test. POST /auth/reset/confirm with its token, then /auth/login with the new password and /auth/mfa/verify with the attacker TOTP, and assert 200 with session cookies.
- *Owner-side:* On staging with a dedicated test account, run the same sequence using a test mailbox you control. Observe the reset mail arriving at the new, unverified address, and the sign-in with the new password and the replaced TOTP.


### N2. Deleting an organization removes only its row: its tenants, credentials, CAs and mTLS trust anchors stay live

- **Fingerprint:** `axiam-db/organization/delete-leaves-tenants-and-credentials-live`

DELETE /api/v1/organizations/{org_id} returns 204 after a single DELETE of the organization record. Tenant deletion requires an audit export, revokes sessions, refresh tokens, certificates and signing CAs, tombstones and purges. Organization deletion does none of this: nothing is refused while tenants exist, and nothing is revoked, tombstoned or purged. The credential doors consult only the tenant row, so users, service accounts and mTLS devices of the deleted organization's tenants keep signing in (UUID login, OAuth2, refresh, client credentials) and acting. The org's CA rows stay in the deployment-wide mTLS trust store. Afterwards the admin's GET /organizations returns [], so the console hides the surviving tenants.

**Claimed root cause.** OrganizationRepository::delete is a bare row delete with no cascade or refusal. No admission door (TenantAdmission, login, refresh, mTLS trust-anchor listing) checks that the tenant's organization still exists. The tenant-deletion lifecycle has no organization-level counterpart; this is recorded as CQ-B16 and still open.

**Source trace.**

1. *entrypoint* `axiam/crates/axiam-api-rest/src/server.rs:977` (`DELETE /api/v1/organizations/{org_id}`): Routes to handlers::organizations::delete.
1. *propagation* `axiam/crates/axiam-api-rest/src/handlers/organizations.rs:284` (`organizations::delete`): After the permission, org-principal and own-org checks, it calls only org_repo.delete. No tenant, session, token or CA handling.
1. *propagation* `axiam/crates/axiam-db/src/repository/organization.rs:205` (`SurrealOrganizationRepository::delete`): DELETE type::record('organization',$id), then only a tenant-generation bump.
1. *propagation* `axiam/crates/axiam-core/src/models/tenant.rs:174` (`TenantAdmission::admit`): Admits any Active tenant row and never reads its organization.
1. *propagation* `axiam/crates/axiam-api-rest/src/handlers/auth.rs:484` (`login workspace resolution`): org_id from the body is accepted directly. Only the org_slug path reads the organization row.
1. *sink* `axiam/crates/axiam-db/src/repository/ca_certificate.rs:715` (`list_mtls_trust_anchors`): Not org-scoped. The deleted org's flagged, active CA stays a deployment-wide client trust anchor.

**Supporting evidence.**

- `axiam/crates/axiam-api-rest/src/handlers/tenants.rs:857`: Sibling control: tenant delete invalidates sessions, revokes refresh tokens, certificates and signing CAs, then tombstones (857-877).
- `axiam/crates/axiam-db/src/schema.rs:656`: The organization table is defined with no EVENT or cascade.
- `axiam/crates/axiam-api-rest/src/handlers/organizations.rs:145`: After deletion the admin's org list resolves to [], so the console stops showing the surviving tenants.
- `axiam/frontend/src/pages/organizations/OrganizationsPage.tsx:366`: The console tells the admin that deletion 'cannot be undone'.
- `axiam/crates/axiam-server/src/cleanup.rs:600`: The purge covers only tombstoned or orphaned tenant ids. A deleted org's tenants are neither.
- `axiam/claude_dev/code-review.md:118`: CQ-B16 'Org/tenant delete: no cascade' is recorded OPEN.

**What blocks confirmation.**

- No document states the intended semantics of organization deletion beyond the 204 'Organization deleted' description and the console's 'cannot be undone'. The owner must confirm whether deletion is meant to end access or refuse while tenants exist, rather than detach the tenants. Without that, the live residue is a lifecycle gap, not an established boundary violation.
- There is no SurrealDB binary or cargo dependency cache here, so the end-to-end flow (delete the org, then authenticate as a tenant user, service account or device) cannot be executed locally. The source mechanics are unambiguous.

**Validation plan.**

- *Local:* In crates/axiam-api-rest/tests: bootstrap an org; create tenant T with a user, a service account, a refresh token, and an org CA flagged as an mTLS anchor. As the org principal, DELETE /api/v1/organizations/{org} and expect 204. Then assert: (a) POST /api/v1/auth/login with org_id+tenant_id UUIDs succeeds; (b) an existing access token still reads GET /api/v1/auth/me (there is no GET /api/v1/users/me route; 'me' would hit /users/{user_id}); (c) the refresh token rotates; (d) client_credentials for the service account issues a token; (e) list_mtls_trust_anchors still returns the CA; (f) GET /api/v1/organizations returns []. Any success after the 204 confirms the mechanics.
- *Owner-side:* The owner states whether DELETE organization must revoke tenant credentials, or refuse while tenants exist. If yes, the observed live access is the violation. Check on a staging deployment only, with a throwaway organization.


### N3. UMA ticket grant mints an RPT from a claim_token whose session is revoked, and that RPT introspects active

- **Fingerprint:** `axiam-api-rest/handlers/oauth2/uma-ticket-claim-token-no-session-or-account-check`

The uma-ticket grant checks the claim_token's signature, issuer, exp, aud and typ (validate_access_token) and its tenant. It never checks whether the token's session is still live or whether the account may still act. REST admission (auth.rs:810), introspection (token.rs:3927-3965) and the refresh, code and CIBA grants (ensure_account_may_act) all do. After a logout, password reset or admin session revocation, a still-unexpired user access token (up to 15 min) presented as claim_token is evaluated and an RPT is issued. The RPT carries permissions and no sid, so session_reference() is None and introspection's SA-41 session gate is skipped. Introspection reports the RPT active for up to min(300 s, remaining claim_token life), while the claim_token itself introspects inactive. Correction to the hunter's wording: for a Locked, Inactive or Deleted account the RPT is still minted, but introspection's account gate (token.rs:3949-3964) reports it inactive. The locked-account part therefore only reaches resource servers that verify RPTs locally, and those would also accept the original JWT until exp. The redeeming client is the resource server that minted the ticket and authenticates as a confidential client. The attacker reaches the grant by presenting the revoked token to a resource server that delegates its decision to the uma-ticket grant.

**Claimed root cause.** handle_uma_ticket (axiam-api-rest/src/handlers/oauth2.rs:4863-4887) treats stateless validate_access_token as sufficient admission for the requesting party. Before exchange_ticket evaluates the subject (the engine has no user-status check), it applies neither the session-reference liveness rule nor account_may_act. issue_rpt then mints a token whose missing sid exempts it from the introspection session gate (axiam-auth token.rs:502-531).

**Source trace.**

1. *entrypoint* `axiam/crates/axiam-api-rest/src/handlers/oauth2.rs:2534` (`token_inner`): POST /oauth2/token with the uma-ticket grant_type dispatches to handle_uma_ticket
1. *propagation* `axiam/crates/axiam-api-rest/src/handlers/oauth2.rs:4863` (`handle_uma_ticket`): The claim_token is checked only by the stateless validate_access_token
1. *propagation* `axiam/crates/axiam-api-rest/src/handlers/oauth2.rs:4881` (`handle_uma_ticket`): Only the tenant is compared; no session lookup or account read follows
1. *propagation* `axiam/crates/axiam-oauth2/src/uma.rs:265` (`UmaService::exchange_ticket`): The ticket is consumed and the subject's pairs are evaluated by EngineEvaluator, which does not check user status
1. *propagation* `axiam/crates/axiam-api-rest/src/handlers/oauth2.rs:4924` (`handle_uma_ticket`): issue_rpt mints an axiam:user RPT with permissions, a fresh jti and no sid
1. *sink* `axiam/crates/axiam-oauth2/src/token.rs:3927` (`TokenService::introspect_token`): session_reference() is None for a token carrying permissions, so the SA-41 session gate is skipped. The account gate at :3949 passes for an active account, so the RPT is reported active

**Supporting evidence.**

- `axiam/crates/axiam-api-rest/src/extractors/auth.rs:810`: REST admission refuses a user token whose session is revoked or expired
- `axiam/crates/axiam-oauth2/src/token.rs:3376`: The refresh grant re-reads the account with ensure_account_may_act before minting; the uma-ticket grant has no equivalent
- `axiam/crates/axiam-oauth2/src/token.rs:3949`: The introspection account gate reports a Locked, Inactive or Deleted user's RPT inactive, which narrows the claim to the session-revocation case
- `axiam/crates/axiam-auth/src/token.rs:502`: is_grant_without_session is true for any token with permissions, so an RPT names no session
- `axiam/crates/axiam-auth/src/token.rs:1618`: issue_rpt uses AccessTokenSpec::user with a fresh jti and no sid
- `axiam/crates/axiam-core/src/models/uma.rs:326`: RPT lifetime is bounded only by the claim_token's exp and a 300 s ceiling; the doc says the session ending 'should end the RPT's authority'
- `agents/v7-tokens/artifacts/evidence/c3-uma-rpt-session-reference.txt:35`: Verbatim session_reference, is_grant_without_session and rpt_lifetime_secs under a modelled gate. A logged-out claim_token introspects inactive. An RPT minted from it gets lifetime 300 and session_reference None, and introspects active with the account Active (line 39) and inactive with the account Locked (line 40).

**What blocks confirmation.**

- axiam-api-rest and axiam-oauth2 cannot be built here because there is no cargo dependency cache and no SurrealDB, so the sequence logout, then uma-ticket with the old token, then introspect the RPT was not executed end to end.
- Whether this crosses a boundary depends on the resource server relying on the uma-ticket grant, or on RPT introspection, rather than introspecting the incoming user token itself. That resource-server behaviour is outside this repository.

**Validation plan.**

- *Local:* In the axiam-api-rest integration harness with SurrealDB: sign a user in, register a UMA resource and a ticket for a confidential client, then log the user out (delete the session). POST /oauth2/token with grant_type uma-ticket, the ticket, and the old access token as claim_token. Expect 400 invalid_grant; today expect 200 and an RPT that /oauth2/introspect reports active=true. Repeat with status=Locked: an RPT is issued today and introspects active=false. Fix: in handle_uma_ticket, after the tenant check, refuse with invalid_grant when claims.session_reference() names a session that is not live (the introspected_session_is_live rule), when sub_kind is not User, or when account_may_act fails for the subject.
- *Owner-side:* Owner-observed: on a staging tenant with a UMA resource server, log a test user out and present that user's unexpired access token as claim_token. Confirm whether an RPT is issued and whether introspection reports it active.


### N4. Enforced MFA is waived for local password sign-in of any federation-linked account

- **Fingerprint:** `axiam-auth/service/federated-mfa-carveout-local-login`

complete_authenticated_login skips the mfa_enforced setup token whenever the account has any federation link. The stated reason is that the upstream IdP already performed the second factor. The same function serves local /auth/login (and OPAQUE login), so a federation-linked account without MFA that signs in with a local password gets a full session with amr [pwd] in a tenant that enforces MFA. A local account in the same state would be held at MFA setup. JIT-provisioned accounts get an undisclosed random UUIDv4 password, password reset is refused for them, and OPAQUE enrolment happens only when a password is set. SCIM PATCH, however, hashes and writes a supplied password for any non-directory account, federated ones included; SCIM PUT does not write passwords. Once a provisioner sets one this way (for example by upstream password sync), anyone holding that password signs in with one factor. The account then stays pwd-only on the local path for good, because the carve-out never makes it enrol. Reaching a known local password takes a trusted provisioner's action, so the result depends on how the deployment provisions accounts.

**Claimed root cause.** The federated carve-out is keyed on the account having a link (service.rs:903-913), not on the current sign-in being federated. It sits in the shared post-credential path used by password and OPAQUE logins.

**Source trace.**

1. *entrypoint* `axiam/crates/axiam-api-rest/src/handlers/auth.rs:466` (`POST /api/v1/auth/login`): Password login; the tenant's effective MFA policy is passed as mfa_policy (604, 620)
1. *propagation* `axiam/crates/axiam-auth/src/service.rs:580` (`AuthService::login`): After a successful Argon2 verify, calls complete_authenticated_login
1. *propagation* `axiam/crates/axiam-auth/src/service.rs:903` (`complete_authenticated_login`): policy_enforces_mfa && !mfa_enabled holds, but a non-empty link list skips the setup token (913)
1. *sink* `axiam/crates/axiam-auth/src/service.rs:939` (`complete_authenticated_login`): create_session_and_tokens issues a full session with AuthenticationEvidence [Pwd] (947) despite enforced MFA

**Supporting evidence.**

- `axiam/crates/axiam-auth/src/service.rs:909`: Comment: the federated carve-out exists because the upstream IdP already performed the second factor, which does not hold for a local password sign-in
- `axiam/crates/axiam-scim/src/users.rs:1034`: SCIM PATCH hashes and writes a supplied password. Only directory accounts (1025) and opaque_mode=required are refused, not federated ones
- `axiam/crates/axiam-scim/src/users.rs:756`: SCIM PUT does not write the password it carries; PATCH is the only SCIM password write for an existing account
- `axiam/crates/axiam-federation/src/oidc.rs:1097`: JIT users get a random UUIDv4 password that is never disclosed: the condition the carve-out silently relies on
- `axiam/crates/axiam-auth/src/password_reset.rs:190`: Password reset is refused for federated users, so such accounts are not meant to hold usable local passwords

**What blocks confirmation.**

- Needs a provisioning path (SCIM PATCH of password by a scim:provision principal) to give a federation-linked account a known local password. Whether deployments do this, for example by upstream password sync, is outside the repository
- The server cannot be built here to observe the pwd-only session

**Validation plan.**

- *Local:* Integration test: tenant with mfa_enforced=true; JIT-provision user U through the OIDC federation test double, which creates the link; SCIM PATCH password=P for U; POST /api/v1/auth/login with U and P. The source predicts 200 with session cookies and session amr [pwd]. Contrast: a local account with no link, in the same state, gets 403 mfa_setup_required.
- *Owner-side:* On staging with MFA enforced, take a test federated account, set its password with SCIM PATCH, and sign in with username and password. Observe whether an MFA setup prompt appears or a session is issued directly.


### N5. OPAQUE login/start lets an attacker test password guesses with no per-account lockout

- **Fingerprint:** `axiam-api-rest/opaque/login-start-unmetered-guess`

In OPAQUE the client learns whether a guess is right from KE2 alone: the envelope opens only under the right password. AXIAM's client says this is the whole authentication check, and its own test shows a wrong password failing client-side against a real KE2. The server counts a failed attempt only when a bad KE3 reaches /auth/opaque/login/finish. An attacker who knows a username can therefore send a fresh KE1 to /auth/opaque/login/start for each guess, test the guess locally against the real KE2, and never send KE3. failed_login_attempts never moves. A locked account still gets its real record at login/start, because the lock is checked only at finish. Each guess still costs one server round trip (the OPRF is server-side), so the attack is online, but the only limit is the per-IP limiter (login_per_min 10 by default). Guesses spread across addresses therefore have no per-account limit, which is the outcome T-178 says OPAQUE must not have. This applies only where opaque_mode is optional or required (off by default) and the account has an OPAQUE record.

**Claimed root cause.** Per-account accounting and the lock check exist only on the KE3 path (handlers/opaque.rs:248-293, 335-341). login/start serves the real record with no lock check and no attempt write (handlers/opaque.rs:178-202). The design assumes that using an exchange needs a valid KE3 (axiam-auth/src/opaque.rs:70-72), but the client decides a guess from KE2 alone (axiam-opaque/src/lib.rs:382-413).

**Source trace.**

1. *entrypoint* `axiam/crates/axiam-api-rest/src/server.rs:298` (`POST /api/v1/auth/opaque/login/start`): Unauthenticated route wrapped only by the per-IP build_governor and the IP-keyed RateLimitShared at login_per_min
1. *propagation* `axiam/crates/axiam-api-rest/src/handlers/opaque.rs:178` (`opaque_login_start`): Looks up the user and runs opaque.login_start on the stored record; no is_locked_out check, no write to failed_login_attempts
1. *propagation* `axiam/crates/axiam-api-rest/src/handlers/opaque.rs:249` (`opaque_login_finish`): record_failed_opaque_attempt (line 282) runs only for a BadCredentials KE3 rejection, which the attacker never sends
1. *propagation* `axiam/crates/axiam-api-rest/src/handlers/opaque.rs:339` (`opaque_login_finish`): is_locked_out is consulted only at finish; by design it is not checked at login/start
1. *sink* `axiam/crates/axiam-opaque/src/lib.rs:388` (`ClientLoginState::finish`): Envelope recovery fails for a wrong password, so the guess is decided client-side from KE2 with no further server contact

**Supporting evidence.**

- `axiam/crates/axiam-opaque/src/lib.rs:382`: Doc: an Err here is the whole of the client's authentication check; the envelope only opens under the right password
- `axiam/crates/axiam-opaque/tests/vectors_test.rs:278`: a_wrong_password_cannot_open_the_envelope: client finish returns Err for a wrong password against a real server KE2, with no KE3 sent
- `axiam/crates/axiam-auth/src/opaque.rs:71`: Design assumption: using a sealed exchange still requires a valid KE3, which a guessing client never needs
- `axiam/crates/axiam-api-rest/src/handlers/opaque.rs:335`: Comment: lockout deliberately not checked at login/start, so a locked account still yields a real KE2
- `axiam/claude_dev/threat-model-stride.md:740`: T-178 (High, Mitigated) is mitigated only by counting failed KE3s; it does not address an exchange abandoned after KE2
- `axiam/crates/axiam-api-rest/src/config/rate_limit.rs:858`: login_per_min default 10, keyed per client address, not per account

**What blocks confirmation.**

- No cargo dependency cache: axiam-opaque, axiam-auth and opaque-ke cannot be built here, so a KE1/KE2 guessing loop against a stored record cannot be run to observe failed_login_attempts staying at 0 and a locked account still answering
- Needs a tenant with opaque_mode optional or required and a user holding an OPAQUE record (OPAQUE is off by default)

**Validation plan.**

- *Local:* In an axiam-api-rest integration test (mem SurrealDB): set the tenant's opaque_mode=optional and lockout max_failed_login_attempts=3, then enrol user U with an OPAQUE record. Loop 10 times: ClientLoginState::start(wrong), POST /api/v1/auth/opaque/login/start, then ClientLoginState::finish(wrong, ke2), and assert Err; never call login/finish. Assert U.failed_login_attempts==0 and locked_until is None. Then lock U through 3 bad KE3s, run start+finish with the right password, and assert the client finish returns Ok from the KE2 served to the locked account.
- *Owner-side:* On a staging tenant with OPAQUE enabled and a dedicated test account, run the axiam-opaque client against login/start only, with N wrong guesses and then the right one. Confirm in the admin UI that the account's failed-attempt count and lock state are unchanged and that the right guess opens the envelope.


### N6. PHP SDK DpopVerifier hands the proof's own jwk 'alg' member to php-jwt, which may let it choose HS256 with the public key as the HMAC secret

- **Fingerprint:** `axiam-php-sdk/auth/dpop-verifier/jwk-alg-member-overrides-key-type-alg`

DpopVerifier::verifyProof derives the expected algorithm (EdDSA, ES256 or PS256) from the header jwk's kty and crv. It passes that algorithm to firebase/php-jwt JWK::parseKey only as the default, together with the attacker-supplied jwk array unchanged. Nothing afterwards requires the header alg or the Key's algorithm to equal the derived one. Suppose php-jwt ^7.2 lets a jwk 'alg' member override the default and HMAC-verifies with the key material. Then a holder of a stolen DPoP-bound token could copy the victim's public jwk, add "alg":"HS256" and MAC the proof with public data. The thumbprint ignores alg, so cnf.jkt still matches and the sender constraint is defeated. The SDK side is observed locally. The library decision is not.

**Claimed root cause.** src/Auth/DpopVerifier.php:141 calls JWK::parseKey($jwk, $alg) with the raw header jwk, including any 'alg' member. No check before or after JWT::decode (:150) requires the header alg or $key->getAlgorithm() to equal self::expectedAlg($jwk). This contradicts the class docblock (:37-47) and CONTRACT §21.7.2 check 2.

**Source trace.**

1. *entrypoint* `axiam-php-sdk/src/Auth/DpopVerifier.php:96` (`DpopVerifier::verifyProof`): The resource server passes the caller's DPoP header proof, the presented access token and the token's cnf.jkt.
1. *propagation* `axiam-php-sdk/src/Auth/DpopVerifier.php:136` (`DpopVerifier::verifyProof`): expectedAlg($jwk) maps kty/crv to EdDSA, ES256 or PS256, but the result is used only as parseKey's default.
1. *propagation* `axiam-php-sdk/src/Auth/DpopVerifier.php:141` (`DpopVerifier::verifyProof`): JWK::parseKey receives the header jwk with the attacker-chosen alg. Observed: jwk alg HS256 with defaultAlg EdDSA.
1. *propagation* `axiam-php-sdk/src/Auth/DpopVerifier.php:150` (`DpopVerifier::verifyProof`): JWT::decode verifies with the Key's algorithm. The SDK adds no comparison of the header alg with expectedAlg.
1. *propagation* `axiam-php-sdk/src/Auth/DpopVerifier.php:200` (`DpopVerifier::verifyProof`): thumbprintS256 ignores alg, so jkt equals the victim key's thumbprint and the expectedJkt check passes.
1. *sink* `axiam-php-sdk/src/Auth/JwksVerifier.php:1263` (`JwksVerifier::verifyTokenBinding`): cnf.jkt is compared with PresentedProofs::dpopThumbprint, and the sender-constrained token is accepted (reached through TokenBindingSupport.php:79).

**Supporting evidence.**

- `axiam-php-sdk/src/Auth/DpopVerifier.php:37`: The docblock states that the algorithm comes from the key's kty/crv and that an HMAC verifier is never a candidate.
- `axiam/sdks/CONTRACT.md:7215`: §21.7.2 check 2: alg is PS256, ES256 or EdDSA, taken from the embedded jwk and never believed from the header. It names public-key-as-HMAC-secret.
- `axiam-php-sdk/src/Auth/DpopVerifier.php:141`: Local sandbox check (agents/v1-sdk-web/artifacts/evidence/php-dpop-jwk-alg-sdk-side.txt) ran the unmodified SDK with recording php-jwt stubs. parseKey received the jwk with alg HS256 and defaultAlg EdDSA. With a library that accepts, verifyProof returned the victim jkt and verifyTokenBinding returned true. jkt is identical with and without alg.
- `axiam-php-sdk/composer.json:12`: Dependency firebase/php-jwt ^7.2. Its parseKey and decode semantics decide the final outcome. No composer.lock or vendor directory exists.
- `axiam-php-sdk/tests/DpopProofTest.php:237`: The existing HMAC-forgery test uses a jwk with no alg member and the raw key bytes as secret, so it does not cover this variant.

**What blocks confirmation.**

- firebase/php-jwt ^7.2 is not installed anywhere on this host and fetching it is prohibited. It is therefore unobserved whether JWK::parseKey prefers a jwk 'alg' member over $defaultAlg for OKP and EC keys. It is also unobserved whether JWT::decode's hash_hmac path, including any v7 key-length or key-type check, accepts the OKP x string or the EC PEM as an HMAC key.

**Validation plan.**

- *Local:* In an isolated checkout with composer-installed firebase/php-jwt matching ^7.2, add a PHPUnit case next to testCheck2PublicKeyAsHmacSecretForgeryIsRefused. Take the victim OKP jwk, add 'alg'=>'HS256', and build a header {typ:dpop+jwt, alg:HS256, jwk} with valid htm, htu, iat, jti and ath claims. Sign it with hash_hmac('sha256', input, the standard padded base64 of x). Call verifyProof with expectedJkt set to the victim thumbprint. Repeat with an EC P-256 jwk, using the PEM that php-jwt derives as the secret, and with an RSA jwk as a control. If verifyProof returns the jkt instead of throwing AuthError, the finding is confirmed. Fix: reject a jwk whose alg is present and differs from expectedAlg (or unset it before parseKey), require header alg === expectedAlg, and assert $key->getAlgorithm() === $alg before decode.


### N7. Under vault_pki custody a tenant admin's CSR can carry CRL distribution point, OCSP/AIA and arbitrary private extensions into a leaf signed by its Vault-held tenant signing CA under the organization root

- **Fingerprint:** `axiam-pki/vault_pki/sign-verbatim-copies-unvetted-csr-extensions`

POST /api/v1/certificates/sign-csr (certificates:generate, a tenant-admin permission) refuses a CSR only if it requests subjectAltName, keyUsage or extendedKeyUsage. Under a vault_pki CA, the caller's CSR is then posted byte for byte to issuer/{id}/sign-verbatim. The returned certificate is stored after parsing only its fingerprint and validity. AXIAM's own source and records say sign-verbatim 'takes the CSR's subject and extensions as given' (vault_pki.rs:680), copies the whole CSR subject (R110W1-02), and lets CSR KU/EKU override the request's key_usage/ext_key_usage (measured on Vault 1.18.3). If Vault copies the other CSR extensions the same way, then in a leaf from its tenant signing CA (a pki_int issuer signed by the organization's Vault root; IssuingScope::Tenant cannot name the organization CA itself, cert.rs:48-55, while an organization principal can) a tenant admin can assert a CRL distribution point and an OCSP/AIA URL of their choosing. Relying parties that check revocation through the leaf's pointers then never see AXIAM's forwarded revocation. The admin can also assert identity-bearing private extensions, for example the AD SID 1.3.6.1.4.1.311.25.2. The in-process signer discards all of these, so the same CSR yields different certificates on the two custodians. That contradicts the documented promise that a CSR's requested extensions never reach the certificate.

**Claimed root cause.** inspect_csr (ca.rs:1587-1599) refuses three named extensions instead of refusing every extension outside an allow-list. VaultPkiCaKeyStore::sign_csr (vault_pki.rs:714-735) forwards caller CSRs to sign-verbatim without stripping or restating any other extension, and never reads csr_is_caller_supplied. parse_issued_leaf (cert.rs:1554-1574) does not check the issued certificate's extensions, CA flag or subject against AXIAM's leaf profile.

**Source trace.**

1. *entrypoint* `axiam/crates/axiam-api-rest/src/handlers/certificates.rs:398` (`POST /api/v1/certificates/sign-csr`): certificates:generate holder (tenant admin) submits csr_pem; the tenant comes from the principal
1. *propagation* `axiam/crates/axiam-pki/src/ca.rs:1587` (`inspect_csr`): Only SubjectAlternativeName, KeyUsage and ExtendedKeyUsage are refused. CRLDP, AIA, certificatePolicies and private OIDs pass.
1. *propagation* `axiam/crates/axiam-pki/src/cert.rs:848` (`CertService::sign_csr remote branch`): Caller CSR bytes passed to the custodian with csr_is_caller_supplied=true
1. *propagation* `axiam/crates/axiam-pki/src/vault_pki.rs:723` (`VaultPkiCaKeyStore::sign_csr`): POST issuer/{id}/sign-verbatim with the CSR verbatim. The body states only ttl, format, key_usage, ext_key_usage(_oids) and exclude_cn_from_sans.
1. *sink* `axiam/crates/axiam-pki/src/cert.rs:1554` (`parse_issued_leaf`): Returned certificate accepted after reading only fingerprint and validity. Its extensions and CA flag are never checked before it is stored and returned.

**Supporting evidence.**

- `axiam/crates/axiam-pki/src/vault_pki.rs:680`: Own doc comment: sign-verbatim 'takes the CSR's subject and extensions as given'. The measured note says CSR KU/EKU override the stated parameters, which is the ExtraExtensions-copy mechanism.
- `axiam/docs/pki/README.md:975`: Docs claim sign-verbatim honours 'exactly these three' extensions, and promise (line 978) that requested extensions never reach the certificate. No measurement covering other extensions is cited.
- `axiam/crates/axiam-core/src/ca_keys.rs:225`: csr_is_caller_supplied contract says a custodian restates AXIAM-decided fields. The only readers are its setters (cert.rs:660, 848), so vault_pki never reads it.
- `axiam/crates/axiam-pki/src/cert.rs:904`: In-process path rebuilds params with leaf_params, discarding every requested extension (doc at line 715), so the two custodians diverge for the same CSR
- `axiam/claude_dev/security-review-release-1.1.0-w1-2026-10-14.md:61`: Prior review R110W1-02 records that sign-verbatim copies the CSR's whole subject. A precedent for verbatim copying beyond KU/EKU/SAN.
- `axiam/crates/axiam-pki/tests/vault_pki_test.rs:541`: sign-verbatim is a wiremock that signs whatever arrives. No test measures how Vault handles non-KU/EKU CSR extensions.
- `agents/v9-pki-rbac/artifacts/evidence/go-x509-verbatim-copy-override.txt:1`: Verifier's sandboxed Go 1.24 stdlib harness (no Vault or AXIAM code). When CSR extensions other than basicConstraints are copied into ExtraExtensions, the requester's CRLDP and OCSP replace the signer's, only one CRLDP extension is emitted, the private SID OID appears in the leaf, and IsCA stays false.

**What blocks confirmation.**

- Vault is not available locally (no binary, no source, fetching prohibited). Whether Vault 1.18.x sign-verbatim copies non-basicConstraints CSR extensions (CRLDP, AIA, certificatePolicies, private OIDs) into the issued leaf, overriding the mount's config/urls CRLDP/AIA, is an external fact. Only Go x509 override semantics were reproduced (agents/v9-pki-rbac/artifacts/evidence/go-x509-verbatim-copy-override.txt).
- Relying-party impact depends on the deployment: whether RPs that validate AXIAM/Vault-issued leaves soft-fail on unreachable revocation pointers or map private certificate extensions to identity.

**Validation plan.**

- *Local:* In an isolated `vault server -dev` (1.18.3, no external network) with the documented pki/pki_int setup and config/urls set, POST pki_int/issuer/<id>/sign-verbatim with ttl, key_usage=[DigitalSignature], ext_key_usage=[ClientAuth] and exclude_cn_from_sans=true, mirroring vault_pki.rs:725-734. Use a dummy CSR (CN=byok-device, P-384) with no SAN/KU/EKU that requests CRLDP http://attacker.invalid/none.crl, AIA OCSP http://attacker.invalid/ocsp and 1.3.6.1.4.1.311.25.2. Inspect the result with `openssl x509 -text`. The confirming observation is the requester's CRLDP/AIA/private OID in the leaf instead of the config/urls values. Equivalently, run CertService::sign_csr against that dev Vault.
- *Owner-side:* Owner checks whether any relying party validates AXIAM-issued vault_pki leaves through CRLDP/OCSP with soft-fail, or maps private certificate extensions (e.g. the AD SID) to identity. No production CA should be used for the probe.


### N8. Release signing identity and Docker Hub credential are not bound to a protected ref; documented cosign/attestation verification accepts release.yml at any ref

- **Fingerprint:** `axiam/.github/workflows/release.yml/release-identity-not-bound-to-protected-ref`

release.yml's only main-ancestry control is the verify-tag-on-main job inside the tagged commit's own release.yml, and no job declares an environment. A principal who can push a branch or v* tag with a modified release.yml (needs workflow-write) gets the keyless Fulcio identity .../release.yml@<ref>, the run's packages:write token for ghcr.io/ilpanich/axiam/{server,frontend}, and secrets.DOCKERHUB_TOKEN (which, being read in a job without environment, must be a repo/org secret for the mirror to work). The documented consumer policy (publishing-and-secrets.md:177, reused by docs/deployment/README.md) accepts release.yml at any ref; locally the pattern matched refs/heads/*, refs/pull/*/merge and non-semver tag SANs, while an anchored refs/tags/v<semver> pattern rejected them. Tarball/SBOM checks use gh attestation verify --repo only. Even the unmodified release.yml can be driven past its gate without workflow-write via the origin/main tag shadow (separate fingerprint). Whether any such non-release-authorized principal exists and whether rulesets/package settings stop it is hosted state.

**Claimed root cause.** Release authority is asserted by the content of the workflow file being run and by a ref-agnostic consumer identity policy, rather than by a host-enforced binding (environment with v* deployment-tag rule holding DOCKERHUB_TOKEN, tag ruleset) plus a consumer policy pinned to release.yml@refs/tags/v<semver>.

**Source trace.**

1. *entrypoint* `axiam/.github/workflows/release.yml:6` (`on.push.tags v*`): Any pushed v* tag runs release.yml as it exists in the tagged commit.
1. *propagation* `axiam/.github/workflows/release.yml:39` (`jobs.verify-tag-on-main`): The main-ancestry gate lives in the same file being run; publishing jobs depend on it only through needs: in that file.
1. *propagation* `axiam/.github/workflows/release.yml:11` (`workflow permissions`): contents/packages/id-token/attestations write at workflow level; no job declares environment:, so no host-side reviewer or ref rule is attached.
1. *propagation* `axiam/.github/workflows/release.yml:415` (`jobs.merge-images cosign sign`): Keyless signature whose Fulcio SAN is https://github.com/ilpanich/axiam/.github/workflows/release.yml@<ref of the run>.
1. *propagation* `axiam/.github/workflows/release.yml:507` (`jobs.publish-dockerhub login`): secrets.DOCKERHUB_TOKEN consumed in a job without environment.
1. *sink* `axiam/claude_dev/publishing-and-secrets.md:177` (`consumer cosign verify policy`): --certificate-identity-regexp 'https://github.com/ilpanich/axiam/.github/workflows/release.yml@.*' accepts any ref of release.yml.

**Supporting evidence.**

- `axiam/.github/workflows/release.yml:22`: Comment: tags are not branch-scoped and a feature-branch tag would otherwise publish a signed, attested image; the control is a job in the same file.
- `axiam/.github/workflows/release.yml:566`: The pipeline's own Docker Hub check pins identity to release.yml@${{ github.ref }}; the published consumer instructions do not pin a ref.
- `axiam/.github/workflows/release.yml:737`: Integrator tarball/SBOM check is gh attestation verify --repo ilpanich/axiam with no --signer-workflow/--source-ref.
- `axiam/docs/deployment/README.md:70`: Operators told to verify GHCR and Docker Hub images with the same cosign command.
- `axiam/.github/workflows/release-opaque.yml:184`: Contrast: OPAQUE publishers declare environment: production; release.yml declares none.
- `agents/v3-supply-chain/artifacts/evidence/identity-regexp.txt:63`: Go regexp (cosign semantics): documented pattern matched release.yml SANs at refs/heads/feature-x, refs/pull/123/merge and refs/tags/not-a-release; anchored refs/tags/v<semver> pattern (line 71) rejected all three.

**What blocks confirmation.**

- Collaborator/app roles are hosted: unknown whether any principal can push branches or tags (with workflow-write) without being release-authorized.
- Repository/org rulesets are hosted: v* tag-creation restrictions and workflow-path push restrictions would block the path.
- GHCR package settings are hosted: whether this repo's GITHUB_TOKEN has package write from any ref and whether tags are immutable.
- Whether the Docker Hub mirror is configured at all (DOCKERHUB_USERNAME/DOCKERHUB_TOKEN present).

**Validation plan.**

- *Local:* Re-run bin/sandbox.sh v3-supply-chain 300 -- bash -c 'cd /mnt/re && go run main.go' (identity-regexp.txt): documented pattern accepts branch/PR/non-semver-tag SANs of release.yml; anchored ^https://github\.com/ilpanich/axiam/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ rejects them.
- *Owner-side:* Owner checks (1) collaborators/apps with write but not release authority, incl. tokens with workflows permission; (2) rulesets on refs/tags/v* and .github/workflows/** pushes; (3) GHCR package Actions access and tag immutability; (4) where DOCKERHUB_TOKEN is stored. Non-destructive test in a throwaway fork: push branch b with release.yml triggered on push to b and signing a dummy image in a fork-owned package; confirm the documented cosign command reports Verified OK for SAN @refs/heads/b. Fix: move publishing jobs behind an environment with a v* deployment-tag rule holding DOCKERHUB_TOKEN, add a v* tag ruleset, and publish the anchored identity / gh attestation verify --signer-workflow ilpanich/axiam/.github/workflows/release.yml --source-ref refs/tags/vX.Y.Z.


### N9. verify-tag-on-main gates resolve the ambiguous short ref 'origin/main', so a tag named origin/main (or, in Swift, a branch ending /origin/main) makes an off-main release tag pass

- **Fingerprint:** `axiam-sdk-workflows/verify-tag-on-main/origin-main-ref-shadowable`

The gate in the SDK registry-publishing workflows (python, typescript, rust crates.io and wasm-npm, csharp, java, kotlin, c, c++, and the SDK docs-publish workflows) and in the server's release.yml, docs-publish.yml and release-opaque.yml runs git merge-base --is-ancestor $GITHUB_SHA origin/main after a fetch-depth:0 checkout that fetches all tags. Locally, with the gate scripts copied verbatim and checkout's all-heads+all-tags fetch emulated, a v* tag on an off-main commit X failed the gate (exit 1), but after also pushing a tag named 'origin/main' at X, git warned 'refname origin/main is ambiguous', resolved it to refs/tags/origin/main, and the python, server release.yml and C gates all exited 0. A gate using refs/remotes/origin/main still exited 1. Swift's gate (git branch -r --contains | grep 'origin/main$') exited 0 once a branch 'evil/origin/main' contained X. The shadow tag does not match the v* trigger. The bypass needs no workflow-file change, so it matters for principals with contents write but no workflow-write (fine-grained PATs/apps without workflows permission, or repos with workflow-path push rules); whether such principals exist and whether environments/rulesets stop the publish is hosted state.

**Claimed root cause.** The gates name the protected base by the ambiguous short ref 'origin/main' (Swift by a suffix regex over remote branch names) instead of the fully qualified refs/remotes/origin/main fetched explicitly, so attacker-creatable tags or branches shadow the protected branch.

**Source trace.**

1. *entrypoint* `axiam-python-sdk/.github/workflows/sdk-ci-python.yml:7` (`on.push.tags`): Push of any v* tag triggers the workflow, including one on a non-main commit.
1. *propagation* `axiam-python-sdk/.github/workflows/sdk-ci-python.yml:228` (`jobs.verify-tag-on-main checkout`): fetch-depth: 0 fetches all branches and tags, including a tag named origin/main.
1. *propagation* `axiam-python-sdk/.github/workflows/sdk-ci-python.yml:233` (`jobs.verify-tag-on-main`): merge-base --is-ancestor $GITHUB_SHA origin/main resolves origin/main to refs/tags/origin/main ahead of refs/remotes/origin/main.
1. *sink* `axiam-python-sdk/.github/workflows/sdk-ci-python.yml:261` (`jobs.publish needs`): publish needs verify-tag-on-main, then builds, attests and uploads to PyPI via trusted publishing (environment pypi).

**Supporting evidence.**

- `agents/v3-supply-chain/artifacts/evidence/gate-shadow.txt:153`: Verbatim python gate exit=0 for off-main commit once tag origin/main points at it; control case (line 125) exit=1; server release.yml gate (158) and C gate (163) also exit=0; fixed gate (168) exit=1.
- `agents/v3-supply-chain/artifacts/evidence/gate-shadow.txt:175`: Verbatim Swift gate exit=0 when branch evil/origin/main contains the off-main commit.
- `axiam/.github/workflows/release.yml:39`: Same unqualified gate before GHCR push, cosign signing, Docker Hub mirror and GitHub release (no environment).
- `axiam/.github/workflows/release-opaque.yml:97`: Same gate before crates.io/npm publish of OPAQUE packages (publish jobs carry environment: production).
- `axiam/.github/workflows/docs-publish.yml:50`: Same gate before docs publication.
- `axiam-typescript-sdk/.github/workflows/sdk-ci-typescript.yml:204`: Same gate before npm publish --provenance.
- `axiam-rust-sdk/.github/workflows/sdk-ci-rust.yml:364`: Same gate before crates.io publish; also release-wasm-npm.yml:63.
- `axiam-csharp-sdk/.github/workflows/sdk-ci-csharp.yml:219`: Same gate before NuGet push.
- `axiam-java-sdk/.github/workflows/sdk-ci-java.yml:373`: Same gate before Maven Central deploy; kotlin sdk-ci-kotlin.yml:307 likewise.
- `axiam-c-sdk/.github/workflows/sdk-ci-c.yml:357`: Same gate; the release job (needs at 369) has no environment, contents:write+id-token+attestations. C++ sdk-ci-cpp.yml:275/287 likewise.
- `axiam-swift-sdk/.github/workflows/sdk-ci-swift.yml:129`: Swift variant greps git branch -r --contains for 'origin/main$'.
- `axiam-python-sdk/.github/workflows/docs-publish.yml:41`: SDK docs-publish gates share the pattern (ts:38, csharp:37, php:45).

**What blocks confirmation.**

- Whether actions/checkout v7.0.1 with fetch-depth: 0 fetches refs/tags/* on a tag push as documented (emulated locally; action source not in workspace).
- Whether GitHub accepts a pushed tag named origin/main or a branch named */origin/main in these repos (ref-name rulesets are hosted).
- Whether any principal can push tags/branches but is not release-authorized (e.g. tokens without workflows permission); collaborator roles are hosted.
- Whether environments pypi/production/maven-central carry required reviewers that stop publication independently (C/C++ release jobs and server release.yml declare no environment).

**Validation plan.**

- *Local:* Re-run bin/sandbox.sh v3-supply-chain 120 -- bash /mnt/h/fixture.sh (gate-shadow.txt): control exit 1; with tag origin/main -> X the verbatim python/server/C gates exit 0 and the refs/remotes/origin/main gate exits 1; Swift gate exits 0 with branch evil/origin/main.
- *Owner-side:* In a throwaway fork with identical workflows and no registry credentials or environments wired to real registries: push branch b with commit X, tag origin/main -> X, then v0.0.0-test -> X; observe verify-tag-on-main green and the 'refname origin/main is ambiguous' warning in the log. Owner checks tag/branch name rulesets, token permissions of automation, and environment reviewers. Fix: git fetch --no-tags origin +refs/heads/main:refs/remotes/origin/main and merge-base against refs/remotes/origin/main; Swift: same merge-base form.


### N10. Go, PHP and Swift SDKs publish on tag push regardless of the verify-tag-on-main gate the workflows present as the release control

- **Fingerprint:** `axiam-sdk-workflows/tag-is-release/verify-tag-on-main-not-on-publish-path`

For the Go module proxy, Packagist (GitHub webhook) and SwiftPM the v* tag push itself is the release, as the workflows state (go:270, php:298-302, swift:157). verify-tag-on-main and the publish job run in CI after and independently of the registry seeing the tag; the PHP publish job only echoes a note and the Go job only nudges the proxy. A red gate cannot withdraw a Packagist version, a proxy.golang.org/sum.golang.org entry, or a SwiftPM-resolvable tag, yet php:304 calls the job 'the last gate before that webhook's effect becomes permanent' and swift:143 says verify-tag-on-main 'keeps the tag honest'. Any principal who can push a v* tag on an unreviewed commit publishes it irreversibly unless a hosted tag ruleset prevents it; nothing in source does.

**Claimed root cause.** Release authorization for pull-model registries is placed in a CI job that runs after the irreversible event, not in a pre-publication control such as a tag ruleset restricting v* creation to maintainers and main-reachable commits.

**Source trace.**

1. *entrypoint* `axiam-php-sdk/.github/workflows/sdk-ci-php.yml:7` (`on.push.tags`): Tag push fires both this workflow and Packagist's repository webhook.
1. *propagation* `axiam-php-sdk/.github/workflows/sdk-ci-php.yml:284` (`jobs.verify-tag-on-main`): Gate runs in CI only; it has no handle on the webhook.
1. *sink* `axiam-php-sdk/.github/workflows/sdk-ci-php.yml:368` (`jobs.publish`): Packagist auto-updates from the webhook, so the version exists whatever the gate decided.

**Supporting evidence.**

- `axiam-php-sdk/.github/workflows/sdk-ci-php.yml:304`: Comment claims this job is the last gate before the webhook's effect becomes permanent.
- `axiam-go-sdk/.github/workflows/sdk-ci-go.yml:270`: Pushing the tag IS the release; verify-tag-on-main (line 220) cannot prevent go get resolving it.
- `axiam-swift-sdk/.github/workflows/sdk-ci-swift.yml:157`: The git tag IS the release; comment at line 143 relies on verify-tag-on-main.

**What blocks confirmation.**

- Whether a tag ruleset restricts v* tag creation to maintainers or main-reachable commits on axiam-go-sdk, axiam-php-sdk and axiam-swift-sdk (hosted setting).
- Whether any principal can push tags but is not release-authorized (collaborator and app roles are hosted).

**Validation plan.**

- *Local:* Source-only: no local registry ingestion can be exercised; confirm in source that no job before the tag push can stop it (on.push.tags triggers only after the tag exists).
- *Owner-side:* Owner checks Settings > Rules > Tag rulesets on the three repos for a v* creation restriction. In a throwaway fork not registered with any registry, push v0.0.0-test on a non-main commit and observe the tag is resolvable by git ls-remote while CI goes red. Fix: enforce release authority with a tag ruleset (or signed tags with documented verification) and reword the comments so they do not claim a gate.


### N11. Documented SDK provenance verification accepts signatures from any workflow and ref of the repo, including same-repo PR jobs that keyless-sign PR-built jars

- **Fingerprint:** `axiam-sdk-release-docs/provenance-identity-not-bound-to-release-workflow-ref`

Java and Kotlin RELEASING.md state both statements of origin are signed with the release workflow's OIDC identity and tell consumers to run cosign verify-blob with --certificate-identity-regexp '^https://github\.com/ilpanich/axiam-<lang>-sdk/'. Locally (Go regexp, cosign semantics) that pattern matched the tag-release SAN, the PR SAN .../sdk-ci-<lang>.yml@refs/pull/42/merge and any workflow on any branch; only another repository was rejected. Both repos run a same-repository pull_request job with id-token: write (java verify-sigstore, kotlin sigstore-sign-gate) that keyless-signs the artifact set built from the PR's own pom/gradle files. A repo writer opening a same-repo PR therefore obtains a bundle for a jar of their choosing that passes the documented policy, defeating its stated purpose of detecting an upload made with a stolen Central token or served by a mirror. All SDKs document gh attestation verify <file> --repo only, with the same gap for any workflow with attestations: write. Exploitation needs a non-release-trusted writer plus a delivery vector; both are outside source.

**Claimed root cause.** Consumer verification policy is bound only to the repository URI prefix, not to the release workflow file at a protected refs/tags/v* ref, while the repo's own CI mints matching identities for unreviewed code.

**Source trace.**

1. *entrypoint* `axiam-java-sdk/.github/workflows/sdk-ci-java.yml:162` (`jobs.verify-sigstore`): Runs on every same-repository pull_request.
1. *propagation* `axiam-java-sdk/.github/workflows/sdk-ci-java.yml:174` (`jobs.verify-sigstore.permissions`): id-token: write lets the job get a Fulcio cert with SAN .../sdk-ci-java.yml@refs/pull/N/merge.
1. *propagation* `axiam-java-sdk/.github/workflows/sdk-ci-java.yml:197` (`jobs.verify-sigstore`): ./mvnw verify -Dsigstore.skip=false keyless-signs artifacts built from PR-controlled pom.xml.
1. *sink* `axiam-java-sdk/RELEASING.md:130` (`Verifying a published artifact`): Documented identity regexp accepts that SAN, so a PR-signed jar verifies as a release.

**Supporting evidence.**

- `axiam-java-sdk/RELEASING.md:111`: Claims both statements are signed with the release workflow's OIDC identity.
- `axiam-java-sdk/RELEASING.md:117`: gh attestation verify --repo with no --signer-workflow/--source-ref.
- `axiam-kotlin-sdk/.github/workflows/sdk-ci-kotlin.yml:236`: Kotlin same-repo PR job signs the publication with -Psigstore.enabled=true under id-token: write (line 197).
- `axiam-kotlin-sdk/RELEASING.md:79`: Same repository-prefix-only identity regexp; gh attestation verify --repo only at line 65.
- `axiam-python-sdk/.github/workflows/sdk-ci-python.yml:303`: Documented gh attestation verify --repo only; same in rust sdk-ci-rust.yml:530, csharp:326, c:390, cpp:308.
- `agents/v3-supply-chain/artifacts/evidence/identity-regexp.txt:80`: Java pattern matched .../sdk-ci-java.yml@refs/pull/42/merge and anything.yml@refs/heads/x; kotlin (line 86) likewise; other repo rejected.

**What blocks confirmation.**

- Fulcio SAN format for GitHub Actions (job_workflow_ref) and Rekor inclusion are Sigstore-hosted facts not executable offline.
- Whether same-repo PR authors or branch pushers exist who are not trusted to release (collaborator roles and rulesets are hosted).
- A delivery vector for the substituted jar (stolen Central token, mirror/proxy) is outside the repository.

**Validation plan.**

- *Local:* Re-run bin/sandbox.sh v3-supply-chain 300 -- bash -c 'cd /mnt/re && go run main.go' (identity-regexp.txt): documented java/kotlin patterns match release, PR-merge and arbitrary-branch SANs and reject only another repo.
- *Owner-side:* In a throwaway fork, open a same-repo PR that changes the jar; take the .sigstore.json the verify-sigstore job produced; run the RELEASING.md cosign verify-blob command against the fork's prefix and observe Verified OK. Fix: --certificate-identity 'https://github.com/ilpanich/axiam-java-sdk/.github/workflows/sdk-ci-java.yml@refs/tags/v<version>' and gh attestation verify --signer-workflow ilpanich/axiam-<lang>-sdk/.github/workflows/<wf>.yml --source-ref refs/tags/v<version>; drop id-token from PR jobs or sign there with a distinguishable non-release identity.


### N12. Administrator user deletion leaves the account's OPAQUE registration record, which a later status write re-enables

- **Fingerprint:** `axiam-api-rest/users/delete-leaves-opaque-credential`

DELETE /api/v1/users/{id} revokes sessions and certificates, tombstones the row (the shared erasure fragment writes password_hash = '', username = deleted-<id>, status Deleted), and deletes passkeys, federation links, password history, graph edges and SCIM tokens. It never deletes the user's opaque_credential row. The schema calls that row a password equivalent, and UserStatus::Deleted is documented as 'every credential is cleared'. The repository's N7/SA-06 rule retires the OPAQUE record on every password_hash write, but only inside update() and mark_directory_account(). The tombstone writes the hash outside both, and nothing else deletes the row: delete_for_user has no production caller, and cleanup.rs has no OPAQUE step. The residue is inert while the status is Deleted, because get_by_username and get_by_email exclude Deleted rows and check_user_status refuses the account. But PUT /users/{id} with status Active (users:update) and POST /users/{id}/unlock (users:admin) write status on a Deleted row with no lifecycle guard. Once the account is Active again, opaque/login/start for 'deleted-<id>' (or the .invalid address) serves the surviving record with the current credential_version. The OPAQUE credential identifier is random and not bound to the username, so login/finish then accepts the deleted person's old password. Preconditions: the tenant has OPAQUE enabled (off by default), the user had enrolled, and a privileged status write reactivates the tombstone. The reactivated account has no roles left.

**Claimed root cause.** SurrealUserRepository::delete (user.rs:1120-1225) and the users::delete handler (users.rs:534-887) omit opaque_credential from the credential cleanup, bypassing the N7 retirement that update() performs (user.rs:890-966). SurrealUserRepository::update (UPDATE ... WHERE tenant_id only, user.rs:886-887), reached from users::update and users::unlock, accepts a status change on a Deleted tombstone.

**Source trace.**

1. *entrypoint* `axiam/crates/axiam-api-rest/src/handlers/users.rs:534` (`users::delete`): A users:delete holder deletes a user. Sessions and certificates are revoked, then the row is tombstoned at :614. Passkeys, links, history, edges and SCIM tokens are cleared (705-866), but opaque_credential is not.
1. *propagation* `axiam/crates/axiam-db/src/repository/user.rs:1190` (`SurrealUserRepository::delete`): The tombstone UPDATE applies the shared erasure fragment (password_hash = '', username/email = deleted-<id>) and status = 'Deleted'. The transaction runs only the SAML/SSF/CIBA deletes and has no DELETE FROM opaque_credential.
1. *propagation* `axiam/crates/axiam-api-rest/src/handlers/users.rs:921` (`users::unlock`): Writes status Active through user_repo.update (:925) with no check that the target is not Deleted. users::update (:448) passes an admin-supplied status the same way.
1. *propagation* `axiam/crates/axiam-db/src/repository/user.rs:886` (`SurrealUserRepository::update`): UPDATE ... WHERE tenant_id = $tenant_id. No status predicate, so a Deleted row becomes Active.
1. *sink* `axiam/crates/axiam-api-rest/src/handlers/opaque.rs:178` (`opaque_login_start / opaque_login_finish`): lookup_user finds the now-Active deleted-<id> row, and get_by_user returns the surviving record paired with the current credential_version. Finish passes credential_superseded_at, and complete_authenticated_login admits the Active status (service.rs:868, 2882).

**Supporting evidence.**

- `axiam/crates/axiam-db/src/schema.rs:3268`: opaque_credential design note: a record is a password equivalent.
- `axiam/crates/axiam-db/src/repository/user.rs:890`: N7/SA-06: a password_hash write retires the OPAQUE record (DELETE at :964). This runs only in update(); the tombstone bypasses it.
- `axiam/crates/axiam-db/src/repository/opaque_credential.rs:275`: delete_for_user exists, but its only caller is a DB test. No delete or erasure path calls it.
- `axiam/crates/axiam-core/src/models/user.rs:24`: UserStatus::Deleted contract: 'every credential is cleared'.
- `axiam/crates/axiam-api-rest/src/handlers/users.rs:697`: The handler states that an admin Delete and an Art. 17 erasure must not leave different residue.
- `axiam/crates/axiam-auth/src/opaque.rs:535`: login_start uses the stored random credential_identifier with default (no) identities, so the record is not bound to the old username.
- `axiam/crates/axiam-db/src/repository/user.rs:716`: get_by_username excludes only Deleted. After reactivation the tombstone resolves by 'deleted-<id>'.

**What blocks confirmation.**

- No cargo dependency cache and no SurrealDB binary exist in this environment, so delete -> unlock -> OPAQUE login cannot be executed. A std-only harness cannot reproduce SurrealQL transaction behaviour.
- Whether a deployment ever writes status Active on a Deleted row (admin error, users:update holder, automation) is an operational fact. The residue itself is source-certain.

**Validation plan.**

- *Local:* In crates/axiam-api-rest/tests (pattern of user_test.rs::deleting_a_user_revokes_their_user_certificates_and_no_one_elses), with the tenant's opaque_mode set to optional: enroll a dummy user via OPAQUE, then DELETE /api/v1/users/{id}. Assert SELECT count() FROM opaque_credential WHERE user_id = <id> is 0 (expected); 1 is the defect. Then POST /api/v1/users/{id}/unlock and run opaque login/start+finish with the axiam-opaque client as deleted-<id> with the old password; 200/202 is the defect. Fix: DELETE FROM opaque_credential in the tombstone transaction, and refuse status writes on Deleted/Anonymized rows in update().
- *Owner-side:* Owner check on a test tenant with OPAQUE optional: enroll a dummy user, delete it via the admin API, then query SELECT count() FROM opaque_credential WHERE user_id = <id>. Expect 0.


### N13. Art. 17 purge writes the erasure proof while the account's OPAQUE registration record and SCIM provisioning tokens survive

- **Fingerprint:** `axiam-server/cleanup/erasure-purge-leaves-opaque-credential`

The GDPR erasure sweep runs ErasureUnit::prepare, then erase_and_record. It revokes sessions and refresh tokens, deletes federation links, passkeys and password history, strips graph edges and revokes certificates. It then anonymizes the row (status Anonymized, password_hash = '' via the shared fragment, credential_version bumped) and writes the erasure_proof. Nothing on this path deletes the user's opaque_credential row, a password equivalent per the schema, or the user's scim_token rows: cleanup.rs mentions neither, and anonymize()'s transaction deletes only SAML/SSF/CIBA rows. The version bump does not neutralize the record, because login/start pairs the record with the current version. So the certified-erased account keeps a live verifier for the person's old password, plus provisioning tokens that the resolver refuses only while the status is not Active. users::update writes status with no Anonymized guard. After a status write to Active, OPAQUE login by the deterministic email hash (sha256(tenant_id||user_id)) or the visible pseudonym username, with the old password, succeeds, and the bound SCIM tokens resolve again. The omission class is the same as delete-leaves-opaque-credential, but the enumeration is separate code and backs its own guarantee (the proof).

**Claimed root cause.** ErasureUnit::prepare (cleanup.rs:3088-3163) enumerates credential stores by hand and omits opaque_credential and scim_token. SurrealUserRepository::anonymize (user.rs:2065-2138) and SAML_ERASURE_STATEMENTS (user.rs:38-42) delete neither. The erasure proof (cleanup.rs:2592) is written as if every credential step had run.

**Source trace.**

1. *entrypoint* `axiam/crates/axiam-api-rest/src/handlers/gdpr.rs:522` (`request_account_delete`): The subject, or a users:erase holder, schedules erasure. The account is parked Inactive with deletion_pending.
1. *propagation* `axiam/crates/axiam-server/src/cleanup.rs:4117` (`CleanupTask::sweep_pending_purges`): The due account is claimed and handed to ErasureUnit.
1. *propagation* `axiam/crates/axiam-server/src/cleanup.rs:3121` (`ErasureUnit::prepare (b2)`): Fail-closed deletion of webauthn credentials and password history only. No opaque_credential or scim_token step exists anywhere in cleanup.rs.
1. *propagation* `axiam/crates/axiam-db/src/repository/user.rs:2090` (`SurrealUserRepository::anonymize`): Applies the shared fragment (password_hash = '') and status Anonymized, and bumps credential_version. The transaction deletes SAML/SSF/CIBA rows only, with no N7 OPAQUE retirement.
1. *propagation* `axiam/crates/axiam-server/src/cleanup.rs:2592` (`erase_and_record`): write_erasure_proof certifies the erasure. deletion_pending is cleared, so the account is never reselected.
1. *propagation* `axiam/crates/axiam-api-rest/src/handlers/users.rs:448` (`users::update`): An admin status write of Active goes to repository update, which matches WHERE tenant_id only (user.rs:886-887) with no Anonymized guard.
1. *sink* `axiam/crates/axiam-api-rest/src/handlers/opaque.rs:178` (`opaque_login_start`): lookup_user (username or email) plus get_by_user returns the surviving record with the current credential_version, and finish admits Active (service.rs:2882). scim_token.rs:118 likewise re-admits the bound tokens once the status is Active.

**Supporting evidence.**

- `axiam/crates/axiam-server/src/cleanup.rs:3122`: The pipeline's own invariant: erasure must not be certified while passkeys or password hashes remain. The steps that follow omit opaque_credential.
- `axiam/crates/axiam-db/src/schema.rs:3268`: opaque_credential: a record is a password equivalent, and no history is kept so superseded passwords stay unattackable.
- `axiam/crates/axiam-db/src/repository/user.rs:890`: N7/SA-06 retires the OPAQUE record on a hash write only inside update(). anonymize() bypasses it.
- `axiam/crates/axiam-api-rest/src/handlers/users.rs:854`: The admin delete path clears SCIM tokens (scim_token_repo.delete_for_user). The GDPR purge has no equivalent.
- `axiam/crates/axiam-api-rest/src/extractors/scim_token.rs:118`: SCIM token liveness depends only on the bound user's status being Active.
- `axiam/docs/compliance/gdpr-compliance.md:130`: The doc admits the opaque_*.rs and scim_*.rs tables were added after the D-04 classification and were not re-derived.

**What blocks confirmation.**

- axiam-server and SurrealDB cannot be built or run here (no cargo dependency cache, fetching prohibited), so the rows surviving a real purge sweep and the post-reactivation OPAQUE login were not observed.
- Whether an operator would write status Active on an Anonymized row is a process fact. Retaining a password equivalent behind a written erasure proof does not depend on it.

**Validation plan.**

- *Local:* In crates/axiam-server tests (pattern of the_gdpr_sweep_erases_a_due_account_through_the_task): seed a dummy user with an OPAQUE record (opaque_credential_repo.upsert) and a scim_token, request deletion with a 0-day grace, and run sweep_pending_purges. Assert the erasure_proof exists. The defect is present if SELECT FROM opaque_credential / scim_token WHERE user_id = <id> still returns rows. Optionally PUT status Active and complete an OPAQUE login with the old password using the axiam-opaque client.
- *Owner-side:* Owner check on a test tenant with OPAQUE optional: enroll a dummy user, erase it, wait for the purge, then run SELECT count() FROM opaque_credential WHERE user_id = <id> and the same against scim_token. Expect 0.


### N14. SCIM DELETE /Users/{id} tombstones the account but leaves its User certificates unrevoked and its passkeys, federation links and role/group edges in place

- **Fingerprint:** `axiam-scim/users/delete-skips-native-delete-residue-cleanup`

An IdP deprovisioning a person through SCIM DELETE /scim/v2/Users/{id} reaches the same UserRepository::delete tombstone as the native admin delete, but none of the native handler's surrounding cleanup runs. The native handler revokes the account's User certificates before the tombstone, while the 1.0.0 username/email convention can still match, and again by binding afterwards (#533). It also deletes passkeys, federation links and password history, and strips member_of/has_role edges. The SCIM handler only flushes the decision cache and revokes sessions and OAuth2 refresh tokens. Results: (1) the offboarded person's AXIAM-issued User certificates stay Active and off the issuer CRL. Relying parties that trust AXIAM's CA and CRL keep accepting them. AXIAM's own mTLS path accepts one only if it is bound to a service account. Once the tombstone overwrites the names, convention-matched certificates without a binding can no longer be found by a later revocation by name. (2) Passkey metadata, the federation external_subject and the password-history hashes survive, contrary to the documented rule that an administrative delete leaves the same residue as an erasure. (3) Graph edges survive, and authorization_inputs reads them with no user-status predicate. Because the tombstone can no longer authenticate, this mainly matters for authz checks keyed by the subject id until outstanding access tokens expire, plus graph hygiene. The stale comment still calls this a 'soft delete to Inactive'.

**Claimed root cause.** axiam-scim users::delete (users.rs:1123-1172) re-implements DELETE as user_repo.delete + revoke_live_credentials. It does not share the native handler's pre-tombstone certificate revocation or its post-tombstone credential, link and graph cleanup (handlers/users.rs:577-866).

**Source trace.**

1. *entrypoint* `axiam/crates/axiam-scim/src/routes.rs:92` (`scim_routes_with_rate_limits`): DELETE /scim/v2/Users/{id} is routed to users::delete for a JWT or provisioning-token principal.
1. *propagation* `axiam/crates/axiam-scim/src/users.rs:1130` (`users::delete`): require_scim_provision passes for the tenant's provisioner identity.
1. *propagation* `axiam/crates/axiam-scim/src/users.rs:1142` (`users::delete`): user_repo.delete tombstones the row, with no prior revoke_user_certificates call.
1. *propagation* `axiam/crates/axiam-db/src/repository/user.rs:1190` (`SurrealUserRepository::delete`): Sets status 'Deleted' and overwrites username/email with deleted-<id>. Certificates, passkeys, federation links and has_role/member_of edges are untouched.
1. *sink* `axiam/crates/axiam-scim/src/users.rs:1157` (`users::delete`): revoke_live_credentials (users.rs:871-905) invalidates sessions and refresh tokens only. User certificates stay Active, and links, passkeys and edges stay.

**Supporting evidence.**

- `axiam/crates/axiam-api-rest/src/handlers/users.rs:602`: Native DELETE revokes User certificates by binding and name convention before the tombstone overwrites the names.
- `axiam/crates/axiam-api-rest/src/handlers/users.rs:628`: Native DELETE revokes again by binding after the tombstone, for a racing issuance.
- `axiam/crates/axiam-api-rest/src/handlers/users.rs:791`: Native DELETE strips group memberships and role assignments (after passkeys :713 and federation links :740).
- `axiam/crates/axiam-db/src/repository/role.rs:1414`: authorization_inputs reads has_role/member_of for the subject record with no user-status predicate.
- `axiam/crates/axiam-pki/src/mtls.rs:103`: User certificates pass the mTLS type and status gate while Active. Only revocation removes them.
- `axiam/docs/compliance/gdpr-compliance.md:335`: Documented policy: administrative deletion revokes still-active User certificates before the row is touched, and deletes passkeys, links, history and graph edges.
- `axiam/crates/axiam-scim/src/users.rs:1150`: Stale comment calls SCIM DELETE a soft delete to Inactive.

**What blocks confirmation.**

- axiam-scim/axiam-server cannot be built here (no cargo dependency cache, fetching prohibited), and no SurrealDB instance is available to run the SCIM contract tests against a tenant with an issued User certificate. The Rust toolchain itself is available in the sandbox; the crate dependencies are not.
- Whether a deployment issues User certificates that external relying parties validate against AXIAM's CRL is deployment-specific, and it decides the certificate impact.

**Validation plan.**

- *Local:* In crates/axiam-scim/tests/contract_test.rs (in-memory SurrealDB fixture): create dummy tenant user U, issue a User certificate bound to U, add U to a group carrying a role, and register a passkey and a federation link. Call DELETE /scim/v2/Users/{U} with a scim:provision principal. Assert, as user_test.rs::deleting_a_user_revokes_their_user_certificates_and_no_one_elses does for the native route, that the certificate status is Revoked and the serial is on the issuer CRL, that U has no member_of/has_role edges, and that passkeys and links are gone. Expected today: the certificate is Active and the edges and rows remain.
- *Owner-side:* Owner check on a staging tenant with an Okta/Entra SCIM connector: offboard a dummy user who holds an AXIAM-issued User certificate, then fetch the issuing CA's CRL and GET /api/v1/certificates/{id}. Check whether the serial is listed and the status is revoked.


### N15. Art. 17 audit scrub only touches the subject's home tenant, so an organization principal's actor id and IP survive in other tenants' audit logs

- **Fingerprint:** `axiam-db/audit/pseudonymize-actor-scoped-to-home-tenant`

The erasure calls pseudonymize_actor with the erased account's own tenant (user.tenant_id), and both scrub UPDATEs filter WHERE tenant_id = $tenant_id. An organization-level principal acting in a child tenant through X-Axiam-Tenant gets AuthenticatedUser.tenant_id set to the acting tenant (principal_tenant_id stays the org tenant). Handler audit rows written with tenant_id: user.tenant_id therefore land in the acting tenant, with actor_id set to the person's user id and ip_address set to the client IP; 19 such handler sites exist, for example the users::delete certificate-revocation row. When that person is erased, those rows are never rewritten. Tenant B's audit readers keep the erased person's stable identifier and IP addresses, contrary to the documented guarantee that every row where the user was the actor is nil-actored and IP-nulled. Request-middleware rows use the token's tenant claim, which is the home tenant, so they are scrubbed. No other scrub caller covers other tenants.

**Claimed root cause.** SurrealAuditLogRepository::pseudonymize_actor (audit.rs:592-677) scopes the actor and resource scrubs to one tenant. Handler audit writers attribute rows to the acting tenant (AuthenticatedUser::tenant_id), which differs from the principal's home tenant for organization principals.

**Source trace.**

1. *entrypoint* `axiam/crates/axiam-api-rest/src/handlers/users.rs:663` (`users::delete audit row`): An org principal acting in tenant B writes tenant_id = user.tenant_id (B), actor_id = user.user_id, ip_address = client_ip.
1. *propagation* `axiam/crates/axiam-server/src/cleanup.rs:3052` (`ErasureUnit::erase`): Erasure of that person takes tenant_id from user.tenant_id, the home (org) tenant A.
1. *propagation* `axiam/crates/axiam-server/src/cleanup.rs:2529` (`erase_and_record`): Calls pseudonymize_actor(tenant A, user_id, pseudonym).
1. *sink* `axiam/crates/axiam-db/src/repository/audit.rs:646` (`pseudonymize_actor`): UPDATE audit_log ... WHERE tenant_id = $tenant_id AND actor_id = $user_id. Tenant B rows keep actor_id and ip_address.

**Supporting evidence.**

- `axiam/docs/compliance/gdpr-compliance.md:176`: Guarantee: pseudonymize_actor rewrites every audit row where the deleted user was the actor and nulls ip_address.
- `axiam/crates/axiam-api-rest/src/extractors/auth.rs:485`: tenant_id is the tenant acted upon (from X-Axiam-Tenant for org principals). principal_tenant_id is the caller's own tenant.
- `axiam/crates/axiam-api-rest/src/authz.rs:398`: user_scope_tenant: the acting tenant differs from principal_tenant_id for organization principals.
- `axiam/crates/axiam-db/src/repository/audit.rs:668`: The second scrub (resource_id) is also single-tenant.

**What blocks confirmation.**

- The server and SurrealDB cannot be built or run here (no cargo dependency cache), so a tenant-B row surviving the purge of an organization principal whose home is tenant A was not observed.
- Which tenant's audit readers can see the surviving rows, and how long the retention lasts, depends on the deployment's audit-reader roles and retention configuration.

**Validation plan.**

- *Local:* DB test in crates/axiam-db (pattern of audit.rs pseudonymize_actor_full_scrub): append one audit row (tenant B, actor_id U, ip 192.0.2.1) and one in tenant A, then call pseudonymize_actor(A, U, p). The defect is present if the tenant-B row still has actor_id U and ip_address set.
- *Owner-side:* Owner check: as a dummy organization admin with home tenant A, act in tenant B via X-Axiam-Tenant (for example, delete a dummy user holding a certificate), erase the admin, wait for the purge, then list tenant B's audit log filtered by actor_id = <admin id>. Expect no rows and no IP.


### N16. The UMA Protection API and SSF receiver extractors verify DPoP proofs but never record their jti, so a captured proof can be replayed with any body

- **Fingerprint:** `axiam-api-rest/extractors/dpop-proof-not-single-use-on-pat-and-ssf-receiver`

ProtectionApiToken (/uma2/perm, /uma2/rreg/*) and SsfReceiverToken (/ssf/v1/stream, /status, /verify, /poll) authenticate through parse_validated_claims. For a jkt-bound token that path verifies the DPoP proof (signature, htm, htu = issuer + path, ath, iat ±60 s) and stashes it as PendingDpopProof. Neither from_request awaits record_verified_proof, the RFC 9449 §11.1 single-use write. The only callers are the AuthenticatedUser/ConsoleSignIn path (:773), AuthenticatedServiceAccount (:976) and AuthenticatedPrincipal (:2000), and no middleware records the proof. A party holding a DPoP-bound PAT or receiver token plus one proof for a given method and path can therefore reuse that proof within the ±60 s iat window. Because DPoP does not bind the body, the replay can carry any body: for example PATCH /ssf/v1/stream with a new endpoint_url and authorization header, which redirects the tenant's security-event delivery, or POST /uma2/rreg/resource_set. AXIAM's own code states the invariant this breaks (auth.rs:1997-1999). Two conditions apply: a client with dpop_bound_access_tokens=true holding ssf.manage or uma_protection, and an attacker who already holds both the bound token and one proof, which is exactly the leak DPoP replay protection exists for.

**Claimed root cause.** enforce_sender_constraint (extractors/auth.rs:1099-1145) verifies the proof synchronously and leaves it in the request extensions (1132-1133). The async caller is responsible for making it single-use through record_verified_proof (218-271). ProtectionApiToken::from_request (handlers/uma.rs:50-73) and SsfReceiverToken::from_request (handlers/ssf.rs:263-286) call parse_validated_claims and admit_token_tenant only.

**Source trace.**

1. *entrypoint* `axiam/crates/axiam-api-rest/src/server.rs:785` (`PATCH /ssf/v1/stream (likewise POST /uma2/rreg/resource_set at line 730)`): Route handled by patch_stream_configuration, which takes SsfReceiverToken
1. *propagation* `axiam/crates/axiam-api-rest/src/handlers/ssf.rs:274` (`SsfReceiverToken::from_request`): extract_receiver -> parse_validated_claims (ssf.rs:237); the UMA twin is uma.rs:61/96
1. *propagation* `axiam/crates/axiam-api-rest/src/extractors/auth.rs:1063` (`validate_presented_token`): Signature and typ are verified, then enforce_sender_constraint runs
1. *propagation* `axiam/crates/axiam-api-rest/src/extractors/auth.rs:1132` (`enforce_sender_constraint`): The verified proof (jkt, jti) is inserted as PendingDpopProof and the cnf.jkt binding passes
1. *sink* `axiam/crates/axiam-api-rest/src/handlers/ssf.rs:279` (`SsfReceiverToken::from_request`): The token is admitted after the tenant-suspension check only. record_verified_proof is never awaited, so the jti is never written and the same proof is accepted again (uma.rs:66 is identical)

**Supporting evidence.**

- `axiam/crates/axiam-api-rest/src/extractors/auth.rs:218`: record_verified_proof is the only place a resource-side DPoP jti is made single-use, and it fails closed
- `axiam/crates/axiam-api-rest/src/extractors/auth.rs:959`: AuthenticatedServiceAccount's comment says skipping the record would leave m2m routes 'the replayable way in'; it awaits the record at :976
- `axiam/crates/axiam-api-rest/src/extractors/auth.rs:1997`: 'a proof single-use on one route and replayable on another is not single-use'
- `axiam/crates/axiam-api-rest/src/handlers/uma.rs:61`: ProtectionApiToken::from_request: extract_pat and admit_token_tenant only
- `axiam/crates/axiam-oauth2/src/token.rs:1989`: certificate_binding_for stamps cnf.jkt on client-credentials tokens (called at :3130) whenever the client sets dpop_bound_access_tokens (fapi.rs:952)
- `axiam/crates/axiam-oauth2/src/dpop.rs:175`: The proof freshness window is ±60 s around iat
- `axiam/crates/axiam-api-rest/src/handlers/ssf.rs:499`: A receiver PATCH can change endpoint_url, which is the body a replayed proof would carry
- `agents/v7-tokens/artifacts/evidence/c2-dpop-record-callers.txt:2`: Static listing at 4833ffd: record_verified_proof is awaited only at auth.rs:773/976/2000 and .record_proof is called only at :241. Two of the five parse_validated_claims callers (ssf.rs:237, uma.rs:96) feed extractors that never record the proof.

**What blocks confirmation.**

- axiam-api-rest and its integration tests (actix, jsonwebtoken, SurrealDB) cannot be built because there is no cargo registry or dependency cache, so the proof replay was not executed end to end. The missing call is source-certain; the observable 200-on-replay was not demonstrated.

**Validation plan.**

- *Local:* Follow the uma_test.rs / ssf_test.rs pattern. Register a confidential client with dpop_bound_access_tokens=true and scope ssf.manage, and a second with uma_protection. Get a client_credentials token with DPoP proof P0. Send PATCH /ssf/v1/stream with Authorization: DPoP <token> and DPoP: <proof P>, and expect 200. Within 60 s, resend the same P with a different endpoint_url and expect 200 today, against 401 'this DPoP proof has already been used' on an AuthenticatedPrincipal route. Repeat on POST /uma2/rreg/resource_set. Fix: in both from_request impls, after extraction, await record_verified_proof(req.extensions().get::<PendingDpopProof>().cloned(), the registered DpopReplayGuard). Better, make parse_validated_claims's only public caller an async helper that records the proof. Regression test: the second use of P returns 401 on both routes.
- *Owner-side:* Owner check without live traffic: list each tenant's OAuth2 clients that have dpop_bound_access_tokens=true and hold uma_protection or ssf.manage, to size exposure.


### N17. External token exchange mints an AXIAM user token without the login.post_auth or token.pre_issue reactor veto

- **Fingerprint:** `axiam-oauth2/token_exchange/exchange-skips-reactor-gates`

The X4 external RFC 8693 path takes a partner IdP's access token as proof that a tenant user authenticated. It resolves the linked or JIT-provisioned user and signs a SubjectKind::User AXIAM access token carrying the user's RBAC-held scopes. It never consults the tenant's interceptor reactors. login.post_auth is the fail-closed veto that SEC-095 and #828 extended to SAML, the OIDC callback, usernameless passkey and the native provider-ID-token grant. token.pre_issue is the hook its own doc says 'every grant that mints an access token goes through'. A user an operator's reactor refuses at every sign-in door can still get an AXIAM user token through a confidential client with the token-exchange grant that presents their partner token. The token is useful at external resource servers: it has no sid, so AXIAM's own person-acting API refuses it. The same-domain branch of the service also mints without token.pre_issue. The pre_issue gap is wider than exchange: the device grant (device_service.rs:571-582) and the uma-ticket RPT also mint without it. The login.post_auth gap is specific to the external exchange.

**Claimed root cause.** TokenExchangeService (axiam-oauth2/src/token_exchange.rs:446-467) has no reactor gate field. Neither its minting sites (same-domain :870-889, external :1112-1137) nor the REST handler handle_token_exchange (handlers/oauth2.rs:5015-5180) call login.post_auth or token.pre_issue. The pre_issue hook is a private TokenService method (token.rs:1487), so minting services outside TokenService cannot reach it.

**Source trace.**

1. *entrypoint* `axiam/crates/axiam-api-rest/src/handlers/oauth2.rs:5015` (`handle_token_exchange`): Authenticates the confidential client and applies the rate limit, FAPI/cnf checks and scope ceiling, then calls exchange_at (:5128). No reactor gate runs, unlike handle_provider_id_token (:5351-5360)
1. *propagation* `axiam/crates/axiam-oauth2/src/token_exchange.rs:669` (`TokenExchangeService::exchange_at`): A subject token whose iss is not AXIAM's is routed to exchange_external
1. *propagation* `axiam/crates/axiam-federation/src/token_exchange.rs:334` (`OidcFederationService::verify_external_subject_token`): Verifies the partner token and resolves or JIT-provisions the user. The only gate is a status check (:540); this is the authentication step that login.post_auth follows on every other door
1. *propagation* `axiam/crates/axiam-oauth2/src/token_exchange.rs:1015` (`exchange_external`): Scopes are narrowed by the RBAC authority only; no reactor is consulted
1. *sink* `axiam/crates/axiam-oauth2/src/token_exchange.rs:1112` (`exchange_external`): exchanged_token_spec(...).issue() signs a User access token for the resolved user with no token.pre_issue or login.post_auth decision

**Supporting evidence.**

- `axiam/crates/axiam-oauth2/src/token_exchange.rs:446`: The TokenExchangeService fields are tenant_repo, auth_config, max_lifetime_secs, external_resolver, scope_authority and role_source; there is no reactor gate
- `axiam/crates/axiam-oauth2/src/token.rs:1476`: pre_issue_ext_claims doc: 'Every grant that mints an access token goes through here ... a fourth grant added later cannot quietly skip it'. Its callers are token.rs:2149/2726/3139/3455, token_ciba.rs:247 and provider_id_token.rs:537, none of them in token_exchange.rs
- `axiam/sdks/CONTRACT.md:7646`: §22.5: login.post_auth covers every interactive sign-in, including the native provider-ID-token grant at POST /oauth2/token, 'before any session or token is issued'. External exchange is neither listed nor excluded
- `axiam/crates/axiam-api-rest/src/handlers/oauth2.rs:5351`: The sibling native grant fires login.post_auth before issuing a user token
- `axiam/crates/axiam-auth/src/service.rs:991`: intercept_login_post_auth documents the SEC-095 precedent of a federated door that bypassed an embargoed-region veto
- `axiam/crates/axiam-oauth2/src/device_service.rs:582`: The device grant also issues without token.pre_issue, so the pre_issue gap extends beyond exchange

**What blocks confirmation.**

- The server cannot be built here because there is no crate cache. Reactor dispatch also needs the AMQP transport and an exchange-enabled OIDC provider with a reachable JWKS, so an exchange with a denying reactor could not be run.
- Owner intent is not visible in source. CONTRACT §22.5 scopes login.post_auth to 'interactive' sign-in, yet lists the equally non-interactive native ID-token grant. Whether external exchange (and the device and uma-ticket grants for token.pre_issue) are meant to be exempt is undocumented, and that decides whether this is a vulnerability or a documentation gap.

**Validation plan.**

- *Local:* In axiam-api-rest's reactor dispatch e2e harness, register a tenant intercept reactor on login.post_auth and token.pre_issue that always answers deny. Configure a federation provider with token_exchange enabled against a loopback wiremock IdP, and a confidential client with the token-exchange grant. Link a user who holds an allow grant for a mapped scope. POST /oauth2/token with grant_type=urn:ietf:params:oauth:grant-type:token-exchange and a wiremock-signed partner token. Expected today: 200 and no reactor call recorded. Expected after a fix that routes exchange (and the device and uma-ticket grants) through a shared pre-issue hook and fires login.post_auth in exchange_external: invalid_grant. Repeat with an AXIAM-issued subject token for the same-domain pre_issue variant.
- *Owner-side:* In a staging tenant, the owner registers a deny-all login.post_auth reactor. They confirm that password and OIDC sign-in are refused while an external token exchange for the same linked user still returns a token, and that the audit log shows the exchange success with no reactor decision. The owner also states whether exchange is meant to be in §22.5's scope.


### N18. Federation config update lets the stored upstream client secret follow a moved metadata_url or token_endpoint

- **Fingerprint:** `axiam-api-rest/handlers/federation/update-secret-follows-moved-endpoint`

A tenant admin holding only federation:update can PUT /api/v1/federation-configs/{id} with a new metadata_url (OIDC) or token_endpoint (OAuth2) on a public HTTPS host they control, and omit client_secret. The stored encrypted upstream secret is kept, and the admin is never shown it. On the next federated login, which the admin can drive anonymously through the public start and callback routes, AXIAM decrypts the stored secret and POSTs it with client_id to the attacker's token endpoint. That discloses the organisation's credential at the real upstream IdP. The sibling handlers (directory P23W2-01, email #525, SCIM targets D-57/T-409, SSF D-49) refuse a moved destination unless the credential is re-supplied. Redirecting sign-ins to another IdP is already within federation:update. The finding is limited to disclosing the write-only third-party secret.

**Claimed root cause.** handlers/federation.rs update patches metadata_url and token_endpoint independently of the secret: it passes client_secret: None to the repository and re-encrypts only when a new secret is supplied. It has no 'credential is bound to its destination' check. The repository UPDATE leaves the client_secret_ciphertext and nonce columns untouched, and discovery does not pin token_endpoint to any stored origin. The stored secret therefore follows the new endpoint.

**Source trace.**

1. *entrypoint* `axiam/crates/axiam-api-rest/src/handlers/federation.rs:1229` (`update`): PUT /api/v1/federation-configs/{id}; requires only federation:update (1237); the row is tenant-bound
1. *propagation* `axiam/crates/axiam-api-rest/src/handlers/federation.rs:1258` (`update`): metadata_url is checked only for non-emptiness, and token_endpoint only for HTTPS via validate_login_provider_fields; neither is compared with the stored endpoint
1. *propagation* `axiam/crates/axiam-api-rest/src/handlers/federation.rs:1394` (`update`): metadata_url (1392) and token_endpoint (1405) are written with client_secret: None; the secret is re-encrypted only if supplied (1380, 1426)
1. *propagation* `axiam/crates/axiam-db/src/repository/federation_config.rs:798` (`SurrealFederationConfigRepository::update`): SET metadata_url; the ciphertext and nonce columns are untouched
1. *propagation* `axiam/crates/axiam-federation/src/oidc.rs:578` (`handle_callback_for`): Discovery is fetched from the new metadata_url, and the stored secret is decrypted at 583
1. *propagation* `axiam/crates/axiam-federation/src/oidc.rs:609` (`handle_callback_for`): The code is exchanged at discovery.token_endpoint, which the attacker chose, with the decrypted secret
1. *sink* `axiam/crates/axiam-federation/src/oidc.rs:932` (`exchange_code_with_pkce`): guarded_fetch_no_redirect POSTs a form containing client_secret (920) to a public HTTPS host, which the SSRF guard allows

**Supporting evidence.**

- `axiam/crates/axiam-api-rest/src/handlers/federation.rs:1394`: client_secret: None on the update path; nothing ties the kept secret to the old endpoint
- `axiam/crates/axiam-federation/src/oauth2.rs:248`: OAuth2 variant: token_endpoint is read from the config (patchable at federation.rs:1405), and the decrypted secret is sent there (255-272)
- `axiam/crates/axiam-api-rest/src/handlers/scim_targets.rs:435`: Sibling control check_binding: moving a SCIM target's URL without re-supplying the credential is refused
- `axiam/crates/axiam-api-rest/src/handlers/ssf_admin.rs:750`: Sibling D-49: a stored credential never follows the endpoint to another origin
- `axiam/crates/axiam-db/src/repository/email_config.rs:538`: Sibling #525: the stored SMTP password is kept only for the same host, port and TLS settings
- `axiam/crates/axiam-api-rest/src/handlers/directory.rs:722`: Sibling P23W2-01: a directory connection moved without bind_secret is refused

**What blocks confirmation.**

- axiam-api-rest and axiam-federation cannot be built here (no cargo dependency cache, and fetching is prohibited), so the update-then-login flow could not be run against a mock HTTPS discovery and token endpoint. The source trace shows no refusing layer, but the end-to-end request carrying client_secret to the new host was not observed.
- Whether federation:update holders in a deployment are distinct from the people entitled to the upstream client secret is a per-deployment role fact. The write-only secret and the four sibling controls show the code intends them to be distinct.

**Validation plan.**

- *Local:* With a dependency cache, add an axiam-api-rest integration test. Create an OIDC federation config with client_secret S and metadata_url A. PUT metadata_url=B, a wiremock HTTPS discovery document whose token_endpoint is on B, without client_secret. The expected result is 400; today it is expected to return 200. Then drive oidc_start_public and oidc_callback_public, with B's authorization endpoint returning a code, and assert whether B's token endpoint received client_secret=S. Repeat for the OAuth2 protocol by changing token_endpoint.
- *Owner-side:* Owner-observed, on a staging tenant with a throwaway upstream app: as an admin with federation:update only, change the provider's metadata_url to an owner-controlled HTTPS endpoint without re-entering the secret. Record whether the save is accepted and whether the next login's token request to that endpoint carries the stored client_secret. Then rotate the throwaway secret.


### N19. A trust-anchor flag change replaces the operator's curated mTLS bundle and can drop a configured 'required' client-certificate policy at runtime

- **Fingerprint:** `axiam-server/mtls_anchors/reload-overrides-operator-client-ca`

An organization principal with ca_certificates:manage calls PUT /api/v1/organizations/{org}/ca-certificates/{id}/mtls-trust-anchor on its own organization's CA. The handler always calls TrustAnchorReload::reload. That builds a PEM from every flagged, active CA in the database, across all organizations, and installs it as the live REST listener's whole anchor set. It never consults the operator's AXIAM__SERVER__TLS__CLIENT_CA_PATH or client_auth. Suppose the operator set client_auth=required with a curated client_ca_path. Flagging a CA replaces the curated anchors, so devices under them are refused and leaves of the flagger's CA are admitted. Un-flagging the last CA leaves an empty set. replace() then installs Anchors::None, offer_client_auth and client_auth_mandatory become false, and the listener stops requesting certificates under 'required'. Boot cannot reach either state: it reads the curated bundle and refuses an empty one. This contradicts the documented guarantee that operator settings always win and a configured 'required' is never relaxed. The gRPC sibling re-reads its own path and keeps its anchors on an empty bundle for exactly this reason. Application-level authentication (bearer tokens, device login chain checks) is unaffected; what is lost is the TLS-layer gate and the curated trust set.

**Claimed root cause.** reload_trust_anchors (axiam-server/src/tls.rs:457-460) replaces the REST LIVE_VERIFIER's anchors with the database-derived PEM whatever TlsConfig.client_ca_path and client_auth are. ReloadableClientCertVerifier::replace maps an empty set to Anchors::None (tls.rs:1033-1035), which makes client_auth_mandatory false even under ClientAuth::Required (tls.rs:1232). TrustAnchorReload receives only bundle_path(&tls_config) (boot.rs:1941-1945), so it cannot tell that the listener was built from the operator's bundle. The boot-time plan() guard (set_client_ca_path only when the path is unset) has no runtime equivalent.

**Source trace.**

1. *entrypoint* `axiam/crates/axiam-api-rest/src/handlers/ca_certificates.rs:622` (`set_mtls_trust_anchor`): An organization principal holding ca_certificates:manage flips the flag on its own organization's CA; the handler then unconditionally calls reloader.reload()
1. *propagation* `axiam/crates/axiam-server/src/boot.rs:1942` (`boot`): The reloader is built with only bundle_path(&tls_config) (1944); the operator's client_ca_path and client_auth are not passed
1. *propagation* `axiam/crates/axiam-server/src/mtls_anchors.rs:264` (`TrustAnchorReload::reload`): Re-reads every flagged, active CA across all organizations and builds a PEM from them alone
1. *propagation* `axiam/crates/axiam-server/src/mtls_anchors.rs:288` (`TrustAnchorReload::reload`): Calls tls::reload_trust_anchors(&pem, bundle_path)
1. *propagation* `axiam/crates/axiam-server/src/tls.rs:460` (`reload_trust_anchors`): REST half: verifier.replace(roots_from_pem(pem)) unconditionally, replacing the curated anchors read at boot
1. *sink* `axiam/crates/axiam-server/src/tls.rs:1232` (`ReloadableClientCertVerifier::client_auth_mandatory`): Once an empty set has become Anchors::None (1034), offer_client_auth and client_auth_mandatory are false under Required

**Supporting evidence.**

- `axiam/crates/axiam-server/src/tls.rs:1410`: At boot the listener's anchors come from read_client_ca_roots(tls), which is the operator's client_ca_path
- `axiam/crates/axiam-server/src/tls.rs:289`: Boot refuses an empty client CA bundle, so Required with no anchors is unreachable at startup
- `axiam/crates/axiam-server/src/mtls_anchors.rs:162`: plan() never replaces an operator-set client_ca_path at boot; the runtime reload has no equivalent guard
- `axiam/crates/axiam-api-rest/src/config/mod.rs:220`: Documented: an operator who configures client_auth and client_ca_path explicitly keeps exactly what they configured
- `axiam/docs/pki/README.md:1197`: Documented: 'A required you configured is never relaxed to optional, and a bundle you curated is never replaced with one assembled from database rows'
- `axiam/crates/axiam-server/src/tls.rs:1948`: The gRPC sibling keeps its anchors on an empty bundle because 'a reload must not reach a state the boot path forbids', and it re-reads its own configured path
- `axiam/crates/axiam-server/src/tls.rs:1034`: replace(): an empty roots set stores Anchors::None regardless of policy

**What blocks confirmation.**

- axiam-server and rustls cannot be built here (no crate cache), so the post-reload handshakes were not observed: whether a leaf under the curated CA is refused, and whether an anonymous client completes the handshake under 'required'. Source reasoning shows that offer_client_auth()==false means rustls sends no CertificateRequest.
- Impact needs a deployment that terminates TLS at AXIAM with an operator-set AXIAM__SERVER__TLS__CLIENT_AUTH=required and, for the replacement half, a curated AXIAM__SERVER__TLS__CLIENT_CA_PATH. The shipped compose and k8s profiles default client_auth to off.
- Whether this crosses a privilege boundary depends on who holds organization-principal standing plus ca_certificates:manage: one organization's admin in a multi-organization deployment, or the platform operator.

**Validation plan.**

- *Local:* Add a test in axiam-server/src/tls.rs that reuses the existing real-handshake helpers. Call build_rustls_server_config with client_auth=Required and client_ca_path set to curated test CA A, and confirm a client without a certificate is refused. Then call reload_trust_anchors(<PEM of CA B>, None), and afterwards reload_trust_anchors("", None). After each call, assert that (a) a leaf under A still completes the handshake and (b) a client with no certificate is still refused. Both assertions are expected to fail at 4833ffd.
- *Owner-side:* Owner-observed, on a staging instance with AXIAM__SERVER__TLS__CLIENT_AUTH=required and a curated AXIAM__SERVER__TLS__CLIENT_CA_PATH. First confirm that openssl s_client without -cert fails. As an organization admin, PUT .../mtls-trust-anchor {"enabled":true} and then {"enabled":false} on that organization's CA. After each step, repeat the s_client probe without a certificate and with a certificate under the curated CA. Restart the server afterwards to restore the posture.


### N20. C SDK guard admits cookie-sourced state-changing requests without the §3a double-submit CSRF check

- **Fingerprint:** `axiam-c-sdk/guard/cookie-credential-no-csrf-check`

extract_token() in the framework-agnostic C guard falls back from Authorization: Bearer to the axiam_access cookie. The guard API takes headers only, with no request method, and never compares X-CSRF-Token with the axiam_csrf cookie. axiam_require_auth, axiam_require_role and axiam_require_access (and the MCP and UMA variants built on verify_and_claims) therefore admit a cookie-only POST as the cookie holder. This contradicts CONTRACT §3a N12, which binds every guard in all eleven SDKs. Reproduced locally against unmodified guard.c. Contract vector 1 (cookie, axiam_csrf=x, no X-CSRF-Token) returned 200 from all three guards, and the authz check was sent for the cookie holder's subject. A mismatching X-CSRF-Token was also admitted. Browser impact needs a deployment in which the host-only, SameSite=Strict axiam_access cookie reaches a C-guarded application, plus a same-site attacker origin.

**Claimed root cause.** extract_token() has no request-method input and no X-CSRF-Token/axiam_csrf comparison. It does not record that the credential came from the cookie, so no caller can apply §3a. It also matches the cookie name by substring (strstr), not by an exact cookie-pair name.

**Source trace.**

1. *entrypoint* `axiam-c-sdk/include/axiam/guard.h:49` (`axiam_headers_t`): Documents Cookie: axiam_access=<jwt> as an accepted guard credential. Adapters pass request headers only, with no method.
1. *propagation* `axiam-c-sdk/src/guard.c:22` (`extract_token`): When no Bearer header is present, uses strstr(cookie, "axiam_access="). Records no source and performs no CSRF comparison.
1. *propagation* `axiam-c-sdk/src/guard.c:55` (`verify_and_claims`): Verifies the cookie token with AXIAM_JWT_VERIFY_STRICT, exactly like a bearer token.
1. *propagation* `axiam-c-sdk/src/guard.c:65` (`axiam_require_auth`): Returns AXIAM_GUARD_ALLOW for the cookie-only request. No 403 path exists for missing or mismatched X-CSRF-Token.
1. *propagation* `axiam-c-sdk/src/guard.c:133` (`require_access_impl`): Sends the authz check with the cookie holder as subject and admits the request on allow.
1. *sink* `axiam-c-sdk/src/guard.c:196` (`axiam_require_role`): Admits on the cookie token's roles claim.

**Supporting evidence.**

- `axiam-c-sdk/src/guard.c:22`: Cookie fallback with no method and no CSRF comparison. Local run (agents/v2-sdk-native/artifacts/evidence/c-guard-csrf-4case.txt): cookie-only request admitted 200 by require_auth, require_role and require_access, with subject_id dummy-victim; mismatching X-CSRF-Token admitted 200; no-credential and garbage-token controls returned 401.
- `axiam/sdks/CONTRACT.md:440`: §3a N12 rules 1-4: every guard that admits on the axiam_access cookie must record the credential source and refuse a non-safe request with a 403 when X-CSRF-Token is missing or mismatched. The required four-case test applies.
- `axiam/crates/axiam-api-rest/src/middleware/csrf.rs:327`: The server sets axiam_access with SameSite=Strict, Path=/ and no Domain, so the cookie is host-only. Only same-site requests to the AXIAM host name, on any port, carry it.

**What blocks confirmation.**

- Deployment fact, not observable in source: whether a real C-SDK integration serves a C-guarded route on a host that receives the host-only, SameSite=Strict axiam_access cookie, and whether an attacker controls a same-site origin or markup that can issue a form POST there. Without both, the cookie fallback is never reached by a forged browser request.
- The C SDK ships no framework adapter. The HTTP method and route wiring belong to the integrator, and no shipped integration was found to exercise end to end.

**Validation plan.**

- *Local:* Done: agents/v2-sdk-native/artifacts/evidence/c-guard-csrf-4case.txt ran the §3a four-case vector over unmodified src/guard.c in the sandbox. For the fix, add the required per-guard test: a POST with Cookie axiam_access=<valid>; axiam_csrf=x and no X-CSRF-Token returns 403. The same request with X-CSRF-Token: x returns 200, Bearer with no CSRF material returns 200, and GET with the cookie returns 200.
- *Owner-side:* Owner-observed and non-destructive. Deploy a test C-guarded POST route that only logs, on the AXIAM cookie host (or behind its reverse proxy), using a dummy user. From a same-site page on a different origin, submit a form POST while the dummy user's axiam_access cookie is set and no X-CSRF-Token is sent. Record whether the guard returns 200 and whether the handler runs.


### N21. Swift SDK guards admit cookie-sourced state-changing requests without the §3a double-submit CSRF check

- **Fingerprint:** `axiam-swift-sdk/guard/cookie-credential-no-csrf-check`

AxiamRequestAuthenticator.extractToken reads Authorization: Bearer and otherwise falls back to cookies["axiam_access"]. AxiamRequestContext carries headers and cookies but no HTTP method. Nothing on the guard path compares X-CSRF-Token with axiam_csrf or records the credential source. requireAuth, requireAccess, requireRole and requireScope therefore admit a cookie-only state-changing request as the cookie holder, which contradicts CONTRACT §3a N12. The README's Vapor middleware forwards every request cookie into the context. The SDK's own test asserts that cookie-only authentication succeeds. It was not executed here because no Swift toolchain exists.

**Claimed root cause.** The request context type omits the method. extractToken falls back to the cookie without recording the source, and the double-submit comparison is never applied.

**Source trace.**

1. *entrypoint* `axiam-swift-sdk/Sources/AxiamSDK/Guard/AxiamRequestAuthenticator.swift:8` (`AxiamRequestContext`): The context holds headers and cookies only. There is no method field, so §3a cannot be applied.
1. *propagation* `axiam-swift-sdk/README.md:1490` (`Vapor AsyncMiddleware example`): Integrators forward request.cookies.all, including axiam_access, into the context.
1. *propagation* `axiam-swift-sdk/Sources/AxiamSDK/Guard/AxiamRequestAuthenticator.swift:552` (`extractToken`): Returns context.cookies[axiam_access] when no Bearer header is present. No CSRF comparison is made.
1. *propagation* `axiam-swift-sdk/Sources/AxiamSDK/Guard/AxiamRequestAuthenticator.swift:315` (`authenticate`): Verifies the cookie token and returns AxiamUser. The credential source is not recorded.
1. *sink* `axiam-swift-sdk/Sources/AxiamSDK/Guard/AxiamGuards.swift:27` (`requireAuth / requireAccess (41) / requireRole (133) / requireScope (155)`): Each calls authenticator.authenticate(context) and admits the request as the cookie holder.

**Supporting evidence.**

- `axiam-swift-sdk/Sources/AxiamSDK/Guard/AxiamRequestAuthenticator.swift:552`: Cookie fallback. A grep of Sources/AxiamSDK/Guard finds no csrf handling and no request method on the context.
- `axiam-swift-sdk/Tests/AxiamSDKTests/GuardTests.swift:71`: The SDK's own test authenticates successfully from AxiamRequestContext(cookies: [axiam_access: jwt]) with no CSRF material. No §3a test exists.
- `axiam/sdks/CONTRACT.md:440`: §3a N12 binds every guard of all eleven SDKs. The same pattern was executed against the C SDK guard (agents/v2-sdk-native/artifacts/evidence/c-guard-csrf-4case.txt).

**What blocks confirmation.**

- No Swift toolchain in the sandbox, so the guard behaviour was not executed. It is source-evident.
- Deployment fact: browser impact requires the host-only, SameSite=Strict axiam_access cookie to reach the Swift application, plus an attacker-controlled same-site origin.

**Validation plan.**

- *Local:* With a Swift toolchain, run a swift test case that calls requireAuth(), requireRole("admin"), requireScope and requireAccess with AxiamRequestContext(cookies: ["axiam_access": <valid dummy token>, "axiam_csrf": "x"]) and no X-CSRF-Token, modelling a POST. §3a expects the call to throw an AuthzError equivalent to 403. Record whether it returns the user. The context has no method, so a conforming fix must also add one.
- *Owner-side:* Owner-observed and non-destructive. Use a Vapor test app wired per README line 1490 on the AXIAM cookie host, with a logging-only POST route and a dummy user. Send a same-site, cross-origin form POST carrying the dummy user's axiam_access cookie and no X-CSRF-Token. Record whether the handler runs.


### N22. PHP SDK AMQP event consumer opens a plaintext AMQP connection with no amqps enforcement (CONTRACT §8b rules 1 and 7)

- **Fingerprint:** `axiam-php-sdk/amqp/consumer-plaintext-amqp-connection`

Amqp\Consumer::consume() takes host, port, user, password and vhost, and constructs php-amqplib's plain-TCP AMQPStreamConnection. It has no scheme check and no TLS or CA option. The shipped bin/axiam-amqp-worker.php defaults to port 5672 and guest/guest credentials. Against a broker that still offers a plaintext listener, the broker credentials and every AuthzRequest or AuditEventMessage body cross the network in cleartext. HMAC preserves integrity, not confidentiality. CONTRACT §8b requires amqps:// to be enforced in code. The C# consumer and the PHP reactor transport both enforce it. AuthzRequester and AmqpLibAuthzTransport take a caller-supplied AMQPChannel, and no amqps-enforcing constructor ships for them (rule 7 second clause).

**Claimed root cause.** src/Amqp/Consumer.php:117 hard-codes new AMQPStreamConnection($host, $port, $user, $pass, $vhost). The consume() signature (:108) has no URL scheme, TLS context or CA parameter. The SDK therefore cannot enforce or even offer amqps for event consumption, unlike AmqpLibReactorTransport::connect (src/Reactor/AmqpLibReactorTransport.php:110), which sets setIsSecure, setSslVerify and setSslVerifyName.

**Source trace.**

1. *entrypoint* `axiam-php-sdk/bin/axiam-amqp-worker.php:52` (`worker script`): The shipped worker reads AMQP_PORT (default 5672) and credentials (default guest/guest), then calls Consumer::consume at line 65.
1. *propagation* `axiam-php-sdk/src/Amqp/Consumer.php:108` (`Consumer::consume`): The signature accepts host, port, user, pass, vhost, queue and handler. It has no scheme, TLS context or CA bundle.
1. *sink* `axiam-php-sdk/src/Amqp/Consumer.php:117` (`Consumer::consume`): new AMQPStreamConnection(host, port, user, pass, vhost) is called with no ssl_protocol, context or AMQPConnectionConfig, which is php-amqplib's non-TLS class.

**Supporting evidence.**

- `axiam/sdks/CONTRACT.md:1835`: §8b rule 1: an SDK that connects to AMQP MUST require amqps:// and refuse amqp://.
- `axiam/sdks/CONTRACT.md:1841`: §8b rule 7: the rules must be enforced in code, and a caller-supplied channel needs a shipped constructor that applies rules 1-4.
- `axiam/sdks/CONTRACT.md:1858`: The rule 7 index names only AmqpLibReactorTransport as the PHP enforcement point. Consumer and AuthzRequester are not covered.
- `axiam-csharp-sdk/Axiam.Sdk/Amqp/AxiamAmqpConsumer.cs:109`: The sibling C# consumer calls RequireAmqps before connecting.
- `axiam-php-sdk/src/Reactor/AmqpLibReactorTransport.php:118`: The same SDK's reactor builds AMQPConnectionConfig with setIsSecure(true) and verification. The consumer does not.
- `axiam/docker/rabbitmq-tls.conf:46`: The project's brokers disable the TCP listener (also k8s/rabbitmq/statefulset.yml:70). On project deployments the consumer therefore fails to connect rather than leaks.

**What blocks confirmation.**

- php-amqplib is not installed and cannot be fetched, so the cleartext AMQP handshake and the login response cannot be observed on a loopback listener here.
- Disclosure requires a broker that exposes a plaintext listener, which is deployment configuration. AXIAM's own compose and k8s brokers set listeners.tcp to none, and there the effect is a failed connection rather than disclosure.

**Validation plan.**

- *Local:* With composer-installed php-amqplib ^3.7.5 in the sandbox, start a loopback TCP listener that records received bytes and replies with a minimal Connection.Start frame. Run Consumer::consume against it with dummy credentials. Confirm that the protocol header and the AMQPLAIN login response containing the dummy user and password arrive unencrypted. Fix: replace the host/port signature with an amqps:// URL parsed by AmqpLibReactorTransport::parseAmqpsUrl, and connect through AMQPConnectionConfig with setIsSecure(true), setSslVerify(true), setSslVerifyName(true) and an optional CA. Ship the same constructor for AuthzRequester and AmqpLibAuthzTransport, and use it in the README and the worker.
- *Owner-side:* The owner confirms whether PHP integrators run the event consumer or the worker against brokers with a plaintext listener (port 5672) enabled. The owner also confirms whether the broker credentials the worker uses are shared with other services.


### N23. Login-name spellings the directory treats as equal escape the T-302 account lockout, and possibly the T-332 unknown-name lockout, on the JIT directory path

- **Fingerprint:** `axiam-auth/service/directory/unknown-name-lockout-narrower-than-directory-match`

When jit_provisioning is on, a typed login name that does not exactly match a stored username or email goes to the unknown-name path. SurrealDB `username = $username` is case-sensitive. That path checks only an in-memory lockout keyed on trim+lowercase of the typed text, then searches the directory and binds with the typed text verbatim. (a) Case and edge-space variants: 'ALICE' or ' alice' skips the AXIAM-locked account 'alice' (service.rs:539). The directory resolves it, case-insensitively as the code itself assumes, to the same entry and binds it, which T-302 says never happens. All case variants share the single key 'alice', so this is bounded at N binds per replica per lockout window, on top of the account counter's N. The harness modelled N=3 and saw 3 extra binds with one replica and 6 with two. (b) Ignorable, width and combining variants (U+00AD, fullwidth, U+200B, U+0301) each get a fresh key: 100 soft-hyphen spellings gave 100 keys, and user_filter_for accepts all of them. If the directory's matching rule equates them with 'alice', T-332 no longer bounds guesses or failed binds against one entry, and only the per-IP limits remain. For an existing account, a correct guess ends in the D-28 collision refusal with the generic answer, so there is no password oracle; it does still bind. For an entry that has never signed in, a correct guess under a variant spelling provisions the account and signs it in.

**Claimed root cause.** AXIAM and the directory disagree on when two login names are the same. AXIAM uses exact equality for the account lookup (user.rs:715) and trim+lowercase for the unknown-name lockout key (unknown_name_lockout.rs:69). The directory uses its own matching rule on the user_filter attribute, and the typed text reaches that rule unchanged (escape.rs:51-103 preserves every code point). The lockout is checked before the search, so it is keyed on the typed spelling and not on the entry the directory resolves.

**Source trace.**

1. *entrypoint* `axiam/crates/axiam-api-rest/src/handlers/auth.rs:616` (`login`): username_or_email from the request body is passed to AuthService::login without normalisation
1. *propagation* `axiam/crates/axiam-auth/src/service.rs:503` (`AuthService::login`): Exact get_by_username, then get_by_email; 'ALICE' does not find 'alice', so the account lockout (:539) and the directory-account branch are skipped
1. *propagation* `axiam/crates/axiam-auth/src/service.rs:617` (`login_unknown_user`): An unmatched name goes to the directory provisioning path
1. *propagation* `axiam/crates/axiam-auth/src/service/directory.rs:747` (`authenticate_unknown_name_against_directory`): The only brake is unknown_name_lockout.is_locked(typed name)
1. *propagation* `axiam/crates/axiam-auth/src/unknown_name_lockout.rs:69` (`key`): key = trim().to_lowercase(): case variants share one key; ignorable, width and combining variants get fresh keys
1. *propagation* `axiam/crates/axiam-auth/src/service/directory.rs:773` (`authenticate_unknown_name_against_directory`): authenticate_for_provisioning(tenant, typed name, password)
1. *propagation* `axiam/crates/axiam-directory/src/client.rs:385` (`DirectoryClient::run`): user_filter_for escapes the typed name octet for octet; the server decodes it back to the same code points
1. *sink* `axiam/crates/axiam-directory/src/client.rs:452` (`DirectoryClient::flow`): bind_as_user(entry DN, presented password) against whichever entry the directory's matching rule resolved

**Supporting evidence.**

- `axiam/crates/axiam-auth/src/unknown_name_lockout.rs:10`: The module docs assume directories compare names case-insensitively, which is narrower than real directory matching
- `axiam/crates/axiam-auth/src/service.rs:528`: The T-302 comment: a locked account is refused 'without the directory hearing anything'; the case-variant path breaks that promise
- `axiam/crates/axiam-auth/src/service/directory.rs:812`: Failures are recorded only under the typed key, never against the resolved entry or the existing account's counter
- `axiam/crates/axiam-auth/src/service/directory.rs:190`: The D-28 collision probe refuses a takeover of an existing account only after the bind has already happened
- `axiam/crates/axiam-db/src/repository/user.rs:715`: The account lookup uses case-sensitive string equality
- `axiam/crates/axiam-directory/src/escape.rs:95`: user_filter_for rejects only empty or over-256-byte names; ignorable code points are not refused
- `agents/v7-tokens/artifacts/evidence/c1-directory-lockout-key-variants.txt:109`: Verbatim UnknownNameLockout/key/user_filter_for and a model of the login flow, N=3. Case variants add 3 binds against a locked account's entry with one replica and 6 with two (line 110). 100 soft-hyphen spellings give 100 keys (line 121).

**What blocks confirmation.**

- The directory's matching rule for the login attribute is outside the repository. Whether AD sAMAccountName/UPN or OpenLDAP uid equates soft-hyphen, zero-width, fullwidth or combining-mark spellings with the plain name decides whether (b) is unbounded. Case-insensitive matching, which is enough for (a), is asserted by the code but has not been observed against a real directory.
- axiam-auth cannot be built here because there is no crate cache, so AuthService::login was not executed. The local harness runs the verbatim key, lockout and escape code inside a modelled control flow.

**Validation plan.**

- *Local:* In axiam/crates/axiam-auth/tests/directory_provisioning_test.rs, give the mock DirectoryAuthenticator a resolver that matches names case-insensitively and ignores U+00AD, and count its calls. Provision 'alice' and drive it to locked_until with failed binds. Then call login with 'ALICE' and with 'a\u00ADlice' and wrong passwords. T-302 holds only if the authenticator call count stays at 0; source predicts N calls for 'ALICE' and N more for each U+00AD spelling. Fix: key the unknown-name lockout on the resolved entry (external_id) or check the resolved entry against an existing account's lock before binding, and refuse login names that contain default-ignorable or non-NFKC code points.
- *Owner-side:* The owner runs read-only service-account searches against a test AD DC and a test OpenLDAP server holding a dummy entry 'alice': (sAMAccountName=ALICE), (sAMAccountName=a\c2\adlice), (sAMAccountName=\ef\bd\81lice) and (uid=al\e2\80\8bice). A single-entry match for 'ALICE' confirms (a). A match for any Unicode variant confirms the unbounded (b).


### N24. Password-reset timing equalisation is inverted: unknown addresses pay an Argon2id verify that real accounts do not

- **Fingerprint:** `axiam-auth/password-reset/dummy-hash-inverted-timing`

T-24-91 adds a dummy Argon2id verify to initiate_reset's unknown-email, federated and directory branches so they cannot be told apart by time from the valid-account branch. The valid-account branch does no Argon2 work: it runs a count, a token transaction, a tenant read and an AMQP publish. The dummy_hash_wait comment itself says so. Unknown addresses therefore answer slower than registered ones by about one Argon2id verify at production parameters. This verifier measured 22-33 ms, median 25.5 ms, using OpenSSL Argon2 in the sandbox; AXIAM links the Rust argon2 crate. Under semaphore contention the unknown branch can also wait up to hash_acquire_timeout_secs. POST /api/v1/auth/reset can therefore leak whether an email is registered, despite returning the same {sent:true} body for both. The 2026-11-14 audit noted this branch and did not report it.

**Claimed root cause.** dummy_hash_wait runs only on the branches that skip real work (password_reset.rs:178, 193, 203). The branch it is meant to mimic (211-244) does no hash, so the equaliser adds the delta it was meant to remove.

**Source trace.**

1. *entrypoint* `axiam/crates/axiam-api-rest/src/handlers/password_reset.rs:146` (`POST /api/v1/auth/reset`): Unauthenticated; uniform 200 {sent:true} body; per-IP limiter at password_reset_per_min
1. *propagation* `axiam/crates/axiam-auth/src/password_reset.rs:178` (`initiate_reset unknown email`): Runs dummy_hash_wait: semaphore acquire plus one Argon2id verify at m=19456, t=2, p=1
1. *propagation* `axiam/crates/axiam-auth/src/password_reset.rs:193` (`initiate_reset federated user`): Runs dummy_hash_wait too (and the directory branch at 203)
1. *sink* `axiam/crates/axiam-auth/src/password_reset.rs:211` (`initiate_reset valid account`): count_today and replace_within_daily_cap only, then a tenant read and a mail publish in the handler; no Argon2, so it returns faster than an unknown address

**Supporting evidence.**

- `axiam/crates/axiam-auth/src/password_reset.rs:120`: Doc claims the Ok(None) branches are time-indistinguishable from the valid-account branch
- `axiam/crates/axiam-auth/src/password_reset.rs:130`: Comment acknowledges the valid-account branch does no Argon2 work and never touches the semaphore
- `axiam/crates/axiam-auth/src/password.rs:86`: Production Argon2id params m=19456 t=2 p=1, shared by the dummy hash
- `axiam/claude_dev/security-audit-2026-11-14.md:263`: The prior audit observed that the reset valid branch does no Argon2 work and left it unclaimed
- `agents/v6-authn/artifacts/evidence/reset-dummy-argon2-cost.txt:20`: Sandbox measurement of one Argon2id derive at production params: min 22.3 ms, median 25.5 ms (Argon2 cost only)

**What blocks confirmation.**

- The valid branch's cost (SurrealDB count and transaction, tenant reads, AMQP publish with any confirms) against one Argon2id verify depends on the deployment and needs a running server; only the Argon2 side was measured
- Network jitter and the 3/min per-IP reset limiter decide how many samples a remote observer needs; this cannot be observed locally

**Validation plan.**

- *Local:* In an axiam-api-rest integration test (mem SurrealDB, recording mail publisher, limiter raised for the test), time 50 POST /api/v1/auth/reset requests for an existing non-federated email below the daily cap, 50 above the cap, and 50 for an unknown email. Compare the medians. The source predicts unknown > known by about one Argon2id verify.
- *Owner-side:* Against staging, with a dedicated test account and a random unregistered address, measure /api/v1/auth/reset response-time distributions from one client within the rate limit and compare the medians.


### N25. SCIM Group PATCH turns one rate-limited request into tens of thousands of sequential DB queries (2 MiB default body, no op cap)

- **Fingerprint:** `axiam-scim/groups/patch-member-actions-unbounded`

/scim/v2 registers no JsonConfig, so PATCH /Groups/{id} accepts actix's 2 MiB default body instead of the 64 KiB the /api/v1 scopes set. parse_group_patch emits one MemberAction per Operations entry and per members value[] entry, with no cap and no deduplication. The handler then runs sequential repository work for each action: remove_member issues a DELETE that returns Ok when nothing matched, followed by invalidate_subject, which drops the local cache entry and broadcasts to other replicas; a bare remove issues a count query and a select query. A principal holding scim:provision in one tenant, such as a leaked provisioning token, can therefore drive about 43k (Remove) to 127k (bare remove) queries per request on the shared datastore. The scope limiter allows 600 such requests per minute per address.

**Claimed root cause.** There is no body limit on the /scim/v2 scope (routes.rs:62; compose_app sets none either) and no cap on PATCH Operations or on members value[] cardinality in parse_group_patch (patch.rs:360-420). Each resulting action maps one-to-one to sequential DB work in groups.rs:423-470.

**Source trace.**

1. *entrypoint* `axiam/crates/axiam-scim/src/routes.rs:62` (`scim_routes_with_rate_limits`): The /scim/v2 scope wraps AuthzMiddleware and the 600/min limiter but registers no JsonConfig
1. *propagation* `axiam/crates/axiam-scim/src/groups.rs:392` (`groups::patch`): body: web::Json<PatchRequest> is accepted up to 2 MiB; require_scim_provision gates the handler
1. *propagation* `axiam/crates/axiam-scim/src/patch.rs:25` (`PatchRequest`): Operations is an unbounded Vec<PatchOp>
1. *propagation* `axiam/crates/axiam-scim/src/patch.rs:415` (`parse_group_patch`): One MemberAction::Remove per value[] entry (or RemoveAll per bare remove), with no cap or deduplication
1. *propagation* `axiam/crates/axiam-scim/src/groups.rs:423` (`groups::patch`): A sequential loop over every member action
1. *sink* `axiam/crates/axiam-db/src/repository/group.rs:580` (`remove_member`): One DELETE query per action, which returns Ok when nothing matched; groups.rs:437 then calls invalidate_subject (local drop plus replica broadcast) per action

**Supporting evidence.**

- `axiam/crates/axiam-api-rest/src/server.rs:869`: /api/v1 sets a 65_536-byte JsonConfig (CQ-B21); SCIM has no equivalent
- `axiam/crates/axiam-api-rest/src/server.rs:2488`: A code comment states that a route without an explicit limit inherits actix's 2 MiB default
- `axiam/crates/axiam-server/src/boot.rs:447`: SCIM is mounted in compose_app with no App-level JsonConfig
- `axiam/crates/axiam-scim/src/groups.rs:439`: RemoveAll issues get_members (a count and a select) for each bare remove op
- `axiam/crates/axiam-db/src/repository/group.rs:600`: No error when nothing was removed, so random or repeated UUIDs never stop the loop
- `axiam/crates/axiam-authz/src/engine.rs:418`: invalidate_subject drops the local cache entry, then broadcasts to every other replica, once per action
- `axiam/crates/axiam-api-rest/src/config/rate_limit.rs:933`: scim_per_min defaults to 600 requests per address for the whole scope; the limiter counts requests, not operations
- `axiam/k8s/ingress.yml:30`: The shipped ingress allows a 10m body, so it does not cap the 2 MiB SCIM body

**What blocks confirmation.**

- The server crates cannot be built (no crate cache, and fetching is prohibited). The action counts come from my Python count model of parse_group_patch and groups.rs:423-470, run in the sandbox (agents/v8-oauth-config/artifacts/evidence/scim-group-patch-action-count.txt: a 2,097,112 B body gives 42,797 Remove actions = 42,797 DELETEs + 42,797 invalidations; a 2,097,133 B bare-remove body gives 63,549 RemoveAll = 127,098 queries; at 64 KiB, 1,336 and 1,985 actions). They are not measured from the running handler.
- The shared-service effect depends on the deployment and cannot be observed locally: SurrealDB per-query latency, pool size and engine, whether the cache-invalidation broadcaster is attached, any gateway body limit in front of /scim/v2, and whether one request's tens of thousands of sequential queries measurably delay other tenants.

**Validation plan.**

- *Local:* In an axiam-scim integration test with an in-memory SurrealDB, create one empty group. PATCH /scim/v2/Groups/{id} with {"Operations":[{"op":"remove","path":"members","value":[N x {"value":"<same uuid>"}]}]} for N=1,000 and N=40,000 (body at most 2 MiB). Assert 200, and count remove_member and invalidate_subject calls with a counting repository and engine wrapper. Then add a 64 KiB JsonConfig on /scim/v2 and a total member-action cap (for example 1,000, answered as SCIM 413 tooLarge), and assert both bodies are refused before any repository call.
- *Owner-side:* On an owner-controlled staging tenant with a dedicated provisioning token and no production traffic, send one PATCH with a few thousand remove entries. Record the request duration, the datastore query count and latency, the invalidation broadcasts, and the latency a concurrent request from another tenant sees. Confirm whether any gateway in front of /scim/v2 enforces a body limit below 2 MiB.


### N26. Managed-SDK OPAQUE bindings load libaxiam_opaque_ffi by bare leaf name, which macOS dyld (and Windows LoadLibrary for PHP FFI and .NET) may resolve from the working directory

- **Fingerprint:** `axiam-managed-sdks/opaque/default-leaf-name-library-search`

With no AXIAM_OPAQUE_LIBRARY override, each managed binding hands a bare name to the platform loader:
- Python: ctypes.CDLL("libaxiam_opaque_ffi.dylib").
- PHP: FFI::cdef with 'libaxiam_opaque_ffi.dylib' on Darwin and 'axiam_opaque_ffi.dll' on Windows.
- Swift: dlopen("libaxiam_opaque_ffi.dylib").
- Java and Kotlin: JNA Native.load("axiam_opaque_ffi"), whose fallback is a leaf-name dlopen or LoadLibrary.
- C#: [DllImport("axiam_opaque_ffi")], whose resolver returns Zero without an override and sets no DefaultDllImportSearchPaths.
Linux does not search the working directory. If macOS dyld, or Windows LoadLibrary for PHP FFI and .NET, resolves the name from a working directory writable by a lower-trust principal, that principal's library is mapped into the process and later receives the user's password in axiam_opaque_login_start. Python on Windows is excluded because ctypes has not searched the working directory since 3.8. This is the managed-runtime counterpart of axiam-c-sdk/opaque/default-leaf-name-dlopen-cwd-search, in separate code in each repository.

**Claimed root cause.** OPAQUE library candidate lists default to an unqualified file name (_opaque.py:82, OpaqueLibrary.php:76-77, OpaqueLibrary.swift:74, the JNA and DllImport base name). They should name an absolute install path or a search restricted to trusted directories. Instead, resolution is left to the platform loader's leaf-name search, and the loaded image's identity is checked only by symbol presence.

**Source trace.**

1. *entrypoint* `axiam-python-sdk/src/axiam_sdk/_opaque.py:530` (`start_login`): Login, or opaque_available, calls _require() and then _load() on first use.
1. *propagation* `axiam-python-sdk/src/axiam_sdk/_opaque.py:82` (`_candidate_names`): Without AXIAM_OPAQUE_LIBRARY, the only candidate on macOS is the leaf name libaxiam_opaque_ffi.dylib.
1. *sink* `axiam-python-sdk/src/axiam_sdk/_opaque.py:161` (`_load`): ctypes.CDLL(name) hands the leaf name to dlopen. The loaded image then receives the password in axiam_opaque_login_start.

**Supporting evidence.**

- `axiam-php-sdk/src/Opaque/OpaqueLibrary.php:76`: PHP default candidates are bare names: the Darwin dylib here and the Windows dll at line 77. They are opened with FFI::cdef at FfiOpaqueNative.php:67.
- `axiam-swift-sdk/Sources/AxiamSDK/Opaque/OpaqueLibrary.swift:74`: The Swift Darwin default is the leaf name libaxiam_opaque_ffi.dylib, passed to dlopen at DynamicOpaqueNative.swift:98.
- `axiam-java-sdk/src/main/java/io/axiam/sdk/opaque/OpaqueLibrary.java:69`: Native.load(target) with the base name axiam_opaque_ffi when no property or env override is set. Kotlin does the same at OpaqueLibrary.kt:54.
- `axiam-csharp-sdk/Axiam.Sdk/Opaque/NativeOpaqueBinding.cs:48`: Without an override the resolver returns nint.Zero, handing [DllImport("axiam_opaque_ffi")] back to default probing. No DefaultDllImportSearchPaths attribute appears in Axiam.Sdk.

**What blocks confirmation.**

- No macOS or Windows host in the sandbox. It cannot be observed whether dyld (under the stock, possibly hardened Python, PHP, Swift, JVM and .NET runtimes) or Windows LoadLibrary (PHP FFI, .NET default probing) resolves the leaf name from the working directory. Linux was checked by the hunter and does not.
- No source-visible deployment documents a relying application whose working directory is writable by a lower-trust principal. A user's own planted library in their own process is not a boundary violation.

**Validation plan.**

- *Local:* On macOS, and on Windows for PHP and .NET, set up the following: AXIAM_OPAQUE_LIBRARY and DYLD_* unset, and no installed copy of the library. cd into a scratch directory containing a marker dylib or dll that exports the 12 axiam_opaque_* symbols and whose axiam_opaque_available prints its own path. Call opaque_available() (Python), Opaque::available() (PHP), Opaque.available() (Swift, Java, Kotlin) and the C# equivalent under each SDK's stock runtime. Record whether the marker was loaded, using DYLD_PRINT_LIBRARIES=1 on macOS where the runtime permits it and Process Monitor on Windows.
- *Owner-side:* Owner confirms two things. First, whether supported relying-app deployments run on macOS or Windows with a working directory writable by another, lower-trust account. Second, whether the documented install procedure always sets AXIAM_OPAQUE_LIBRARY to an absolute path.


### N27. C/C++ SDK OPAQUE loader dlopens a bare dylib name on macOS, which dyld may resolve from the process working directory

- **Fingerprint:** `axiam-c-sdk/opaque/default-leaf-name-dlopen-cwd-search`

When AXIAM_OPAQUE_LIBRARY is unset or empty, the C SDK calls dlopen("libaxiam_opaque_ffi.dylib", RTLD_NOW|RTLD_LOCAL) on first OPAQUE use (axiam_opaque_available, axiam_login_opaque, enrolment). The C++ SDK does the same through DynamicNative::open. The only identity check is that 12 symbols resolve and available() returns non-zero. If macOS dyld resolves a slash-free name from the current working directory for an unrestricted process, a lower-trust principal who can write that directory gets code loaded into the consumer process. Examples are the author of a cloned repository or extracted archive the app is run from, or a co-user of a shared directory. Initializers would run at load, and the next OPAQUE login would hand that code the password. Linux glibc does not search the working directory (hunter's local check), so the issue is macOS-only.

**Claimed root cause.** load_locked() and DynamicNative::open pass a slash-free default name straight to dlopen. The search order is left to the platform loader instead of requiring an absolute, operator-owned path or resolving relative to the SDK's installed location.

**Source trace.**

1. *entrypoint* `axiam-c-sdk/src/client.c:1082` (`axiam_login_opaque`): Public OPAQUE login. The first OPAQUE use triggers library resolution.
1. *propagation* `axiam-c-sdk/src/client.c:1095` (`axiam_login_opaque`): axiam_opaque_start_login(&x, password, err) reaches axiam_opaque_native(), which calls load_locked().
1. *propagation* `axiam-c-sdk/src/opaque.c:97` (`load_locked`): With AXIAM_OPAQUE_LIBRARY unset or empty, path = AXIAM_OPAQUE_DEFAULT_LIBRARY.
1. *propagation* `axiam-c-sdk/src/opaque.c:44` (`AXIAM_OPAQUE_DEFAULT_LIBRARY`): On __APPLE__ the default is the leaf name libaxiam_opaque_ffi.dylib, with no slash.
1. *sink* `axiam-c-sdk/src/opaque.c:103` (`load_locked`): dlopen(path, RTLD_NOW|RTLD_LOCAL). dyld's leaf-name search decides which image is mapped and has its initializers run.

**Supporting evidence.**

- `axiam-c-sdk/src/opaque.c:41`: The comment states that the default is a bare name resolved from the loader's own search path.
- `axiam-c-sdk/src/opaque.c:107`: The only checks are symbol presence (resolve_all) and available() at line 108. No path, owner or hash check is made.
- `axiam-cplusplus-sdk/src/opaque.cpp:48`: C++ sibling: on Apple, kDefaultLibrary = "libaxiam_opaque_ffi.dylib" and is chosen at line 280 when the override is unset. ::dlopen is called at line 130.
- `axiam/.github/workflows/release-opaque.yml:380`: Darwin x86_64 and aarch64 libaxiam_opaque_ffi.dylib are built as release assets, so macOS consumers are a supported deployment.
- `axiam-c-sdk/README.md:905`: Tells integrators to install the library where the dynamic loader looks, which leaves the leaf-name default as the normal path. Setting AXIAM_OPAQUE_LIBRARY is optional.

**What blocks confirmation.**

- No macOS host in the sandbox. Two decisive dyld facts could not be observed: whether dyld's leaf-name dlopen search includes the current working directory for an unrestricted (non-setuid, non-restricted) process, and whether that step precedes $DYLD_FALLBACK_LIBRARY_PATH (/usr/local/lib, /usr/lib).
- No lower-trust writer is named in source. It is unknown whether real macOS C/C++ consumers run unrestricted with a working directory that another account or downloaded content can write to. A user planting a library in their own working directory for their own process is not a boundary violation.

**Validation plan.**

- *Local:* On a macOS host, build a non-hardened test binary that links axiam-c-sdk, and a second that links axiam-cplusplus-sdk. Leave AXIAM_OPAQUE_LIBRARY and every DYLD_* variable unset, and do not install the genuine library. cd into a fresh directory holding a dummy libaxiam_opaque_ffi.dylib that exports the 12 axiam_opaque_* symbols (available returns 1) and whose constructor writes a marker file in that directory. Call axiam_opaque_available() or axiam::opaque::available() and record the return value and whether the marker exists. Repeat with the genuine dylib installed in /usr/local/lib, and use dladdr on axiam_opaque_available to see which copy is mapped. Repeat once with the binary signed with hardened runtime.
- *Owner-side:* Owner confirms two things. First, whether shipped macOS integrations or examples of the C/C++ SDK run without hardened runtime and without setting AXIAM_OPAQUE_LIBRARY to an absolute path. Second, whether any of them runs with a working directory that another account or downloaded content can write to.

## Rejected candidate — detail

### R1. Resource re-parent writes a child_of edge from another tenant's resource into the caller's tree, then answers 404 after committing

- **Fingerprint:** `axiam-db/resource/reparent-relates-foreign-child`

PUT /api/v1/resources/{resource_id} with parent_id runs one SurrealDB transaction. The new parent is tenant-claimed with a THROW. The moved resource is filtered only by UPDATE ... WHERE tenant_id, and the transaction then runs an unconditional RELATE $child -> child_of -> $new_parent. So a tenant-A admin who names a tenant-B resource id likely leaves an edge X(B) -> P(A) and receives 404. The source supports that code path, but it also shows the edge has no effect outside the attacker's own tenant.

**Claimed root cause.** SurrealResourceRepository::update_once (resource.rs:331-385) enforces the caller tenant on the moved resource only through a WHERE clause that yields an empty result. The following RELATE is not conditioned on that result. child_of has no ENFORCED clause, and its unique index covers (in,out) only.

**Source trace.**

1. *entrypoint* `axiam/crates/axiam-api-rest/src/handlers/resources.rs:192` (`update`): Path resource_id and body parent_id. resources:update is checked on the nil resource.
1. *propagation* `axiam/crates/axiam-authz/src/network_gate.rs:2430` (`resource_update`): Tenant-scoped read returns None for a foreign id, so the gate refuses nothing
1. *propagation* `axiam/crates/axiam-db/src/repository/resource.rs:168` (`claim_parent`): New parent tenant-claimed with THROW, so the edge's out endpoint is always the caller's own resource
1. *propagation* `axiam/crates/axiam-db/src/repository/resource.rs:331` (`update_once`): UPDATE ... WHERE tenant_id matches nothing for a foreign id, without error
1. *sink* `axiam/crates/axiam-db/src/repository/resource.rs:381` (`update_once`): RELATE $child -> child_of -> $new_parent is not conditioned on the UPDATE result

**Supporting evidence.**

- `axiam/crates/axiam-db/src/repository/resource.rs:108`: Every ancestor walk (get_ancestors, and authorization_inputs via ancestors_sql at role.rs:1427 with the acted-on tenant) filters each hop target by tenant. Tenant B's walk from X drops P(A), so B's authorization decisions are unchanged.
- `axiam/crates/axiam-db/src/repository/resource.rs:821`: get_children reads the resource.parent_id field filtered by tenant, not child_of. X's parent_id is untouched because its UPDATE matched nothing, so B's listings are unchanged.
- `axiam/crates/axiam-db/src/repository/resource.rs:699`: B's delete of X removes edges where in = X AND in.tenant_id = B, which includes the planted edge. B's re-parent (line 375) removes it the same way. The child-count guard reads out = node, which the planted edge never matches for a B node.
- `axiam/crates/axiam-db/src/repository/resource.rs:695`: The only observable effect is that P cannot be deleted. P belongs to the attacker's own tenant, which the attacker could already populate with children legitimately.
- `axiam/crates/axiam-db/src/repository/network.rs:448`: The only other child_of reader (network delete) counts out = node and deletes in = node. The planted edge cannot block or alter a tenant-B network node.
- `axiam/crates/axiam-db/src/schema.rs:1033`: child_of carries no tenant_id. Tenancy is derived from endpoints, and every reader applies the endpoint tenant filter.

**Why rejected.** The source does not refute the RELATE path, but it does refute any tenant-boundary impact. The edge's out endpoint is always the caller's own resource because claim_parent THROWs. Every reader of child_of either filters hop targets by the acting tenant (ancestor walks, authorization_inputs) or does not read child_of at all (get_children, get_by_id). Tenant B's own delete and re-parent of X remove the edge. So no tenant-B read, decision, listing, deletion or network operation can observe or be blocked by the edge. Tenant B's data and decisions are unchanged. The only consequence, an undeletable parent, falls on the attacker's own tenant. That matches the inert foreign-reference rows this unit already classed as hardening (has_role resource_id, scope resource_id). Even if SurrealDB commits the RELATE, the result would be the same: a hardening item, not a vulnerability. The fix belongs in hardening: a THROW when the moved resource's UPDATE returns no row, before the RELATE.

## Hardening notes (non-findings)

These are concrete observations with no demonstrated boundary crossing, from hunters, critics and verifiers. They are grouped by coverage unit and listed verbatim for triage. Owner-accepted postures are not repeated here: no `roles:assign` ceiling, gRPC strict revocation off by default, refresh outliving the session, relative mail links, AAD-less AES-GCM, and mutable base-image tags.

**/api/v1/auth login, OPAQUE, MFA verify/setup, WebAuthn, password reset/change, email verification, bootstrap**

- Setup-token completions (confirm_mfa_with_setup_token service.rs:2285-2325, webauthn setup_finish_registration handlers/webauthn.rs:672-767) do not re-check account status or lock, unlike verify_mfa (service.rs:1162-1172) and the WebAuthn second factor (1393). An account disabled within the 300 s setup-token lifetime still gets one session (refresh then refused by account_may_act).
- Self-service MFA management (enroll/confirm TOTP auth.rs:852-906, delete method mfa_methods.rs:122-123, reset_mfa when not enforced auth.rs:1488-1518) needs only a console session, with no re-authentication (ASVS 5.0 V7.5.1); change_password does require the current password.
- A wrong current_password on POST /auth/password/change is not counted toward account lockout (service.rs:2152-2154); only the per-IP limiter bounds guessing from a hijacked session.
- POST /auth/resend-verification has no timing equalisation: unknown or verified addresses return without a write, unverified ones mint a token (verification.rs:162-211). Existence of unverified accounts only.
- Bootstrap accepts any non-empty admin password without the password policy (bootstrap.rs:350-358); the setup-token holder is the operator.
- WebAuthn credentials are always stored as SecurityKey (webauthn.rs:305,1146), so synced passkeys are recorded with amr hwk; acr is still mfa.
- OPAQUE login/finish does not re-read opaque_mode, so a tenant switched to disabled within 120 s of a login/start still completes that exchange (handlers/opaque.rs:238-363); negligible.

**/oauth2/authorize, consent, login hop, end_session, authorize/logout, UMA**

- Unvalidated error redirect when the client lookup fails: AuthorizeService step 1 maps any non-NotFound client-lookup error (DB outage or timeout, row decode) to OAuth2Error::ServerError (axiam-oauth2/src/authorize.rs:322-331). The handler's Err arm treats every error other than InvalidClient, InvalidRedirectUri and ParRequired as 'after client+redirect_uri were validated' and redirects to the query's redirect_uri (api-rest handlers/oauth2.rs:2375-2392). A DB failure on an uncached client therefore 302s to an arbitrary redirect_uri, carrying error_description with the DB error text. No code leaks, and the trigger is not attacker-controlled. Fix: add ServerError raised before step 2 to the rendered set, for example a distinct pre-validation variant or a redirect_validated flag on the outcome.
- P23W1-08 (accepted residual) is still present: the axiam_login_hop marker is unbound, so whoever holds an unlocked browser with a live OP session can append it, or reuse the return_to the server hands out, and skip a prompt=login or max_age=0 re-authentication (honour.rs:386-455). auth_time stays truthful. The SAML IdP path closed the same weakness by binding ForceAuthn to the request instant (D-24, T-323). Applying that pattern to OIDC (a server-side first-leg record, and on the return leg requiring session.authenticated_at to be later than it) would remove the residual for shared-device relying parties that rely on prompt=login.
- resolve_authorize_principal Path 1 uses user.tenant_id, which is the acted-upon tenant after X-Axiam-Tenant, instead of principal_tenant_id (oauth2.rs:673-677). An organization principal calling with a Bearer token plus the header gets a code stored in a child tenant for a user who lives in the org tenant. Redemption then fails at ensure_account_may_act_since (token.rs:2704), so nothing is gained. Use principal_tenant_id, or refuse switched principals here, to keep the stated rule 'the tenant a token was minted for is the tenant it acts in'.
- Path 2 of /oauth2/authorize mints a code from an OP-session cookie without checking tenant suspension (oauth2.rs:760-837). The token endpoint's live_tenant check refuses redemption (token.rs:1723), so this is wasted work only. A cheap tenant-liveness check before issuing would make the browser path consistent with the extractor path.
- end_session does not bind the verified id_token_hint to the tenant_id it is asked about (decode_id_token_hint ignores iss and tenant; logout.rs:136-159). A hint from tenant A presented with tenant_id=B ends nothing (every write is tenant-scoped) and still redirects to B's allow-listed URI as if it had logged out. Refusing, or rendering 'not signed out', when the hint's tenant differs would avoid a false logout confirmation.

**/oauth2/token, /oauth2/revoke, /oauth2/introspect, /oauth2/par, /oauth2/bc-authorize, /oauth2/device_authorization**

- axiam-oauth2/src/token.rs:2529-2561: a public DPoP-bound client's already-redeemed code triggers revoke_after_code_replay (session invalidate plus revoke_all_for_session) before the code's dpop_jkt is checked (2646), and no DPoP proof is needed. The refresh-replay path requires the bound key first (presenter_may_revoke, 1404-1422, #821). Anyone holding a leaked used code and the public client_id/redirect_uri can force-logout the session. That is RFC 6749 §10.5 behaviour, accepted for bearer public clients, but inconsistent with #821 for sender-constrained clients. Fix: apply the dpop_jkt or presenter check before revoking.
- axiam-server/src/boot.rs:1488 builds JwksAssertionVerifier from config.auth.oauth2_issuer_url, which may be empty (main.rs:797 allows it). The accepted aud set is then {"", "/oauth2/token"}, conformant assertions (aud = root_issuer) are refused, and fapi2 IssuerStringOnly("") is the only accepted aud. Use auth_config.root_issuer(), as CIBA does (handlers/ciba.rs:246).
- axiam-oauth2/src/token_exchange.rs:685 and axiam-api-rest/src/handlers/oauth2.rs:4863: the subject_token and UMA claim_token are verified with decode/validate_access_token only. There is no session liveness, account_may_act or cnf check, so a logged-out or suspended user's token, or another client's sender-constrained token, can be turned into a session-less exchanged token or RPT. The lifetime stays capped at the subject's exp. This was already a 2026-11-14 hardening item and is still open.
- axiam-oauth2/src/dpop.rs:523: (iat - now).abs() with no overflow checks in release. iat = i64::MIN + now gives i64::MIN.abs() == i64::MIN, which passes freshness for that one second, and replay_expiry falls back to now (dpop.rs:367-369). The proof is client-signed and the window is one second, so there is no impact. Use abs_diff or checked arithmetic.
- axiam-api-rest/src/handlers/oauth2.rs:3017-3026: the DPoP replay row is keyed by the caller-chosen query tenant_id, while htu excludes the query (dpop.rs:383; handlers 2888). The same proof is therefore single-use per tenant, not globally, on /oauth2/token?tenant_id=. Grants are tenant-scoped, so there is no gain today. Key the row without the tenant, or include the tenant in htu.
- axiam-api-rest/src/handlers/oauth2.rs:2495: at /oauth2/token the DPoP jti is written to the replay table before client authentication, for any tenant_id, including nonexistent ones. PAR deliberately defers this until after authentication (6341-6345). This is pre-auth write amplification, bounded by the route rate limit (pre-auth work is h15's area).
- axiam-db/src/helpers.rs:486 deletes rows with expires_at < time::now() at sub-second precision. DPoP and assertion rows expire at the last valid whole second (dpop.rs:367; private_key_jwt.rs:266), which leaves a theoretical sub-second replay window after a sweep. Add a 1-2 s margin to replay_expiry.
- Voluntary DPoP by a client not registered for dpop_bound_access_tokens gets token_type Bearer and an unbound refresh token (token.rs:1989; dpop.rs:113-122). RFC 9449 §5 permits this because token_type signals it, but a public client that used DPoP keeps a bearer refresh token.

**Account, service-account, MFA and tenant lifecycle transitions (disable, suspend, erase, MFA removal, role/group change)**

- MfaMethodService::delete_method (axiam-auth/src/mfa_methods.rs:216-287) checks the factor count and deletes non-atomically; two concurrent DELETEs reach zero factors and the post-check then clears mfa_enabled. Make the count-and-delete one conditional transaction so MfaCannotRemoveLastMethod holds under concurrency.
- PUT /api/v1/users/{id} status writes and POST /users/{id}/unlock accept a Deleted or Anonymized tombstone (users.rs:905-926, db user.rs:884-886); refuse lifecycle-terminal states.
- Disabling a user over REST revokes no session (users.rs:478-491), unlike SCIM active:false and DELETE; residual is the documented access-token window, but revoking sessions on a transition to Inactive/Locked would close it and match the sibling doors.
- Disabling a service account is not read per request (extractors/auth.rs:2003-2006); issued SA tokens live to exp. Consider a per-request status read or a revocation entry, as suspension already costs one tenant read per request.

**Admin console SPA (frontend/src)**

- axiam/.github/workflows/website-link-check.yml:43 still uses actions/checkout@v7 by tag (contents:read, no secrets); pin by commit like every other workflow (SA-16/N17 residue).
- axiam/.github/workflows/release.yml:172-251 scans a load:true build and pushes a second build; compare the pushed per-arch image's layer/config digests with the scanned image ID, or push the scanned build, instead of relying on builder/GHA cache hits.
- axiam/.github/workflows/release.yml:405 and :542 re-resolve the index digest from the mutable version tag; carry the digest produced by imagetools create/merge-images as a job output instead.
- axiam/.github/workflows/release.yml:533-572 pushes Docker Hub tags including latest before verifying the signature, with no rollback on verify failure; verify the copied digest before tagging moving tags.
- axiam/.github/workflows/release-opaque.yml:238-283 smoke-tests a --target nodejs build (pkg-node) but uploads and publishes the --target web build (pkg); test the published artifact.
- axiam/.github/workflows/release-opaque.yml:435-471 C ABI libraries consumed by eight SDKs get only a co-located SHA256SUMS; add actions/attest-build-provenance as release.yml's attest-artifacts does.
- axiam/justfile:726 prod-security trusts the whole 172.28.80.0/24 (surrealdb, rabbitmq, vault included) for X-Forwarded-For; pinning the frontend address and the gateway would narrow it, though those peers are already higher-trust.

**AMQP consumers and producers (authz request/response, audit, mail, outbound webhook/SCIM, cache invalidation, reactor)**

- AMQP authz reply_to (axiam/crates/axiam-amqp/src/authz_consumer.rs:303-314) is honoured for any queue not prefixed 'axiam.', with no binding to the requesting tenant: a tenant-A subkey holder can make the server publish (with server broker credentials) A-signed AuthzResponses into tenant B's private reply queue or any non-AXIAM queue on the vhost. Integrity still rests on SDK verification (CONTRACT 1.68). Consider restricting reply_to to amq.rabbitmq.reply-to/amq.gen-* or a per-tenant prefix.
- Cache-invalidation broadcasts (axiam/crates/axiam-amqp/src/cache_invalidation.rs:343-355, 513-519) are signed with the per-tenant subkey that every tenant producer and reactor holds, so any such service with publish on axiam.authz.cache.invalidate can flush its own tenant's decision cache on every replica (load lever only). Only replicas publish these; an internal HKDF purpose key (derive_internal_key) would remove tenant authority over this control-plane message.
- Tenant lifecycle on AMQP: TenantAdmission maps NotFound (tombstoned) to Ok (axiam/crates/axiam-core/src/models/tenant.rs:176), so the authz consumer answers a deleted-but-unpurged tenant's signed requests with live engine decisions until the purge sweep, and the audit consumer (axiam/crates/axiam-amqp/src/audit_consumer.rs:108-260) runs no tenant admission at all, so suspended or deleted tenants' producers keep appending audit rows. AMQP subkeys cannot be revoked per tenant. Consider refusing tombstoned tenants in TenantAdmission for AMQP doors, and adding admission to audit ingestion.
- gRPC tenant admission admits tombstoned tenants' tokens (tenant_admission.rs:153-173 + tenant.rs:176) because it relies on session deletion, which the default gRPC listener does not check. Bounded by access-token lifetime under the owner-accepted 'strict revocation off' posture, but deletion is weaker than suspension on this transport. Refusing a stored tombstone (deleted_at set) in the layer would align them.
- gRPC UserService.GetUser self-read (axiam/crates/axiam-api-grpc/src/services/user.rs:378-398) returns username and email whatever scope the token carries, while gRPC UserInfo gates them on the profile/email scopes (services/userinfo.rs). A client-minted openid-only user token can read the user's email over GetUser. REST GET /users/{self} has the same parity, so this is noted, not reported.
- Operational: a 1831-byte rustc diagnostic file was accidentally written to the host at /mnt_err.txt by a shell redirect outside the sandbox. The safety check blocked deleting it from this agent; the parent or user should remove it. It contains only compiler error text, no secrets or target data.

**Authorization decision path (REST RequirePermission, gRPC CheckAccess, AMQP authz)**

- SessionValidationCache and RecordCaches have no generation guard like DecisionCache::insert_if_unchanged: a read that began before a revocation/suspension can re-insert a positive entry after the writer's forget (session.rs:587-592, user.rs:692-703, oauth2_client.rs:1387-1395), so on a single replica the change can lag up to the TTL despite the 'immediate on one replica' docs; bounded by the accepted 5 s TTL. Read a per-stripe generation before the DB read and refuse the put if a forget bumped it.
- User writes outside SurrealUserRepository do not drop the record-cache entry: account_deletion.rs:216-223 (status='Inactive' on a deletion request), opaque_credential.rs:168/223/289 (credential_changed_at), mail_cap.rs:53; account_may_act on refresh/introspection/gRPC can see the old status for up to the TTL on the same replica. Route these through RecordCaches::user_write.
- SessionValidationCache::get (session_validation_cache.rs:213-226) answers for (tenant, session) without comparing the cached user_id with the token's sub; harmless while access tokens are server-signed, but binding sub costs nothing.
- engine.rs evaluate_batch ancestor lookup falls back to empty ancestors (fail-open for an ancestor-scoped deny) and is safe only because the has_roles population gate matches the consumption gate; replace unwrap_or with an internal error.

**c SDK login glue, webhook/SSF receivers, AMQP consumer/requester and transport secrets**

- C++ cookie extractor helper ships without a CSRF companion (axiam-cplusplus-sdk/src/authenticator.cpp, axiam-cplusplus-sdk/include/axiam/authenticator.hpp): token_from_cookie_header can be wired into guard_authenticator; nothing then applies §3a. Ship a method-aware cookie extractor that performs the double-submit check.
- C guard matches the cookie name by substring (axiam-c-sdk/src/guard.c): strstr(cookie,"axiam_access=") accepts x_axiam_access=; parse cookie pairs and compare names exactly.
- C/C++ guards do not refuse a missing or empty sub (axiam-c-sdk/src/guard.c, axiam-cplusplus-sdk/src/authenticator.cpp): An absent subject would make require_access omit subject_id and fall back to the caller's own principal (§11.2 rule 2). Unreachable with AXIAM-issued tokens (sub always set); refuse it explicitly as Swift does.
- Empty webhook secret accepted (C, Swift) (axiam-c-sdk/src/webhook.c, axiam-swift-sdk/Sources/AxiamSDK/Webhooks/AxiamWebhooks.swift): C++ refuses it; align C and Swift.
- Swift accepts the configured tenant slug as a tenant_id comparand (axiam-swift-sdk/Sources/AxiamSDK/Guard/AxiamRequestAuthenticator.swift): configuredTenants includes the slug; compare only the UUID.
- Reactor nonce handling edge cases (axiam-c-sdk/src/reactor.c, axiam-cplusplus-sdk/src/reactor.cpp, axiam-swift-sdk/Sources/AxiamSDK/Reactor/ReactorProtocol.swift): C nonce_claim returns accept on allocation failure; nonce retention measured from receipt allows replay only at the freshness boundary. Fail closed and key retention to event timestamp plus window.
- Logout token time checks (axiam-c-sdk/src/oidc_logout.c, axiam-swift-sdk/Sources/AxiamSDK/Oidc/Logout.swift): C does not clamp configured skew to the maximum; Swift accepts a logout token without exp (iat required).
- C++ base64url decode tolerates trailing data after '=' (axiam-cplusplus-sdk/src/jwks.cpp): Signature encoding malleability only; reject any non-alphabet byte.
- C transport TLS floor is 1.2 (axiam-c-sdk/src/transport_curl.c): Project standard is TLS 1.3 minimum for external communication.

**c SDK resource-server guard and token verification (JWT, JWKS, DPoP, roles/scope, purpose tokens)**

- C++ cookie extractor helper ships without a CSRF companion (axiam-cplusplus-sdk/src/authenticator.cpp, axiam-cplusplus-sdk/include/axiam/authenticator.hpp): token_from_cookie_header can be wired into guard_authenticator; nothing then applies §3a. Ship a method-aware cookie extractor that performs the double-submit check.
- C guard matches the cookie name by substring (axiam-c-sdk/src/guard.c): strstr(cookie,"axiam_access=") accepts x_axiam_access=; parse cookie pairs and compare names exactly.
- C/C++ guards do not refuse a missing or empty sub (axiam-c-sdk/src/guard.c, axiam-cplusplus-sdk/src/authenticator.cpp): An absent subject would make require_access omit subject_id and fall back to the caller's own principal (§11.2 rule 2). Unreachable with AXIAM-issued tokens (sub always set); refuse it explicitly as Swift does.
- Empty webhook secret accepted (C, Swift) (axiam-c-sdk/src/webhook.c, axiam-swift-sdk/Sources/AxiamSDK/Webhooks/AxiamWebhooks.swift): C++ refuses it; align C and Swift.
- Swift accepts the configured tenant slug as a tenant_id comparand (axiam-swift-sdk/Sources/AxiamSDK/Guard/AxiamRequestAuthenticator.swift): configuredTenants includes the slug; compare only the UUID.
- Reactor nonce handling edge cases (axiam-c-sdk/src/reactor.c, axiam-cplusplus-sdk/src/reactor.cpp, axiam-swift-sdk/Sources/AxiamSDK/Reactor/ReactorProtocol.swift): C nonce_claim returns accept on allocation failure; nonce retention measured from receipt allows replay only at the freshness boundary. Fail closed and key retention to event timestamp plus window.
- Logout token time checks (axiam-c-sdk/src/oidc_logout.c, axiam-swift-sdk/Sources/AxiamSDK/Oidc/Logout.swift): C does not clamp configured skew to the maximum; Swift accepts a logout token without exp (iat required).
- C++ base64url decode tolerates trailing data after '=' (axiam-cplusplus-sdk/src/jwks.cpp): Signature encoding malleability only; reject any non-alphabet byte.
- C transport TLS floor is 1.2 (axiam-c-sdk/src/transport_curl.c): Project standard is TLS 1.3 minimum for external communication.

**C SDK resource-server parsers of attacker-supplied bytes: JWT header/payload decode in the guard verifier, DPoP, SSF SET push body, reactor AMQP event, MCP metadata, shared base64url decoder**

- axiam-php-sdk/src/Opaque/FfiOpaqueNative.php:36,105: `const char *axiam_opaque_last_error` is returned by PHP FFI as a PHP string, and FFI::string() on it throws TypeError. Every failure path that reads last_error (LoginExchange.php:56, RegistrationExchange, Opaque.php, KsfParams.php:134) raises TypeError instead of AuthError/NetworkError, so AxiamClient.php:2625's optional-mode password fallback never runs. Fails closed. Fix: declare `char *` (or check is_string) and return the string directly; add a real-FFI test, because the current tests stub OpaqueNativeInterface.
- axiam/crates/axiam-opaque-ffi/include/axiam/opaque.h:20-23 says *_finish consumes the state 'whether it succeeds or fails', but lib.rs:242-247/330-335 returns before consuming when state or ksf is NULL. No binding passes NULL ksf today; document the exception so a future binding neither double-frees nor leaks.
- Python, PHP, Java, Kotlin, C# and Swift pass the password as a NUL-terminated buffer: an embedded U+0000 silently truncates the password at the ABI (read_str uses CStr). Refuse passwords that contain NUL before calling the library.

**Caches on hot read paths (decision, session-validation, tenant/client/user record caches)**

- SessionValidationCache and RecordCaches have no generation guard like DecisionCache::insert_if_unchanged: a read that began before a revocation/suspension can re-insert a positive entry after the writer's forget (session.rs:587-592, user.rs:692-703, oauth2_client.rs:1387-1395), so on a single replica the change can lag up to the TTL despite the 'immediate on one replica' docs; bounded by the accepted 5 s TTL. Read a per-stripe generation before the DB read and refuse the put if a forget bumped it.
- User writes outside SurrealUserRepository do not drop the record-cache entry: account_deletion.rs:216-223 (status='Inactive' on a deletion request), opaque_credential.rs:168/223/289 (credential_changed_at), mail_cap.rs:53; account_may_act on refresh/introspection/gRPC can see the old status for up to the TTL on the same replica. Route these through RecordCaches::user_write.
- SessionValidationCache::get (session_validation_cache.rs:213-226) answers for (tenant, session) without comparing the cached user_id with the token's sub; harmless while access tokens are server-signed, but binding sub costs nothing.
- engine.rs evaluate_batch ancestor lookup falls back to empty ancestors (fail-open for an ancestor-scoped deny) and is safe only because the has_roles population gate matches the consumption gate; replace unwrap_or with an internal error.

**Certificate and CA issuance under remote key custody (Vault KV and Vault PKI): leaf sign-verbatim, sign-intermediate, CA import, revocation forwarding, migrate-custody**

- A revoked database-custody CA keeps its sealed private key in the row (CA repo revoke only sets status, ca_certificate.rs:414-430; the database custodian's delete is a no-op) and migrate_key_custody does not check status (ca.rs:855-905), so an org principal can import a revoked CA's key into Vault PKI as a live issuer. Refuse migration of non-Active CAs and null encrypted_private_key on revocation.
- Under vault_pki custody, CSR subject attributes other than CN (O, OU, C) are written into the leaf by sign-verbatim while the in-process path drops them (acknowledged R110W1-02); relying parties that map O/OU to groups would see requester-chosen values. Consider refusing non-CN subject attributes or restating the subject.
- AXIAM relies entirely on Vault ignoring a CSR's basicConstraints CA:TRUE on sign-verbatim (cert.rs:734-735 claim, unverified here); add a post-sign assertion in parse_issued_leaf that the issued leaf is not a CA and carries only profile extensions.

**cplusplus SDK login glue, webhook/SSF receivers, AMQP consumer/requester and transport secrets**

- C++ cookie extractor helper ships without a CSRF companion (axiam-cplusplus-sdk/src/authenticator.cpp, axiam-cplusplus-sdk/include/axiam/authenticator.hpp): token_from_cookie_header can be wired into guard_authenticator; nothing then applies §3a. Ship a method-aware cookie extractor that performs the double-submit check.
- C guard matches the cookie name by substring (axiam-c-sdk/src/guard.c): strstr(cookie,"axiam_access=") accepts x_axiam_access=; parse cookie pairs and compare names exactly.
- C/C++ guards do not refuse a missing or empty sub (axiam-c-sdk/src/guard.c, axiam-cplusplus-sdk/src/authenticator.cpp): An absent subject would make require_access omit subject_id and fall back to the caller's own principal (§11.2 rule 2). Unreachable with AXIAM-issued tokens (sub always set); refuse it explicitly as Swift does.
- Empty webhook secret accepted (C, Swift) (axiam-c-sdk/src/webhook.c, axiam-swift-sdk/Sources/AxiamSDK/Webhooks/AxiamWebhooks.swift): C++ refuses it; align C and Swift.
- Swift accepts the configured tenant slug as a tenant_id comparand (axiam-swift-sdk/Sources/AxiamSDK/Guard/AxiamRequestAuthenticator.swift): configuredTenants includes the slug; compare only the UUID.
- Reactor nonce handling edge cases (axiam-c-sdk/src/reactor.c, axiam-cplusplus-sdk/src/reactor.cpp, axiam-swift-sdk/Sources/AxiamSDK/Reactor/ReactorProtocol.swift): C nonce_claim returns accept on allocation failure; nonce retention measured from receipt allows replay only at the freshness boundary. Fail closed and key retention to event timestamp plus window.
- Logout token time checks (axiam-c-sdk/src/oidc_logout.c, axiam-swift-sdk/Sources/AxiamSDK/Oidc/Logout.swift): C does not clamp configured skew to the maximum; Swift accepts a logout token without exp (iat required).
- C++ base64url decode tolerates trailing data after '=' (axiam-cplusplus-sdk/src/jwks.cpp): Signature encoding malleability only; reject any non-alphabet byte.
- C transport TLS floor is 1.2 (axiam-c-sdk/src/transport_curl.c): Project standard is TLS 1.3 minimum for external communication.

**cplusplus SDK resource-server guard and token verification (JWT, JWKS, DPoP, roles/scope, purpose tokens)**

- C++ cookie extractor helper ships without a CSRF companion (axiam-cplusplus-sdk/src/authenticator.cpp, axiam-cplusplus-sdk/include/axiam/authenticator.hpp): token_from_cookie_header can be wired into guard_authenticator; nothing then applies §3a. Ship a method-aware cookie extractor that performs the double-submit check.
- C guard matches the cookie name by substring (axiam-c-sdk/src/guard.c): strstr(cookie,"axiam_access=") accepts x_axiam_access=; parse cookie pairs and compare names exactly.
- C/C++ guards do not refuse a missing or empty sub (axiam-c-sdk/src/guard.c, axiam-cplusplus-sdk/src/authenticator.cpp): An absent subject would make require_access omit subject_id and fall back to the caller's own principal (§11.2 rule 2). Unreachable with AXIAM-issued tokens (sub always set); refuse it explicitly as Swift does.
- Empty webhook secret accepted (C, Swift) (axiam-c-sdk/src/webhook.c, axiam-swift-sdk/Sources/AxiamSDK/Webhooks/AxiamWebhooks.swift): C++ refuses it; align C and Swift.
- Swift accepts the configured tenant slug as a tenant_id comparand (axiam-swift-sdk/Sources/AxiamSDK/Guard/AxiamRequestAuthenticator.swift): configuredTenants includes the slug; compare only the UUID.
- Reactor nonce handling edge cases (axiam-c-sdk/src/reactor.c, axiam-cplusplus-sdk/src/reactor.cpp, axiam-swift-sdk/Sources/AxiamSDK/Reactor/ReactorProtocol.swift): C nonce_claim returns accept on allocation failure; nonce retention measured from receipt allows replay only at the freshness boundary. Fail closed and key retention to event timestamp plus window.
- Logout token time checks (axiam-c-sdk/src/oidc_logout.c, axiam-swift-sdk/Sources/AxiamSDK/Oidc/Logout.swift): C does not clamp configured skew to the maximum; Swift accepts a logout token without exp (iat required).
- C++ base64url decode tolerates trailing data after '=' (axiam-cplusplus-sdk/src/jwks.cpp): Signature encoding malleability only; reject any non-alphabet byte.
- C transport TLS floor is 1.2 (axiam-c-sdk/src/transport_curl.c): Project standard is TLS 1.3 minimum for external communication.

**csharp SDK login glue, webhook/SSF receivers, AMQP consumer/requester and transport secrets**

- C# and PHP AMQP event consumers record the nonce in ReplayGuard before the handler runs and then nack WITH requeue on a handler exception (AxiamAmqpConsumer.cs:262/:289; PHP Consumer.php:249 then verifyAndDispatch), so the redelivery is discarded as 'replay' and a transiently failed event is lost; record the nonce only after a successful handler or release it on requeue.
- Both JwksVerifiers check iss and aud only when ExpectedIssuer/ExpectedAudience (expectedAudience) are configured (contract-conditional); guards accept any same-tenant AXIAM access token regardless of audience by default. Samples should set the audience.
- In-memory OIDC state stores (C# MemoryOidcStateStore, PHP MemoryOidcStateStore) cap at 10,000 entries with oldest-first eviction, so an unauthenticated login-route flood evicts in-flight sign-ins (availability only; binding cookie still prevents misuse).
- PHP DpopVerifier calls JWT::decode without pinning the process-global JWT::$leeway (JwksVerifier pins it); the explicit iat window check still applies, so this is consistency only.

**csharp SDK resource-server guard and token verification (JWT, JWKS, DPoP, roles/scope, purpose tokens)**

- C# and PHP AMQP event consumers record the nonce in ReplayGuard before the handler runs and then nack WITH requeue on a handler exception (AxiamAmqpConsumer.cs:262/:289; PHP Consumer.php:249 then verifyAndDispatch), so the redelivery is discarded as 'replay' and a transiently failed event is lost; record the nonce only after a successful handler or release it on requeue.
- Both JwksVerifiers check iss and aud only when ExpectedIssuer/ExpectedAudience (expectedAudience) are configured (contract-conditional); guards accept any same-tenant AXIAM access token regardless of audience by default. Samples should set the audience.
- In-memory OIDC state stores (C# MemoryOidcStateStore, PHP MemoryOidcStateStore) cap at 10,000 entries with oldest-first eviction, so an unauthenticated login-route flood evicts in-flight sign-ins (availability only; binding cookie still prevents misuse).
- PHP DpopVerifier calls JWT::decode without pinning the process-global JWT::$leeway (JwksVerifier pins it); the explicit iat window check still applies, so this is consistency only.

**Deployment profiles (docker compose prod/minimal/security/performance, nginx console, k8s manifests, rpi5-k3s overlay)**

- axiam/.github/workflows/website-link-check.yml:43 still uses actions/checkout@v7 by tag (contents:read, no secrets); pin by commit like every other workflow (SA-16/N17 residue).
- axiam/.github/workflows/release.yml:172-251 scans a load:true build and pushes a second build; compare the pushed per-arch image's layer/config digests with the scanned image ID, or push the scanned build, instead of relying on builder/GHA cache hits.
- axiam/.github/workflows/release.yml:405 and :542 re-resolve the index digest from the mutable version tag; carry the digest produced by imagetools create/merge-images as a job output instead.
- axiam/.github/workflows/release.yml:533-572 pushes Docker Hub tags including latest before verifying the signature, with no rollback on verify failure; verify the copied digest before tagging moving tags.
- axiam/.github/workflows/release-opaque.yml:238-283 smoke-tests a --target nodejs build (pkg-node) but uploads and publishes the --target web build (pkg); test the published artifact.
- axiam/.github/workflows/release-opaque.yml:435-471 C ABI libraries consumed by eight SDKs get only a co-located SHA256SUMS; add actions/attest-build-provenance as release.yml's attest-artifacts does.
- axiam/justfile:726 prod-security trusts the whole 172.28.80.0/24 (surrealdb, rabbitmq, vault included) for X-Forwarded-For; pinning the frontend address and the gateway would narrow it, though those peers are already higher-trust.

**Dynamic client registration (RFC 7591), registration management (RFC 7592), initial access tokens and CIMD client materialisation**

- oauth2_registration_token.rs:143-148: IAT single-use is one bare conditional UPDATE, not the X6 two-layer arbiter (explicit BEGIN/COMMIT + post-commit nonce read-back) every other single-use credential uses (device_grant.rs:17-44, schema.rs SCHEMA_V31 addenda); a missed conflict would yield two registrations (e.g. two CIBA clients) from one IAT. Not demonstrated; align with X6 and add the shape to surreal-race-probe.
- No revocation route for an outstanding initial access token (server.rs:1476-1478 registers only POST/GET); a leaked IAT stays spendable for up to 168 h unless the tenant mode is changed. Add DELETE /api/v1/oauth2-clients/registration-tokens/{id}.
- api-rest cimd.rs:303-309 audit_materialisation writes the stranger-chosen URL client_id into audit metadata, contrary to the discipline stated at cimd.rs:247-249 and handlers/dcr.rs:372-377; value is canonical-validated and trusted-domain gated, so impact depends on audit-viewer escaping only.

**Federated sign-in: SAML SP ACS (form and authenticated), OIDC/OAuth2 federation callbacks, native provider ID token grant, account linking, SAML IdP**

- federation_login.rs:148-153 resolve_workspace accepts a tenant_id UUID without checking it belongs to the given org_id; provider_resolution.rs:42 states that precondition. Start endpoints can therefore list and start a login through another organization's inheritable provider for a foreign tenant. The callback re-resolves from the tenant row (workspace_for_tenant) and refuses, so the only effect is a dead login-state row and an IdP redirect. Verify tenant.organization_id == organization_id in resolve_workspace.
- Apple form_post: parse_apple_user_field (federation_login.rs:1226-1255) lets the unsigned, browser-controlled `user.email` fill `email` (and therefore the default username) when the ID token carries no email (oidc.rs:143-153 merge). The result is still an unverified PendingVerification account, so this stays inside the owner-pending email_verified posture. Restrict the unsigned merge to `name`.
- Browser OIDC callback accepts a multi-audience ID token without checking azp (oidc.rs:845-849). It is not exploitable, because the token comes from AXIAM's own back-channel code exchange and is nonce-bound. Requiring azp == client_id when aud has several members would align with OIDC Core 3.1.3.7, as the native path already does.
- SAML SP: add a regression test that a NameID or attribute value split by a CDATA section (e.g. `user@<![CDATA[]]>example.com`) parses to its full text through samael/quick-xml 0.41, alongside the existing interior-comment test (saml.rs:3183). Exclusive C14N merges CDATA, so truncation would be a signed/consumed divergence; samael could not be built here to observe it.
- SAML IdP-initiated SSO (saml_idp.rs:933-940) refuses cross-site triggers only via Sec-Fetch-Site. A browser that omits the header can start it from a third-party page with an attacker-chosen RelayState for opted-in SPs. It is opt-in per SP, and the user can only be signed in as themselves.
- Authenticated /api/v1/federation/saml/acs and /federation/oidc/callback (federation.rs:1624-1684, 1889-1934) need no permission. They accept a caller-chosen acs_url as the expected Recipient, and the OIDC callback does not compare the consumed state row's tenant/config with the request. They provision users and spend assertion replay rows but mint no session (owner-accepted 'linking nothing'). Gating them on a federation:* permission would remove the provisioning side effect.

**GDPR export/erasure, audit trail write path (batching, redaction) and audit export**

- cleanup.rs:3099-3119: federation-link list/delete failures during the purge are logged 'will retry next cycle' and swallowed, but anonymize clears deletion_pending so no cycle retries; make the step fail-closed ('?') like (b2)/(b3) so the proof is not written over surviving links.
- export_job rows that reach ready or failed are never deleted (no sweep; consume_ready_and_delete runs only on download), so an undownloaded encrypted Art. 15 blob outlives its 24 h link and the subject's Art. 17 erasure, and has_pending_for_user (export_job.rs:115) counts expired ready and failed rows forever, permanently refusing that subject a new export with 409; sweep expired/failed jobs and delete the subject's jobs in the erasure.
- The audit dead-letter file (gdpr.rs:225-274, axiam-audit dead_letter.rs) holds un-pseudonymised rows (actor_id, ip_address) and is not scrubbed by erasure; an operator replay after the subject's purge re-inserts them. Document or filter replay against erasure_proof.
- consent rows (ip_address, user_agent), session_client, device_grant, password_reset_token, email_verification_token, oauth2_auth_code and sso_handoff_code rows naming the user are not deleted by the purge; most are short-lived and swept, but consent rows persist with IP/user agent; record the retention decision in the personal-data inventory, which currently covers only user-row columns.

**go SDK login glue, webhook/SSF receivers, AMQP consumer/requester and transport secrets**

- Go amqp/consumer.go verifyAndDispatch and Rust amqp/consumer.rs verified_body never compare the signed body's tenant_id with the consumer's configured tenant: a holder of that tenant's subkey can deliver a message naming another tenant (observed in go-amqp-c2-canonicalization.txt). Within the contract's same-subkey trust, but a one-line equality check would make the consumer agree with the server, which derives the key from the body tenant.
- Go middleware.RequireAccess passes user.UserID to CheckAccessAs without refusing an empty value; a blank subject means 'check as the application's own session' (authz.go:138). AXIAM never mints an empty sub, so not reachable today; refuse an empty UserID in the guard.
- Rust amqp/transport.rs:194-206 ensure_amqps echoes the full configured URL with {amqp_url:?}, so an amqp://user:password@host misconfiguration puts the broker password in an error that applications log; redact userinfo.
- Rust middleware/actix.rs error_response returns the verifier's specific failure text (e.g. tenant mismatch, expired) in the 401 body, unlike the Go guard's single opaque body.
- Go webhook.Verify and Rust verify_webhook accept an empty secret (HMAC with an empty key is forgeable); refuse an empty secret at call time.
- Go amqp replayGuard records the nonce before the handler runs; a handler error nacks with requeue and the redelivery is then discarded as a replay (at-most-once). Reliability, not a boundary issue.
- CONTRACT.md:4058 (axiam/sdks and the Go copy) lists Go among SDKs without login glue; correct it so §12.8 conformance tests are required for middleware.OidcLoginHandler.

**go SDK resource-server guard and token verification (JWT, JWKS, DPoP, roles/scope, purpose tokens)**

- Go amqp/consumer.go verifyAndDispatch and Rust amqp/consumer.rs verified_body never compare the signed body's tenant_id with the consumer's configured tenant: a holder of that tenant's subkey can deliver a message naming another tenant (observed in go-amqp-c2-canonicalization.txt). Within the contract's same-subkey trust, but a one-line equality check would make the consumer agree with the server, which derives the key from the body tenant.
- Go middleware.RequireAccess passes user.UserID to CheckAccessAs without refusing an empty value; a blank subject means 'check as the application's own session' (authz.go:138). AXIAM never mints an empty sub, so not reachable today; refuse an empty UserID in the guard.
- Rust amqp/transport.rs:194-206 ensure_amqps echoes the full configured URL with {amqp_url:?}, so an amqp://user:password@host misconfiguration puts the broker password in an error that applications log; redact userinfo.
- Rust middleware/actix.rs error_response returns the verifier's specific failure text (e.g. tenant mismatch, expired) in the 401 body, unlike the Go guard's single opaque body.
- Go webhook.Verify and Rust verify_webhook accept an empty secret (HMAC with an empty key is forgeable); refuse an empty secret at call time.
- Go amqp replayGuard records the nonce before the handler runs; a handler error nacks with requeue and the redelivery is then discarded as a replay (at-most-once). Reliability, not a boundary issue.
- CONTRACT.md:4058 (axiam/sdks and the Go copy) lists Go among SDKs without login glue; correct it so §12.8 conformance tests are required for middleware.OidcLoginHandler.

**gRPC services (Authorization, User, UserInfo, Token, ReactorAdmin)**

- AMQP authz reply_to (axiam/crates/axiam-amqp/src/authz_consumer.rs:303-314) is honoured for any queue not prefixed 'axiam.', with no binding to the requesting tenant: a tenant-A subkey holder can make the server publish (with server broker credentials) A-signed AuthzResponses into tenant B's private reply queue or any non-AXIAM queue on the vhost. Integrity still rests on SDK verification (CONTRACT 1.68). Consider restricting reply_to to amq.rabbitmq.reply-to/amq.gen-* or a per-tenant prefix.
- Cache-invalidation broadcasts (axiam/crates/axiam-amqp/src/cache_invalidation.rs:343-355, 513-519) are signed with the per-tenant subkey that every tenant producer and reactor holds, so any such service with publish on axiam.authz.cache.invalidate can flush its own tenant's decision cache on every replica (load lever only). Only replicas publish these; an internal HKDF purpose key (derive_internal_key) would remove tenant authority over this control-plane message.
- Tenant lifecycle on AMQP: TenantAdmission maps NotFound (tombstoned) to Ok (axiam/crates/axiam-core/src/models/tenant.rs:176), so the authz consumer answers a deleted-but-unpurged tenant's signed requests with live engine decisions until the purge sweep, and the audit consumer (axiam/crates/axiam-amqp/src/audit_consumer.rs:108-260) runs no tenant admission at all, so suspended or deleted tenants' producers keep appending audit rows. AMQP subkeys cannot be revoked per tenant. Consider refusing tombstoned tenants in TenantAdmission for AMQP doors, and adding admission to audit ingestion.
- gRPC tenant admission admits tombstoned tenants' tokens (tenant_admission.rs:153-173 + tenant.rs:176) because it relies on session deletion, which the default gRPC listener does not check. Bounded by access-token lifetime under the owner-accepted 'strict revocation off' posture, but deletion is weaker than suspension on this transport. Refusing a stored tombstone (deleted_at set) in the layer would align them.
- gRPC UserService.GetUser self-read (axiam/crates/axiam-api-grpc/src/services/user.rs:378-398) returns username and email whatever scope the token carries, while gRPC UserInfo gates them on the profile/email scopes (services/userinfo.rs). A client-minted openid-only user token can read the user's email over GetUser. REST GET /users/{self} has the same parity, so this is noted, not reported.
- Operational: a 1831-byte rustc diagnostic file was accidentally written to the host at /mnt_err.txt by a shell redirect outside the sandbox. The safety check blocked deleting it from this agent; the parent or user should remove it. It contains only compiler error text, no secrets or target data.

**java SDK login glue, webhook/SSF receivers, AMQP consumer/requester and transport secrets**

- Java and Kotlin guards check aud only when configured (JwksVerifier.LocalVerificationPolicy.defaults(), Kotlin Builder.expectedAudience, Spring axiam.expected-audience blank by default). This is CONTRACT 10.1 rule 6 by design. Any same-tenant access token minted for another client or resource passes a guard left at the defaults. Consider defaulting to axiam:user, or warning at startup when no audience is configured.
- AxiamAutoConfiguration's fallback SecurityFilterChain disables Spring CSRF globally (AxiamAutoConfiguration.java:142). The SDK filter re-covers only axiam_access-cookie credentials. An application that stores its own session (JSESSIONID) from the OIDC success hook under this default chain has no CSRF protection for that session. Scope the disable to SDK-cookie requests, or document it next to withSuccessHandler.
- The Kotlin AxiamWebhooks.verify returns eventType and deliveryId from the unsigned X-Axiam-Event and X-Axiam-Delivery headers (AxiamWebhooks.kt:113). CONTRACT 13.3 rule 7 makes the unsigned X-Axiam-Delivery the dedup key. Anyone holding a captured genuine delivery could, within the 300 s window, relabel its event type or bypass dedup by changing the delivery ID. Read the event type from the signed body (as the Java SDK does), and consider adding the delivery ID to the signed string server-side.
- The Java @AxiamRequireAccess pre-check uses the lenient java.util.UUID.fromString (it accepts '1-1-1-1-1'), so a malformed id reaches checkAccess and comes back as a server validation error rather than the local 400. This affects robustness only.

**java SDK resource-server guard and token verification (JWT, JWKS, DPoP, roles/scope, purpose tokens)**

- Java and Kotlin guards check aud only when configured (JwksVerifier.LocalVerificationPolicy.defaults(), Kotlin Builder.expectedAudience, Spring axiam.expected-audience blank by default). This is CONTRACT 10.1 rule 6 by design. Any same-tenant access token minted for another client or resource passes a guard left at the defaults. Consider defaulting to axiam:user, or warning at startup when no audience is configured.
- AxiamAutoConfiguration's fallback SecurityFilterChain disables Spring CSRF globally (AxiamAutoConfiguration.java:142). The SDK filter re-covers only axiam_access-cookie credentials. An application that stores its own session (JSESSIONID) from the OIDC success hook under this default chain has no CSRF protection for that session. Scope the disable to SDK-cookie requests, or document it next to withSuccessHandler.
- The Kotlin AxiamWebhooks.verify returns eventType and deliveryId from the unsigned X-Axiam-Event and X-Axiam-Delivery headers (AxiamWebhooks.kt:113). CONTRACT 13.3 rule 7 makes the unsigned X-Axiam-Delivery the dedup key. Anyone holding a captured genuine delivery could, within the 300 s window, relabel its event type or bypass dedup by changing the delivery ID. Read the event type from the signed body (as the Java SDK does), and consider adding the delivery ID to the signed string server-side.
- The Java @AxiamRequireAccess pre-check uses the lenient java.util.UUID.fromString (it accepts '1-1-1-1-1'), so a malformed id reaches checkAccess and comes back as a server validation error rather than the local 400. This affects robustness only.

**kotlin SDK login glue, webhook/SSF receivers, AMQP consumer/requester and transport secrets**

- Java and Kotlin guards check aud only when configured (JwksVerifier.LocalVerificationPolicy.defaults(), Kotlin Builder.expectedAudience, Spring axiam.expected-audience blank by default). This is CONTRACT 10.1 rule 6 by design. Any same-tenant access token minted for another client or resource passes a guard left at the defaults. Consider defaulting to axiam:user, or warning at startup when no audience is configured.
- AxiamAutoConfiguration's fallback SecurityFilterChain disables Spring CSRF globally (AxiamAutoConfiguration.java:142). The SDK filter re-covers only axiam_access-cookie credentials. An application that stores its own session (JSESSIONID) from the OIDC success hook under this default chain has no CSRF protection for that session. Scope the disable to SDK-cookie requests, or document it next to withSuccessHandler.
- The Kotlin AxiamWebhooks.verify returns eventType and deliveryId from the unsigned X-Axiam-Event and X-Axiam-Delivery headers (AxiamWebhooks.kt:113). CONTRACT 13.3 rule 7 makes the unsigned X-Axiam-Delivery the dedup key. Anyone holding a captured genuine delivery could, within the 300 s window, relabel its event type or bypass dedup by changing the delivery ID. Read the event type from the signed body (as the Java SDK does), and consider adding the delivery ID to the signed string server-side.
- The Java @AxiamRequireAccess pre-check uses the lenient java.util.UUID.fromString (it accepts '1-1-1-1-1'), so a malformed id reaches checkAccess and comes back as a server validation error rather than the local 400. This affects robustness only.

**kotlin SDK resource-server guard and token verification (JWT, JWKS, DPoP, roles/scope, purpose tokens)**

- Java and Kotlin guards check aud only when configured (JwksVerifier.LocalVerificationPolicy.defaults(), Kotlin Builder.expectedAudience, Spring axiam.expected-audience blank by default). This is CONTRACT 10.1 rule 6 by design. Any same-tenant access token minted for another client or resource passes a guard left at the defaults. Consider defaulting to axiam:user, or warning at startup when no audience is configured.
- AxiamAutoConfiguration's fallback SecurityFilterChain disables Spring CSRF globally (AxiamAutoConfiguration.java:142). The SDK filter re-covers only axiam_access-cookie credentials. An application that stores its own session (JSESSIONID) from the OIDC success hook under this default chain has no CSRF protection for that session. Scope the disable to SDK-cookie requests, or document it next to withSuccessHandler.
- The Kotlin AxiamWebhooks.verify returns eventType and deliveryId from the unsigned X-Axiam-Event and X-Axiam-Delivery headers (AxiamWebhooks.kt:113). CONTRACT 13.3 rule 7 makes the unsigned X-Axiam-Delivery the dedup key. Anyone holding a captured genuine delivery could, within the 300 s window, relabel its event type or bypass dedup by changing the delivery ID. Read the event type from the signed body (as the Java SDK does), and consider adding the delivery ID to the signed string server-side.
- The Java @AxiamRequireAccess pre-check uses the lenient java.util.UUID.fromString (it accepts '1-1-1-1-1'), so a malformed id reaches checkAccess and comes back as a server validation error rather than the local 400. This affects robustness only.

**LDAP/AD directory sign-in, JIT provisioning, local-account linking, group mapping and the background directory sync job**

- dn::normalize folds Unicode whitespace (NBSP/TAB), U+212A Kelvin->k and an 'oid.' type prefix (evidence dn-normalize-probes.txt). A mapped group could be aliased only by a directory whose RDN equality is finer than these folds and which delegates group creation in the mapped container. Consider ASCII-only folding or refusing non-ASCII whitespace in mapping DNs.
- user_attribute_map.external_id accepts any attribute (config.rs:346, only syntax-validated). Mapped to a user-writable attribute (e.g. employeeNumber), incremental sync would look up the victim's account by the attacker's value (sync.rs:936-953), refresh its username from the attacker's entry, and sign-in's external_id check (service.rs:745) would then admit the attacker. Defaults are entryUUID/objectGUID; consider refusing anything else or warning at write time.
- Sync changes a directory account's email (sync.rs:1257-1262 -> user.rs:757) without clearing email_verified_at, unlike the SEC-050 self-update rule. OIDC email_verified then asserts an address that was never verified. This is consistent with D-25 treating directory-written addresses as vouched, but inconsistent with JIT creating them with email_verified_at = NONE.
- Sign-in and the JIT race compare external_id with eq_ignore_ascii_case (service.rs:745, directory.rs:270), while get_by_directory_external_id is exact (user.rs:1369). This is harmless for normalised entryUUID/objectGUID but inconsistent for free-text identifier attributes.

**OAuth2 token-exchange grant with an external IdP subject token (trusted-provider selection, signature/audience, JIT provision or link, claim-to-scope mapping)**

- RbacScopeAuthority (axiam-api-rest/src/token_exchange.rs:171-212) counts allow grants from assignments whose tenant_scope does not reach the exchange tenant and from network-gated roles, unlike engine.rs:585 and roles_claim.rs:154. This affects only the scope string an external resource server sees. Filter with RoleAssignment::reaches_tenant.
- The exchange keys links on the raw, untrimmed `sub` (federation token_exchange.rs:484, oidc.rs:1002), while browser login keys the same (tenant, config, external_subject) index on the attribute_map subject, which is trimmed (oidc.rs:665, federation_claims.rs:298). With a custom external_subject mapping the two doors disagree. The result is duplicate accounts, not takeover, but it contradicts the module's 'can never disagree' invariant.
- nbf is not validated on external subject tokens (federation token_exchange.rs:407-418 leaves jsonwebtoken's validate_nbf at its default). Set validation.validate_nbf = true.
- ID-token detection relies on optional markers (token_shape.rs:20-30). An ID token with no nonce, hash or typ whose aud is in accepted_audiences (for example an Entra app registration shared by login and API) is accepted. Consider refusing aud == the provider's login client_id.
- The exchange status gate (federation token_exchange.rs:540-548) ignores locked_until and the PendingVerification grace period, whereas AuthService::ensure_can_sign_in (service.rs:977-989) applies both.
- There is no single-use (jti) tracking for subject tokens and no binding of the exchanging client to the provider or the partner azp. Within max_token_age_secs (<= 3600) any token-exchange client in the tenant can exchange a captured accepted-audience partner token repeatedly. JIT provisioning on this path also bypasses user.pre_create, as the browser federation path does.

**OAuth2 uma-ticket grant at /oauth2/token: claim_token admission, permission-ticket consumption and RPT issuance**

- uma-ticket ignores the claim_token's own cnf (DPoP jkt / x5t#S256): a sender-constrained user token can be redeemed by any confidential client holding a ticket, and the RPT is bound only to the redeeming client's proof (oauth2.rs:4831, :4863). The internal token exchange (token_exchange.rs:685) has the same subject-token posture. Since the RPT covers only resources the redeeming RS registered and REST refuses RPTs (no session), no cross-boundary gain was shown. Consider refusing a cnf-bound claim_token unless the request proves the same key.
- uma-ticket accepts an axiam:m2m service-account token as claim_token and re-issues the result as sub_kind=User, aud=axiam:user (token.rs:1618 AccessTokenSpec::user). Restrict claim_token to sub_kind User / aud axiam:user so the RPT's subject kind cannot be relabelled.
- A failed redemption (AccessDenied or expired subject) burns the ticket because consume runs first (uma.rs:265). This is by design for single use and noted only for completeness.
- The internal RFC 8693 token exchange (token_exchange.rs:685) likewise appears to mint user tokens from a subject token without a session-liveness or account_may_act read. That path belongs to h06 (/oauth2/token) and was not investigated here.

**OPAQUE C ABI (axiam-opaque-ffi) and WASM build, the native C/C++ SDK bindings that load it, and C SDK parsers of hostile input**

- axiam-opaque-ffi lib.rs:242-247 and 330-335: a NULL state or NULL ksf returns before Box::from_raw, but include/axiam/opaque.h and lib.rs:227 promise that finish consumes the state on any failure. A binding that follows the doc leaks the state (and its blind) instead of double-freeing it. Take the state first, or document the exception. C and C++ never pass NULL ksf.
- axiam-c-sdk/src/opaque.c:96 and axiam-cplusplus-sdk/src/opaque.cpp:278 read AXIAM_OPAQUE_LIBRARY with getenv rather than secure_getenv/issetugid. A setuid or PAM-hosted consumer would dlopen a path chosen by the invoking user. Ignore the override in secure-execution mode.
- The dlopen'd library is accepted on symbol presence alone; consider pinning a digest or requiring an absolute, root-owned path.
- The Rust-returned registration record and KE3 are dropped with CString::from_raw without zeroization (lib.rs:116), and the C++ DynamicNative::start keeps the KE1 copy in an un-wiped std::optional (opaque.cpp:221). The SDKs scrub only their own copies.
- axiam-c-sdk/src/oidc_validate.c:177 (json_int, also used for expires_in) and :324 (nbf) cast a JSON double to long long without the range or NaN check that opaque.c's opaque_json_cost applies: UB on out-of-range values from the token endpoint or signed claims. No memory effect was found.

**OPAQUE C-ABI bindings in managed-runtime SDKs: Python, Java (FFM), Kotlin, C# (P/Invoke), PHP (ext-ffi), Swift (dlopen/dlsym)**

- axiam-php-sdk/src/Opaque/FfiOpaqueNative.php:36,105: `const char *axiam_opaque_last_error` is returned by PHP FFI as a PHP string, and FFI::string() on it throws TypeError. Every failure path that reads last_error (LoginExchange.php:56, RegistrationExchange, Opaque.php, KsfParams.php:134) raises TypeError instead of AuthError/NetworkError, so AxiamClient.php:2625's optional-mode password fallback never runs. Fails closed. Fix: declare `char *` (or check is_string) and return the string directly; add a real-FFI test, because the current tests stub OpaqueNativeInterface.
- axiam/crates/axiam-opaque-ffi/include/axiam/opaque.h:20-23 says *_finish consumes the state 'whether it succeeds or fails', but lib.rs:242-247/330-335 returns before consuming when state or ksf is NULL. No binding passes NULL ksf today; document the exception so a future binding neither double-frees nor leaks.
- Python, PHP, Java, Kotlin, C# and Swift pass the password as a NUL-terminated buffer: an embedded U+0000 silently truncates the password at the ABI (read_str uses CStr). Refuse passwords that contain NUL before calling the library.

**Operator- and client-supplied outbound URLs (webhooks, SSF push, CIBA ping, back-channel logout, CIMD, DCR, federation discovery/JWKS/token, SAML SP metadata, SCIM outbound, email API/SMTP, MDS)**

- axiam-core ip_class::is_never_allowed does not fold NAT64 (64:ff9b::/96), 6to4 (2002::/16) or SIIT (::ffff:0:0:0/96) encodings, so 64:ff9b::a9fe:a9fe / 2002:a9fe:a9fe::1 / ::ffff:0:a9fe:a9fe pass pick_address under allow_private (CIMD with cimd.allow_http) and for an SEC-107-allowlisted name whose DNS answers with them (harness output). Reaching IMDS this way needs a translator that forwards to link-local (RFC 6052 forbids for the WKP); apply is_never_allowed to the embedded IPv4 of these prefixes.
- Stale wording: cimd.rs:835-840 and CimdPolicy::allow_http doc (settings.rs:818-826) say allow_http makes 169.254.169.254 reachable on the first hop; since SA-42 pick_address refuses metadata under allow_private. Update the comments/docs (code is stricter than documented).
- cimd.allow_http is an organization-admin setting that gives unauthenticated /oauth2 requests first-hop GETs to loopback, 0.0.0.0 and RFC1918 (incl. AXIAM's own listeners) for any host on trusted_client_id_domains, which each tenant admin of that org may set freely. Documented as development-only, but there is no operator/env veto; consider gating allow_http behind a deployment flag or decoupling it from allow_private (allow http scheme while keeping the strict address rule).
- SEC-107 AXIAM__PKI__SSRF_ALLOWED_HOSTS matches host only: an allowlisted internal IdP name becomes reachable on any port by every guarded caller (tenant-admin webhooks, anonymous DCR jwks_uri, CIMD). Documented as global; consider host:port entries or per-caller-class scoping.
- Azure WireServer 168.63.129.16 classifies as Global; strict mode is protected only by the https-only rule (WireServer/HostGAPlugin are plain HTTP). Consider adding it to is_never_allowed for defence in depth.
- Bracketed IPv6-literal URLs (url host_str '[::1]') are handed to tokio::net::lookup_host and fail as ResolveFailed in ssrf.rs:200 — fail-closed, but legitimate IPv6-literal endpoints cannot be used; strip brackets as address.rs:327 does.

**Org-level and cross-tenant admin routes (organizations, tenants, settings, audit, audit export, X-Axiam-Tenant)**

- require_organization_principal(_for_tenant) never compares the loaded home tenant's organization_id with the token org_id claim the handlers bind paths against (org_scope.rs:84-95); token org_id is server-derived at every mint site reviewed, but binding home.organization_id would remove the dependency (list_system already uses it).
- require_organization_principal_for_tenant does not check the path tenant belongs to the caller's organization; generate_intermediate/sign_intermediate_csr (ca_certificates.rs:770-830, axiam-pki ca.rs:409) then store a CA row of org A labelled with a foreign tenant_id. All CA reads are organization-keyed, so no cross-org effect was found; refuse a tenant outside user.org_id in the guard.
- organizations::create (organizations.rs:45-77) admits any organization's org-scope principal holding a role named super-admin, so one customer organization can create arbitrary organizations (slug squatting); the 'system-wide super-admin' it names does not exist as a distinct principal.
- LockoutPolicy max_failed_login_attempts = 0 is treated as strictest by validate_tenant_override but means 'lock on first failure' for known users (axiam-db user.rs:1965) and 'never lock' for unknown names (axiam-auth unknown_name_lockout.rs:87), creating a username oracle in a tenant that sets it; owned by the authn-flows unit.

**Organization deletion: DELETE /api/v1/organizations/{org_id} and what outlives the organization row (tenants, org-scope principals, CA certificates and sealed keys, mTLS trust anchors, org settings)**

- A revoked database-custody CA keeps its sealed private key in the row (CA repo revoke only sets status, ca_certificate.rs:414-430; the database custodian's delete is a no-op) and migrate_key_custody does not check status (ca.rs:855-905), so an org principal can import a revoked CA's key into Vault PKI as a live issuer. Refuse migration of non-Active CAs and null encrypted_private_key on revocation.
- Under vault_pki custody, CSR subject attributes other than CN (O, OU, C) are written into the leaf by sign-verbatim while the in-process path drops them (acknowledged R110W1-02); relying parties that map O/OU to groups would see requester-chosen values. Consider refusing non-CN subject attributes or restating the subject.
- AXIAM relies entirely on Vault ignoring a CSR's basicConstraints CA:TRUE on sign-verbatim (cert.rs:734-735 claim, unverified here); add a post-sign assertion in parse_issued_leaf that the issued leaf is not a CA and carries only profile extensions.

**php SDK login glue, webhook/SSF receivers, AMQP consumer/requester and transport secrets**

- C# and PHP AMQP event consumers record the nonce in ReplayGuard before the handler runs and then nack WITH requeue on a handler exception (AxiamAmqpConsumer.cs:262/:289; PHP Consumer.php:249 then verifyAndDispatch), so the redelivery is discarded as 'replay' and a transiently failed event is lost; record the nonce only after a successful handler or release it on requeue.
- Both JwksVerifiers check iss and aud only when ExpectedIssuer/ExpectedAudience (expectedAudience) are configured (contract-conditional); guards accept any same-tenant AXIAM access token regardless of audience by default. Samples should set the audience.
- In-memory OIDC state stores (C# MemoryOidcStateStore, PHP MemoryOidcStateStore) cap at 10,000 entries with oldest-first eviction, so an unauthenticated login-route flood evicts in-flight sign-ins (availability only; binding cookie still prevents misuse).
- PHP DpopVerifier calls JWT::decode without pinning the process-global JWT::$leeway (JwksVerifier pins it); the explicit iat window check still applies, so this is consistency only.

**php SDK resource-server guard and token verification (JWT, JWKS, DPoP, roles/scope, purpose tokens)**

- C# and PHP AMQP event consumers record the nonce in ReplayGuard before the handler runs and then nack WITH requeue on a handler exception (AxiamAmqpConsumer.cs:262/:289; PHP Consumer.php:249 then verifyAndDispatch), so the redelivery is discarded as 'replay' and a transiently failed event is lost; record the nonce only after a successful handler or release it on requeue.
- Both JwksVerifiers check iss and aud only when ExpectedIssuer/ExpectedAudience (expectedAudience) are configured (contract-conditional); guards accept any same-tenant AXIAM access token regardless of audience by default. Samples should set the audience.
- In-memory OIDC state stores (C# MemoryOidcStateStore, PHP MemoryOidcStateStore) cap at 10,000 entries with oldest-first eviction, so an unauthenticated login-route flood evicts in-flight sign-ins (availability only; binding cookie still prevents misuse).
- PHP DpopVerifier calls JWT::decode without pinning the process-global JWT::$leeway (JwksVerifier pins it); the explicit iat window check still applies, so this is consistency only.

**PKI: CA import/creation, CSR signing, certificate issuance (RSA/Ed25519/P-384/P-521), CRL, mTLS device login, forwarded client cert, TLS listener config**

- Device auth checks the leaf signature with x509-parser's verify_signature (axiam/crates/axiam-pki/src/mtls.rs:154-160). ca.rs:1474-1476 records that x509-parser 0.18 cannot verify P-521 or SHA-512-over-P-384 signatures, so leaves signed directly by an EcdsaP521 CA (rcgen ECDSA_P521_SHA512) should fail device authentication closed. No test covers device auth under a P-521 CA. Verify with aws-lc, as inspect_csr does.
- Revoking a flagged CA (ca.rs:970-1023, ca_certificates.rs:386) does not call trust_anchor_reloader, so the revoked anchor stays in the live rustls store until a restart or the next flag toggle. Database checks still refuse device auth and tls_client_auth, but a required listener keeps admitting that CA's leaves at the handshake. Reload the anchors after a CA revoke or expiry.
- sign_intermediate_csr (ca.rs:615) uses only csr_common_name. The CSR's RSA modulus is never checked, so a tenant signing CA with an RSA key under 4096 bits is signed under the organization root and recorded as Rsa4096 (parse_ca_certificate, ca.rs:1786). Apply MIN_CSR_RSA_MODULUS_BITS on this path too.
- TLS 1.3 session resumption is enabled (tls.rs:1445-1452), and under optional or required trust_of returns ChainedToAnchor without re-verifying (tls.rs:1167-1168). A resumed session can therefore carry a peer certificate whose anchor was un-flagged after the original handshake. issuer_path is recomputed and fails closed, and database checks still apply, so the impact is minimal. Consider re-running chains_to_anchor for resumed sessions, or rotating the ticketer on reload.
- The 400 description of POST /api/v1/certificates/sign-csr (certificates.rs:378-382) lists only Ed25519 and RSA-4096+ keys, but ECDSA P-384 and P-521 CSRs are accepted. This is documentation drift only.

**Pre-authentication and low-privilege work (login/OPAQUE/Argon2, DCR, CIMD fetch, SCIM bodies/PATCH, SAML XML, AMQP bodies, bootstrap, WebSocket engine deadline)**

- /api/v1/admin/bootstrap has no route limiter. Its pre-gate work is one SHA-256 plus at most three point reads per request (bootstrap.rs:203-236), so it is 1:1, but a small per-IP bucket would match the other public writes.
- Rate-limit keys use the full IP string (rate_limit.rs:459) with no IPv6 /64 aggregation, so one IPv6 host can spread requests across many per-address buckets. The crypto gate and per-account controls still bound the expensive paths.
- The AMQP consumers parse, re-serialize and HMAC the full body before verifying the signature (authz_consumer.rs:83-110). A consumer-side byte cap before serde would bound this independently of the broker's max_message_size.
- With the default HTTP DB engine no request deadline applies (RequestDeadline is built only for engine=ws, boot.rs:3460). When the WS deadline fires, it drops the handler but cannot cancel a query already sent to SurrealDB.

**python SDK login glue, webhook/SSF receivers, AMQP consumer/requester and transport secrets**

- SSF receivers check iat only for type (axiam-python-sdk/src/axiam_sdk/ssf/_receiver.py:610, axiam-typescript-sdk/src/node/ssf.ts:641); with the default in-memory 7-day jti store, a captured SET verifies again after a receiver restart or after 7 days. Bound iat age to the replay window (contract §32.7 step 8 change).
- Python AMQP consumer records the nonce (amqp/_consumer.py:251) before the handler and nacks with requeue on a transient handler error (:350-352); the redelivery is then refused as 'replay' and dropped, so the documented retry never happens. Record the nonce only after the handler succeeds or treat broker redeliveries separately.
- TS verifyAndDispatch (amqp/consumer.ts:463) creates a fresh InMemoryNonceStore per call when options.nonceStore is omitted: a caller driving its own channel silently gets no replay protection. Require a store or keep one per consumer configuration.
- Event consumers (Python amqp/_consumer.py _decodes, TS amqp/consumer.ts decodesAs) do not compare the body tenant_id with the configured tenant whose subkey verified it, unlike the authz requesters; a holder of tenant A's subkey can deliver events labelled tenant B to a multi-tenant handler. Refuse tenant_id != configured tenant.
- Logout-token clock skew is unclamped: TS node/oidc.ts:2473 uses the raw clockSkewSec option (only clamped for ID tokens) and Python _oidc.py:2285 int(oidc_clock_skew_sec); a large operator value widens the exp and age windows. Clamp to the 60 s ceiling used for ID tokens.
- Cross-SDK webhook parse disagreement: Python int() accepts t=+N / t=1_7.. / spaced forms (webhook/_verify.py) while TS requires ^-?\d+$; no forgery (Python MACs the re-rendered integer) but the two SDKs accept different header sets.
- MemoryOidcStateStore in both SDKs evicts the oldest entry at 10 000; an unauthenticated /login flood can evict in-flight logins (availability only; use a shared, rate-limited store in production).

**python SDK resource-server guard and token verification (JWT, JWKS, DPoP, roles/scope, purpose tokens)**

- SSF receivers check iat only for type (axiam-python-sdk/src/axiam_sdk/ssf/_receiver.py:610, axiam-typescript-sdk/src/node/ssf.ts:641); with the default in-memory 7-day jti store, a captured SET verifies again after a receiver restart or after 7 days. Bound iat age to the replay window (contract §32.7 step 8 change).
- Python AMQP consumer records the nonce (amqp/_consumer.py:251) before the handler and nacks with requeue on a transient handler error (:350-352); the redelivery is then refused as 'replay' and dropped, so the documented retry never happens. Record the nonce only after the handler succeeds or treat broker redeliveries separately.
- TS verifyAndDispatch (amqp/consumer.ts:463) creates a fresh InMemoryNonceStore per call when options.nonceStore is omitted: a caller driving its own channel silently gets no replay protection. Require a store or keep one per consumer configuration.
- Event consumers (Python amqp/_consumer.py _decodes, TS amqp/consumer.ts decodesAs) do not compare the body tenant_id with the configured tenant whose subkey verified it, unlike the authz requesters; a holder of tenant A's subkey can deliver events labelled tenant B to a multi-tenant handler. Refuse tenant_id != configured tenant.
- Logout-token clock skew is unclamped: TS node/oidc.ts:2473 uses the raw clockSkewSec option (only clamped for ID tokens) and Python _oidc.py:2285 int(oidc_clock_skew_sec); a large operator value widens the exp and age windows. Clamp to the 60 s ceiling used for ID tokens.
- Cross-SDK webhook parse disagreement: Python int() accepts t=+N / t=1_7.. / spaced forms (webhook/_verify.py) while TS requires ^-?\d+$; no forgery (Python MACs the re-rendered integer) but the two SDKs accept different header sets.
- MemoryOidcStateStore in both SDKs evicts the oldest entry at 10 000; an unauthenticated /login flood can evict in-flight logins (availability only; use a shared, rate-limited store in production).

**Release and CI workflows (release.yml incl. Docker Hub mirror, release-opaque.yml, docs/website publish)**

- axiam/.github/workflows/website-link-check.yml:43 still uses actions/checkout@v7 by tag (contents:read, no secrets); pin by commit like every other workflow (SA-16/N17 residue).
- axiam/.github/workflows/release.yml:172-251 scans a load:true build and pushes a second build; compare the pushed per-arch image's layer/config digests with the scanned image ID, or push the scanned build, instead of relying on builder/GHA cache hits.
- axiam/.github/workflows/release.yml:405 and :542 re-resolve the index digest from the mutable version tag; carry the digest produced by imagetools create/merge-images as a job output instead.
- axiam/.github/workflows/release.yml:533-572 pushes Docker Hub tags including latest before verifying the signature, with no rollback on verify failure; verify the copied digest before tagging moving tags.
- axiam/.github/workflows/release-opaque.yml:238-283 smoke-tests a --target nodejs build (pkg-node) but uploads and publishes the --target web build (pkg); test the published artifact.
- axiam/.github/workflows/release-opaque.yml:435-471 C ABI libraries consumed by eight SDKs get only a co-located SHA256SUMS; add actions/attest-build-provenance as release.yml's attest-artifacts does.
- axiam/justfile:726 prod-security trusts the whole 172.28.80.0/24 (surrealdb, rabbitmq, vault included) for X-Forwarded-For; pinning the frontend address and the gateway would narrow it, though those peers are already higher-trust.

**Release and publishing workflows of the eleven SDK repositories (PyPI, npm, crates.io/wasm-npm, NuGet, Maven, Packagist, tags) and their consumer verification docs**

- axiam-c-sdk/.github/workflows/sdk-ci-c.yml:9-10 and axiam-cplusplus-sdk/.github/workflows/sdk-ci-cpp.yml:10-11 grant contents: write at workflow level to every job. Build/test jobs that run third-party dependency code (conan create --build=missing, vcpkg) on push to any branch (C: branches '**') therefore hold a write token persisted by checkout. Set contents: read at top level and persist-credentials: false.
- axiam-c-sdk/.github/workflows/sdk-ci-c.yml:357-360 interpolates ${{ github.sha }} and ${{ github.ref_name }} into run:. Only a tag pusher who already holds write can reach it, but pass them via env instead.
- axiam-typescript-sdk/.github/workflows/sdk-ci-typescript.yml:245 and axiam-rust-sdk/.github/workflows/release-wasm-npm.yml:97 run 'npm install -g npm@latest' (unpinned) inside the OIDC-holding publish job. npm ci and npm run generate/build also execute dependency lifecycle scripts there. Pin the npm version.
- axiam-csharp-sdk/.github/workflows/sdk-ci-csharp.yml:295-356: SignPath code signing is disabled and unsigned nupkgs are published (documented in the workflow).
- docs.yml in c, cpp, kotlin and swift accept workflow_dispatch from any branch and force-push gh-pages with contents: write. Only writers can trigger it; restrict it to main.
- axiam-swift-sdk/.github/workflows/sdk-ci-swift.yml:159-167 references COCOAPODS_TRUNK_TOKEN in a job with no environment. It is currently a no-op echo; gate it behind an environment before enabling.
- axiam-swift-sdk/.github/workflows/sdk-ci-swift.yml:128: 'git fetch origin main --depth=0' always fails ('depth 0 is not a positive number'), and the fallback masks it.

**REST bearer/cookie credential admission on /api/v1 and /api/v1/auth**

- Session admission compares tenant and expiry but not owner: is_session_active_checked and session_in_tenant_from_rows (axiam-db session.rs:580-672) never compare session.user_id with the token sub. Unreachable today because every sid/jti issuer binds it to its own sub; comparing session.user_id == user_id in admit_credential (the cache already stores user_id, session_validation_cache.rs:211) would make the binding independent of issuance.
- Client-minted user tokens, including DCR/CIMD third-party clients with the default aud axiam:user, carry the user's full RBAC on /api/v1 regardless of granted OAuth2 scope. This is accepted per CONTRACT §34.11 (a). An aud or scope gate for non-first-party clients would shrink the reach of a leaked RP token.
- POST /api/v1/auth/logout takes AuthenticatedUser (AnyUserToken), so a relying party's code or refresh token, whose sid is the user's browser session, deletes that console session. This is equivalent to RP-initiated logout; consider ConsoleSignIn or a client_id guard if unintended.
- is_public_path does not decode %2F (/api/docs/..%2f..%2fv1%2fusers classifies public). There is no impact because actix routes %2F undecoded and every non-public handler authenticates in its extractor. Treat the public-path allowlist as a convenience, not a boundary.
- is_bearer_only exempts only the 'Bearer ' scheme, so cookieless DPoP-scheme callers on /api/v1 mutations are refused by CSRF. This fails closed but is inconsistent with the carrier rule that accepts DPoP.

**REST edge middleware: public-path allowlist, CSRF exemption, /t/{tenant} prefix**

- Session admission compares tenant and expiry but not owner: is_session_active_checked and session_in_tenant_from_rows (axiam-db session.rs:580-672) never compare session.user_id with the token sub. Unreachable today because every sid/jti issuer binds it to its own sub; comparing session.user_id == user_id in admit_credential (the cache already stores user_id, session_validation_cache.rs:211) would make the binding independent of issuance.
- Client-minted user tokens, including DCR/CIMD third-party clients with the default aud axiam:user, carry the user's full RBAC on /api/v1 regardless of granted OAuth2 scope. This is accepted per CONTRACT §34.11 (a). An aud or scope gate for non-first-party clients would shrink the reach of a leaked RP token.
- POST /api/v1/auth/logout takes AuthenticatedUser (AnyUserToken), so a relying party's code or refresh token, whose sid is the user's browser session, deletes that console session. This is equivalent to RP-initiated logout; consider ConsoleSignIn or a client_id guard if unintended.
- is_public_path does not decode %2F (/api/docs/..%2f..%2fv1%2fusers classifies public). There is no impact because actix routes %2F undecoded and every non-public handler authenticates in its extractor. Treat the public-path allowlist as a convenience, not a boundary.
- is_bearer_only exempts only the 'Bearer ' scheme, so cookieless DPoP-scheme callers on /api/v1 mutations are refused by CSRF. This fails closed but is inconsistent with the carrier rule that accepts DPoP.

**rust SDK login glue, webhook/SSF receivers, AMQP consumer/requester and transport secrets**

- Go amqp/consumer.go verifyAndDispatch and Rust amqp/consumer.rs verified_body never compare the signed body's tenant_id with the consumer's configured tenant: a holder of that tenant's subkey can deliver a message naming another tenant (observed in go-amqp-c2-canonicalization.txt). Within the contract's same-subkey trust, but a one-line equality check would make the consumer agree with the server, which derives the key from the body tenant.
- Go middleware.RequireAccess passes user.UserID to CheckAccessAs without refusing an empty value; a blank subject means 'check as the application's own session' (authz.go:138). AXIAM never mints an empty sub, so not reachable today; refuse an empty UserID in the guard.
- Rust amqp/transport.rs:194-206 ensure_amqps echoes the full configured URL with {amqp_url:?}, so an amqp://user:password@host misconfiguration puts the broker password in an error that applications log; redact userinfo.
- Rust middleware/actix.rs error_response returns the verifier's specific failure text (e.g. tenant mismatch, expired) in the 401 body, unlike the Go guard's single opaque body.
- Go webhook.Verify and Rust verify_webhook accept an empty secret (HMAC with an empty key is forgeable); refuse an empty secret at call time.
- Go amqp replayGuard records the nonce before the handler runs; a handler error nacks with requeue and the redelivery is then discarded as a replay (at-most-once). Reliability, not a boundary issue.
- CONTRACT.md:4058 (axiam/sdks and the Go copy) lists Go among SDKs without login glue; correct it so §12.8 conformance tests are required for middleware.OidcLoginHandler.

**rust SDK resource-server guard and token verification (JWT, JWKS, DPoP, roles/scope, purpose tokens)**

- Go amqp/consumer.go verifyAndDispatch and Rust amqp/consumer.rs verified_body never compare the signed body's tenant_id with the consumer's configured tenant: a holder of that tenant's subkey can deliver a message naming another tenant (observed in go-amqp-c2-canonicalization.txt). Within the contract's same-subkey trust, but a one-line equality check would make the consumer agree with the server, which derives the key from the body tenant.
- Go middleware.RequireAccess passes user.UserID to CheckAccessAs without refusing an empty value; a blank subject means 'check as the application's own session' (authz.go:138). AXIAM never mints an empty sub, so not reachable today; refuse an empty UserID in the guard.
- Rust amqp/transport.rs:194-206 ensure_amqps echoes the full configured URL with {amqp_url:?}, so an amqp://user:password@host misconfiguration puts the broker password in an error that applications log; redact userinfo.
- Rust middleware/actix.rs error_response returns the verifier's specific failure text (e.g. tenant mismatch, expired) in the 401 body, unlike the Go guard's single opaque body.
- Go webhook.Verify and Rust verify_webhook accept an empty secret (HMAC with an empty key is forgeable); refuse an empty secret at call time.
- Go amqp replayGuard records the nonce before the handler runs; a handler error nacks with requeue and the redelivery is then discarded as a replay (at-most-once). Reliability, not a boundary issue.
- CONTRACT.md:4058 (axiam/sdks and the Go copy) lists Go among SDKs without login glue; correct it so §12.8 conformance tests are required for middleware.OidcLoginHandler.

**SCIM v2 inbound (/scim/v2 Users/Groups, filter, PATCH) and SCIM token lifecycle**

- export_job rows are never deleted except on successful download (export_job.rs:270) or tenant purge: an expired 'ready' row keeps its AES-GCM blob (pre-erasure username, email, phone, address, session IPs/UAs) indefinitely, and the Art.17 purge (cleanup.rs:3088) does not delete the subject's export_job rows. Delete export_job rows for the user in the purge and sweep ready rows past expires_at.
- has_pending_for_user counts 'ready' and 'failed' (export_job.rs:115) while nothing ever retires them, so one expired or failed export permanently blocks the subject's further Art.15 requests (409). Exclude expired ready rows and retire failed ones.
- SCIM PUT/PATCH and the native admin update write `email` without clearing email_verified_at (user.rs update; only self-update clears it, handlers/users.rs:420), unlike phone_number, which clears its verification on change (user.rs:854). An IdP-set address is then released as email_verified=true to relying parties. Apply the phone-number rule to email in UserRepository::update.
- The audit worker still offers a row to the notification sink after its append failed (middleware.rs:577-600), so a rule can email about an event that is absent from the trail. It is dead-lettered and counted, but the notification should carry that state or be skipped.

**swift SDK login glue, webhook/SSF receivers, AMQP consumer/requester and transport secrets**

- C++ cookie extractor helper ships without a CSRF companion (axiam-cplusplus-sdk/src/authenticator.cpp, axiam-cplusplus-sdk/include/axiam/authenticator.hpp): token_from_cookie_header can be wired into guard_authenticator; nothing then applies §3a. Ship a method-aware cookie extractor that performs the double-submit check.
- C guard matches the cookie name by substring (axiam-c-sdk/src/guard.c): strstr(cookie,"axiam_access=") accepts x_axiam_access=; parse cookie pairs and compare names exactly.
- C/C++ guards do not refuse a missing or empty sub (axiam-c-sdk/src/guard.c, axiam-cplusplus-sdk/src/authenticator.cpp): An absent subject would make require_access omit subject_id and fall back to the caller's own principal (§11.2 rule 2). Unreachable with AXIAM-issued tokens (sub always set); refuse it explicitly as Swift does.
- Empty webhook secret accepted (C, Swift) (axiam-c-sdk/src/webhook.c, axiam-swift-sdk/Sources/AxiamSDK/Webhooks/AxiamWebhooks.swift): C++ refuses it; align C and Swift.
- Swift accepts the configured tenant slug as a tenant_id comparand (axiam-swift-sdk/Sources/AxiamSDK/Guard/AxiamRequestAuthenticator.swift): configuredTenants includes the slug; compare only the UUID.
- Reactor nonce handling edge cases (axiam-c-sdk/src/reactor.c, axiam-cplusplus-sdk/src/reactor.cpp, axiam-swift-sdk/Sources/AxiamSDK/Reactor/ReactorProtocol.swift): C nonce_claim returns accept on allocation failure; nonce retention measured from receipt allows replay only at the freshness boundary. Fail closed and key retention to event timestamp plus window.
- Logout token time checks (axiam-c-sdk/src/oidc_logout.c, axiam-swift-sdk/Sources/AxiamSDK/Oidc/Logout.swift): C does not clamp configured skew to the maximum; Swift accepts a logout token without exp (iat required).
- C++ base64url decode tolerates trailing data after '=' (axiam-cplusplus-sdk/src/jwks.cpp): Signature encoding malleability only; reject any non-alphabet byte.
- C transport TLS floor is 1.2 (axiam-c-sdk/src/transport_curl.c): Project standard is TLS 1.3 minimum for external communication.

**swift SDK resource-server guard and token verification (JWT, JWKS, DPoP, roles/scope, purpose tokens)**

- C++ cookie extractor helper ships without a CSRF companion (axiam-cplusplus-sdk/src/authenticator.cpp, axiam-cplusplus-sdk/include/axiam/authenticator.hpp): token_from_cookie_header can be wired into guard_authenticator; nothing then applies §3a. Ship a method-aware cookie extractor that performs the double-submit check.
- C guard matches the cookie name by substring (axiam-c-sdk/src/guard.c): strstr(cookie,"axiam_access=") accepts x_axiam_access=; parse cookie pairs and compare names exactly.
- C/C++ guards do not refuse a missing or empty sub (axiam-c-sdk/src/guard.c, axiam-cplusplus-sdk/src/authenticator.cpp): An absent subject would make require_access omit subject_id and fall back to the caller's own principal (§11.2 rule 2). Unreachable with AXIAM-issued tokens (sub always set); refuse it explicitly as Swift does.
- Empty webhook secret accepted (C, Swift) (axiam-c-sdk/src/webhook.c, axiam-swift-sdk/Sources/AxiamSDK/Webhooks/AxiamWebhooks.swift): C++ refuses it; align C and Swift.
- Swift accepts the configured tenant slug as a tenant_id comparand (axiam-swift-sdk/Sources/AxiamSDK/Guard/AxiamRequestAuthenticator.swift): configuredTenants includes the slug; compare only the UUID.
- Reactor nonce handling edge cases (axiam-c-sdk/src/reactor.c, axiam-cplusplus-sdk/src/reactor.cpp, axiam-swift-sdk/Sources/AxiamSDK/Reactor/ReactorProtocol.swift): C nonce_claim returns accept on allocation failure; nonce retention measured from receipt allows replay only at the freshness boundary. Fail closed and key retention to event timestamp plus window.
- Logout token time checks (axiam-c-sdk/src/oidc_logout.c, axiam-swift-sdk/Sources/AxiamSDK/Oidc/Logout.swift): C does not clamp configured skew to the maximum; Swift accepts a logout token without exp (iat required).
- C++ base64url decode tolerates trailing data after '=' (axiam-cplusplus-sdk/src/jwks.cpp): Signature encoding malleability only; reject any non-alphabet byte.
- C transport TLS floor is 1.2 (axiam-c-sdk/src/transport_curl.c): Project standard is TLS 1.3 minimum for external communication.

**Tenant admin configuration handlers (directory, saml admin, scim-targets/tokens, ssf admin, network, webauthn policy/MDS, crl, authz check/batch, notification rules, reactors, webhooks, pgp keys, service accounts, federation-configs, oauth2-clients)**

- oauth2_clients update does not call reject_public_client_grants (create does at oauth2_clients.rs:976); the token endpoint re-refuses public clients for client_credentials (axiam-oauth2/src/token.rs:3046), token exchange (handlers/oauth2.rs handle_token_exchange) and CIBA (axiam-oauth2/src/ciba.rs:336), so no grant is reachable, but the admin API can store the inconsistent registration. Call the same rule on the merged grants and method in update.
- service_accounts:rotate_secret/update accept service-account principals and act on any SA in the tenant with no privilege ceiling, so an SA (or admin) with rotate_secret can take over a more privileged SA. This sits in the owner-accepted no-ceiling class; consider requiring the caller to hold the target SA's grants or limiting it to humans.
- POST /api/v1/authz/check/batch has no item cap in the handler (authz_check.rs:261-337) and writes one audit row per check_as item. The body size limit and the authz_check_per_min limiter bound it; an explicit max item count would make the cost per request predictable.

**Tenant RBAC graph writes: role create/update (is_global), role assign/unassign to user/group/service account (resource_id, tenant_scope, inherit), permission create/grant/revoke, resource create/reparent, scope CRUD, group membership**

- roles.rs:938 / role.rs:899,938: has_role.resource_id is stored without checking that the resource exists in the assignment tenant. It is inert today (engine.rs:133-175), but a THROW guard like the subject/role one would keep foreign UUIDs out of assignments.
- scopes.rs:74-80 / scope.rs:74-88: scope create accepts any path resource_id, including another tenant's or a nonexistent one. The row is tenant-A-owned and inert, but a tenant check on the resource would prevent orphan scopes.
- roles.rs:255-260: is_global is accepted from the body in standard tenants, where it means only 'every resource of this tenant'. The API docs could state that cross-tenant reach exists only for organization-scope tenants (engine.rs:153-175).

**typescript SDK login glue, webhook/SSF receivers, AMQP consumer/requester and transport secrets**

- SSF receivers check iat only for type (axiam-python-sdk/src/axiam_sdk/ssf/_receiver.py:610, axiam-typescript-sdk/src/node/ssf.ts:641); with the default in-memory 7-day jti store, a captured SET verifies again after a receiver restart or after 7 days. Bound iat age to the replay window (contract §32.7 step 8 change).
- Python AMQP consumer records the nonce (amqp/_consumer.py:251) before the handler and nacks with requeue on a transient handler error (:350-352); the redelivery is then refused as 'replay' and dropped, so the documented retry never happens. Record the nonce only after the handler succeeds or treat broker redeliveries separately.
- TS verifyAndDispatch (amqp/consumer.ts:463) creates a fresh InMemoryNonceStore per call when options.nonceStore is omitted: a caller driving its own channel silently gets no replay protection. Require a store or keep one per consumer configuration.
- Event consumers (Python amqp/_consumer.py _decodes, TS amqp/consumer.ts decodesAs) do not compare the body tenant_id with the configured tenant whose subkey verified it, unlike the authz requesters; a holder of tenant A's subkey can deliver events labelled tenant B to a multi-tenant handler. Refuse tenant_id != configured tenant.
- Logout-token clock skew is unclamped: TS node/oidc.ts:2473 uses the raw clockSkewSec option (only clamped for ID tokens) and Python _oidc.py:2285 int(oidc_clock_skew_sec); a large operator value widens the exp and age windows. Clamp to the 60 s ceiling used for ID tokens.
- Cross-SDK webhook parse disagreement: Python int() accepts t=+N / t=1_7.. / spaced forms (webhook/_verify.py) while TS requires ^-?\d+$; no forgery (Python MACs the re-rendered integer) but the two SDKs accept different header sets.
- MemoryOidcStateStore in both SDKs evicts the oldest entry at 10 000; an unauthenticated /login flood can evict in-flight logins (availability only; use a shared, rate-limited store in production).

**typescript SDK resource-server guard and token verification (JWT, JWKS, DPoP, roles/scope, purpose tokens)**

- SSF receivers check iat only for type (axiam-python-sdk/src/axiam_sdk/ssf/_receiver.py:610, axiam-typescript-sdk/src/node/ssf.ts:641); with the default in-memory 7-day jti store, a captured SET verifies again after a receiver restart or after 7 days. Bound iat age to the replay window (contract §32.7 step 8 change).
- Python AMQP consumer records the nonce (amqp/_consumer.py:251) before the handler and nacks with requeue on a transient handler error (:350-352); the redelivery is then refused as 'replay' and dropped, so the documented retry never happens. Record the nonce only after the handler succeeds or treat broker redeliveries separately.
- TS verifyAndDispatch (amqp/consumer.ts:463) creates a fresh InMemoryNonceStore per call when options.nonceStore is omitted: a caller driving its own channel silently gets no replay protection. Require a store or keep one per consumer configuration.
- Event consumers (Python amqp/_consumer.py _decodes, TS amqp/consumer.ts decodesAs) do not compare the body tenant_id with the configured tenant whose subkey verified it, unlike the authz requesters; a holder of tenant A's subkey can deliver events labelled tenant B to a multi-tenant handler. Refuse tenant_id != configured tenant.
- Logout-token clock skew is unclamped: TS node/oidc.ts:2473 uses the raw clockSkewSec option (only clamped for ID tokens) and Python _oidc.py:2285 int(oidc_clock_skew_sec); a large operator value widens the exp and age windows. Clamp to the 60 s ceiling used for ID tokens.
- Cross-SDK webhook parse disagreement: Python int() accepts t=+N / t=1_7.. / spaced forms (webhook/_verify.py) while TS requires ^-?\d+$; no forgery (Python MACs the re-rendered integer) but the two SDKs accept different header sets.
- MemoryOidcStateStore in both SDKs evicts the oldest entry at 10 000; an unauthenticated /login flood can evict in-flight logins (availability only; use a shared, rate-limited store in production).
