# Third security audit: AXIAM server and the eleven client SDKs (2026-12-31)

This document holds the analysis and the plan that follows from it. Read §1 for the result, §5 for the decisions and §6 for the tasks. §10 has the evidence for every finding.

## 1. Result

The audit confirms **29 findings: 1 high, 11 medium and 17 low**. 7 more suspicions need a fact from outside the sources, and 2 were rejected.

- **No critical finding.** No path was found by which an unauthenticated caller runs code, reads another tenant's data or takes over an arbitrary account.
- **The high one is F-01.** An active user can change their own email address to any value, and AXIAM's SAML identity provider then asserts that unverified address to service providers. It needs the SAML identity provider, which is off by default, and a service provider that recognises people by email.
- **Most of the rest is one of three patterns:**
  1. *A control stands at one door and is missing at a parallel one*: approval hook, logout notice, SCIM and SSF notices, notification events, password step-up.
  2. *Work without a bound* in a process that all tenants share: hash permits, decision cache, batches.
  3. *SDK code that acts before the signature is checked, or lets a caller's cancellation change shared state.*
- **The most urgent change comes from outside.** NIST published a shortened timeline on 2026-12-30, according to which Ed25519 may not be used for new signatures after 2027-12-31. AXIAM signs every token with Ed25519 (§4.1).

The first pattern suggests a remedy beyond the single fixes: tests that walk the route table or the list of writers and require the control at each entry. TA-03, TA-06, TA-13 and TA-14 ask for such tests.

## 2. Scope, method and limits

| Item | Value |
|---|---|
| Server | `ilpanich/axiam` @ `f7aa44c` (1.9.0, contract 1.76) with frontend, website, workflows, `docker/`, `k8s/` and `infra/` |
| SDKs (1.9.0) | rust `2b710e7`, go `b50f994`, typescript `1daeb79`, python `1dbfbd3`, java `5702bc3`, kotlin `b6d9015`, csharp `58c5214`, php `4913375`, swift `c4c44d2`, c `099e3b1`, cplusplus `a05141e` |
| Method | Cloudflare `security-audit` skill, full mode, profile `standard`: reconnaissance, three hunting waves over a coverage ledger, a coverage critic after each wave, one follow-up on a lead of the last critic, and two independent verifications of every retained record |
| Agents | 62 runs: 4 reconnaissance, 1 guideline research, 29 hunters (20 in wave 1, 6 in wave 2, 2 in wave 3, 1 on a single lead), 4 coverage critics, 16 first and 8 final verifiers |
| Input | The reports of 2026-11-14 and 2026-12-16, `residuals-after-1.9.0.md`, `next-round-plan-2026-12-28.md`, and all open issues of the twelve repositories |

**What limits the evidence:**

- **No crate or package registry could be used**, because the skill forbids fetching dependencies. No workspace crate and no server was built or run. A server finding is *confirmed* only where the deciding logic, copied verbatim, was run in the sandbox or shown by a mechanical source check. The database, broker, Vault and HTTP layers were replaced by stand-ins.
- There was no Swift, .NET, Kotlin or libxml2 toolchain; those parts were read, not run.
- *Needs validation* means that a fact outside the sources decides. Such a record has no severity.
- The records of the first two audits were not re-verified one by one. The hunters knew them, and none reported a regression.
- Verifiers handled several records each. The first verification of a wave ran beside its coverage critic.
- Alerts of Dependabot and code scanning could not be read (HTTP 403).
- `nist.gov` was blocked by the network policy during the audit. Statements marked † rest on search summaries of the pages, not on the pages themselves. The dates of §4.1 were read in the originals on 2027-01-01 and are confirmed.

The run's working files (ledger, records, reproductions) are in a temporary container and are not kept. §10 contains what is needed to repeat each check.

## 3. Findings

### 3.1 Confirmed

| ID | Severity | Area | Finding | Task |
|---|---|---|---|---|
| F-01 | **high** | Server | An active tenant user can sign in to email-keyed SAML service providers as any address by changing their own e-mail | TA-01 |
| F-02 | **medium** | Server | Any tenant user can fill server memory through the authorization decision cache | TA-05 |
| F-03 | **medium** | Server | A hijacked session of a directory account can enrol a passkey without re-authentication and keep durable access | TA-11 |
| F-04 | **medium** | Server | Permission grants to a role, and group membership, skip the grant.pre_assign four-eyes veto | TA-03 |
| F-05 | **medium** | Server | Request audit rows go to the tenant of whatever token the request carries, not to the tenant the request acted on | TA-12 |
| F-06 | **medium** | Server | Password sign-in holds a process-wide Argon2 permit while it waits for a tenant's reactor, so one tenant can deny most sign-ins of all | TA-04 |
| F-07 | **medium** | Server | Withdrawing consent for a self-registered client leaves its refresh tokens and unredeemed codes working | TA-19 |
| F-08 | **medium** | Server | Disabling, deleting or locking an account, resetting its password or logging out through the API sends no back-channel logout to relying parties | TA-06 |
| F-09 | **medium** | Server | Federation callback sends the code to the provider named by state without checking which provider answered (IdP mix-up) | TA-09 |
| F-10 | **medium** | Server | One gRPC BatchCheckAccess call can request about 50,000 datastore queries | TA-05 |
| F-11 | **medium** | SDK | Go SDK: unauthenticated aborted pushes stop the SSF receiver from judging genuine events | TA-43 |
| F-12 | **medium** | SDK | Management manifest reports success and changes nothing when a role already holds the permission with another effect or wider scopes | TA-41 |
| F-13 | **low** | Server | Anonymous sign-ins with very long names fill the unknown-name lockout table | TA-05 |
| F-14 | **low** | Server | Notification events cover one route each, so the same act through a parallel route raises no alert | TA-13 |
| F-15 | **low** | Server | An authorization code or CIBA approval redeemed after its session was logged out, or after an MFA reset, still mints a rotating refresh token | TA-07 |
| F-16 | **low** | Server | Replay of a rotated device-grant refresh token does not revoke the live successor | TA-08 |
| F-17 | **low** | Server | Art. 17 erasure leaves the provider subject and the account id in federated sign-in audit rows | TA-14 |
| F-18 | **low** | Server | The "it was not me" lock is not pushed to outbound SCIM targets, so the hijacked account stays active downstream until the next reconciliation | TA-15 |
| F-19 | **low** | Server | Suspending a tenant ends all its sessions but sends no session-revoked event to its SSF streams | TA-06 |
| F-20 | **low** | SDK | C SDK management calls use a tenant or organization id that a concurrent sign-in or logout frees | TA-44 |
| F-21 | **low** | SDK | C++ SDK management calls copy a tenant or organization id without the lock while a sign-in replaces it | TA-44 |
| F-22 | **low** | SDK | C++ SDK reactor crashes on a deeply nested message before it checks the signature | TA-42 |
| F-23 | **low** | SDK | Go SDK: a revoked session can postpone the revocation-feed poll by aborting the request that triggers it | TA-43 |
| F-24 | **low** | SDK | Unsigned messages stop the Python SDK reactor from receiving events | TA-42 |
| F-25 | **low** | SDK | Rust SDK: login_opaque takes its sign-in ticket after login/start, so a logout or a newer login in between does not stop it | TA-49 |
| F-26 | **low** | SDK | Revocation feed: guards that find the set stale together fetch one after the other, so a slow feed stalls signed requests | TA-43 |
| F-27 | **low** | SDK | Java and Kotlin SDK: logout ends an earlier session when that session's refresh is still in flight, and reports success | TA-49 |
| F-28 | **low** | SDK | One unsigned message ends the Node process that runs a TypeScript SDK reactor | TA-42 |
| F-29 | **low** | SDK | Java Spring guard ignores type-level AXIAM annotations declared on a base class or interface | TA-46 |

### 3.2 Needs validation (no severity)

| ID | Area | Suspicion | What decides | Task |
|---|---|---|---|---|
| V-01 | Server | One tenant's SMTP server can hold the only mail consumer and stop mail for every tenant | Whether lettre 0.11.26 bounds reads after the connection | TA-16 |
| V-02 | Server | A different spelling of the same route or id keeps a security event from matching its notification rule | Whether actix-router and uuid accept the spellings | TA-13 |
| V-03 | SDK | An unsigned message whose payload is not an object may abort a Swift SDK reactor | A run with the Swift toolchain | TA-42 |
| V-04 | Server | TLS resumption keeps accepting a client certificate after it has expired | Whether rustls 0.23.49 re-checks the date | TA-17 |
| V-05 | Server | Signed-in SAML link accepts a caller-chosen ACS URL, so an assertion delivered elsewhere can be linked to the caller | Whether a deployed IdP posts to an unregistered ACS URL | TA-10 |
| V-06 | Server | SAML service provider never checks the Issuer of the Response or the Assertion | Whether an IdP signs for several customers with one key | TA-10 |
| V-07 | Server | A tenant user can preset the SCIM match keys of a person not yet provisioned, so an identity provider may adopt the user's account | How the provisioning provider matches and links existing accounts | TA-02 |

### 3.3 Rejected

| ID | Suspicion | Why rejected | What remains |
|---|---|---|---|
| X-01 | Self-registered and metadata-document clients get AXIAM management tokens by omitting the resource parameter, despite the D3 interlock | The behaviour was accepted as H-132; confirmed by M-8 | The D3 texts read otherwise and are corrected in TA-18 |
| X-02 | A small compressed request body expands far beyond the size limit before sign-in | Fixed upstream as RUSTSEC-2026-0447 and -0448; the locked versions are later. The framework's source was not read | The compression features are unused and are removed in TA-18 |

### 3.4 Coverage

41 of 42 planned units have a result (32 in wave 1, 6 in wave 2, 2 in wave 3, 2 in wave 4, where wave 4 is one unit on a single lead and one deferred unit). 16 units ended without a finding, 25 led to at least one record. The eight units that the audit of 2026-12-16 had deferred were all examined.

*Covered* means that the listed checks found no reportable problem. It does not mean that every file was read. Kotlin, C# and Swift results, all SDK TLS results and most server checks rest on reading alone.

**Not examined, or only in part.** No statement about their security is made here. **TA-38** audits them:

| Area | What is missing |
|---|---|
| Server: security events | the event content in `axiam-oauth2/src/ssf.rs` |
| Server: administration | `saml_admin.rs`, `scim_targets.rs`, the HTTP client of outbound SCIM |
| Server: email verification | the token flow of `verify-email` and `resend-verification` |
| Server: gRPC | TLS listener, rate limiter; stored limiter counters |
| Server: other routes | public CRL, sessions, resources, scopes, OPAQUE enrolment, tenant path, security headers |
| Console | everything except navigation, sign-in and consent |
| CI and infrastructure | nine server workflows, `scripts/`, `infra/rpi5-k3s`, `infra/bench-vm`, the development stacks |
| OPAQUE | the core library and the WebAssembly build (the C interface was examined) |
| SDKs: C++ and Swift | C++ OPAQUE, WebAuthn, account and JSON code; Swift manifest, DPoP verifier and MCP guard |
| SDKs: C, C++, Swift | webhook verification and DPoP replay |
| SDKs: Rust, Go | request layer, device, CIBA, PAR and registration flows |
| SDKs: several | MCP helpers and gRPC clients |
| Libraries | header tables in `amq-protocol-types` before the signature check |

### 3.5 Dependencies

- `npm audit` against the lock files of the frontend, the website, the benchmarks and the two npm examples: no known vulnerability.
- `axiam-typescript-sdk`: three moderate advisories in development tools only (`minimatch` and `semver`, also through `typedoc`); nothing of it is shipped. Update in TA-48.
- `Cargo.lock` was compared with known advisories by hand: `actix-http` 3.25.0 and `actix-web` 4.25.1 are past the fixes of RUSTSEC-2026-0447, -0448 and -0455. `h2` 0.3.27 (RUSTSEC-2026-0258) stays a documented exception.
- **Not run:** `cargo deny` and the dependency checks of the other SDKs. The record of the 1.9.0 round says that `cargo deny` passed on 2026-12-30. TA-00 runs them.

## 4. Comparison with current guidelines

### 4.1 Signature algorithms: the deadline that sets the pace

NIST published new transition timelines on 2026-12-30.

| Algorithms | New signatures | AXIAM uses them for |
|---|---|---|
| Ed25519, P-256 and every curve below 384 bits | deprecated now, disallowed after **2027-12-31** | all JWTs (Ed25519), OpenPGP audit signatures, optional X.509 leaves; client assertions and DPoP proofs that AXIAM only verifies |
| RSA, P-384, P-521 | deprecated after 2028-12-31, planned to be disallowed after **2032-12-31** | X.509 and OpenPGP alternatives |
| ML-DSA | approved | not used |

Verifying old signatures stays allowed. The hybrid key exchange X25519MLKEM768, which AXIAM prefers, is not affected: a disallowed curve may still be one input to a hybrid with ML-KEM. A joint statement of ODNI, ONCD, NSA, CISA and NIST names Ed25519 and P-256 among the algorithms to migrate first.

**Consequences.**

1. ES384 (ECDSA P-384) is the next step, because every JOSE library has it and it carries AXIAM to 2032. The SDKs must understand it **one release before** the server uses it. Hence M-7: the capability in 1.10.0, the new default in 2027.
2. ML-DSA for JOSE is standardised (RFC 9964), but an ML-DSA-44 signature alone takes 2420 bytes, about 3.2 KB in base64url. With the claims, that exceeds the 4 KB a browser allows a cookie. It fits security event tokens and audit batches first.
3. New signatures that this round introduces (audit batches, TA-25) use P-384 from the start.
4. AXIAM is not bound by NIST rules in itself, but its customers in regulated sectors are, and #1109 is therefore no longer a minor item.

### 4.2 Overview

| Source | Requirement | State in AXIAM 1.9.0 | Task |
|---|---|---|---|
| NIST SP 800-63B-4 | 15 characters for a password as the only factor, 8 with MFA, blocklist | 12; blocklist present; policy not applied to administrator and SCIM writes | TA-31 |
| NIST SP 800-63B-4 | at most 100 consecutive failures | lock-out is temporary only | TA-31 |
| NIST SP 800-63B-4 | bind a new authenticator at the highest available level; notify the person | password is enough; no mail | TA-30 |
| NIST SP 800-63C-4 | identify an account by provider **and** subject; protect against injected assertions | sign-in keyed on it; gaps: F-09 and V-06 | TA-09, TA-10, TA-24 |
| NIST IR 8587† | short-lived, audience-bound, sender-constrained tokens | 15 minutes; DPoP and mTLS available | – |
| OWASP ASVS 5.0 | 10.2.2 mix-up; 7.4.2, 7.4.3 session end; 6.3.7 notices; 16.2, 16.4 log integrity; 16.5.3 fail closed | partly met, see the findings | TA-06, TA-07, TA-09, TA-12, TA-25, TA-30, TA-32 |
| OWASP Top 10:2025 | A03 supply chain; A10 exceptional conditions | signed releases and SBOM exist; gaps in single workflows; reactors stop on malformed messages | TA-36, TA-42 |
| CISA Product Security Bad Practices v2 | memory safety, no default passwords, MFA, disclosure policy, evidence of intrusion | Rust server; server has `SECURITY.md`, **the SDK repositories do not** | TA-36, TA-25 |
| CISA/NSA SBOM minimum elements 2026 | fields of the updated list | SBOM produced, not compared with the new list | TA-36 |
| RFC 9700, RFC 9207, RFC 10017 | mix-up defence, refresh-token replay, browser apps | mix-up missing; replay handled except for device grants | TA-08, TA-09 |
| RFC 7523bis (draft) | the issuer is the only audience of a client assertion | token endpoint also accepted outside FAPI | TA-28 |
| EU Cyber Resilience Act | reporting of exploited vulnerabilities since 2026-09-11 (24 h, 72 h, 14 days); full duties from 2027-12-11 | whether AXIAM counts as manufacturer or steward is a legal question for the maintainer | TA-37 |

**Sources.** NIST: [announcement](https://csrc.nist.gov/News/2026/accelerating-cryptographic-algorithm-transition), [timelines](https://csrc.nist.gov/projects/crypto-transitions/timelines), [joint statement](https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography), [SP 800-63-4](https://github.com/usnistgov/800-63-4), [IR 8587](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8587.pdf)†. OWASP: [ASVS 5.0](https://github.com/OWASP/ASVS/tree/v5.0.0/5.0/en), [Top 10:2025](https://owasp.org/Top10/2025/0x00_2025-Introduction/). CISA: [Bad Practices](https://www.cisa.gov/resources-tools/resources/product-security-bad-practices), [SBOM minimum elements](https://media.defense.gov/2026/Jul/29/2003971159/-1/-1/1/CSI_2026_cisa_sbom_minimum_elements_508c.PDF). EU: [CRA reporting](https://digital-strategy.ec.europa.eu/en/policies/cra-reporting). actix: [RUSTSEC-2026-0447](https://osv.dev/vulnerability/RUSTSEC-2026-0447), [RUSTSEC-2026-0448](https://osv.dev/vulnerability/RUSTSEC-2026-0448).

## 5. Maintainer decisions

### 5.1 Decided on 2026-12-31

These answers were given before this document was written. They are settled; a task does not reopen them.

| ID | Subject | Decision |
|---|---|---|
| M-1 | Email changed by its owner (F-01) | Record **who vouched** for each address (verification, administrator, SCIM, directory). A self-service change clears it. SAML, SSF and CIBA read one shared predicate. Amends D-25. |
| M-2 | Existing active accounts with an unverified address | Use the **audit log**: an address that was demonstrably self-changed must be verified again; every other one counts as vouched. A change older than the audit retention is not detected; the upgrade notes say so. |
| M-3 | Directory accounts and the first factor | The **directory password is required**. CONTRACT §5.2 rule 4 changes. |
| M-4 | `grant.pre_assign` | Covers permission grants **and** group membership through REST, SCIM **and the directory**. |
| M-5 | Back-channel logout | Sent **wherever a session ends**, except the documented exceptions (cookie-hop logout, refresh-token replay). |
| M-6 | IdP mix-up | **One callback URL per provider**, plus the `iss` check. Old URLs keep working during a migration period. |
| M-7 | Leaving Ed25519 | In this round the SDKs verify ES384 and the server can sign with it. **EdDSA stays the default**; the default changes in a later release during 2027. |
| M-8 | External (DCR/CIMD) clients without `resource` | H-132 covers them. The behaviour stays; the **D3 texts are corrected**. |
| M-9 | Delivery | **One release, 1.10.0**, with one contract revision and one SDK fan-out. |
| M-10 | Replayed refresh token of a device grant | **Revoke the family.** |
| M-11 | Audit rows of organization administrators | They go to the **acting tenant**; the actor's home tenant is in the metadata. |
| M-12 | Notifications | **Existing events**: every failed sign-in is `login_failure`; every grant and membership is `role_assigned`. |
| M-13 | Audit batch signing (#1142) | A **deployment key in Vault**, on automatically when Vault is configured; without Vault opt-in with a local key and a warning. Signatures cover hashes that leave out personal data. |
| M-14 | Password length | **15 for everyone** without enforced MFA, for existing tenants from the next password change. With enforced MFA today's 12 stays. |
| M-15 | `http://` in the SDKs | **Refused everywhere** except for loopback addresses, without an opt-out. |

### 5.2 Defaults this plan proposes

Smaller choices, made here so that no task stalls. Object to any of them before the round starts.

| ID | Choice | Task |
|---|---|---|
| P-1 | At most 100 items per batch check; at most 256 bytes for an action or a scope name | TA-05 |
| P-2 | SAML: ACS URLs outside AXIAM come from a list the operator keeps per provider | TA-10 |
| P-3 | SAML: the stored IdP entity ID is enforced for new providers; existing ones only log a mismatch for one release | TA-10 |
| P-4 | One SMTP exchange lasts at most 60 s; at most one send at a time per tenant | TA-16 |
| P-5 | An unknown name in a provider's `allowed_algorithms` answers 400 | TA-28 |
| P-6 | SDKs refuse a management id that is not a UUID without sending a request (CONTRACT §27.4 rule 2) | TA-48 |
| P-7 | The Java DPoP verifier accepts only the algorithms of the contract (axiam-java-sdk#172) | TA-45 |
| P-8 | Reactor messages: at most 1 MiB and 128 nesting levels, checked before the signature; the signature is verified over the received bytes | TA-40, TA-42 |
| P-9 | New installations start with `AT_REST_FORMAT=envelope_only`; existing ones keep their setting | TA-34 |
| P-10 | A private CA for webhook, SCIM, SSF and federation hosts is **not** part of this round | – |
| P-11 | New X.509 leaves and OpenPGP keys default to P-384 or RSA-4096; Ed25519 stays selectable with a warning until 2027-12-31 | TA-26 |

## 6. Task plan for 1.10.0

**How the model was chosen.** *Sonnet* is the default because it is the cheaper of the two. *Opus* is used only where at least one of these holds: the change touches a concurrency or transaction invariant; several subsystems must agree on one security property; a normative contract text is written; or a wrong fix would silently weaken a control. Sonnet tasks therefore need a precise specification, which the finding details in §10 supply, and every Sonnet task is reviewed by the Opus orchestrator at the wave gate.

**Sizes.** S: one place and its tests. M: several files in one or two crates. L: several crates, a migration or the console as well.

**Column C:** the change touches the contract, the wire format, the OpenAPI file or a default.

### 6.1 Overview

| ID | Task | Origin | Where | Size | C | Model |
|---|---|---|---|---|---|---|
| | **Wave 0: baseline** | | | | | |
| TA-00 | Baseline and lead validation | all needs-validation records | axiam | M | – | **Sonnet** |
| TA-38 | Audit what this run did not reach | §3.4 | all 12 | L | – | **Opus** |
| | **Wave 1: server findings** | | | | | |
| TA-01 | Record who vouched for an email address | F-01, M-1, M-2 | axiam | L | – | **Opus** |
| TA-02 | Protect the attributes SCIM matches on | V-07 | axiam | M | yes | **Sonnet** |
| TA-03 | Ask the four-eyes hook at every door | F-04, M-4 | axiam | M | yes | **Opus** |
| TA-04 | Do not hold the Argon2 permit while waiting | F-06 | axiam | S | – | **Sonnet** |
| TA-05 | Bound what one request can cost | F-02, F-10, F-13, H-113, H-127, P-1 | axiam | M | yes | **Sonnet** |
| TA-06 | Tell relying parties that a session ended | F-08, F-19, M-5, A-04 | axiam | L | yes | **Opus** |
| TA-07 | Refuse grants whose session has ended | F-15, residuals 2.1 (suspended tenant) | axiam | M | – | **Opus** |
| TA-08 | Revoke the family of a device grant | F-16, M-10 | axiam | M | – | **Opus** |
| TA-09 | Bind the federation callback to its provider | F-09, H-067, M-6 | axiam | L | yes | **Opus** |
| TA-10 | Check the SAML identity provider's issuer and ACS | V-06, V-05, H-068, P-2, P-3 | axiam | M | yes | **Sonnet** |
| TA-11 | Ask directory accounts for their password | F-03, M-3 | axiam | M | yes | **Sonnet** |
| TA-12 | File audit rows under the tenant acted on | F-05, M-11 | axiam | M | – | **Opus** |
| TA-13 | Raise notification events at every door | V-02, F-14, H-125, M-12 | axiam | M | – | **Sonnet** |
| TA-14 | Complete the erasure in the audit log | F-17 | axiam | M | – | **Sonnet** |
| TA-15 | Finish the account-lock report | F-18 | axiam | M | – | **Sonnet** |
| TA-16 | Give mail delivery a deadline | V-01, P-4 | axiam | M | – | **Sonnet** |
| TA-17 | Re-check a client certificate after TLS resumption | V-04 | axiam | S | – | **Sonnet** |
| TA-18 | Correct texts and drop unused features | M-8, X-01, X-02 | axiam | S | – | **Sonnet** |
| TA-19 | Withdrawing consent ends the application's access | F-07 | axiam | M | yes | **Opus** |
| TA-51 | Bound the body drain of a refused gRPC call | A-01 (TA-38) | axiam | S | – | **Opus** |
| TA-52 | Keep gRPC up when descriptors run out | A-02 (TA-38) | axiam | S | – | **Opus** |
| TA-53 | Default ACS indexes in linear time | A-03 (TA-38) | axiam | S | – | **Sonnet** |
| TA-57 | Put every Argon2 run under the hash gate | R-01 (review of TA-04) | axiam | S | – | **Sonnet** |
| | **Wave 2: open issues and residuals** | | | | | |
| TA-20 | Make cached authority trustworthy | #1176, H-035 | axiam | M | yes | **Opus** |
| TA-21 | Close the rate-limit gaps | #1175, #1164, H-110, H-112 | axiam | M | yes | **Sonnet** |
| TA-22 | Survive a broken broker connection | #1167, residuals 2.3 | axiam | M | – | **Opus** |
| TA-23 | Make six settings take effect | #1166 | axiam | M | yes | **Sonnet** |
| TA-24 | One person, one account across federation doors | #1163, H-088, H-090 | axiam | M | yes | **Opus** |
| TA-25 | Sign audit batches | #1142, T-19, T-103, T-111, M-13 | axiam | L | yes | **Opus** |
| TA-26 | Sign tokens with ES384 | #1109, M-7, P-11, NIST 2026-12-30 | axiam | L | yes | **Opus** |
| TA-27 | Single use and check-then-write | H-018, H-021, H-062, residual on #1123 | axiam | M | – | **Opus** |
| TA-28 | Low entries: sessions and OAuth2 | H-005, H-006, H-011, H-012, H-017, H-124, residuals 2.1, P-5 | axiam | M | yes | **Sonnet** |
| TA-29 | Low entries: authorization, directory, runtime | H-037, H-064, H-082, H-086, H-100, H-103, H-114, H-128, H-129, H-130 | axiam | M | yes | **Sonnet** |
| TA-58 | Bound the attributes of one XML element | R-02 (medium) | axiam | M | – | **Opus** |
| TA-59 | Identify people only by confirmed addresses | R-03 (medium) | axiam | M | – | **Opus** |
| TA-60 | Re-check the whole client certificate chain on resumption | R-04 (low) | axiam | S | – | **Opus** |
| TA-61 | Close the last gaps in ending grants | R-05, R-08 (low) | axiam | M | – | **Opus** |
| TA-62 | Hold the hash permit until Argon2 has ended | R-06 (low) | axiam | S | – | **Sonnet** |
| TA-63 | Ask the four-eyes hook when a permission or resource changes meaning | R-07 (low to medium) | axiam | M | – | **Sonnet** |
| TA-64 | Keep usernames apart from other people's addresses | R-09, R-13 (low to medium) | axiam | S | – | **Sonnet** |
| TA-65 | Take the erased account id out of audit actions | R-10 (low) | axiam | S | – | **Sonnet** |
| TA-66 | Raise events for the acts still missing | R-11 (low) | axiam | S | – | **Sonnet** |
| TA-67 | Keep the server's lifetimes where nothing was saved | review of TA-23 | axiam | S | yes | **Sonnet** |
| TA-68 | Ignore an algorithm AXIAM does not sign at registration | review of TA-26 | axiam | S | yes | **Sonnet** |
| TA-69 | Count CIBA requests per person, not per spelling | R-12 (low) | axiam | S | – | **Sonnet** |
| TA-70 | Bound the namespace declarations in scope | R-14 (low to medium) | axiam | S | – | **Opus** |
| TA-71 | Ask four eyes before a denied scope is deleted | R-16 (low) | axiam | S | TA-63 | **Opus** |
| TA-72 | Events for two account acts still missing | R-15 (low) | axiam | S | TA-66 | **Opus** |
| TA-55 | Console: keep stored overrides, refuse unknown OPAQUE parameters | B-01, H3 (low) | axiam | S | – | **Sonnet** |
| TA-56 | Keep link tokens out of query strings and access logs | B-03 (low) | axiam | S | – | **Sonnet** |
| TA-76 | Name the requested resource on the approval pages | R-19 (low) | axiam | S | – | **Sonnet** |
| TA-74 | Switch MFA on only for a factor that exists | R-18 (low) | axiam | S | – | **Opus** |
| TA-79 | Switch MFA off when linking removes the only factor | R-21 (low) | axiam | S | – | **Opus** |
| | **Wave 3: server hardening** | | | | | |
| TA-30 | Protect changes of sign-in factors | NIST SP 800-63B-4 §4, ASVS 6.3.7, 7.4.3, 7.5.1 | axiam | M | yes | **Opus** |
| TA-31 | Password rules | M-14, NIST SP 800-63B-4 §3.1.1.2, §3.2.2 | axiam | M | yes | **Sonnet** |
| TA-32 | Protect the audit pipeline under load | ASVS 16.2, 16.4 | axiam | M | – | **Sonnet** |
| TA-33 | Certificates and attestation | RFC 5280, FIDO MDS3, residuals 2.2 | axiam | M | – | **Opus** |
| TA-34 | Stored keys and secrets | P-9, residuals 2.2 | axiam | M | yes | **Sonnet** |
| TA-35 | Mail templates and address classes | ASVS 1.2 | axiam | S | – | **Sonnet** |
| TA-36 | Build, release and deployment | H-031, H-033, residuals 2.5, CISA Bad Practices, SBOM 2.1 | all 12 | M | yes | **Sonnet** |
| TA-80 | Replace actix-governor; ship licence notices | residuals 2.5 | axiam | M | – | **Opus** |
| TA-81 | One in-memory rate limit for all worker threads | R-26 (low) | axiam | S | – | **Opus** |
| | **Wave 4: contract** | | | | | |
| TA-40 | Contract 1.77 | all C tasks, P-1, P-8, M-3, M-15 | axiam | M | yes | **Opus** |
| | **Wave 5: SDKs** | | | | | |
| TA-41 | Management manifest: see drift of effect and scopes | F-12 | 8 SDKs | M | – | **Sonnet** |
| TA-42 | Reactors: survive unsigned messages | F-22, F-24, F-28, V-03, P-8 | 11 SDKs | M | – | **Sonnet** |
| TA-43 | Revocation feed and SSF receiver | F-26, F-23, F-11 | 11 SDKs | M | – | **Sonnet** |
| TA-44 | C and C++: tenant and organization ids across threads | F-20, F-21 | c, cpp | M | – | **Opus** |
| TA-45 | Verify ES384 tokens | M-7, P-7, axiam-java-sdk#172 | 11 SDKs | M | yes | **Sonnet** |
| TA-46 | Guards of Java and PHP | F-29 | java, php (check kotlin, csharp) | S | – | **Sonnet** |
| TA-47 | https only and TLS details | M-15, CONTRACT §6 | 11 SDKs | M | yes | **Sonnet** |
| TA-48 | Contract sync and SDK residuals | residuals 2.4, P-6 | 11 SDKs | M | yes | **Sonnet** |
| TA-49 | Sign-in, refresh and logout that overlap | F-27, F-25 | rust, java, kotlin, c, php, python, csharp | M | – | **Opus** |
| | **Wave 6: texts and release** | | | | | |
| TA-37 | Threat model, compliance and operator guides | all tasks | axiam | M | – | **Sonnet** |
| TA-50 | Integration review and release 1.10.0 | M-9 | all 12 | M | yes | **Opus** |

76 tasks: **42 for Sonnet, 34 for Opus**.

### 6.2 Order and dependencies

1. **Wave 0** (TA-00) builds the workspace with the real crates and settles the needs-validation leads. Its result can shrink TA-02, TA-10, TA-13, TA-16 and TA-17. TA-38 audits the areas this run did not reach, beside waves 1 to 3.
2. **Wave 1**, server findings: TA-01 first. TA-07 before TA-08 (same files). TA-19 after TA-08 (same token code). TA-06 after TA-07 (both read a session's lineage). TA-12 before TA-13.
3. **Wave 2**, open issues and residuals. TA-26 needs nothing from the others, but its algorithm names must be final before TA-40 freezes.
4. **Wave 3**, server hardening.
5. **Wave 4**, contract 1.77 (TA-40). Draft it at the start of wave 1 and collect every clause there; freeze it only when the server side of waves 1–3 is merged into the branch. Then regenerate `sdks/openapi.json` and `sdks/management-registry.json`.
6. **Wave 5**, the SDKs, one repository at a time per executor, in parallel across repositories.
7. **Wave 6**, texts, integration review and release.

Only one task at a time may write in the server repository's working tree. Use worktrees when two run in parallel, and keep an eye on the disk limit in `CLAUDE.md`.

### 6.3 Which SDK gets which task

| Task | rust | go | ts | python | java | kotlin | csharp | php | swift | c | cpp |
|---|---|---|---|---|---|---|---|---|---|---|---|
| TA-41 Manifest drift | ● | ● | ● | ● | ● | ● | ● | ● | – | – | – |
| TA-42 Reactor before the signature | ○ | ○ | ● | ● | ○ | ○ | ○ | ○ | ● | ○ | ● |
| TA-43 Revocation feed and SSF | ● | ● | ○ | ○ | ● | ● | ● | ○ | ● | ○ | ● |
| TA-44 Scope ids across threads | – | – | – | – | – | – | – | – | – | ● | ● |
| TA-45 ES384 and DPoP algorithms | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● |
| TA-46 Guards | – | – | – | – | ● | ○ | ○ | ● | – | – | – |
| TA-47 https only, TLS details | ○ | ● | ● | ● | ● | ○ | ● | ● | ○ | ○ | ○ |
| TA-48 Contract sync and residuals | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● |
| TA-49 Overlapping sign-in, refresh and logout | ● | – | – | ● | ● | ● | ● | ● | – | ● | – |

● a known defect or required change; ○ apply the contract rule and check, usually small; – not affected.

### 6.4 Rules for every task

The ground rules of [`security-audit-2026-12-16-fix-plan.md`](security-audit-2026-12-16-fix-plan.md) §1 apply unchanged. The ones that matter most:

1. **Regression test first**, and it must be seen failing on the unfixed code. If it passes there, stop and report "not reproduced"; do not invent a fix.
2. Tests that pin today's behaviour are rewritten to the secure expectation. Never delete or ignore a test to get green.
3. One **signed** commit per task: `fix(security): <summary> (TA-NN, <finding>)`. One pull request per repository, only when the maintainer asks for it, with `Closes #NNN`. Issues close with the merge.
4. A new or moved use of a cryptographic primitive needs its entry in `crypto_policy.rs` in the same commit. New crates need a place in the layering table.
5. A task that changes behaviour also updates the threat model, the changelog and the upgrade notes, in the same commit.
6. When a task is finished, an `EXECUTED` block goes to the head of its section: what shipped, which test failed before, what the plan did not foresee.

### 6.5 The tasks

#### Wave 0: baseline

##### TA-00 — Baseline and lead validation

> **EXECUTED** 2026-12-31. Baseline: `cargo check --workspace --all-targets --locked` passes; `cargo deny check` (0.22.3): advisories, bans, licenses and sources ok; the invariant scripts (layering, crypto primitives, config keys, locale bundles, doc links) pass. Lead checks used throw-away tests (not committed); each reproduced lead failed its secure expectation on 1.9.0.
> - **V-01 reproduced:** `SmtpProvider::send` still pending at 120 s (silent STARTTLS and implicit TLS, dripped greeting); one tenant's mail also held another's in the in-process worker (broker consumer and `FatalStop` not run). lettre 0.11.26 `timeout` bounds only the TCP connect.
> - **V-02 reproduced:** `%6cogin` (401), an escaped id digit and `urn:uuid:<id>` (204) reach the handlers, keep their spelling in the action and map to no event.
> - **V-03 reproduced on Linux** (Swift 6.2): payload `1`, `"x"`, `null` abort in `JSONSerialization` (signal 4); `{}` answers `badSignature`. macOS blocked.
> - **V-04 reproduced** (gRPC `required`, REST `optional` and `optional_self_signed`): an expired leaf is accepted on repeated resumption; `authenticate_mtls_client` still accepts its thumbprint. Token endpoint over HTTP not run.
> - **V-05 reproduced:** `authn-request` answers 200 for a foreign `acs_url` and the answering assertion links to the caller. Whether an IdP posts there: blocked (test installation).
> - **V-06 reproduced:** a foreign Issuer, and a Response Issuer differing from the Assertion's, are accepted and provision a user. Which IdPs share keys: blocked.
> - **V-07 reproduced:** the self-written `externalId` and `userName` are SCIM's only match and a group push gives the account the group's role. Provider behaviour: blocked.
> - **Header tables (`amq-protocol-types` 10.7.0):** nesting is capped at 64 (`MAX_FIELD_NESTING`); header frames up to 131 KB on a 2 MiB stack are refused, no crash.

**Origin:** all needs-validation records. **Where:** axiam. **Size:** M. **Model:** Sonnet (runs prepared test plans; decides nothing).

**Do:** Create one GitHub issue per confirmed finding. Build the workspace with the real crates. Run the local plan of each needs-validation record (§10.2) and record the outcome. Read the source of `amq-protocol-types` for the depth of nested header tables: is a deeply nested table refused before the stack ends?

**Done when:** Each lead is marked *reproduced*, *not reproduced* or *blocked*, with the command and its output.

##### TA-38 — Audit what this run did not reach

**Origin:** §3.4. **Where:** all 12. **Size:** L. **Model:** Opus (open-ended search for weaknesses).

**Do:** Examine the areas in the table of §3.4, now with a buildable workspace. Read only; report candidates and let a second agent verify each. Run beside waves 1 to 3.

**Done when:** Every row has a result; confirmed findings are new tasks with issues of their own.

#### Wave 1: server findings

##### TA-01 — Record who vouched for an email address

> **EXECUTED 2026-12-31.** The user row records who wrote the address (`email_provenance`, schema v153), in the
> statement that writes it; `User::email_is_vouched_for` in `axiam-core` replaces the three copies. Addresses are
> validated on every change and unique without letter case (v154); outbound SCIM holds a holder's claim back (N-103).
> A source test (`email_writers_gate.rs`) lists every writer.
>
> Failed before: `ta_01_a_self_changed_address_is_not_asserted_until_it_is_verified` and
> `ta_01_a_reactor_patch_of_a_self_update_vouches_for_nothing` ("an address nobody vouched for was asserted");
> `ta_01_an_update_validates_the_address_and_compares_it_without_case` and
> `ta_01_a_malformed_or_taken_address_is_refused` (`' victim@example.com'`: 200, not 400); outbound SCIM
> `ta_01_a_self_changed_address_is_held_back_until_it_is_verified` and `…_is_no_user_name_until_it_is_verified`.
>
> Not foreseen: the audit row of a `PUT /users/{id}` does not name the changed fields. The migration reads the row
> of the notice to the previous address, which exists since 1.7.0 and only for a verified one; it counts the rest.

**Origin:** F-01, M-1, M-2. **Where:** axiam. **Size:** L. **Model:** Opus (a trust decision that three protocols share, plus a migration).

**Do:** Add the vouching source and time to the user row. Administrator, SCIM and directory writes and the verification set it; a self-service change clears it in the same write. Replace the three copies of the predicate (SAML IdP, SSF subject, CIBA mail) by one in `axiam-core`. Validate and trim the address on every update, and compare it without case for uniqueness; report existing collisions instead of failing the migration. Hold an unverified self-changed address back from outbound SCIM. Migrate per M-2. Amend D-25 and T-313.

**Done when:** An active, verified user changes the own address: an email-keyed SP gets no email NameID and no email attribute until verification; `' victim@x'` answers 400; an administrator's change still works at once; the migration test covers both kinds of account.

##### TA-02 — Protect the attributes SCIM matches on

> **EXECUTED 2027-01-01.** Self updates ignore `PROVISIONED_METADATA_KEYS` (axiam-core) and refuse a rename (400) in a
> provisioned tenant (enabled directory, working SCIM token, or an account either wrote). `PUT` merges `metadata`
> (RFC 7386) in the write's transaction, for every writer (H1, N-100, N-101). SCIM `userName` without case (v158, not
> unique); a name that is another's username or address is refused, federation takes a variant (N-072, N-102).
> Failed before: eight `ta_02_*` in `scim_match_key_protection_test` (keys written; rename 200; `externalId` null
> after an edit; one of four concurrent writes kept; `userName eq` 0; foreign address 201) and
> `ta_02_a_mapped_username_that_is_anothers_address_is_not_taken`.
> N-099 follows from the ignored keys. Not foreseen: OAuth2-only provisioning is detected from its first account on.

**Origin:** V-07. **Where:** axiam. **Size:** M. **Model:** Sonnet (clear rule at known write paths).

**Do:** A self update may not change `metadata.scim`, `metadata.oidc` or other provisioned keys, on any account. Decide `username` changes by the same rule once SCIM or a directory is active for the tenant. Merge metadata per sub-key instead of replacing the object, also for reactor patches. Compare SCIM `userName` without case (RFC 7643 §4.1.1). Refuse a provisioned username that equals another account's email.

**Done when:** `PUT` on the own account with `metadata.scim.externalId` leaves the stored value unchanged; a SCIM search for the value finds nobody; two concurrent writers keep each other's keys.

##### TA-03 — Ask the four-eyes hook at every door

> **EXECUTED 2026-12-31.** `grant.pre_assign` is asked before a permission grant, before new members of a group that
> holds a role (REST, SCIM `PUT`/`PATCH`, directory sign-in and sync), before `is_global` changes and before a deny is
> removed (revocation, unassignment, deletion of the role or the permission). Same event, new `grantee_kind` values
> (`role`, `group_members`, `role_scope`, `deny_removal`), so an allow-list reactor refuses what it does not know.
> In the directory path a refused membership is left out, audited once per attempt and asked about again after
> 15 minutes, doubling to 6 hours; the questions are bounded in time. `grant_writers_gate.rs` lists every writer.
>
> Failed before: `a_refusing_reactor_stops_each_door_and_nothing_is_written` (10 doors: 200/204, not 403);
> `a_role_that_changed_during_the_question_is_not_made_global` (200, not 409); SCIM
> `a_refusing_reactor_stops_each_membership_write_and_nothing_is_written` (200) and
> `a_member_who_left_during_the_question_is_not_added_unasked` (200, not 409); directory
> `a_refused_membership_is_skipped_audited_once_and_tried_again` and, for sync, `…_is_skipped_and_the_run_goes_on`.
>
> Not foreseen: groups do not nest, so "inherited" has no case. Federation maps no groups. SCIM group creation asks
> nothing, because a new group holds no role. Removing a member is never asked about, also where the group denies.

**Origin:** F-04, M-4. **Where:** axiam. **Size:** M. **Model:** Opus (fail-closed semantics inside sign-in and sync need judgement).

**Do:** Ask `grant.pre_assign` in `grant_to_role`, in the REST and SCIM membership writes and in the directory mapping. Ask once per request with the list of members, and only if the group holds a role (directly or inherited). In the directory path a refusal or an unavailable `fail_closed` reactor must skip the *membership*, not the sign-in, and must be audited. Include `is_global` changes and the removal of a deny. Describe the new payload shapes in `reactors.md` for authors of existing reactors.

**Done when:** One test per door with a refusing reactor: 403 (or a skipped membership) and nothing written; a source test lists all writers of grants and memberships.

##### TA-04 — Do not hold the Argon2 permit while waiting

> **EXECUTED** 2026-12-31. The permit now ends with the hash work: password sign-in (before the lockout write and both reactor hooks), password change (also before the breached-password request), `confirm_reset` (`check_history` takes its own permit, through `HashGate`, after it has read the history), gRPC `ValidateCredentials` for a refused name, and CA (root, intermediate, signed CSR) and OpenPGP key generation (before the custodian and the row).
> Failed before, each with 0 free permits instead of 1: `no_hash_permit_is_held_while_a_reactor_is_asked`; `a_password_change_holds_no_permit_during_the_breach_check`; `a_password_reset_holds_no_permit_during_the_breach_check`; `no_hash_permit_is_held_while_an_unknown_name_is_audited`; `no_permit_is_held_while_a_ca_row_is_written`; `no_permit_is_held_while_a_pgp_key_is_written`.
> Not foreseen: the gRPC refusal and the four PKI holders; the history read inside the policy evaluation; a password change now takes up to four permits in turn, so it can answer 503 at a later step, still before the password is written.

**Origin:** F-06. **Where:** axiam. **Size:** S. **Model:** Sonnet (one statement moves; the test is described).

**Do:** Drop the permit directly after the hash work, before the reactor hooks and the datastore. Release it around the breached-password request in `change_password_reporting_revocation` and `confirm_reset`. Amend T-571.

**Done when:** With one permit and a reactor that blocks in `login.post_auth`, `available_permits()` is 1 while the hook waits.

##### TA-05 — Bound what one request can cost

> **EXECUTED.** `axiam_core::limits` (256 bytes, 100 items, sign-in name 256). Engine, gRPC/REST handlers,
> repositories, decision cache (refusal and 60 s sweep), unknown-name table and both AMQP consumers (64 KiB)
> enforce them. T-82, T-83 and T-332 corrected, T-589 added. Failed before: `request_limits_test` (over-long
> accepted; 3 entries after sweep), `a_long_name_is_cut...`, `an_over_long_name_is_not_stored`, `f13_...`
> (directory asked), both AMQP tests (published / accepted), `name_limit_test`, REST 200 and gRPC OK tests.
> Not foreseen: the default scope name of a long resource name had to be cut; nothing bounded stored names,
> so a boot task reports them; UMA resource registration checks before it writes; idle entries of the
> unknown-name table are not swept, since 50,000 names of 256 bytes are a fixed, small bound.

**Origin:** F-02, F-10, F-13, H-113, H-127, P-1. **Where:** axiam. **Size:** M. **Model:** Sonnet (constant limits at known places).

**Do:** Refuse an action or scope above the limit in the engine, and enforce the same limit where permissions and scopes are created; check stored names first. Put the item cap into the **gRPC and REST handlers**, not into `check_access_batch`: `network_decide.rs` calls it with one item per network segment. Do not cache over-long keys, and sweep expired entries. Move `LOGIN_NAME_MAX_LEN` to `axiam-core` and apply it before the unknown-name table. Cap AMQP bodies before parsing. Correct T-82 and T-83.

**Done when:** Limit plus one answers `INVALID_ARGUMENT` or 400 without a datastore read; a 257-byte name gives the usual 401 and leaves the table empty; an expired cache is empty after one sweep.

##### TA-06 — Tell relying parties that a session ended

> **EXECUTED (2027-01-01).** The session store reports every end of a session through the port `BackchannelLogoutSink`
> (`axiam-core::session_end`) beside the SSF sink. It removes the participation records of the lineage after the delete and
> hands them on, so the one who removes a record sends its logout. `LogoutDispatcher` sends, from a bounded queue
> per client; the token is minted when it is sent. New threat T-597, migration v161 (`session_client.issuer`).
> Failed before: the 11 door tests of `backchannel_logout_doors_test` (no logout token; the one of the tenant deletion had a
> mistake of its own then and was seen failing later, with the sink muted); there too
> `suspending_a_tenant_reports_its_sessions_to_its_ssf_streams` (no event) and
> `the_sessions_an_erasure_ends_are_reported_with_their_initiator` (`initiating_entity` null, N-022); in `ssf_session_sink_test`
> `a_revocation_names_the_session_ids_its_relying_parties_hold` (only the live id, A-04). The two exceptions passed before and after.
> **Not foreseen.** Participants outlive the session row, so they are taken after the delete and not before it. A refresh
> refused after it consumed the session ended one that no revocation found: it reports it itself. Most doors are on no
> issuer's path, so the record now keeps the issuer the client signed in under.

**Origin:** F-08, F-19, M-5, A-04. **Where:** axiam. **Size:** L. **Model:** Opus (one property across the session store, OAuth2, SSF and tenant lifecycle).

**Do:** Add a back-channel-logout port to the session store beside the SSF sink. Read the participants **before** the delete and send after the commit; a failed delivery never fails the revocation. Pass an explicit reason, so that the documented exceptions stay silent and `end_session` and SAML logout do not send twice. On tenant suspension collect (session, user) pairs before the status write, also when the revocation feed is off. Use the tenant's issuer in the logout token. Bound the fan-out for tenant-wide revocations.

**Done when:** One test per door (disable, delete, lock, reset, API logout, suspension) sees exactly one delivery per relying party; the two exceptions see none.

##### TA-07 — Refuse grants whose session has ended

> **EXECUTED (2027-01-01).** A code and a CIBA approval store their session's lineage (migration `grant_session_lineage`) and hand it to the
> refresh token. `axiam_oauth2::grant_session` asks for a live session of that lineage before the mint and again after
> the write. A revocation of a user or a tenant deletes device grants first, a tenant's handoff codes too; the device
> poll looks for its grant again after the write. New threat T-584.
> Failed before, all with `200` and a live refresh token where not noted: in `oauth2_flow_test`
> `ta07_a_code_is_refused_after_a_logout`, `…_after_an_mfa_reset`, `ta07_a_session_ending_with_the_refresh_token_write_revokes_it`,
> `ta07_an_expired_or_foreign_session_is_not_live`, `ta07_a_code_without_a_lineage_is_resolved_or_refused`, `ta07_a_failed_session_read_refuses_the_code` (`500`, token live); in `ciba_test`
> `ta07_an_approval_is_refused_once_its_session_has_ended` and, as in `oauth2_flow_test`,
> `…_survives_two_console_refreshes` (the token named another lineage); both `ta07_` tests of `device_flow_test`; in `tenant_suspension_test`
> `ta07_a_suspension_voids_grants_that_are_not_redeemed_yet`; in `auth_service_test` `ta07_logout_revokes_a_refresh_token_minted_while_it_runs`.
> **Not foreseen.** A logout revokes before it deletes the session, so a token minted in between passed the second check;
> it now revokes once more afterwards. A console refresh deletes the old row before it writes the new one, so a check that
> finds no session looks again for half a second.

**Origin:** F-15, residuals 2.1 (suspended tenant). **Where:** axiam. **Size:** M. **Model:** Opus (race between consume and create, plus a stored field).

**Do:** Store the session's lineage on the grant when a code is issued or a CIBA request is approved, with a fallback for older rows, and hand it on to the refresh token. At redemption answer `invalid_grant` unless that lineage has a live session. Check the lineage, not the row, because a console refresh replaces the row. Repeat the check after the refresh token is written and revoke it if the check fails. Refuse codes, device and CIBA grants and handoff codes of a suspended tenant in the same place. An approved device grant names no session: void it on an MFA reset, or compare it with a revocation time of the user.

**Done when:** Logout, MFA reset and suspension before redemption and between consume and create all end in `invalid_grant` and no live refresh token; a console session that rotated twice still redeems.

##### TA-08 — Revoke the family of a device grant

> **EXECUTED (2027-01-01).** A refresh token without a session gets a `family_id` when it is written (migration `refresh_token_family`), rotation
> copies it, and a refused replay by the token's own client revokes it (`revoke_family`, audit `response` `revoked_family`).
> A rotation race needs no second look: the successor is written first and the predecessor retired only if it is still live.
> Every bulk revocation of refresh tokens and the retirement are retried on a write conflict. T-37 and T-254 are corrected.
> Failed before, in `device_flow_test`: `ta08_a_replayed_device_refresh_token_ends_its_family_only` and `ta08_a_replay_of_a_1_9_0_row_leaves_no_live_successor` (the
> successor still refreshed), `ta08_a_lost_concurrent_refresh_is_a_replay` (one live token), `ta08_a_replay_by_another_client_leaves_the_device_signed_in` (audited as `refused`);
> in `oauth2_refresh_revoke_all` `ta08_every_bulk_revocation_is_retried_on_a_write_conflict` and `ta08_a_retirement_is_retried_on_a_write_conflict` (`Transaction conflict`).
> **Not foreseen.** A 1.9.0 row names no successor, so a family at its next rotation alone would miss one rotated before the upgrade. Old rows are
> read as one family per user and client, which can end more than one device's grant. N-096 revokes as any replay does: the deployment guide
> already promised that for concurrent refreshes.

**Origin:** F-16, M-10. **Where:** axiam. **Size:** M. **Model:** Opus (token families, rotation races and existing rows).

**Do:** Give every grant without a session a family identifier at mint, copy it on rotation, and revoke by it on a refused replay after the presenter was checked. Rows without one get it at their next rotation. Record a lost concurrent redemption as a replay where that is safe (RFC 9700 §4.14.2), and retry bulk revocations on a write conflict. Correct T-37, T-254, the README and the pinned test.

**Done when:** A replay leaves no live token of the family, also for a row from 1.9.0; an honest client's single retry behaves as documented.

##### TA-09 — Bind the federation callback to its provider

> **EXECUTED 2027-01-01.** As planned. One check (`handlers/federation_callback.rs`) runs at all seven doors that
> redeem a provider code, before the state is consumed: path first, then `iss`. New providers always have their own
> callback URL; existing ones stay on the shared URL (`shared_callback_url`, schema v156) until an operator moves them.
> Failed before (`federation_callback_binding_test`): `a_code_of_another_provider_never_reaches_the_token_endpoint`,
> `links_and_step_ups_are_bound_to_their_provider_too`, `an_announced_issuer_is_required` and
> `the_form_return_of_a_step_up_is_bound_too` (one token request instead of none), `the_form_return_is_bound_to_its_provider_too`
> (403, not 303), `several_audiences_need_this_client_as_the_authorized_party`,
> `keys_of_the_previous_metadata_url_are_not_trusted_after_a_move` and
> `a_console_link_is_not_finished_from_another_browser_by_the_application_door` (200, not 401), the audit, flag and URL tests.
> Not foreseen: the id exists only after creation, so the console opens the edit form then; a provider that could use the
> shared URL can go back to it; a plain OAuth2 provider has no issuer on record, so its `iss` is compared only on the
> shared URL, by origin; the old URL has to be removed at the provider after the move.

**Origin:** F-09, H-067, M-6. **Where:** axiam. **Size:** L. **Model:** Opus (server, console and a migration, in the sign-in path).

**Do:** Accept `iss` in all callback types and compare it before redemption when it is present, and require it when discovery advertises it (RFC 9207). Add one callback URL per provider and compare its provider with the stored state before the token request. Keep the shared URL behind a per-provider migration flag, show the new URL in the console and in `callback-urls`, and document the re-registration. Require `azp` for several audiences. Key the JWKS cache by `jwks_uri` as well. Audit changes that re-point existing links. Correct T-65.

**Done when:** A code returned under provider A's state with provider B's issuer or path is refused, and A's token endpoint sees no request; the old URL still works while the flag is set.

##### TA-10 — Check the SAML identity provider's issuer and ACS

> **EXECUTED 2027-01-01.** As planned (schema v160, T-596). The issuer check sits in `verify_saml_response_for`, which
> all four doors use (public ACS as JSON and form, signed-in link, step-up form return); nothing accepts an
> unsolicited response. P-3 reports are limited to one an hour per provider and kind, per process. The server ACS and
> `extra_acs_urls` are checked at `authn-request` and again at `saml/acs`. An assertion without an audience restriction
> is refused, as before.
> Failed before: `v06_a_response_from_another_issuer_is_refused` (foreign issuers accepted);
> `every_audience_restriction_must_name_this_sp` (accepted); the V-05 link test (200, a link written);
> `a_transient_name_id_is_not_linked` (200). `a_nameid_split_by_cdata_is_read_whole` (H-068) passed already.
> Not foreseen: `p23w3_07_…` used an unlisted ACS URL and now lists it. N-027 and N-070 were valid.

**Origin:** V-06, V-05, H-068, P-2, P-3. **Where:** axiam. **Size:** M. **Model:** Sonnet (small checks with prepared fixtures).

**Do:** Store the IdP entity ID per provider (from the metadata, editable) and compare the issuer of the assertion, and of the response when present, before the replay row is written. Admit only the server's ACS and the operator's list. Require every `AudienceRestriction` to match. Refuse a transient NameID in `saml_acs`. Add the CDATA test.

**Done when:** A correctly signed response with another issuer is refused and writes no replay row; an unlisted ACS URL answers 400 before the step-up is spent.

##### TA-11 — Ask directory accounts for their password

> **EXECUTED** 2027-01-01. `require_password_step_up` (the directory branch of `require_link_step_up`, moved to `auth.rs`) now decides TOTP confirm, passkey finish and the link changes; the first-factor exemption and `has_confirmed_mfa_method` are gone. The console never sends an empty field. No Argon2 permit is involved in the directory bind.
> Failed before: `directory_account_passkeys_need_the_directory_password` (201 without a password); `directory_account_totp_needs_the_directory_password` (200); `a_directory_that_is_down_refuses_the_enrolment` (201). The pin `directory_account_first_factor_needs_no_step_up` was inverted.
> Email changes: no change needed. A directory account's own change already answers 400 with any password (`a_directory_account_cannot_change_its_own_email`); an administrator, SCIM and the sync write it as before. Removing a factor also stays refused. Threat: T-535 amended, no new number.

**Origin:** F-03, M-3. **Where:** axiam. **Size:** M. **Model:** Sonnet (the helper exists for provider links; reuse it).

**Do:** Move the directory branch of `require_link_step_up` into a shared helper and use it for the first and every later factor. Invert the pinned test. Check the hint in the console. Look at email changes of directory accounts in the same task.

**Done when:** Without a password 400, with a wrong one 401 and counted, with the right one 201, for passkey and TOTP; a directory that is down refuses.

##### TA-12 — File audit rows under the tenant acted on

> **EXECUTED (2027-01-01).** An `AuditAttribution` wins over the token. The token's subject is the actor only if the
> session extractor admitted it in the same organization; otherwise there is no actor and `metadata.unrelated_token`
> records the token. `act_on_requested_tenant` attributes the acting tenant once it accepted the header, for users and
> service accounts, with `metadata.actor_tenant_id`. Requests about the caller's own account or the organization stay
> in the home tenant. New threat T-587.
> Failed before: in `audit_acting_tenant_test` all but the control `a_refused_acting_tenant_attributes_nothing`;
> `an_attribution_wins_over_an_unrelated_token` and `an_admitted_principal_acts_in_the_attributed_tenant` (`axiam-audit`);
> `pseudonymize_actor_clears_the_subject_of_an_unrelated_token`; `the_export_covers_the_tenants_an_organization_principal_acted_in`.
> **Not foreseen.** The console sends the header on every request, so the routes that ignore it had to be listed. The
> Art. 17 scrub did not know the new metadata, and the Art. 15 export read the home tenant's log only; both are extended.
> The machine branch of the extractor did not leave the `Admitted` verdict. The subject of a token of another
> organization is not recorded, because an erasure there would not reach it.

**Origin:** F-05, M-11. **Where:** axiam. **Size:** M. **Model:** Opus (changes the evidence for every request; ordering matters).

**Do:** Let the handler's attribution win over an unrelated token, and keep that token's subject only as metadata. Insert an attribution for the acting tenant once `X-Axiam-Tenant` was accepted, with the home tenant in the metadata.

**Done when:** A sign-in at B that carries a token of A writes to B and fires B's rule; a role assignment for B by an organization administrator is in B's log.

##### TA-13 — Raise notification events at every door

> **EXECUTED (2027-01-01).** Events are decided on `"{method} {matched route pattern}"` (`AuditEvent::route`), mount
> stripped; the recorded `action` is unchanged. Sign-in handlers attribute their row once the tenant is proven; SCIM
> group writes and redirect refusals raise their events themselves. H-125: a row the store refused still notifies.
> Failed before: `every_sign_in_door_raises_login_failure_for_its_tenant`, `every_grant_door_raises_its_event`,
> `another_spelling_of_a_route_or_id_raises_the_same_event` (no event), `a_provisioning_token_membership_write_raises_its_event`
> (nil tenant). The named route test now exists: `notification_event_paths_match_served_routes`. New threat T-594.
> **Not foreseen.** actix matches the pattern on the raw path until routing has run. SCIM provisioning-token rows
> had no tenant, so a mapping alone would have reached no rule. An OPAQUE wrong password usually sends no request
> the server can judge; `account_locked` is the alert there.
> Four unit tests went with the code they tested: three of `normalise_audit_action`, which the route pattern replaces,
> and one of a raw path with two ids, which `another_spelling_of_a_route_or_id_raises_the_same_event` and the route
> table now cover.

**Origin:** V-02, F-14, H-125, M-12. **Where:** axiam. **Size:** M. **Model:** Sonnet (table-driven, after TA-12).

**Do:** Match events on the **route pattern**, not on the raw path. Cover OPAQUE, passkey, MFA and federated failures and grants to groups and service accounts, and group membership. Add the test that the code comment already names but that does not exist. Decide whether a failed append still notifies and say so.

**Done when:** A test walks the route table and requires an event for each sign-in and grant route; `%6cogin` and `urn:uuid:` spellings raise the same event.

##### TA-14 — Complete the erasure in the audit log

> **EXECUTED** 2027-01-01 (T-598). `pseudonymize_actor` first clears account ids, provider subject and address,
> directory entry id and anonymous sign-in address from rows that name the subject; data step v159 does it once for
> earlier erasures (per `erasure_proof`, by page). N-045: `gdpr:export` is decided in the job's tenant. N-050 valid.
> - **Failed before:** `audit_erasure_identifiers_test` (both: ids and external identifiers left in 15 rows);
>   `audit_erasure_sources_test` (unknown keys); `gdpr_handlers_test::download_of_another_users_job_is_decided_in_the_jobs_tenant` (200).
> - **Not foreseen:** more keys (`queried_subject`, `subject_id`, `existing_user_id`, `directory_external_id`,
>   `actor_id`, `created_by`, `exported_by`); earlier erasures' offer rows are found by their nil `resource_id`.
>   The audit log has no hash chain; batch signatures are made on request and none is stored.

**Origin:** F-17. **Where:** axiam. **Size:** M. **Model:** Sonnet (known keys, existing pattern).

**Do:** Select rows by `metadata.user_id` as well as by actor; clear `external_subject` and `external_account` and the address on `native_login` rows. Match offer rows before their resource id is cleared. Run once for accounts already erased. Decide the export permission in the job's tenant. Correct `gdpr-compliance.md`.

**Done when:** Accepted, refused and `identity_linked` rows of an erased person hold no identifier; a source test knows every producer's identifying key.

##### TA-15 — Finish the account-lock report

> **EXECUTED** 2027-01-01 (T-592). `redeem_notice` reports to the provisioning sink after its commit. The unlock's
> `update()` resolves the report in its own transaction and requires it open (`UpdateUser::resolves_lock_report`).
> - **Failed before:** `provisioning_sink_test::an_account_lock_report_reports_the_locked_account` (no event);
>   `email_change_report_test::of_two_concurrent_reviewers…` (two password-changed notices);
>   `…::a_failing_step_never_leaves_an_active_account_with_an_open_report` (Active, report open).
> - **Not foreseen:** `account-enabled` on unlock was already sent (#1111); it only gained the admin cause.
>   Factors and sessions end before the transaction, so a losing reviewer has run that clean-up too.

**Origin:** F-18. **Where:** axiam. **Size:** M. **Model:** Sonnet (small, with a transaction that is spelled out).

**Do:** Notify the provisioning sink after the lock commits. Resolve the report and update the user in one transaction that requires the report to be open. Notify `account_enabled` on unlock.

**Done when:** A SCIM target sees the lock without the daily run; of two concurrent reviewers one wins completely and the other changes nothing.

##### TA-16 — Give mail delivery a deadline

> **EXECUTED** 2026-12-31 (T-582). One 60 s deadline in `SmtpProvider::send`; consumer and in-process worker run 8 sends, one per tenant, back-off outside the loop; new queue `axiam.mail.outbound.deferred`; the consumer stops in order at the teardown.
> - **Failed before:** `smtp_deadline::a_server_that_stays_silent…` and `a_dripped_greeting…` (`send() still pending after 10 s`); `mail_inprocess_test::one_tenants_silent_server…` (B not attempted); `broker_failure_test::a_silent_smtp_server_holds_only…` (B not sent) and `a_mail_waiting_for_its_retry…` (B waited for A's back-off).
> - **Not foreseen:** one send per tenant is not enough, as A's queued mail fills the prefetch window, hence the per-tenant hold (32 of 256) and the deferral queue. A delivery may wait at most 60 s, or the backlog would outlast the broker's acknowledgement timeout.
> - **Residual:** eight tenants with silent servers fill every slot (bounded by the deadline); a send cut after DATA can arrive twice.

**Origin:** V-01, P-4. **Where:** axiam. **Size:** M. **Model:** Sonnet (a timeout and a per-tenant limit).

**Do:** Put one deadline around the whole SMTP exchange in `SmtpProvider::send`, so that the consumer, the in-process worker and the test route share it. Move the back-off out of the consumer loop and allow a few sends at a time, one per tenant. Do this even if the lead does not reproduce.

**Done when:** With a server that accepts and stays silent for tenant A, tenant B's mail is attempted within seconds.

##### TA-17 — Re-check a client certificate after TLS resumption

> **EXECUTED (2027-01-01).** One helper, `axiam_core::tls::check_certificate_validity`; the `optional_self_signed`
> branch uses it too. A full handshake refuses an expired leaf in every mode, so take-over refuses as well: gRPC
> drops the connection in the accept task; REST `on_connect` cannot close one, so it hands on no certificate and
> the middleware `refuse_expired_client_certificate` answers 401 and closes. N-051 was valid and small: the same
> middleware and the gRPC auth interceptor read the dates per request. New threat T-585.
> Failed before: `mtls_leaf_expiry::an_expired_certificate_is_no_identity_on_the_rest_listener` (200 with the
> certificate, resumed and open, in all three modes) and
> `grpc_client_auth::an_expired_certificate_is_no_identity_on_the_grpc_listener` (served, `required` and `optional`).
> **Not foreseen.** The REST side needs a middleware as well as the hook.

**Origin:** V-04. **Where:** axiam. **Size:** S. **Model:** Sonnet (one check at two places).

**Do:** Check `notBefore` and `notAfter` where the REST and gRPC servers take over the verified certificate, for full and resumed handshakes.

**Done when:** A certificate that expires between two connections is refused on the second, resumed one.

##### TA-18 — Correct texts and drop unused features

> **EXECUTED (2026-12-31).** The three `compress-*` features are gone (`brotli` leaves the lock), and
> `middleware::content_encoding` in `compose_app` answers any coding but `identity` with `415` before the body is read.
> The D3 texts (admin, API, guide, website, console card, comments, T-273) say what a client without `resource` reaches.
> The consent page of an external client says it too, in all five locales (`consentClientReach`). X-02 noted on T-10.
> Failed before: `content_encoding_refused::a_compressed_request_body_is_refused_undecoded` (gzip login answered `400`
> by the handler, so it was decoded).
> **Not foreseen.** Removing the features alone gives no `415`: actix-web then hands the compressed bytes to the parser,
> so the middleware is needed. The consent page made no claim before; it now states the reach.

**Origin:** M-8, X-01, X-02. **Where:** axiam. **Size:** S. **Model:** Sonnet (texts and one feature list).

**Do:** Say in the D3 texts that a client without `resource` reaches AXIAM's own APIs within the user's rights. Remove the three `compress-*` features of actix-web; check with `cargo tree -e features`, and answer a compressed body with 415.

**Done when:** A request with `Content-Encoding` is refused undecoded; the texts and the consent page agree.

##### TA-19 — Withdrawing consent ends the application's access

> **EXECUTED** 2027-01-01 (T-599). A withdrawal deletes the record, then the codes, device grants and CIBA requests, then
> revokes the refresh tokens of that user and client (`revoke_all_for_user_and_client`), whether or not a record was left;
> `503` if a step fails. `grant_consent.rs` asks for the record before a mint and, after the refresh token is written, for
> the same record again: still there means that the revocation comes later and finds the token, gone means that the grant
> revokes it. Schema v162. *Privacy & Data* lists the applications (N-128).
> - **Failed before:** `dynamic_registration_test::f07_withdrawing_consent_ends_the_clients_grants` and
>   `::f07_a_grant_whose_consent_is_already_gone_is_refused` (both: the refresh answered tokens, not `invalid_grant`).
> - **Not foreseen:** a refresh token did not say whether a CIBA or device approval stands behind it, so it now does
>   (`approved_singly`). A CIBA refresh token from 1.9.0 of such a client cannot be told from one of a code and is refused
>   once without a consent on record. Native sign-in reads the record too and needed the second look.

**Origin:** F-07. **Where:** axiam. **Size:** M. **Model:** Opus (same race as TA-07, in the token code).

**Do:** On withdrawal for a client that no administrator created, revoke this person's refresh tokens and delete unredeemed codes, device grants and CIBA requests for it; answer with a retryable error if that fails. Let code and refresh grants of such clients require a live consent record, checked again after the refresh token is written; exempt device and CIBA grants that an administrator enabled, because they write no consent record. Add the list of consents and the button to withdraw to *Privacy & Data*: the console promises it, but only the API offers it today. Say that an issued access token lasts until it expires.

**Done when:** Consent, code exchange, withdrawal: the refresh token and a second open code both answer `invalid_grant`; another person's and another client's tokens still work; the console test withdraws a consent.

##### TA-51 — Bound the body drain of a refused gRPC call

> **EXECUTED (2026-12-31).** `drain_rejected.rs` discards frame by frame and stops after 64 KiB (a frame counts as
> at least 256 bytes, so empty and one-byte frames are bounded too) or after one second; then it drops the body, and
> HTTP/2 resets the stream after the answer. It stays in the request, not in a task of its own. New threat T-579.
> Failed before, in `drain_rejected::tests`: `an_endless_body_is_drained_up_to_the_byte_budget` (1.6 GB accepted, where
> the test gave up), `an_endless_run_of_tiny_frames_is_bounded` (100,000 frames), `a_body_that_stalls_does_not_hold_the_answer`
> (no answer in 10 s), `a_body_the_inner_stack_still_holds_is_left_to_it`; through the running server, in
> `grpc_server_test`: `an_endless_body_without_a_token_is_not_taken_in` and `an_endless_body_over_the_rate_limit_is_not_taken_in`
> (all 64 MiB taken, no answer in 10 s).
> **Not foreseen.** There was no `GOAWAY` test over a connection, only one of the layer; `many_refused_calls_do_not_end_the_connection`
> is new. On a test server without the layer 1,000 refusals pass too: `h2` 0.4.21 refunds frames dropped unread. The layer stays, because
> that is an internal of `h2`. A handler's own error also looked like a refusal to the layer; it now takes the body only
> when nothing else holds it.

**Origin:** A-01 (high, found by TA-38 after the report). **Where:** axiam. **Size:** S. **Model:** Opus (a wrong bound brings back the connection resets that the drain prevents, or leaves the memory open).

**Finding:** The gRPC listener reads the body of a refused call, so that refusals do not use up HTTP/2's allowance for small frames. It collected that body in memory to its end, before any limit and without a token. Whoever reached the port could fill the server's memory. The shipped manifests keep the port closed to the public.

**Do:** Discard the unread body frame by frame, within a byte limit and a time limit, then drop it. Bound tiny and empty frames too. Leave a body alone that a handler still reads. Keep the connection alive over many refusals.

**Done when:** An endless body on a call refused for a missing token, or by the rate limiter, is answered within the limits, and the server accepts no more than they allow; an honest refused call near 4 MiB reads its `grpc-status`; several hundred refusals do not end the connection.

##### TA-52 — Keep gRPC up when descriptors run out

> **EXECUTED (2026-12-31).** `tls_incoming.rs` treats `EMFILE`, `ENFILE`, `ENOBUFS` and `ENOMEM` as a pause of 250 ms, with at
> most one warning a minute; other accept errors stay fatal. In `server.rs` the accept error wins over the server's own end.
> `boot.rs` runs the server under `FatalStop::watch`, which also counts an unasked `Ok(())` and a panic as a death. New threat T-580.
> Failed before: `server::tests::a_fatal_accept_error_is_always_an_error` (985 of 2,000 ended in `Ok`),
> `an_accept_error_sent_while_the_server_ends_is_still_an_error`; `running_out_of_descriptors_or_memory_is_retried_after_a_pause`;
> `grpc_server_test::a_tls_listener_out_of_descriptors_serves_again_once_some_are_free` (the server was gone: connection reset);
> `fatal_stop::tests::a_server_that_ends_well_is_dead_unless_it_was_asked_to_stop` and `a_server_that_panics_is_dead` (nothing raised).
> **Not foreseen.** `biased` alone leaves a gap: the accept loop runs on another thread and can fail after the error channel was
> looked at, so the channel is read again when the server ends. After a stop the accept loop used to keep the port open until the
> process ended; it now ends with the server, or an error during the drain would cut the drain short. The plaintext
> gRPC path and the REST listener do not end on these errors.

**Origin:** A-02 (medium, found by TA-38 after the report). **Where:** axiam. **Size:** S. **Model:** Opus (a wrong retry spins a core; a wrong select keeps the silent loss of gRPC).

**Finding:** With TLS on the gRPC listener, an `accept()` that found no free file descriptor ended the accept loop. Then the whole process stopped, or, about half the time when no gRPC connection was open, the server reported a normal end and gRPC stayed dead without a restart. No token is needed. gRPC TLS is off by default.

**Do:** Retry the four errors of exhausted descriptors or memory after a short pause. Report every fatal accept error as an error. Treat an end of the gRPC server that nobody asked for as a failure of the process.

**Done when:** A listener at its descriptor limit serves the waiting connection and new ones once descriptors are free, without spinning, and stops promptly meanwhile; a fatal accept error with no connection open gives an error in every one of 2,000 runs; an unasked end of the gRPC server stops the instance.
##### TA-53 — Default ACS indexes in linear time

> **EXECUTED (2026-12-31).** `normalise_tree` keeps the next candidate index from one element to the next; the indexes
> assigned are unchanged. `import_metadata` runs the parse with `spawn_blocking`. A document over `MAX_ACS_ENDPOINTS`
> still imports with a warning. New threat T-581.
> Failed before, in `saml_idp::sp_metadata::tests`: `a_full_size_document_without_indexes_is_read_quickly` (10.9 s in a
> debug build against a bound of 5 s). `mixed_present_and_absent_indexes_are_assigned_the_lowest_unused_in_order` passed
> before and after: it holds the assignment in place.

**Origin:** A-03 (medium, found by TA-38 after the report). **Where:** axiam. **Size:** S. **Model:** Sonnet.

**Finding:** Importing SP metadata gave each `AssertionConsumerService` without an `index` the lowest unused one, searching from 0 every time. One document under the 512 KiB cap held a REST worker for about 15 s. It needs `saml_sp:write`, and the effect reaches other tenants.

**Do:** Keep the next free index across elements. Refuse no document that imports today.

**Done when:** A full-size document without indexes is read within seconds, and mixed present and absent indexes are assigned as before.
##### TA-57 — Put every Argon2 run under the hash gate

> **EXECUTED (2027-01-01).** `HashGate::hash` and `run` take a permit and hash on the blocking pool; the user repository
> takes the gate (`with_hash_gate`), which covers account creation, directory provisioning and linking, and federation.
> A reset looks its link up and hashes before it spends it. T-571 amended.
> Failed before: `hash_sites_test` (both: a refused reset spent its link; calls outside the gate), `create_user_waits_for_a_hash_permit`
> (201), `bootstrap_waits_for_a_hash_permit` (201), `a_scim_password_write_waits_for_a_hash_permit` (200),
> `the_lock_and_the_unlock_hash_under_a_permit` (did not wait).
> **Not foreseen.** The repository doors and bootstrap's OPAQUE client half. The public lock report answers 200 whatever happens,
> so it waits without limit instead of dropping the lock. One-time start-up hashing (dummy hash, pepper tag) stays as it is.

**Origin:** R-01 (low, found in the review of TA-04). **Where:** axiam. **Size:** S. **Model:** Sonnet.

**Finding:** Some Argon2id runs took no permit of the process-wide hash semaphore and ran on the async worker, so the bound on concurrent hash work did not cover them.

**Do:** Give every request-reachable Argon2 run a permit for the hash work alone, on the blocking pool. A reset must not spend its link more often because of it.

**Done when:** With every permit held, each of these doors waits or answers 503 instead of hashing.

#### Wave 2: open issues and residuals

##### TA-20 — Make cached authority trustworthy

> **EXECUTED** 2027-01-01 (T-600 new, T-88 amended). A stale signed invalidation is applied, once per window for each
> message. An unverifiable one empties the cache, at most once a second, with one ERROR line a minute. Invalidations carry
> a signature of a server-only HKDF purpose beside the 1.9.0 one, which is kept for the rolling upgrade. The session cache
> and both reactor maps refuse an insert overtaken by an invalidation. The attestation roots follow the BLOB number.
> - **Failed before:** `clocks_two_minutes_apart_still_empty_the_cache`, `a_broadcast_signed_with_another_key_leaves_nothing_stale`,
>   `a_tenants_own_subkey_does_not_sign_an_invalidation`, `a_read_overtaken_by_a_revocation_does_not_refill_the_cache`,
>   `session_churn_does_not_grow_the_queue`, `a_superseded_slot_evicts_nothing`, `a_load_overtaken_…`, `a_presence_answer_overtaken_…`,
>   `a_blob_ingested_on_one_replica_takes_effect_on_the_others`, `a_build_overtaken_by_an_ingestion_does_not_refill_the_cache`.
> - **Not foreseen:** "distrust" is an emptying and not the cache's off switch, which one unsigned message per heartbeat
>   would hold down for good. The attestation roots need no broadcast: the BLOB number is read at each use, which also works
>   without a broker. A dropped entry's old queue slot also evicted its successor early.

**Origin:** #1176, H-035. **Where:** axiam. **Size:** M. **Model:** Opus (cache coherence between replicas).

**Do:** Apply a stale but correctly signed invalidation, because it only empties; raise an alert and distrust the cache on a wrong signature. Sign invalidations with a key domain of their own. Add the decision cache's generation check to the session cache and the reactor routing table. Invalidate the attestation CA cache on all replicas.

**Done when:** A read that began before a revocation cannot refill any cache after it; clocks two minutes apart still empty the cache.

##### TA-21 — Close the rate-limit gaps

> **EXECUTED** 2027-01-01. Shipped: one `rate_limit_address` (IPv6 /64, mapped as IPv4) for the REST and gRPC keys and the native sign-in bucket; both layers on `verify-email`, `resend-verification`, `reset/confirm`, `/admin/bootstrap`, PAR and `userinfo` (`introspect_per_min`); an address backstop (10x) on the client-keyed routes; `/ready` and the feed read at most once a second (T-601).
> Failed before: `rate_limit_gaps_test` (all 7: no 429 on the routes, the /64 walk and invented client ids; 8 probes for 8 callers; the feed re-read at once) and `the_grpc_key_is_the_64_and_a_mapped_address_is_its_ipv4` (full addresses).
> Not foreseen: `bc-authorize` is client-keyed too and got the backstop; `ip_client_id` is mintable as well, so the backstop is not tied to `client_id`.

**Origin:** #1175, #1164, H-110, H-112. **Where:** axiam. **Size:** M. **Model:** Sonnet (existing limiter, more routes).

**Do:** Add the limiter to `verify-email`, `resend-verification`, `reset/confirm` and `/admin/bootstrap`. Key IPv6 clients by /64 for REST and gRPC. Add a per-address backstop to `KEY=client_id` and the shared limiter to `/oauth2/par`. Limit `userinfo`. Answer `/ready` and the revocation feed from a value cached for one or two seconds.

**Done when:** A client that walks a /64 meets the same limit as one address; each route answers 429 and the spec says so.

##### TA-22 — Survive a broken broker connection

> **EXECUTED** 2027-01-01 (T-606). lapin 4.13.1 fixes two of the ways in which a recovery hangs, not this one: a channel being opened when the
> connection is lost still locks up the IO thread (`ChannelStatus::finalize_connection` drops the last handle of a channel under that channel's
> lock). So both: 4.13.1, and a watchdog (`axiam-amqp/src/watchdog.rs`) on threads of its own, which raises `FatalStop` and exits after its deadline.
> Every AMQP consumer runs in `FatalStop::spawn_consumer`; the reactor reply queue is `axiam.reactor.replies.<uuid>`, new for each session; errors
> name the missing right; `boot.rs` returns an error instead of a panic. lapin's own dials are bounded by `AXIAM__AMQP__CONNECT_TIMEOUT_MS`.
> - **Ten rounds of a silent 14 s partition** (one channel opened every 20 ms, heartbeat 4 s): all ten ended in a restart by the watchdog, 70 s
>   after the network came back. Without a working watchdog the rounds tried were silent: one with 4.13.0, four with 4.13.1.
> - **Failed before:** `a_silent_partition_ends_in_recovery_or_a_restart` (STUCK), `an_outage_costs_the_reactors_one_connection_and_a_new_reply_queue`,
>   `a_missing_right_is_named`, `a_refusal_names_the_missing_right_and_the_resource`, `a_consumer_that_panics_is_dead` (`None`, not raised).
> - **Not foreseen:** the locked-up library also blocks the threads of the async runtime, so the orderly stop alone does not end the process. An
>   error from lapin is no sign of life: it refuses by itself what is asked on a channel it never restores. While it dials it is `Connecting`, which
>   set the first watchdog off in a plain outage (`the_watchdog_leaves_an_unreachable_broker_to_lapin`). N-007 holds without a change.

**Origin:** #1167, residuals 2.3. **Where:** axiam. **Size:** M. **Model:** Opus (deadlock in a dependency).

**Do:** Prefer a lapin release that fixes the deadlock; otherwise add a watchdog that ends the process when the AMQP runtime does not answer. Raise `FatalStop` from a drop guard, so that a panic counts too. Declare the reactor reply queue under a new name after recovery. Name the missing right when a broker account lacks one.

**Done when:** Ten rounds of a silent 14-second partition end in recovery or in a restart, never in a silent process.

##### TA-23 — Make six settings take effect

> **EXECUTED** 2027-01-01 (T-602). The effective settings bound every lifetime at every minting site, the grace period, both switches and leaf and SAML IdP validity; v164 sets both switches to `true`.
> Failed before (HTTP tests; the unit tests need the new types): the six tests of `effective_settings_enforced_test` (900 for 300; 2592000 for 3600; challenge 300 for 120; pending 401 for 200; grace 200 for 401) and `certificate_validity_settings_set_the_default_and_lower_the_cap` (no default without `validity_days`).
> Not foreseen: a raised deployment value is now shortened by the system defaults (upgrade note **Act**); `validity_days` became optional; CA certificates are not covered.

**Origin:** #1166. **Where:** axiam. **Size:** M. **Model:** Sonnet (the issue specifies the rule).

**Do:** Read the effective settings wherever the deployment's value is used. A setting may shorten a lifetime, never lengthen it. Do the same for `default_cert_validity_days` and `max_cert_validity_days`.

**Done when:** One test per setting shows the effect, the bound and the fallback.

##### TA-24 — One person, one account across federation doors

> **EXECUTED (2027-01-01).** `axiam_federation::subject::identify` reads the subject for every OIDC and OAuth2 door: browser,
> native, links and exchange. No migration: the raw `sub` is no longer a key. Without the mapped claim the exchange refuses.
> Accounts that an earlier exchange made under the raw `sub` are reported (`federation.duplicate_account`, once per process),
> not merged; a disabled one still stops the exchange (N-073, T-160). A token for a login client is an ID token unless it has
> `at+jwt`, `Bearer` or `scp` (H-090, T-159).
> Failed before, in `federation_one_account_test.rs`: `with_a_mapped_subject_both_doors_reach_one_account` (2 accounts, not 1),
> `disabling_the_one_account_stops_both_doors` and `a_token_without_the_mapped_claim_...` (got past the subject check),
> `a_sub_equal_to_somebodys_mapped_subject_...`, `an_account_of_an_earlier_exchange_...`, `an_id_token_without_a_marker_...`
> (each 200), `a_mapped_subject_equal_to_an_old_raw_link_...` (signed in), `links_from_before_the_upgrade_keep_working` (no token).
> Not foreseen: old accounts carry no mark, so they are recognised by their name; a provider that sends neither a name nor an
> address makes the same kind by sign-in. Those people sign in as before, but the exchange refuses them until marked.

**Origin:** #1163, H-088, H-090. **Where:** axiam. **Size:** M. **Model:** Opus (account identity, with existing duplicates).

**Do:** Resolve the subject of a token exchange through the same mapping as the browser sign-in, and keep raw and mapped subjects in separate key spaces. Report existing duplicates to the administrator; do not merge them. Refuse an ID token whose audience is the provider's login client.

**Done when:** With a custom `external_subject` both doors reach one account; disabling it stops both.

##### TA-25 — Sign audit batches

> **EXECUTED (2027-01-01).** One replica at a time signs the audit log in chained batches (ECDSA P-384, schema v166), one chain per
> tenant, per organization's system log and for the other system rows. Own deployment key `audit_signing_key_pem`, made by
> `just vault-seed`; without Vault opt-in, with a warning. What the digests leave out is one list
> (`axiam-core/src/audit_evidence.rs`, which also says what the chain does not prove). `GET /api/v1/audit-logs/verify`, `…/system/verify`
> and `axiam-server verify-audit` name the rows. Event `audit_signing_failed`. T-19, T-103, T-111 amended; T-609 not used.
> Failed before: `a_changed_row_is_named_to_those_who_may_read_it` (404: nothing could verify the log).
> **Not foreseen.** The retention sweep would have removed the newest batch of a quiet chain, and with it the start of the next one; it
> keeps that one now. The server only reads Vault, so the seed script makes the key. A row is signed five minutes after it was
> written at the earliest. TA-65: an id in `action` may become another UUID or `{id}` and the digest stays the same; any other change, or a new
> key in the list, needs a new digest version.

**Origin:** #1142, T-19, T-103, T-111, M-13. **Where:** axiam. **Size:** L. **Model:** Opus (new evidence format, key custody and retention).

**Do:** A background job, one replica at a time, signs chained batches and stores them in `audit_signature`. Sign with ECDSA P-384, not Ed25519 (§4.1). The signature covers a hash per row that leaves out the erasable fields. Batches at the retention edge stay verifiable. An operation verifies a range; a late or failed batch notifies the administrators.

**Done when:** Changing, deleting or inserting a row is named by the verification; an erasure and a retention run are not reported as tampering.

##### TA-26 — Sign tokens with ES384

> **EXECUTED (2027-01-01).** The key ring holds Ed25519 and P-384 keys; the key decides `EdDSA` or `ES384`. A second pair
> (`AXIAM__AUTH__JWT_SECOND_*`) signs ID and logout tokens of clients that registered `id_token_signed_response_alg` (schema v163).
> EdDSA stays the default. ES384 accepted in `client-jws`; `use` and `key_ops` respected (N-126). P-11: leaves default to P-384,
> OpenPGP keys to RSA-4096, Ed25519 with a warning. T-38, T-47 and T-171 amended; T-603 not used.
> Failed before: `a_key_for_another_purpose_verifies_nothing` (a `use=enc` key verified), `a_p384_key_is_an_es384_key` (refused),
> `a_p384_pair_signs_es384` ("not an Ed25519 public key in PEM").
> **Not foreseen.** Publishing both keys is not enough for a per-client choice: the second one has to sign too, hence a second pair.
> 1.9 does not start with a P-384 key, so a change begins after the last 1.9 replica. Registration used to ignore
> `id_token_signed_response_alg`; an application that sends `RS256` is now refused (changed by TA-68, which also covers `ES384` without a key). ES384 is outside FAPI 2.0's algorithm list.

**Origin:** #1109, M-7, P-11, NIST 2026-12-30. **Where:** axiam. **Size:** L. **Model:** Opus (two algorithms in one key ring).

**Do:** Teach the key ring, the JWKS (`y`, `crv` P-384), discovery and `crypto_policy.rs` a second algorithm. Publish both keys, with `id_token_signed_response_alg` per client. Accept ES384 for client assertions, DPoP and signed CIBA requests. Respect `use` and `key_ops` of registered keys. **EdDSA remains the default.** Write the 2027 switch-over and a note on ML-DSA (RFC 9964: signatures too large for the session cookie) into `crypto-agility-assessment.md`.

**Done when:** A deployment runs with either algorithm and through a rotation from one to the other without a refused token; an ES384 key is never used for EdDSA or the reverse.

##### TA-27 — Single use and check-then-write

> **EXECUTED (2027-01-01).** Removing a factor is one transaction that writes the user's row first (`remove_mfa_factor`); MFA is never
> switched off by it. Initial access tokens: transaction plus nonce read-back (schema v169). A DPoP `jti` is recorded after client
> authentication, before the grant is looked at. A reactor update applies to the row it was checked on. The audit consumer writes the
> row and the nonce in one transaction; `audited` on the nonce tells it from one that 1.9.0 recorded without a row. T-610 new, T-172 amended. `single_use_live_test` races all five on SurrealDB 4.1.5 in CI.
> Failed before: `ta27_two_deletions_that_overlap_leave_one_factor` ("MFA was switched off"),
> `ta27_a_redemption_overwritten_by_another_is_refused` ("two callers would hold one token"),
> `ta27_a_dpop_proof_is_spent_by_its_authenticated_client_only` (400, not 401, for a stranger),
> `ta27_concurrent_updates_never_leave_an_enabled_listener` (enabled `listen` row), `ta27_an_event_whose_append_failed_can_be_replayed`
> (refused as a replay), `ta27_a_redelivery_after_the_append_adds_no_second_row` (2 rows). In review, on a version that took the row's
> id from the nonce: `ta27_an_ingested_event_is_signed_and_verifies_clean` (`RowInserted`; TA-25 finds rows by the time in their id).
> **Not foreseen.** Snapshot isolation makes "one transaction" not enough: the racers need a common row to write. N-109's order alone
> would have doubled rows, hence one transaction. The user documentation said that removing the last factor switches MFA
> off; it is refused. A public client's proof is recorded once its `client_id` is known: it has no credential.

**Origin:** H-018, H-021, H-062, residual on #1123. **Where:** axiam. **Size:** M. **Model:** Opus (transactions).

**Do:** Delete a factor and check for the last one in one transaction. Claim initial access tokens like the other single-use rows. Record a DPoP `jti` only after client authentication. Make the `listen` reactor rule part of the write. Record the audit consumer's nonce after the append.

**Done when:** Concurrent tests against a real SurrealDB, not only the in-memory engine.

##### TA-28 — Low entries: sessions and OAuth2

> **EXECUTED** 2027-01-01 (T-170, T-172, T-290, T-509, T-510, T-599 amended). All rows fixed except: N-095 and
> the oversized RFC 7592 update stay (deliberate, documented or pinned); the §2.1 rows on exchanged tokens (bounded
> by the access-token lifetime), revoke-all (a feature) and unlock (TA-15) are not changed; listen reactor is TA-27.
> N-025 and N-043 are deployment options, off by default (not per tenant as suggested).
> - **Failed before:** one test per fixed item (wrong status or value), e.g. `…earns_no_code_on_the_cookie_path`
>   (code issued), `d4_the_consent_covers_the_resource…` (second target without a prompt), `…narrowed_to_m2m`
>   (answered), `a_password_the_baseline_policy_refuses…` (201), `…synced_passkey…` (`hwk`).
> - **Not foreseen:** the resumed PAR query and the Privacy page read the consent version too.

**Origin:** H-005, H-006, H-011, H-012, H-017, H-124, residuals 2.1, P-5. **Where:** axiam. **Size:** M. **Model:** Sonnet (many small, separately specified items).

**Do:** Work through the rows of `residuals-after-1.9.0.md` §1 named here and the open items of its §2.1. Add: console sign-in for deleting an organization; an issuer-only audience option for `private_key_jwt`; the resource on the consent page and in the consent record; suspended tenants refuse registrations; tokens narrowed to `axiam:m2m` are refused by `GetUser` and `ReactorAdmin`; nobody invites themself.

**Done when:** One test per item, or a recorded decision.

##### TA-29 — Low entries: authorization, directory, runtime

> **EXECUTED** 2027-01-01. Fixed: H-064, H-082, H-086, H-100, H-103, H-114, H-128, H-129, H-130 and, from TA-38, the
> plaintext gRPC listener's spin on descriptor exhaustion. Decided: H-037 (the `email` scope governs OIDC claims; the
> two management reads are documented, not changed). H-114 is a default change: 300 s with the HTTP engine.
> Failed before: `an_entry_with_a_port_exempts_that_port_only`, `unusual_spellings_stay_apart`,
> `a_free_text_identifier_…_is_another_entry`, `an_account_linked_to_a_differently_written_identifier_is_refused`,
> `the_registration_row_of_a_very_long_client_id_is_bounded` (2035 bytes), `an_organization_claim_…_is_refused` (200),
> `an_assignment_to_a_resource_…_is_refused` (204), `a_scope_under_a_resource_…_is_refused` (201),
> `a_rest_request_is_bounded_with_either_database_engine`, `a_plaintext_listener_…_without_spinning` (994 ms CPU in 1 s).
> H-130 is text: the OpenAPI spec picks it up at the contract freeze. No migration.
> Corrected at the wave 2 gate: the H-128 check also refused a role at `/network` before the first segment was stored
> (`network_routes_test`, 404 for 204). The root and its two branches are exempt (`is_fixed_network_node`).

**Origin:** H-037, H-064, H-082, H-086, H-100, H-103, H-114, H-128, H-129, H-130. **Where:** axiam. **Size:** M. **Model:** Sonnet (as TA-28).

**Do:** Work through these rows as described in `residuals-after-1.9.0.md` §1.

**Done when:** One test per item; #1165 can close.

##### TA-58 — Bound the attributes of one XML element

> **EXECUTED (2027-01-01).** `admit_document` (`saml_idp/request.rs`) is the one gate in front of libxml2, samael and
> xmlsec: encoding, markup declarations, then at most 256 attributes (namespace declarations included) on one element.
> All five places that read outside XML call it. New threat T-604.
> Failed before: `a_request_with_too_many_attributes_on_one_element_is_refused`, `a_logout_message_with_…`,
> `a_response_with_…`, `metadata_with_…_is_refused_before_parsing`, `a_full_size_document_with_…_is_refused_quickly`
> (each was read: `Ok` instead of a refusal), `a_signature_over_too_many_attributes_is_not_verified` (it verified).
> Measured (512 KiB, one element): libxml2 47 s, namespace declarations alone 0.18 s, quick-xml 4 ms (it hashes the names),
> the new check 1.3 ms, and at most 13 ms on any document tried.
> Not foreseen: libxml2 reads on after an error, from wherever it stood, so a count that only follows well-formed XML
> misses elements behind a broken comment, CDATA section, processing instruction or tag. Such markup is refused. The one
> effect on documents read today: unsigned IdP metadata that is not well-formed, which only quick-xml read, is refused.

**Origin:** R-02 (medium), found in the reviews of wave 1. **Where:** axiam. **Size:** M. **Model:** Opus (a pre-check in front of a parser must read the text as the parser does).

**Finding:** libxml2 compares every attribute of an element with the others, so the time grows with the square of their number. A metadata document under the 512 KiB cap can hold a CPU for tens of seconds; the import needs an administrator's permission, but the effect reaches other tenants. Routes without a sign-in accept at most 64 KiB, which takes about 0.14 s.

**Do:** Refuse a document with more than 256 attributes, namespace declarations included, on one element before libxml2 reads it, at every door that takes XML from outside. Check what quick-xml does with the same document.

**Done when:** A full-size document of one element with many attributes is refused within milliseconds at each door, in every encoding the parser accepts, and real metadata still imports.

##### TA-59 — Identify people only by confirmed addresses

> **EXECUTED 2027-01-01.** A CIBA `login_hint` with an `@` is looked up only as an address and names an account only
> where `User::email_is_vouched_for` holds; any other hint is looked up only as a username. So a username never stands
> in for an address, and one that is the account's own vouched address keeps working through the address. Each hint
> costs one lookup, and the rest is the path of an unknown hint. gRPC `GetUserInfo` and, by the same gap, `GetUser`
> return `email_verified` (additive proto fields).
>
> Failed before: `ta_59_an_unconfirmed_address_names_nobody` ("an unconfirmed address named an account"),
> `ta_59_a_username_does_not_stand_in_for_an_address` ("a username won over the person whose address it is"),
> `ta_59_userinfo_says_whether_the_address_is_verified` and `ta_59_get_user_says_whether_the_address_is_verified`
> (field declared, server not setting it: `None`, not `Some(false)`).
>
> Not foreseen: a username that reads as an address but is not the account's own (a user principal name) no longer
> works as a hint, because nothing records who chose a username; the upgrade notes name the alternatives.

**Origin:** R-03 (medium), found in the reviews of wave 1. **Where:** axiam. **Size:** M. **Model:** Opus (account identity, same root as F-01).

**Finding:** The CIBA `login_hint` finds a person by an address nobody confirmed, so a request meant for one person can reach the account of another who entered that address. gRPC `GetUserInfo` returns an address without saying whether it is confirmed.

**Do:** Resolve an address in `login_hint` only where somebody vouches for it, by the rule TA-01 introduced, and let no username stand in for another account's address. Return an address over gRPC with its `email_verified` state, as the REST userinfo does. Look for other places that find or name a person by address.

**Done when:** A hint with an unconfirmed address reaches nobody and answers like an unknown one; a gRPC caller can tell a confirmed address from another.

##### TA-60 — Re-check the whole client certificate chain on resumption

> **EXECUTED (2027-01-01).** rustls 0.23.49 keeps in a session the certificates the client sent, not the anchor and no
> date. So each listener builds the path again when it takes a connection over, resumed or not
> (`ReloadableClientCertVerifier::peer_chain`), and keeps one moment, the earliest `notAfter` on it; requests compare the
> time with it. The anchor's expiry is noted when the bundle is read. T-585 amended.
> Failed before: `mtls_chain_expiry::an_expired_ca_ends_the_identities_below_it_on_the_rest_listener` (200) and
> `grpc_client_auth::an_expired_ca_ends_the_identities_below_it_on_the_grpc_listener` (served), for an expired
> intermediate and an expired anchor, resumed and open, under `optional` and `required`.
> **Not foreseen.** webpki never reads an anchor's dates, so the rule for anchors holds for full handshakes too; refusing
> only resumed connections would have let a client in on every other attempt. This concerns bundles of the operator's
> own (flagged CAs leave the set when they expire) and is in the upgrade notes as breaking. tonic has one slot for what
> it knows of a connection, so the gRPC stream got a type of its own and `GrpcTls::Rustls` a second value.

**Origin:** R-04 (low), found in the reviews of wave 1. **Where:** axiam. **Size:** S. **Model:** Opus (TLS internals, continues TA-17).

**Finding:** A resumed TLS session is refused when the client's own certificate has expired, but not when an intermediate or the trust anchor has expired since the full handshake.

**Do:** Extend the check of TA-17 to what the full handshake would refuse for age, as far as the resumed session still knows the chain; tie it to the validity of the anchors in use where it does not.

**Done when:** A resumed connection whose intermediate or anchor has expired is refused by the REST and the gRPC listener.

##### TA-61 — Close the last gaps in ending grants

> **EXECUTED (2027-01-01).** (a) Native sign-in makes TA-07's check after the write. (b) `DeviceGrantRepository::approve_in_session` names the
> user on the undecided grant, then approves it in a transaction that reads the session: either that finds the session gone (`401`), or the
> deletion that follows finds the grant. (c) A code replay ends the session's lineage; TA-06's store then tells relying parties and SSF. (d)
> `oauth2.device_code_replayed`, one row per grant (schema v165), names both causes, because a device that lost its answer polls once more.
> T-584, T-250 and T-163 are amended.
> Failed before: `ta61_a_native_session_ending_with_the_refresh_token_write_leaves_no_token` (`200` with a refresh token); in `device_flow_test`
> `ta61_an_approval_overtaken_by_an_mfa_reset_grants_nothing` and `…_while_it_is_written_grants_nothing` (`200`, ok), `ta61_the_voiding_pass_finds_an_approval_under_way`
> (grant left), `ta61_a_redeemed_device_code_presented_again_is_audited_once` (0 rows); `ta61_a_code_replay_ends_the_session_the_console_refreshed`
> and, in `backchannel_logout_doors_test`, `a_code_replay_after_a_console_refresh_tells_the_relying_party_once` (session live).
> **Not foreseen.** Not reproduced for a tenant suspension: it deletes undecided grants too, so a late approval finds none (pinned by a test).
> A check of the session beside the approval is not enough, as the two rows do not conflict; hence the two writes. The
> deployment guide documented (c) as the scope of both replays; for a refresh-token replay it stays so.

**Origin:** R-05, R-08 (low), found in the reviews of wave 1. **Where:** axiam. **Size:** M. **Model:** Opus (races in the token code, continues TA-07 and TA-08).

**Finding:** (a) Native sign-in writes its refresh token without looking at its new session again. (b) A device approval under way while the person's sessions are revoked can land after the revocation. (c) The replay of an authorization code ends the session by its row id and misses one the console refreshed since. (d) A redeemed `device_code` presented again leaves no trace in the audit log.

**Do:** Use the same check after the write as the other grants; make the approval conditional on a live session; find the session of a replayed code by its lineage; record the repeated `device_code`.

**Done when:** One test per item with the interleaving fixed, not timed.

##### TA-62 — Hold the hash permit until Argon2 has ended

> **EXECUTED (2027-01-01).** Every password verify and hash of a request takes its permit into the blocking closure
> (`HashGate::run`; `HashGate::start` where the directory is asked beside the dummy verify; an owned `try_acquire` for the
> sign-in upgrade, which now takes `&Arc<Semaphore>`). The PKI services do the same (`permit::run_under_permit`, and the CRL).
> T-571 amended.
> Failed before, each with the permit free while the work was still queued: the 8 tests of `hash_permit_abandoned_test`,
> `a_dropped_credential_check_keeps_its_permit`, `a_dropped_ca_request_keeps_its_permit`, `a_dropped_pgp_key_generation_keeps_its_permit`.
> **Not foreseen.** The same gap in the CA, certificate, CRL and OpenPGP work. The SAML doors already moved their permit.

**Origin:** R-06 (low), found in the reviews of wave 1. **Where:** axiam. **Size:** S. **Model:** Sonnet (one existing helper at more call sites).

**Finding:** The older places that verify a password hold their permit in the request. A client that hangs up frees the permit while the hash still runs, so aborted requests can exceed the limit on concurrent hashing.

**Do:** Run these places through `HashGate::run`, which keeps the permit with the work.

**Done when:** With one permit, a cancelled verification blocks the next one until its hash has ended.

##### TA-63 — Ask the four-eyes hook when a permission or resource changes meaning

> **EXECUTED 2027-01-01.** `grant.pre_assign` is asked before a permission's `action`, a resource's parent and a
> scope's name change (`grantee_kind` `permission_action`, `resource_parent`, `scope_name`, old and new value); each
> write holds only over the old value (`409`). T-593 amended.
> Failed before: `a_refusing_reactor_stops_each_door_and_nothing_is_written` (3 doors: 200, not 403),
> `a_meaning_that_changed_during_the_question_is_not_written` (200, not 409), `an_approved_change_is_written`.
> Not foreseen: the scope name is a third way in. A resource's name and type are read by no access check; no
> gRPC, AMQP or SCIM door writes permissions, resources or scopes.

**Origin:** R-07 (low to medium), found in the reviews of wave 1. **Where:** axiam. **Size:** M. **Model:** Sonnet (two more doors of TA-03's hook).

**Finding:** Renaming the action of a permission, or moving a resource to another parent, changes who may do what, and neither asks `grant.pre_assign`.

**Do:** Ask it before both writes, with new values of `grantee_kind`. Renaming only the description asks nothing.

**Done when:** With a reactor that refuses, both writes change nothing; without one, nothing changes for anybody.

##### TA-64 — Keep usernames apart from other people's addresses

> **EXECUTED 2027-01-01.** One check (`refuse_taken_names`) at self and admin update, `POST /users` and SCIM. A first
> federated sign-in is unchanged (open point: its address may be another's username).
> `User::username_for_relying_parties` feeds ID token, UserInfo (REST, gRPC), SAML `username` and outbound SCIM (`POST` then carries the user id). T-591.
> Failed before: `ta_64_*` in `username_address_collision_test` (five: 201 or 200 for 409), `scim_match_key_protection_test`
> (201), `saml_idp::tests`, `oauth2_userinfo_post_test`, `oauth2_flow_test`,
> `grpc_userinfo_test`, `outbound_scim_test` (name passed on).
> Not foreseen: there is no anonymous self-registration of users; nothing records that an administrator set a username,
> so such a name with `@` is held to the same rule as a self-chosen one. The maintainer confirmed this strict rule on
> 2027-01-01; it replaces "or an administrator" under *Do*.

**Origin:** R-09 (low to medium), found in the reviews of wave 1; R-13 (low to medium), found in the review of TA-59. **Where:** axiam. **Size:** S. **Model:** Sonnet (an existing collision check at more doors).

**Finding:** In a tenant without SCIM or a directory a person can take another account's email address as username. That person can then no longer sign in with the address. No account is taken over. R-13: a username its owner chose and that reads as somebody else's address, also one outside AXIAM, is passed on to connected services: as SAML attribute source `username`, as SCIM `userName` and as OIDC and gRPC `preferred_username`.

**Do:** Use the collision check of TA-02 for a rename, for self-registration and for accounts an administrator creates, and the same the other way round when an address is written. Pass a username with `@` on only if it is the person's own confirmed address or is managed by the directory, SCIM or an administrator.

**Done when:** Each of these doors answers 409 for a name that is another account's address, without telling an anonymous caller more than today. No connected service receives a self-chosen name that reads as an address its owner has not confirmed.

##### TA-65 — Take the erased account id out of audit actions

> **EXECUTED** 2027-01-01 (T-598 amended). A path segment that is the erased id (any spelling) becomes the nil UUID,
> in the erasure and once for earlier ones (schema v167, cursor in `_migration_lock:erased_action_ids`). Signatures hold.
> - **Failed before:** `audit_erasure_identifiers_test` (`an_erasure_takes_the_persons_id_out_of_the_actions`,
>   `…_reaches_every_page_of_the_log`, `the_upgrade_takes_erased_ids_out_of_the_actions`: ids left);
>   `audit_evidence_test::an_id_taken_out_of_a_signed_action_is_not_reported` (id left).
> - **Not foreseen:** no predicate finds every spelling, so each erasure reads the whole log in pages of 1000
>   (about 2.3 s per 100,000 rows). Rows recording no organization and later requests about the account keep the id.

**Origin:** R-10 (low), found in the reviews of wave 1. **Where:** axiam. **Size:** S. **Model:** Sonnet (extends the clean-up of TA-14).

**Finding:** The `action` of a request row holds the path, and with it the id of the account it was about. After an erasure that id still links the rows to each other and to the person's pseudonym.

**Do:** Replace the erased id in `action` during the erasure and once for earlier ones; correct `gdpr-compliance.md`.

**Done when:** After an erasure no audit row of the organization holds the id.

##### TA-66 — Raise events for the acts still missing

> **EXECUTED** 2027-01-01 (T-594 amended). gRPC refusals: `auth.credentials_validated` `Failure` maps to
> `login_failure`; `grpc_notification::grpc_audit_log` queues the row (`QueuedSink`) for the rules. SCIM user writes
> raise `user_created`/`user_updated`/`user_deleted` (no bulk exists); passkey registration, factor removal and MFA
> reset raise `mfa_enrollment_changed`. `client_credentials` raises none (documented).
> - **Failed before:** `grpc_credential_notification_test` (no mail), `a_scim_user_write_raises_its_event` (nil
>   tenant, no event), `every_factor_change_raises_mfa_enrollment_changed` (no event on five requests).
> - **Not foreseen:** the gRPC rows bypassed the audit middleware, so a mapping alone reaches no rule; SCIM
>   provisioning-token user rows had no tenant, as TA-13 found for groups.

**Origin:** R-11 (low), found in the reviews of wave 1. **Where:** axiam. **Size:** S. **Model:** Sonnet (continues TA-13).

**Finding:** No notification is raised for a password refused over gRPC `ValidateCredentials`, for users created or deleted over SCIM, and for a passkey added to an existing account.

**Do:** Raise `login_failure`, `user_created`, `user_deleted` and `mfa_enrollment_changed` there. A failed `client_credentials` request is a client, not a person: document that it raises none.

**Done when:** One test per door sees its event in the right tenant.

##### TA-67 — Keep the server's lifetimes where nothing was saved

> **EXECUTED** 2027-01-01 (T-602 amended). Without a saved row the four `AXIAM__AUTH__*` values (access, refresh, MFA challenge, grace) replace the built-in ones: `deployment_defaults`, served by the settings repository to every reader; bootstrap seeds them; the console no longer rounds an unedited lifetime.
> Failed before: `without_a_saved_row_the_deployments_values_apply_and_are_shown` (access 900 for 3600), `bootstrap_seeds_the_deployments_lifetimes` (900 for 3600), `SettingsPage` "keeps the stored seconds" (1020 for 1000).
> Not foreseen: 1.9 bootstrap stored the built-in lifetimes. Decided by the maintainer: v168 marks the organization rows never changed since the first save (`updated_at - created_at < 1ms`) that hold all four, and the server raises them to its values once (`adopt_deployment_lifetimes`); raise only, so tenant overrides stay valid. Rows saved again keep what is stored (**Act**). Accepted risk: exactly these values chosen in the only save. `settings_first_run_adoption_test` failed 3 of 4 with a stub step (900 for 1800). Certificate validities have no server setting and keep 365/730.

**Origin:** review of TA-23, decided by the maintainer on 2027-01-01. **Where:** axiam. **Size:** S. **Model:** Sonnet (one source of default values).

**Finding:** Since TA-23 an organization without saved settings gets the built-in defaults. An operator who raised a lifetime in the server configuration would lose that value at the upgrade.

**Do:** Where an organization has saved no settings, use the values of the server configuration in place of the built-in defaults, for what takes effect and for what the API and the console show. Saved settings still apply and can only shorten.

**Done when:** Without a saved row, a raised server value holds for tokens, refresh tokens and the grace period; with one, the saved value does.

##### TA-68 — Ignore an algorithm AXIAM does not sign at registration

> **EXECUTED (2027-01-01).** DCR (registration and RFC 7592 update) and CIMD (first fetch and refetch) drop any value no
> configured key signs (`id_token_alg::keep_available`): `RS256`, `none`, and `ES384` without a P-384 key. `none` was
> ignored before TA-26 and OIDC Registration §2 allows it to a code-flow client. The admin API refuses as before. A
> client whose key is taken away keeps TA-26's refusal of grants until an update or refetch, which drops the value.
> No profile sets an ID token algorithm, and self-registered clients are `standard`.
> Failed before: `ta_68_an_algorithm_axiam_does_not_sign_is_dropped` (`400` for `RS256`),
> `ta_68_a_document_naming_an_unsigned_algorithm_is_materialised_without_it` (no client),
> `a_registration_names_only_…` (`400` for `ES384`), `a_document_names_only_…` (no client),
> `ta_68_a_refetch_drops_an_algorithm_no_key_signs_any_more` (kept `ES384`).
> Not foreseen: a refused refetch left the old row in place, `ES384` included.

**Origin:** review of TA-26, decided by the maintainer on 2027-01-01. **Where:** axiam. **Size:** S. **Model:** Sonnet.

**Finding:** Since TA-26 a client that registers itself with an `id_token_signed_response_alg` such as `RS256` is refused. Before, the field was ignored, so existing clients would break.

**Do:** For DCR and client metadata documents, drop a value AXIAM does not sign with and answer without the field (RFC 7591 §3.2.1). The admin API keeps refusing it, and `none` is never honoured.

**Done when:** Such a client registers, its registration does not carry the field, and its ID tokens are signed with the default key.

##### TA-69 — Count CIBA requests per person, not per spelling

> **EXECUTED (2027-01-01).** The per-hint cap counts an address (`login_hint` with an `@`) through `fold_email`, the
> form `get_by_email` matches (surrounding whitespace, already trimmed, and Unicode lower case). Usernames are matched
> exactly and stay counted exactly. T-605 amended.
> Failed before: `ta_69_spellings_of_one_address_share_one_allowance` ("a fourth spelling of one address got past the cap").
> Not foreseen: a username, an address and an ID token of one person stay three hints (the cap runs before the lookup);
> two old accounts whose addresses differ only in case now share an allowance.

**Origin:** R-12 (low), found in the review of TA-59. **Where:** axiam. **Size:** S. **Model:** Sonnet.

**Finding:** The limit on CIBA requests for one hint counts `a@x` and `A@x` apart, though both reach the same person.

**Do:** Count a hint under the form it is looked up by.

**Done when:** Requests that differ only in upper and lower case share one allowance.

##### TA-70 — Bound the namespace declarations in scope

> **EXECUTED (2027-01-01).** The scan of `admit_document` also keeps the declarations of every open element and refuses
> more than 128 together, as `TooManyAttributes`, so answers and doors stay those of TA-58. T-604 amended.
> Why 128 and not 256: the repository's and samael's sample documents have at most 9, a federation aggregate that
> declares twenty prefixes three times over has 61, and quick-xml 0.42 defaults to 128.
> Measured (512 KiB, CPU time, busy machine): worst before 5 to 7 s (60 to 75 levels of 250 declarations, then
> `<p:a/>` whose prefix the outermost declares; prefixed attributes 3 s, an undeclared or default one under 1 s),
> worst after 0.09 s in C and 0.18 s in the test build. Siblings that each declare are harmless. quick-xml: 0.01 s.
> Failed before (each read instead of refused): `nested_elements_with_many_namespace_declarations_are_refused`,
> `what_only_looks_like_an_end_tag_closes_nothing`, `the_scan_counts_what_libxml2_reads`, and the TA-58 test of each
> door, which now also sends 129 declarations on one element.
> Not foreseen: libxml2 gives an element up after a broken start tag, so the two stacks differ; the scan's always
> contains libxml2's. The last test compares both on 2000 generated documents, whole and damaged. An end tag with
> nothing open is now refused.

**Origin:** R-14 (low to medium), found in the review of TA-58. **Where:** axiam. **Size:** S. **Model:** Opus (the same pre-check in front of a parser).

**Finding:** TA-58 bounds the attributes of one element. 512 KiB of nested elements with 250 namespace declarations each stay below that bound and take libxml2 6 to 7 s per parse.

**Do:** In the same scan, bound the namespace declarations of all open elements together.

**Done when:** Such a document is refused before it is parsed, and the metadata and responses of common identity providers still pass.

##### TA-71 — Ask four eyes before a denied scope is deleted

> **EXECUTED 2027-01-01.** `grant.pre_assign` (`deny_removal`, `removed` `scope`) is asked before a scope goes that a
> role denies something for: on its own, with its resource or network segment, and by `PUT` and `DELETE` of a UMA
> resource set (`403` if refused, nothing changed). The deletion holds only over the denies asked about (`409`); a deny
> writes the scopes it names, so the two conflict. No migration. T-593 amended.
> Failed before: `deleting_a_denied_scope_lifts_the_deny_only_with_consent` (the real engine allows after a `204`),
> `a_refusing_reactor_stops_each_door_and_nothing_is_written`, `an_answer_the_event_does_not_have_refuses_too`,
> `an_approved_change_is_written` (2 new doors each: `204`, not asked),
> `a_resource_server_cannot_drop_a_denied_scope_without_consent` (`200`),
> `a_deny_written_during_the_question_keeps_the_resource_set_as_it_was` (`200`, not `409`).
> Not foreseen: the resources below inherit the deny too, so the question does not depend on a scope of that name
> further up. `PUT` of a resource set renamed the resource before it touched the scopes; the scopes now go first.

**Origin:** R-16 (low), found in the review of TA-63. **Where:** axiam. **Size:** S. **Model:** Opus (authorization semantics).

**Finding:** A deny grant names a scope, and a resource further up has a scope of the same name. Once the denied scope is deleted, a request for that name resolves to the scope further up, which the deny does not name, and an allow without a scope grants it. Deleting a scope asks no approver, in the management API or through a UMA client's update of its resource.

**Do:** Ask the approver as for the removal of a deny (TA-03), at every door that deletes a scope.

**Done when:** No door deletes a scope that a deny grant names without the approver's consent, and deleting any other scope works as before.

##### TA-72 — Events for two account acts still missing

> **EXECUTED 2027-01-01.** Both acts raise `mfa_enrollment_changed` from the handler, if the account had a factor and
> has none afterwards, also if a later step fails. The link's request is unauthenticated, so an accepted link now names
> its tenant on the audit row; without that no rule could match. The three gaps are in `docs/admin/README.md`. T-594
> amended.
> Failed before: `the_reported_address_change_raises_mfa_enrollment_changed_once` (no event, tenant nil),
> `linking_an_account_that_has_a_passkey_raises_mfa_enrollment_changed` (no event).
> Not foreseen: the unlock repeats the wipe. After a complete lock it finds nothing and raises nothing; if it still
> finds a factor (the lock was incomplete, or one was added since), its removal is an act of its own and is raised.

**Origin:** R-15 (low), found in the review of TA-66. **Where:** axiam. **Size:** S. **Model:** Opus (done together with TA-71).

**Finding:** Five acts on accounts raise no notification event.

**Do:** Raise `mfa_enrollment_changed` when the "this address change wasn't me" link removes a person's factors, and when linking an account to the directory deletes its passkeys. Accepted and documented as known gaps: accounts created at the first federated or directory sign-in, accounts created or disabled by directory synchronization, and the final deletion at the end of an erasure.

**Done when:** Both acts reach a subscribed rule, and the administrator guide names the three gaps.
##### TA-55 — Console: keep stored overrides, refuse unknown OPAQUE parameters

> **EXECUTED 2027-01-01.** Both forms build the `PUT` from the stored override and refuse to save while it is loading
> or failed to load. An unknown OPAQUE `suite` or `ksf` and unusable costs are refused in every mode, with their own
> message, before anything is stretched; `404` and a module that did not load still fall back. Console only.
> Failed before: `keeps every member of the override through an unrelated save` (both forms),
> `keeps the members without a control when a group is added or removed`, `does not take a null member for an override`,
> `seeds from the override when it loads only on a second attempt`, `refuses to save while the tenant's override …` (2),
> `refuses … without sending the password on` (8), `refuses an unknown suite` (enrolment),
> `says so, and never sends the new password`.
> Not foreseen: the server answers a member it does not override with `null`, which the panel took for an override;
> an override that failed to load and then loaded left every group unticked.

**Origin:** B-01 and H3 (low), found in the TA-38 audit (unit B). **Where:** axiam. **Size:** S. **Model:** Sonnet.

**Finding:** `PUT` replaces a tenant's settings override, and both console forms built it from their own fields only, so
a save dropped overrides set by other means. The sign-in form treated OPAQUE parameters it cannot perform as "not
offered" and sent the password to `/auth/login`, whatever the mode; an unknown suite was ignored.

**Do:** Start each save from the stored override. Refuse unknown parameters in every mode (CONTRACT §23.4 rules 3, 4).

**Done when:** An unrelated save keeps every member of the override, and no refused exchange is followed by the password.

##### TA-56 — Keep link tokens out of query strings and access logs

> **EXECUTED 2027-01-01.** Reset and verification links carry the token in the fragment; the pages (the email-change
> report too) read fragment or query, clear the bar on load and keep the token in state; forced MFA setup moved to the
> fragment as well. The console's nginx logs paths only, with the export token cut. Ingress advice and notes written.
> Failed before: `action_url_is_substituted_in_rendered_{password_reset,verification}_email`,
> `a_pending_account_is_quietly_sent_one_fresh_mail_per_cooldown`, the `linkTokens.test.tsx` cases (6),
> `uses its own format, without query string or Referer`, the access-log step of the console image check.
> Left as they are: links that open an API route (deletion cancel, data export), the device page's `user_code`
> and the CIBA `request_id` (the sign-in resume would drop a fragment). The link base is the issuer's own origin.

**Origin:** B-03 (low), found in the TA-38 audit (unit B). **Where:** axiam. **Size:** S. **Model:** Sonnet.

**Finding:** Password reset and email verification links carried the token in the query, and the console's nginx logged
the request line and the `Referer`.

**Do:** Put the token in the fragment, accept the query for mails already sent, and redact the access log.

**Done when:** No mailed console link has a secret before `#`, and the access log holds no query string.

##### TA-76 — Name the requested resource on the approval pages

> **EXECUTED 2027-01-01.** `device/verify` and the CIBA request and list answers carry the stored `resource`
> (optional, absent when none); both pages show it as plain text in the consent page's words. Threat T-624.
> Failed before: `ta76_verify_names_the_resource_the_grant_is_bound_to`,
> `ta76_the_page_and_the_list_name_the_requested_resource`, `names the resource the device asked for, …`,
> `names the requested resource, …`.
> The CIBA mail lists no scopes, so it was left as it is. Both pages are in English only, as before.

**Origin:** R-19 (low), found in the TA-38 audit. **Where:** axiam. **Size:** S. **Model:** Sonnet.

**Finding:** The token of a device grant or a CIBA request is bound to the `resource` the client asked for, and neither
approval page showed it.

**Do:** Return the stored resource in the answers both pages load, and show it as text.

**Done when:** A person who approves a request that names a resource has seen it.

##### TA-74 — Switch MFA on only for a factor that exists

> **EXECUTED (2027-01-01).** `UserRepository::enable_mfa` checks for the factor and switches MFA on in one transaction that writes the
> user's row first, like `remove_mfa_factor`, so the two conflict. An enrolment whose key is gone leaves MFA off: a forced one answers
> `401` without a session, one from the profile still `201` (the key was registered). T-610 amended; no migration.
> The other writers of the flag: `promote_pending_mfa_secret` writes secret and flag in one statement and needed nothing. The
> confirmation of an enrolment from before the pending column had the same gap and uses `enable_mfa` now.
> Failed before: `ta74_mfa_stays_off_when_the_enrolled_factor_is_gone`, `ta74_a_setup_finish_whose_key_is_gone_signs_nobody_in`
> ("MFA is on and there is no factor"), `ta74_an_enrolment_and_a_deletion_never_leave_mfa_without_a_factor` (MFA on, no key, in round
> 11 of 20), `ta74_an_old_enrolment_removed_meanwhile_is_not_confirmed`. `single_use_live_test` races it on a SurrealDB server in CI.

**Origin:** R-18 (low), found in TA-27. **Where:** axiam. **Size:** S. **Model:** Opus (transactions).

**Finding:** Finishing an enrolment read the account and then switched MFA on. A deletion of that factor in between left MFA on without a factor, and the user could not sign in until an administrator reset it.

**Do:** Count the factors and switch MFA on in one transaction that conflicts with the removal of a factor.

**Done when:** Finishing an enrolment and deleting its factor end with MFA on and a factor, or with MFA off.

##### TA-79 — Switch MFA off when linking removes the only factor

> **EXECUTED (2027-01-01).** `UserRepository::disable_mfa_without_factor` switches MFA off if the account has no TOTP secret and no
> WebAuthn credential, in one write on the user's row. Linking calls it after the passkeys are deleted and records `mfa_disabled` in
> `directory.account_linked`. A repeated link repairs an account that an earlier release left this way. T-336 and T-337 amended; no
> migration. Failed before: `linking_switches_mfa_off_when_the_passkey_was_the_only_factor`,
> `linking_again_repairs_an_account_left_without_a_factor` (MFA still on in both).
> Trade-off: unless the tenant requires MFA, the directory password alone then opens the account.

**Origin:** R-21 (low), found in the review of TA-72. **Where:** axiam. **Size:** S. **Model:** Opus (done by the orchestrator).

**Finding:** Linking an account to the directory deletes its passkeys but left MFA on. A person whose only second factor was a passkey could not sign in until an administrator reset MFA.

**Do:** Switch MFA off in the same step when no second factor is left.

**Done when:** A linked account has MFA on and a factor, or MFA off.

#### Wave 3: server hardening

##### TA-30 — Protect changes of sign-in factors

> **EXECUTED (2027-01-01).** On an account with a second factor, adding, replacing or removing one and linking or
> unlinking a provider takes a proof of a factor (`factor_proof`) beside the password or the sign-in at a provider;
> without it `403 step_up_required`, `reason_code` `second_factor`. New `POST /api/v1/auth/webauthn/step-up/start`.
> Each change is mailed (`sign_in_factor_changed`, schema v170) and ends the other sessions and refresh tokens, as
> does the removal of a provider link, for the whole account: a session does not record its provider. The
> administrator's reset is the way back. T-34, T-267, T-535 and T-567 amended; the console asks for the factor.
> Failed before (`factor_change_test`, 10 of 12): `a_session_and_the_password_do_not_replace_totp` (200, not 403),
> `a_passkey_is_added_…` (201), `a_provider_is_linked_…` (200), `a_factor_change_ends_…` and
> `removing_a_provider_link_…` (two sessions left), `each_factor_change_is_mailed_…` (no mail),
> `wrong_factor_codes_lock_…`, `a_directory_account_…`, `a_federated_account_…` (400), `the_proof_of_a_passkey_…` (404).
> **Not foreseen.** The offer to link at a sign-in took a session of one factor. Federated
> accounts could not change their factors and directory accounts not remove one; now they can. N-048: the maintainer decided that
> `/account/delete` asks for no fresh proof, which would break clients and could keep a person from an erasure (documented in
> `docs/compliance/gdpr-compliance.md`).

**Origin:** NIST SP 800-63B-4 §4, ASVS 6.3.7, 7.4.3, 7.5.1. **Where:** axiam. **Size:** M. **Model:** Opus (recovery and lock-out must be thought through).

**Do:** Mail the account when a factor is added or removed. Require an existing factor, not only the password, to add or replace one, and to link a provider; keep the administrator's reset as the way out. End other sessions after a factor change or offer it, and end sessions and refresh tokens when a provider link is removed.

**Done when:** A session plus the password can no longer replace TOTP; a person who lost the only factor still has a documented way back.

##### TA-31 — Password rules

> **EXECUTED** 2027-01-01. A 15-character minimum where MFA is not enforced (`SecuritySettings::password_policy`; no stored value rewritten, stricter ones stay); the tenant's policy on REST and SCIM writes and bootstrap (breach list included, fail-open); 100 failures in a row disable the password (schema v171, audit `login.password_disabled`, owner mail); `Locked` is lifted only with `users:admin`. N-032, N-033, N-046, N-049 held; SCIM `active` had no such gap.
> - **Failed before:** `password_failure_limit_test` (right password accepted after 100); `password_rules_test` (14-character change 204, create 201, `Locked` to `Active` 200); `bootstrap_refuses_a_password_of_14_characters` (201); `scim_password_writes_apply_the_tenants_policy` (201).
> - **Not foreseen:** the reset needs a verified address and mail, so `/unlock` (`users:admin`) lifts the disablement too and the administrator guide has the operator's step for a sole administrator (maintainer's decision); a provisioner that re-sends a password below 15 on every sync is now refused; no password-hash import exists; under OPAQUE the server cannot check that a record matches the judged password; e2e and example passwords had to be lengthened.

**Origin:** M-14, NIST SP 800-63B-4 §3.1.1.2, §3.2.2. **Where:** axiam. **Size:** M. **Model:** Sonnet (policy values and three more callers).

**Do:** Raise the minimum to 15 where MFA is not enforced, effective at the next password change. Apply the tenant's policy to administrator and SCIM writes and to the first administrator. Disable a password after 100 consecutive failures until it is reset. Decide `Locked` to `Active` only with `users:admin`.

**Done when:** No sign-in with an old, shorter password breaks; the hundredth failure disables, and a reset enables again.

##### TA-32 — Protect the audit pipeline under load

> **EXECUTED.** Anonymous `401`/`404` rows that record no decision have their own 512-row queue, read by the one
> writer only when the main queue is empty; drops are counted (`anonymous_dropped`) and logged, not
> dead-lettered. Request rows are minimised before queueing, and minimisation is now idempotent. Failed before:
> `a_flood_of_anonymous_requests_loses_no_other_row` (lost `GET /api/thing`),
> `the_drain_writes_the_anonymous_rows_after_the_others` (arrival order),
> `a_dead_letter_line_holds_no_full_address_when_minimisation_is_on` (full address in the line),
> `applying_it_twice_changes_nothing_more` (a second pass dropped the address).
> Not foreseen: the repository's second minimisation pass would have erased the shortened address.
> Left: N-110 (the lookup is unanswered when a refused row is written; resolving needs a wait), table growth,
> and old dead-letter lines, which the replay writes as they are (the deployment guide gives a `jq` step).

**Origin:** ASVS 16.2, 16.4. **Where:** axiam. **Size:** M. **Model:** Sonnet (a second, small queue).

**Do:** Give anonymous 401 and 404 rows a queue or a sampling of their own, so that they cannot push out authenticated rows. Minimise addresses before dead-lettering.

**Done when:** A flood of anonymous requests loses no authenticated row; a dead-letter line holds no full address when minimisation is on.

##### TA-33 — Certificates and attestation

> **EXECUTED (2027-01-01).** N-015, N-020, N-052, N-054, N-055 and N-056 held and are fixed; N-053 stays as documented.
> Failed before: `an_unknown_critical_extension_is_rejected`, `a_name_outside_the_issuers_name_constraints_is_rejected`,
> `a_leaf_or_issuer_that_is_not_for_server_auth_is_rejected`, `a_common_name_does_not_identify_the_leaf` (blob accepted);
> `no_leaf_is_issued_under_a_ca_whose_parent_is_revoked_expired_or_gone` (issued),
> `a_leaf_stands_only_while_every_ca_above_it_does` (stood); `an_organization_root_states_its_usages_and_one_tier_below_it`
> (no path length); the two `sha1_tests` (verified); `a_leaf_that_does_not_verify_under_its_issuer_is_not_issued`,
> `a_leaf_other_than_the_one_asked_for_is_refused_and_revoked_in_vault` (issued); the three flag-bound tests (33rd flag
> taken); `a_live_flag_reads_the_bundle_the_next_boot_would` (the live listener trusted a CA the next start would not).
> Not reproduced: SHA-1 in FIDO attestation chains; webauthn-rs refuses it, a test now says so. 15 of the real roots
> sign themselves with SHA-1 and stay usable. Not foreseen: the boot and a live flag chose different anchor sources.
> Revocation of the FIDO chain (N-015, last clause) is not checked: the plan's task leaves it out.

**Origin:** RFC 5280, FIDO MDS3, residuals 2.2. **Where:** axiam. **Size:** M. **Model:** Opus (path validation).

**Do:** MDS3 chain: refuse unknown critical extensions, enforce name constraints and `serverAuth`, drop the CN fallback. Notice a revoked or expired parent CA at leaf issuance and at the token endpoint. State key usage and path length in organization roots. Refuse RSA with SHA-1. Check the leaf after signing (#957). Bound the flagged anchors per organization.

**Done when:** One negative test per rule.

##### TA-34 — Stored keys and secrets

> **EXECUTED.** A database this release creates records `envelope_only` (`_installation`, no migration); a
> configured format wins. A retired key's end date (the setting existed) now covers ID token hints and later
> `iat`. Request models, three gRPC requests and the opaque outcomes print no field. Also: seeder writes only
> changes, CA key locator logged, CRL texts, SAML fixtures behind a feature. N-041 not done: a new binding needs
> dual reads that mixed replicas cannot open. Open: unopenable keys (needs an audited destructive operation),
> unknown crypto libraries (gate limit, documented in the script), TLS 1.2 line in CLAUDE.md.
> Failed before: `a_new_database_is_recorded_as_envelope_only_and_stays_so` (None), the `redaction_tests` of seven
> crates ("prints a secret"), `a_retired_key_token_issued_after_the_end_date_is_refused`, both previous-key hint
> tests, `a_stored_key_is_named_in_the_log_before_its_row_is_written`, three seeder tests.
> Not foreseen: an `iat` check cannot stop a holder of the key, only the end date. Added in review: the axiam.tech
> installer writes `envelope_only` down for a VM without a database, so that its rollback guards know of it.

**Origin:** P-9, residuals 2.2. **Where:** axiam. **Size:** M. **Model:** Sonnet (itemised).

**Do:** New installations start with `envelope_only`. Give a retired JWT key an end date. Remove `Debug` from request models that hold secrets. Work through the remaining rows of the residuals' §2.2 that no other task names.

**Done when:** A fresh installation writes only bound envelopes; an upgraded one is unchanged.

##### TA-35 — Mail templates and address classes

> **EXECUTED.** N-057 to N-060 held and are fixed. A mail with a link refuses `on*` attributes and hrefs other
> than https, http, mailto or none; its text is judged without comments and inline tags, with and without
> conditional content. `5f00::/16` is special-purpose. Webhook literals use `ssrf::check_literal`.
> Failed before: `an_event_handler_attribute_is_refused`, `a_link_may_use_only_https_http_or_mailto`,
> `the_link_in_text_is_judged_across_comments_and_inline_tags` ("must be refused"), `srv6_sids_are_special_purpose`
> (Global), `a_webhook_url_delivery_would_refuse_is_refused` (192.0.2.1 accepted),
> `a_webhook_url_delivery_could_reach_is_accepted` (listed.internal refused).
> Not foreseen: the old early check refused allow-listed hosts that delivery admits; templates are checked at
> the save only, so stored ones keep being sent; mail kinds without a link are not parsed and unchanged.

**Origin:** ASVS 1.2. **Where:** axiam. **Size:** S. **Model:** Sonnet (local checks).

**Do:** Refuse `on*` attributes and any link scheme but https, http and mailto. Judge text across comments and inline tags. Class `5f00::/16` as not global. Use the shared address check for webhooks.

**Done when:** The four bypass examples of §11 are refused.

##### TA-36 — Build, release and deployment

> **EXECUTED** 2027-01-01. H-031, H-033, N-008, N-061 to N-069, H6, the Pi overlay pins, OpenTofu state
> encryption; `SECURITY.md` and fixes in the eleven SDK repositories. Failed before: `release_verify_test.sh`
> (no signature checked), `check-workflow-tokens.py` (cargo publish compiles beside the token),
> `check-compose-hardening.py` (directory mounts, `/24` trusted), `check-overlay-pins.py` (beta15),
> broker boot (`bad_environment_value "listeners.tcp"`), OpenTofu crash on `env()`, replaced copies unpruned.
> Open: workflows seen green only after a push; SBOM still lacks a supplier per component, its own signature,
> the images' OS packages and `axiam-opaque-wasm`; from residuals 2.5 the coverage broker tests, e2e paging
> and arguments, stale counts and the Caddy fallback policy; the `actix-governor` licence is TA-80.
> The C# SDK's SonarQube job was first limited to pushes. The maintainer wants pull requests analysed
> too, so its build now runs in a container without tokens, on a copy of the checkout, and only checked
> analysis records come back (`scripts/sonar_accept.py` there). Its first real run is on GitHub.
> and arguments, stale counts, the Caddy fallback policy and the `actix-governor` licence (TA-80).

**Origin:** H-031, H-033, residuals 2.5, CISA Bad Practices, SBOM 2.1. **Where:** all 12. **Size:** M. **Model:** Sonnet (workflow edits in twelve repositories).

**Do:** Run SonarQube builds of pull requests without `id-token: write`. Verify the cosign identity in `install.sh` and pin the digest. Move `latest` only forward. Mount single CA files instead of whole TLS directories. Pin docfx, the Gradle wrapper and `grpcio-tools`. Take the CocoaPods token out of the CI job. Add `SECURITY.md` to all eleven SDK repositories. Compare the SBOM with the minimum elements of 2026 and check the CBOM against its schema. Renew or remove the exceptions in `deny.toml`. Correct the RabbitMQ arguments and the egress policy in `k8s/`.

**Done when:** Each workflow change is seen green once; a fork or pull-request build cannot obtain a signing identity.

##### TA-80 — Replace actix-governor; ship licence notices

> **EXECUTED (2027-01-01).** `middleware::request_quota` is the in-process limiter of every REST route: a layer of our own over
> `governor`, same limits, answers, sweep and failure behaviour. `request_quota_test` pinned them on the old layer first and passes
> unchanged on the new. Measured against the old layer (release build, limiter alone, 1 and 4 threads): no case costs more CPU time
> beyond the noise, an admitted request allocates once less, a refused one costs a fraction. No threat number, no migration.
> `THIRD_PARTY_NOTICES.md` names the components under other than permissive licences; `scripts/gen-third-party-licenses.py` lists
> all others with their texts from the locked graph and fails on an unknown licence or a missing text. Both images and the release
> tarballs carry them, and the image label names every licence in the image.
> Open: the bundles of `release-opaque.yml` carry no such list yet; the image builds and workflows are seen green only after a push.

**Origin:** residuals 2.5. **Where:** axiam. **Size:** M. **Model:** Opus (a security layer that must behave the same).

**Finding:** The REST limiter came from `actix-governor` (GPL-3.0-or-later), and no release artifact carried the licence notices of what it contains.

**Do:** Replace the layer with a small one of our own on `governor`, pinned by tests on the old one first and not slower. Write the notices and generate the full list when an artifact is built.

**Done when:** `actix-governor` is out of the graph with the same limits and answers, and each image and tarball carries its notices.

##### TA-81 — One in-memory rate limit for all worker threads

> **EXECUTED (2027-01-01).** `SharedQuotas` gives the app builds of all worker threads one set of limiters; the n-th limiter of a build
> is the same route in each, and builds that differ stop the start. T-601 amended; no migration, no contract change.
> Failed before: `one_address_gets_one_allowance_from_all_worker_threads` (40 of 80 requests admitted under a limit of 10).
> Cost, measured twice on an idle machine: the limiter alone is unchanged on one thread (56 ns, or about 150 ns over 100,000
> addresses). Four threads that do nothing else pay up to 0.4 µs more per call on one address (56 to about 430 ns) and about
> 0.1 µs more over many, because they now update shared counters. A whole HTTP request takes about 25 µs of processor time;
> the median ratios were 1.01 and 1.11 on one address and 0.99 and 0.99 over many, within the spread of single rounds
> (0.75 to 1.45).
> With it, R-25 (low; four or more organizations together can use up a handshake's signature checks, N-056) is recorded as
> accepted in the threat model and in `docs/pki/README.md`.

**Origin:** R-26 (low), found in the review of TA-80. **Where:** axiam. **Size:** S. **Model:** Opus (done by the orchestrator).

**Finding:** `HttpServer` builds the app once per worker thread, and each build made limiters of its own. Where only the in-memory layer counts, the real limit was the configured one times the number of threads.

**Do:** Build the limiters once per server and share them, without touching the routes. Measure against the old state.

**Done when:** One address gets one allowance from all threads, and a request costs no more than before.

#### Wave 4: contract

##### TA-40 — Contract 1.77

> **EXECUTED (2027-01-01).** CONTRACT 1.77 amends its clauses in place and sums them up in §34.21, with what each SDK
> changes and the vector group or the reason for none; §8 no longer says that an audit event can be recorded twice.
> `sdks/conformance-vectors.json` (13 groups, 239 cases, test keys only) is written and checked by
> `scripts/gen-conformance-vectors.py`, which also verifies every stored signature; CI, the coverage job and the SDK
> drift check know it. Spec and registry regenerated (216 → 218 operations); the missing `400`, `403`, `404`, `409`,
> `503`, `maxLength` and `maxItems` are declared, and `contract_1_77_answers_are_declared` holds the answers.
> The `proto/` files gained comments only. The exemption in `frontend/src/test/apiRoutes.test.ts` is gone.
> Not foreseen: a role assignment names an unknown role or subject with `403`, not `404` (documented so); a vector file
> for five DPoP and JWS key types needs its own small verifier, because the check runs with the standard library only.
> Settled at the review: §12.3 rule 6 forbids comparing the discovery `issuer` with the base URL, because the two can
> differ behind a proxy. TA-47 (N-084) therefore compares it only with an issuer that the application configured.

**Origin:** all C tasks, P-1, P-8, M-3, M-15. **Where:** axiam. **Size:** M. **Model:** Opus (normative text that eleven SDKs implement).

**Do:** Write the clauses in one revision: ES384; https only; batch and name limits; step-up of directory accounts; manifest drift of effect and scopes, applied as revoke then grant; reactor limits before the signature and verification over the received bytes; the revocation feed polled in the background with one flight; a caller's cancellation is not a failed fetch; type-level guards are inherited. Add conformance vectors for each. Regenerate the OpenAPI file and the registry.

**Done when:** `check-spec-digest.py` and `gen-management-registry.py --check` pass; each clause has a vector or names why not.

#### Wave 5: SDKs

##### TA-41 — Management manifest: see drift of effect and scopes

**Origin:** F-12. **Where:** 8 SDKs. **Size:** M. **Model:** Sonnet (same change in eight engines, with a shared vector).

**Do:** Keep `effect` and `scope_ids` in the snapshot and compare what the manifest states, scopes as a set. Report an update and apply it as revoke, then grant; if the grant fails, say that the role holds neither. PHP states no scopes, so only the effect matters there.

**Done when:** Allow to deny, deny to allow and a narrower scope are each planned, applied and then converged.

##### TA-42 — Reactors: survive unsigned messages

**Origin:** F-22, F-24, F-28, V-03, P-8. **Where:** 11 SDKs. **Size:** M. **Model:** Sonnet (contract rule plus vectors).

**Do:** Check size and depth before parsing; turn every exception before the signature check into a refusal that settles the delivery; verify over the received bytes. In Python the error can also come from `json.loads`. TypeScript: `error` listeners on connection and channel, and a `catch` on the dispatch. Swift: require an object as payload, bound the handler's time. Rust: call the handler inside the guarded block.

**Done when:** More malformed messages than the prefetch, then a genuine one, which is served.

##### TA-43 — Revocation feed and SSF receiver

**Origin:** F-26, F-23, F-11. **Where:** 11 SDKs. **Size:** M. **Model:** Sonnet (go first as the reference, reviewed by Opus, then port).

**Do:** Fetch in one detached flight with its own timeout; serve the held set meanwhile, but wait for the very first fetch. A caller's cancellation neither stamps the attempt nor opens a cool-down. Return the SETs already recorded when `poll` is cancelled. Use the client's CA and TLS floor in Python, TypeScript and Go. Check the push `Authorization` header first in the examples. C# already excludes a cancellation from the failures and can serve as a model.

**Done when:** Twenty guards on a stale set make one fetch; aborted anonymous pushes do not stop a genuine SET.

##### TA-44 — C and C++: tenant and organization ids across threads

**Origin:** F-20, F-21. **Where:** c, cpp. **Size:** M. **Model:** Opus (object lifetime in a public C API).

**Do:** C++: take the lock and return a copy; make sure that no caller holds it already. C: resolve into a copy under the lock (change the generator, about 60 call sites); add a copying accessor and deprecate the two that return a pointer. Zero `out_results`, handle a NULL `err` and allocation failures, and wipe the key with `axiam_secure_zero`.

**Done when:** ThreadSanitizer is clean for management calls against sign-in and logout with a slug-configured client.

##### TA-45 — Verify ES384 tokens

**Origin:** M-7, P-7, axiam-java-sdk#172. **Where:** 11 SDKs. **Size:** M. **Model:** Sonnet (algorithm list bound to the key type).

**Do:** Accept EdDSA and ES384, each only with its own key type; skip unknown keys in a JWKS instead of failing the set. Offer ES384 for DPoP. Java: accept only the contract's DPoP algorithms. C#: add the replay margin that Java and Kotlin have.

**Done when:** The vectors of TA-40 pass; a token whose `alg` does not fit its key is refused.

##### TA-46 — Guards of Java and PHP

**Origin:** F-29. **Where:** java, php (check kotlin, csharp). **Size:** S. **Model:** Sonnet (library call plus tests).

**Do:** Java: `AnnotatedElementUtils.findMergedAnnotation` on the bean type, method level first. PHP: read attributes of parent classes; deny when a controller cannot be reflected; anchor the UUID pattern with `D`; require the real method to be safe for CSRF. Java, Kotlin and C#: compare the whole origin before a request may carry the session. The changelog says that routes that were open by mistake now refuse.

**Done when:** Base class, interface and composed annotation are refused like a direct one, for all four annotations.

##### TA-47 — https only and TLS details

**Origin:** M-15, CONTRACT §6. **Where:** 11 SDKs. **Size:** M. **Model:** Sonnet (one rule, eleven places).

**Do:** Refuse a base URL or gRPC target that is not https, unless it is loopback; make an unparsable URL an error. Compare the issuer of a discovery document with the one the application configured, never with the base URL (Go, Rust; CONTRACT §12.3 rule 6). Reset or document a caller's `hostnameVerifier` and `DialTLSContext`. Say whether a custom CA replaces or extends the system roots, and do the same everywhere.

**Done when:** `http://example.test` is refused before any request; `http://127.0.0.1` works.

##### TA-48 — Contract sync and SDK residuals

**Origin:** residuals 2.4, P-6. **Where:** 11 SDKs. **Size:** M. **Model:** Sonnet (itemised per language).

**Do:** Vendor contract 1.77, the spec, the registry and the vectors. Work through the rows of `residuals-after-1.9.0.md` §2.4 for the repository. Keep a caller-set `Authorization` header on UMA calls (Java, Kotlin, C#, Rust). Refuse ids that are not UUIDs.

**Done when:** The drift checks and the full test suite of each repository pass.

##### TA-49 — Sign-in, refresh and logout that overlap

**Origin:** F-27, F-25. **Where:** rust, java, kotlin, c, php, python, csharp. **Size:** M. **Model:** Opus (races between three operations on one session).

**Do:** Java and Kotlin: a logout must name the session that is current when it starts, not the result of an earlier session's refresh. Rust: take the sign-in ticket before `login/start`, as the other sign-ins do, and check that the client is open. Java: call `ensureOpen()` in `ssoComplete` and `completeFederationSession`. Python: ask before `login/finish` whether a logout has overtaken the sign-in. C#: check the session pin again after the credentials are attached. C: a logout must not carry an earlier session's CSRF token (`axiam-c-sdk/src/client.c:1845`). C and PHP: the password fallback of the OPAQUE sign-in keeps the ticket of its start.

**Done when:** Refresh of A in flight, sign-in B, logout: the server is told to end B. A logout during `login_opaque` leaves the client signed out.

#### Wave 6: texts and release

##### TA-37 — Threat model, compliance and operator guides

**Origin:** all tasks. **Where:** axiam. **Size:** M. **Model:** Sonnet (texts from finished work).

**Do:** Reconcile the threat model, `reactors.md` (broker rights of a reactor account), the deployment guide, the website and the compliance documents (ASVS 5.0, NIST SP 800-63-4, CRA). Say that deleting a tenant leaves its accounts at SCIM targets.

**Done when:** The site's completeness check passes; every changed threat has a dated sentence.

##### TA-50 — Integration review and release 1.10.0

**Origin:** M-9. **Where:** all 12. **Size:** M. **Model:** Opus (judges the whole).

**Do:** Review the combined diff against §10. Run the full regression, the trials with real services and the migration from 1.9.0. Update the changelog, the upgrade notes (new callback URLs, password length, https only, more logout tokens and mails) and the versions.

**Done when:** Each finding has a test that failed before; the outcome table is filled in; the release checklist is complete.

## 7. Open issues and where they go

| Issue | Subject | Task |
|---|---|---|
| axiam#1109 | second JWT algorithm, choice per client | TA-26, TA-45 |
| axiam#1142 | audit batches are not signed | TA-25 |
| axiam#1163 | token exchange and browser sign-in make two accounts | TA-24 |
| axiam#1164 | IPv6 clients and rate limits | TA-21 |
| axiam#1165 | 33 low entries of the second audit | §8 |
| axiam#1166 | six settings without effect | TA-23 |
| axiam#1167 | lapin deadlock | TA-22 |
| axiam#1175 | three routes without a limiter | TA-21 |
| axiam#1176 | decision cache after refused invalidations | TA-20 |
| axiam#513 | certification submissions | not a development task; the maintainer's |
| axiam-java-sdk#172 | DPoP verifier accepts other RSA algorithms | TA-45 |

## 8. Residuals of the 1.9.0 round and where they go

`residuals-after-1.9.0.md` stays the source for evidence and fix; it is not repeated here.

| Entry | Task |
|---|---|
| H-005 | TA-28 |
| H-006 | TA-28 |
| H-011 | TA-28 |
| H-012 | TA-28 |
| H-017 | TA-28 |
| H-018 | TA-27 |
| H-021 | TA-27 |
| H-031 | TA-36 |
| H-033 | TA-36 |
| H-035 | TA-20 |
| H-037 | TA-29 |
| H-062 | TA-27 |
| H-064 | TA-29 |
| H-067 | TA-09 |
| H-068 | TA-10 |
| H-082 | TA-29 |
| H-086 | TA-29 |
| H-088 | TA-24 |
| H-090 | TA-24 |
| H-100 | TA-29 |
| H-103 | TA-29 |
| H-110 | TA-21 |
| H-112 | TA-21 |
| H-113 | TA-05 |
| H-114 | TA-29 |
| H-124 | TA-28 |
| H-125 | TA-13 |
| H-127 | TA-05 |
| H-128 | TA-29 |
| H-129 | TA-29 |
| H-130 | TA-29 |

| Section | Task |
|---|---|
| 2.1 Sessions, tokens and accounts | TA-07 (suspended tenant), TA-15 (unlock), TA-27 (`listen` reactor), the rest TA-28 |
| 2.2 Keys, certificates and stored secrets | TA-23 (validity settings), TA-25 (audit batches), TA-33 (SHA-1, #957), the rest TA-34 |
| 2.3 Messaging, mail and background work | TA-16 (mail), TA-20 (caches), TA-22 (broker); a private CA for outbound hosts is not scheduled (P-10) |
| 2.4 SDKs | TA-45 (Java DPoP), TA-47 (custom CA), the rest TA-48 |
| 2.5 Tests, tools and documents | TA-36; licences: TA-80 |

## 9. Outside this round

- Changing the default to ES384 (2027) and any use of ML-DSA.
- P-10, certification submissions (#513), the legal questions on licences and on the CRA.
- Hosted settings, which only the maintainer can change: the approval rules of the release environments and the reading of the Dependabot and code-scanning alerts.

## 10. Findings in detail

Generated from the verified records. Paths start with the repository name.

### 10.1 Confirmed

#### F-01. An active tenant user can sign in to email-keyed SAML service providers as any address by changing their own e-mail

`saml-idp:email_is_vouched_for:self-email-change-keeps-active` · severity **high** (likelihood medium, impact high) · task TA-01

AXIAM's SAML IdP asserts an e-mail NameID or e-mail attribute when the address is verified OR the account is Active, on the premise (D-25, T-313) that only the verification flow, an administrator, SCIM or the directory make an account Active, so each of them proved or wrote the address. A self-service e-mail change breaks that premise: PUT /api/v1/users/{self} writes any new address, clears email_verified_at and leaves the status Active. The user keeps the session, starts SSO at an SP with name_id_format=email_address (or an e-mail attribute mapping), and AXIAM signs an assertion naming the unproven address. The uniqueness index compares the raw string, no format check runs on update, and the issuer trims the value, so a leading space also yields the exact address of another account in the same tenant. The same rule decides SSF e-mail subjects and the CIBA approval mail.

**Should be:** An address is asserted to a service provider only when something other than the account holder's own unproven claim vouches for it: threat T-313 and decision D-25 state that an e-mail NameID never carries an address nobody verified or authoritatively wrote.

**Path in the code:**

- `crates/axiam-api-rest/src/handlers/users.rs:388` (update): PUT /api/v1/users/{id} with the caller's own id needs no permission, only a console sign-in and, for the e-mail, the caller's own current password.
- `crates/axiam-api-rest/src/handlers/users.rs:434` (update): The status is stripped for a self update, so the account stays Active; lines 466-487 write the new address and clear email_verified_at.
- `crates/axiam-db/src/repository/user.rs:1272` (update_with_replaced_address): The address is stored as sent; nothing here changes the status or normalizes the value.
- `crates/axiam-api-rest/src/handlers/saml_idp.rs:1161` (resolve_session): The SSO flow reads the current row for the existing OP session and serves it when the account may act; Active always may.
- `crates/axiam-federation/src/saml_idp/mod.rs:779` (email_is_vouched_for): email_verified_at is none, but status == Active makes the rule true.
- `crates/axiam-federation/src/saml_idp/mod.rs:746` (name_id_for): The unverified address becomes the NameID of the assertion AXIAM signs.

**Further evidence:**

- `crates/axiam-api-rest/src/handlers/users.rs:473`: The handler's own comment says the new address must be re-verified before it is considered valid, and clears email_verified_at; the SAML rule then falls back to the status.
- `crates/axiam-federation/src/saml_idp/mod.rs:766`: Doc comment stating the assumption: Active is reached only through a door that proved or wrote the address.
- `crates/axiam-federation/src/saml_idp/mod.rs:761`: user_email trims, so ' victim@x' stored beside 'victim@x' is asserted as the victim's exact address.
- `crates/axiam-db/src/schema.rs:877`: The unique e-mail index is on the raw column value; there is no other normalization on the user table.
- `crates/axiam-api-rest/src/handlers/users.rs:191`: validate_email_format is called on create only.
- `crates/axiam-federation/src/saml_idp/mod.rs:794`: The e-mail attribute source uses the same predicate.
- `crates/axiam-oauth2/src/ssf.rs:450`: SSF e-mail subjects use an identical predicate, so SETs can be emitted about a victim's address.
- `crates/axiam-oauth2/src/ciba_notifier.rs:112`: The CIBA approval mail uses the same predicate.
- `crates/axiam-federation/src/saml_idp/tests.rs:1798`: The T-313 test covers only PendingVerification accounts; it does not cover an Active account whose address was just changed.
- `claude_dev/threat-model-stride.md:2499`: T-313, rated High and marked Mitigated: signing on to an e-mail-keyed SP with an address nobody proved is the threat; its mitigation text lists only verification, administrator, SCIM and directory as sources of an Active account's address.
- `claude_dev/threat-model-stride.md:724`: The project already treated 'change the address by self-service to a victim's B' as an attack on NameIDs (via a stale verification link) and fixed it, so the outcome is not an accepted one.
- `claude_dev/competitor-gap-remediation-plan-2026-10-02.md:2459`: D-25: the decision, its rejected options and its residual; a self-service change on an Active account is not mentioned.
- `crates/axiam-api-rest/tests/self_service_step_up_test.rs:464`: The repository's own HTTP test changes an Active account's address with the current password and gets success and email_verified false; no test follows it into the SAML issuer.
- `crates/axiam-core/src/models/settings.rs:1544`: Default: the SAML IdP is off for a tenant until enabled.
- `crates/axiam-core/src/models/saml_sp.rs:391`: Default: a service provider's NameID is the pairwise persistent identifier; the e-mail NameID or attribute is an administrator's choice.

**Conditions:** An Active local account in the tenant, with its own password, signed in at the console. The victim's address is not stored identically in the same tenant, or the attacker adds surrounding whitespace, which the issuer trims. The tenant has the SAML IdP enabled (off by default) and an enabled SP whose NameID is email_address (default is persistent), or which maps the e-mail attribute and keys accounts on it; allowed_groups, if set, must admit the attacker. The SP identifies accounts by the e-mail address, which is what that NameID format is for.

**Observed:** Without the password the change is refused. The PendingVerification control ends in NameIdUnverified and no e-mail attribute. For the Active account the write sets only email, email_verified_at and updated_at; the row is Active and unverified, may act, and the NameID decision is Ok(victim@corp.test, EmailAddress) with the attribute also released. The leading-space value differs from the victim's stored value but is asserted as victim@corp.test. The HTTP flow, the database index and the XML signing were not run (the workspace cannot be built offline).

**Fix:** Stop using the account status as proof of the current address. Record who vouched for the address (for example email_vouched_at/source, set by administrator, SCIM and directory writes and by verification, and cleared by a self-service change in the same write) and use it in one shared predicate for SAML, SSF and CIBA. Existing Active rows with email_verified_at unset cannot be told apart from self-changed ones by the row alone; use the audit trail where it records the change, or choose explicitly between treating them as vouched and requiring verification. Also validate and trim the address on update, and compare it case-insensitively for uniqueness. Regression test: an Active verified user changes the own address, then SSO at an e-mail-keyed SP answers InvalidNameIDPolicy and the e-mail attribute is omitted until the new address is verified; ' victim@x' is refused.

**Notes from the verifier** (written before the decisions in §5): Decision needed: D-25 must be amended (who vouches is recorded per address, not read from the status). Verified-only was rejected in D-25 because administrator, SCIM and directory addresses are mostly unverified, so keep those vouched: a new column written by those doors, cleared by a self change. Do not demote the account to PendingVerification as a shortcut without checking the sign-in grace period, which would lock out old accounts. Apply the same predicate in ssf.rs and ciba_notifier.rs, and re-derive it for reactor patches of email on a self update. Trimming and format checks on update change a REST answer (new 400); case-insensitive uniqueness needs a migration that handles existing duplicates. Update T-313.

#### F-02. Any tenant user can fill server memory through the authorization decision cache

`authz.decision_cache.entry_count_cap_without_byte_bound` · severity **medium** (likelihood medium, impact medium) · task TA-05

The decision cache (on by default, shared by the REST, gRPC and AMQP engines) stores the caller-supplied action and scope strings in its key, plus a deny reason that repeats the action. It limits the number of entries per tenant (10,000) but not their size, and no transport limits the length of action or scope. Entries past the 5 s TTL stay in memory until the tenant exceeds 10,000 entries, a role or permission change flushes the tenant, or the same key is read again. A signed-in user without any permission can therefore make the process retain about the bytes sent, or twice that if the user holds a role that applies to the resource. The count limit allows about 1.2 GB per tenant through REST (64 KiB bodies) and far more through gRPC (4 MiB messages). The shipped Kubernetes memory limit is 512 MiB per pod, so the process that serves every tenant can be ended for lack of memory.

**Should be:** The cache documents that its entry cap "bounds memory so a hot tenant cannot grow the map without limit" and sizes a full tenant at about 2.7 MiB (276 bytes per entry). Memory held for one caller must stay within a fixed byte budget and expired entries must be released.

**Path in the code:**

- `crates/axiam-api-rest/src/handlers/authz_check.rs:172` (check_access): POST /api/v1/authz/check is open to every authenticated principal; the action is a String with no length rule (64 KiB body limit only).
- `crates/axiam-api-grpc/src/services/authorization.rs:167` (batch_check_access): gRPC accepts the same strings in messages of up to 4 MiB.
- `crates/axiam-authz/src/engine.rs:499` (AuthorizationEngine::check_access): Each miss is inserted with the full decision, allow or deny.
- `crates/axiam-authz/src/engine.rs:308` (decision_for): The deny reason repeats the action, so it is stored twice.
- `crates/axiam-authz/src/decision_cache.rs:313` (SubKey::from_request): The key clones action and scope unchanged.
- `crates/axiam-authz/src/decision_cache.rs:473` (TenantShard::insert): Eviction starts only above max_entries_per_tenant (10 000); no byte accounting.

**Further evidence:**

- `crates/axiam-authz/src/decision_cache.rs:273`: The only size setting is an entry count.
- `crates/axiam-authz/src/decision_cache.rs:499`: Expired entries are dropped in bulk only when the queue exceeds twice the live entries, which distinct keys that are not re-inserted never cause.
- `crates/axiam-api-rest/src/server.rs:884`: REST bound is 64 KiB per body; no field length check follows.
- `crates/axiam-api-grpc/src/server.rs:87`: gRPC bound is 4 MiB per message.
- `k8s/server/deployment.yml:72`: Shipped container memory limit is 512 MiB.
- `crates/axiam-server/src/boot.rs:2466`: One cache is built from the default configuration and attached to the engines.

**Conditions:** A valid access token of any user or service account in any tenant; no role is needed (without an applicable role the action is stored once instead of twice). Decision cache enabled, which is the default. No role or permission change in the tenant during the attack; such a change flushes the tenant from the cache.

**Observed:** With a role: 61.4 MB of action text left 123.2 MB in the cache, and 123.3 MB after more than two TTLs and 500 ordinary checks. Without a role: 61.8 MB, also kept. An RBAC flush of the tenant released all of it. The end of a deployed process was not observed. By arithmetic, the default 1,800 REST checks per minute and address add about 236 MB per minute, divided over the replicas.

**Fix:** Refuse an action or scope longer than a small fixed limit (for example 256 bytes) at the start of check_access and check_access_batch, so that REST, gRPC and AMQP share one rule, and answer a client error. As a second line, do not cache a request whose key is longer, and drop expired entries on a schedule. Regression case: an over-long action is refused and leaves the cache empty; after one TTL plus a sweep the cache holds no expired entry.

**Notes from the verifier** (written before the decisions in §5): No document accepts this; docs/admin/README.md:856 calls the entry cap a memory bound. A length limit is a new client error on REST, gRPC and AMQP: update the OpenAPI text and CONTRACT and re-sync the SDKs. Check first that no stored permission action or scope name exceeds the limit (create routes should enforce the same one). Workaround: AXIAM__AUTHZ__DECISION_CACHE_ENABLED=false or a lower AXIAM__AUTHZ__DECISION_CACHE_MAX_ENTRIES.

#### F-03. A hijacked session of a directory account can enrol a passkey without re-authentication and keep durable access

`axiam-api-rest/auth/require_enrolment_step_up/directory-first-factor-exempt` · severity **medium** (likelihood low, impact high) · task TA-11

Enrolling a factor on one's own account re-verifies the current password so that a stolen session cannot become a permanent credential (SB-08). require_enrolment_step_up skips the check for a directory (LDAP/AD) account that holds no factor yet; a supplied password is not even looked at. The holder of such a session can register a discoverable passkey on their own authenticator. That passkey signs in by itself, never contacts the directory, and survives sign-out and a password change in the directory. It also turns mfa_enabled on, so the owner's password sign-in is then challenged for a factor they do not hold. The exemption is documented (code comment, CONTRACT 5.2 rule 4, threat model, a pinning test) on the ground that a directory account has no local password and so cannot step up. That ground ended a day later (2026-12-19): 4103e61 added verify_directory_password and, by maintainer decision, removed the same exemption from provider linking. The enrolment guard was not revisited.

**Should be:** CONTRACT section 5.2 rule 4 states the invariant: a session alone must not become a durable takeover, so every factor enrolment, the first included, re-verifies the password (maintainer decision D-1). The same rule writes the exemption down ("Only an account whose password a directory holds enrols its first factor without one"), and the fix plan calls it a documented residual whose reason is that such an account cannot step up. Since verify_directory_password exists that reason is gone, and the maintainer decision for provider links requires the directory bind with no exemption; the invariant should hold for directory accounts too.

**Path in the code:**

- `crates/axiam-api-rest/src/handlers/webauthn.rs:467` (finish_registration): POST /api/v1/auth/webauthn/register/finish needs only a console session and calls require_enrolment_step_up with the optional current_password.
- `crates/axiam-api-rest/src/handlers/auth.rs:340` (require_enrolment_step_up): Directory account and no confirmed factor: returns Ok without examining the supplied password.
- `crates/axiam-auth/src/webauthn.rs:342` (WebauthnService::finish_registration): Stores the credential for the account; registration demands a discoverable credential (line 284).
- `crates/axiam-api-rest/src/handlers/webauthn.rs:1161` (finish_discoverable_authentication): The planted passkey alone names the user and opens a full session after status and lockout checks; the directory is not consulted.

**Further evidence:**

- `crates/axiam-api-rest/src/handlers/auth.rs:340`: The exemption.
- `crates/axiam-api-rest/src/handlers/auth.rs:1087`: confirm_mfa, the only other caller, passes through the same guard, so a first TOTP factor can be planted the same way.
- `crates/axiam-api-rest/src/handlers/federation_link_step_up.rs:361`: The sibling step-up requires and verifies a directory account's password for provider links.
- `crates/axiam-auth/src/service.rs:2802`: verify_directory_password re-verifies by a directory bind with lockout accounting, so the stated reason for the exemption no longer holds.
- `crates/axiam-api-rest/tests/self_service_step_up_test.rs:849`: directory_account_first_factor_needs_no_step_up asserts 201 for a passkey registered on the session alone.
- `claude_dev/security-audit-2026-12-16-fix-plan.md:752`: The later review: directory accounts step up by a directory bind for links, 'no MFA exemption'.
- `docs/deployment/README.md:906`: Linking an account to a directory deletes its passkeys because they authenticate without the directory deciding; the exemption lets a bare session create one again.
- `sdks/CONTRACT.md:892`: The normative text of the exemption; it must change together with the code.
- `claude_dev/threat-model-stride.md:923`: Threat model: a directory account's first factor is exempt, with the reason 'no local password'.

**Conditions:** The attacker holds a live console session of the victim (the hijacked-session threat T-04-21 that SB-08 addresses). The victim is a directory account with no factor yet, so the tenant does not enforce MFA (enforcement is off by default). The tenant uses the LDAP/AD directory. An attestation policy, if set, still limits which authenticator model may register.

**Observed:** Enrolment guard, no factor: local account refused (400-class without a password, invalid credentials with a wrong one); directory account Ok(()) in both cases with zero verifier calls. Link step-up for the same directory account: refused in both cases, Ok only with the right password. The two routes confirm_mfa and finish_registration are the guard's only callers. The HTTP flow was not run, because the workspace cannot be built offline; the repository's own test asserts the 201.

**Fix:** Drop the exemption. Move the directory branch of require_link_step_up into one shared helper (missing 400, over 1024 bytes 400, wrong 401 and counted, via verify_directory_password) and use it in require_enrolment_step_up for the first and for later factors. Invert directory_account_first_factor_needs_no_step_up: 400 without a password, 401 with a wrong one, 201 with the right one, and the same for the first TOTP factor. Update CONTRACT section 5.2 rule 4, the two OpenAPI 400 descriptions, the threat model entry and the SDK documentation. Setup-token enrolment is unaffected.

`crates/axiam-api-rest/src/handlers/auth.rs`:

```rust
let account = state.user_repo.get_by_id(tenant_id, user.user_id).await?;
if account.is_directory_account() {
    // new helper, extracted from require_link_step_up's directory branch
    return require_directory_step_up(state, user, current_password, action).await;
}
require_step_up(state, user, current_password, action).await
```

**Notes from the verifier** (written before the decisions in §5): OWNER DECISION: the exemption is a documented residual (wave-3 gate 2026-12-18, CONTRACT 5.2 rule 4, threat-model-stride.md line 923, pinned test). It is reported because its reason ('cannot step up') became false with 4103e61 and the maintainer then refused the same exemption for links; it is not listed in residuals-after-1.9.0.md. Contract impact: normative change (next contract revision), all SDK docs, because a directory account's enrolment without current_password will answer 400; the server console page already always shows the password field, check its hint text. With the directory disabled or unreachable, enrolment then fails closed. Related gap to decide in the same task: email change, method delete and self reset call require_step_up, which always refuses directory accounts; they could use the shared helper too.

#### F-04. Permission grants to a role, and group membership, skip the grant.pre_assign four-eyes veto

`axiam-api-rest:grant.pre_assign:doors-without-gate` · severity **medium** (likelihood medium, impact medium) · task TA-03

The reactor event grant.pre_assign is published as the hook that vetoes 'a role or permission assignment (four-eyes workflows)', fail closed. Only the three role-assignment routes ask it. POST /api/v1/roles/{id}/permissions writes the grant without asking any reactor, so a principal with permissions:grant can add any permission outside the network: namespace to a role it already holds and gain it without the second approval. Adding a user or service account to a group that holds a role (REST; SCIM group create, replace and patch; directory group mapping) confers the role without a question either. docs/admin/reactors.md lists what is not hooked and names none of these doors. The seeded admin role also holds reactors:update and reactors:delete, so the hook only binds principals with narrower, delegated roles; for them it is bypassed.

**Should be:** EVENT_REGISTRY, the public site and the design note define grant.pre_assign as a veto over role and permission assignments. With a fail_closed reactor registered on it, no such assignment is written until the reactor allows it.

**Path in the code:**

- `crates/axiam-api-rest/src/server.rs:1360` (route table): POST /api/v1/roles/{role_id}/permissions is routed to grant_to_role.
- `crates/axiam-api-rest/src/handlers/permissions.rs:282` (grant_to_role): Checks permissions:grant and the network gate (network: permissions only); there is no reactor call in the handler.
- `crates/axiam-api-rest/src/handlers/permissions.rs:330` (grant_to_role): The grants edge is written and the tenant's decision cache is flushed, so every holder of the role has the permission at once.

**Further evidence:**

- `crates/axiam-core/src/models/reactor.rs:208`: Registry description: 'Veto a role or permission assignment (four-eyes workflows)', default FailClosed.
- `website/src/docs/integrate.ts:2525`: The same promise in the published operator documentation.
- `docs/admin/reactors.md:147`: The list of unhooked operations names only the bootstrap account; SCIM user updates are documented further down. Permission grants and group membership are not mentioned.
- `crates/axiam-api-rest/src/handlers/roles.rs:631`: The only production caller of the hook, reached from assign_to_user, assign_to_service_account and assign_to_group.
- `crates/axiam-api-rest/src/handlers/groups.rs:241`: REST user membership write with no hook; the service-account twin is at line 358.
- `crates/axiam-scim/src/groups.rs:289`: SCIM group create writes membership with no hook; replace (line 398) and patch (line 541) are the same.
- `crates/axiam-db/src/repository/permission.rs:361`: The repository write carries no reactor gate either, so no lower layer compensates.
- `crates/axiam-directory/src/mapper.rs:128`: Directory group mapping writes membership with no hook.

**Conditions:** The tenant has an intercept reactor registered on grant.pre_assign to enforce a second approval. The caller holds permissions:grant and holds, or can name, the role to widen; or holds groups:add_member or a SCIM provisioning credential where a group holds a role. The bypass matters for delegated roles without reactors:update/delete; the seeded admin role can switch the reactor off anyway.

**Observed:** Caller graph: the hook is asked only from pre_assign_and_scope, called only by assign_to_user, assign_to_service_account and assign_to_group; the one non-seeder grant writer and all six membership writers never reach it. Harness: role assignment asked the reactor once, was refused and wrote nothing; permission grant, user membership and service-account membership asked it zero times, succeeded and wrote the edge. With the proposed call, the permission grant was refused and wrote nothing. Output in (run evidence)

**Fix:** Call reactor_hooks::grant_pre_assign in grant_to_role after the permission check and before the network gate and the write, with role_id, permission_id, scope_ids, effect and the actor in the payload. For membership, either ask it as well (REST and SCIM; only when the group holds a role is enough), or state in docs/admin/reactors.md and CONTRACT 22.5 that membership is not covered; decide the directory mapping the same way. Extend grant_pre_assign_vetoes_a_role_assignment_over_http with a vetoed permission grant (and membership, if covered) that must answer 403 and write nothing.

`crates/axiam-api-rest/src/handlers/permissions.rs`:

```rust
crate::reactor_hooks::grant_pre_assign(
    &state.events.reactor_gate,
    principal.tenant_id,
    serde_json::json!({
        "grantee_kind": "role",
        "role_id": role_id,
        "permission_id": req.permission_id,
        "scope_ids": req.scope_ids,
        "effect": req.effect,
        "tenant_id": principal.tenant_id,
        "actor_id": principal.subject_id,
        "actor_type": principal.actor_kind(),
    }),
)
.await?;
```

**Notes from the verifier** (written before the decisions in §5): DECISION needed: is group membership (REST, SCIM, directory) in scope of grant.pre_assign, or documented as not covered? The permission-grant half needs no decision: registry text, website and design note promise it. Compatibility: a registered fail_closed reactor starts to see and can refuse permission grants; payload gains a new shape (no grantee user; permission_id, scope_ids, effect), so reactors that assume role_id plus a grantee need an upgrade note. Contract: CONTRACT 22.5 text is informative only (no SDK wire change); update docs/admin/reactors.md, website and STRIDE. SDK plan/apply grants can now get 403. A bulk SCIM PUT asking once per member costs up to 5 s each: ask once per request with a member list. Hook goes before network_gate::authorize, as in assign_to_user. roles:update making a role global is a similar widening the hook does not see; include it in the decision.

#### F-05. Request audit rows go to the tenant of whatever token the request carries, not to the tenant the request acted on

`axiam-audit/middleware:token-tenant-overrides-request-tenant` · severity **medium** (likelihood medium, impact medium) · task TA-12

The audit middleware takes tenant, organization and actor of a request row from any access token whose signature and expiry verify, and only uses the handler's proven AuditAttribution when there is no token. Variant 1: the public sign-in and password-reset routes never read a token, so a holder of an ordinary token of tenant A can add it to POST /api/v1/auth/login, /auth/reset or /auth/reset/confirm aimed at tenant B. The row (failure or success) and its notification then belong to tenant A; tenant B's log has nothing and its login_failure, password_reset_requested and password_changed rules do not fire. Variant 2: for an organization principal acting on tenant B through X-Axiam-Tenant, the row is written to the principal's home tenant and does not name B; for routes with no audit row of their own (ordinary role assignments among them) tenant B's log and its role_assigned, user_deleted and similar rules never see the change.

**Should be:** A request row belongs to the tenant the server proved the request concerns: login inserts AuditAttribution so that tenant's login_failure rules match, and docs/admin/organization-scope.md says everything except the caller's own account uses the tenant named by the header.

**Path in the code:**

- `crates/axiam-api-rest/src/handlers/auth.rs:702` (login): Public route; the handler has no token extractor, so an unrelated bearer token is accepted and ignored.
- `crates/axiam-api-rest/src/handlers/auth.rs:765` (login): The handler proves tenant B and inserts AuditAttribution for it.
- `crates/axiam-audit/src/middleware.rs:1179` (extract_or_cache_user_info): Any token with a valid signature and expiry yields a user, tenant and organization; session state is not checked.
- `crates/axiam-api-rest/src/extractors/auth.rs:812` (RequestScopeHandles::apply): Variant 2: the acting tenant is put on the principal only; nothing is left for the audit middleware.
- `crates/axiam-audit/src/middleware.rs:843` (AuditMiddlewareService::call): The match returns the token's tenant whenever user_info is Some; AuditAttribution is not consulted.
- `crates/axiam-audit/src/notification.rs:264` (NotificationDispatcher::dispatch): Rules are looked up by the row's tenant, so tenant B's rules are never read.

**Further evidence:**

- `crates/axiam-audit/src/middleware.rs:814`: Comment states the assumption that token and attribution agree.
- `crates/axiam-audit/src/middleware.rs:892`: The supplemental password_changed row takes the same wrong tenant.
- `crates/axiam-api-rest/src/handlers/auth.rs:759`: Handler comment says the attribution exists so that login_failure rules match.
- `crates/axiam-api-rest/src/network_gate.rs:594`: Role assignments write a row of their own only when the role is network-sensitive, so others have the request row alone.
- `crates/axiam-api-rest/src/handlers/roles.rs:731`: Role assignment admits the acting tenant and writes no other audit row.
- `crates/axiam-audit/src/middleware.rs:52`: Doc comment states that the verified token wins where both are present; no document records this as an accepted loss for the other tenant.
- `docs/admin/organization-scope.md:416`: Everything but the caller's own account uses the tenant named by the header.

**Conditions:** Variant 1: an unexpired access token of any account in any tenant of the deployment; a revoked session's token works until it expires. The victim tenant needs no relation to it. Variant 2: an organization-level principal that uses X-Axiam-Tenant, which is ordinary console use. The login.account_locked_out row is written separately to the right tenant, so attempts that lock an account stay visible; attempts under the threshold and successful sign-ins do not.

**Observed:** Login at B without a token: row in tenant B. With the token of A: row in tenant A, actor the token's subject. Organization principal acting on B: row in the organization's scope tenant. AuditAttribution is inserted only in request_reset, confirm_reset, login, admit_device and the link-offer handler; the extractor has none and roles.rs writes no audit row. The HTTP routes were traced in source, not run.

**Fix:** Let AuditAttribution decide tenant and organization whenever present, keeping the token's subject only as metadata when its tenant differs. Have the extractor insert an attribution for the acting tenant after act_on_requested_tenant succeeds, keep the actor id, and look up that tenant's organization. Regression: login against B with a token of A writes to B and fires B's rule; a role assignment with X-Axiam-Tenant: B writes to B.

**Notes from the verifier** (written before the decisions in §5): No existing test covers a token and an attribution together. Decision needed for variant 2: move the row to the acting tenant, or write it there and keep a row in the organization's scope tenant, since operators may rely on the latter today. Do not attribute own-account routes (organization-scope.md table) to the header tenant. Moved rows carry an organization principal's id and IP; the Art. 17 scrub already covers every tenant of the organization. Do not simply drop the token on public routes: keep its subject as metadata. Changelog entry and threat-model row needed; no wire contract change.

#### F-06. Password sign-in holds a process-wide Argon2 permit while it waits for a tenant's reactor, so one tenant can deny most sign-ins of all

`axiam-auth:AuthService.login:hash-permit-held-across-reactor-hooks` · severity **medium** (likelihood low, impact medium) · task TA-04

AuthService::login takes one of the process-wide hash permits (default min(cores, 4)), verifies the password, and keeps the permit until complete_authenticated_login returns. That call asks the tenant's own login.post_auth reactor and, for an account without MFA, the token.pre_issue reactor too. A tenant sets its reactor's timeout, up to 5 seconds per event. A few concurrent, correctly authenticated sign-ins in a tenant whose reactor is slow or not running therefore hold every permit. Password sign-ins of other tenants, gRPC ValidateCredentials, password changes and resets, and certificate signing on that process wait on the same semaphore and answer 503 after 5 s or run seconds late. The existing bounds (4 open questions per account, 64 per tenant) allow this. No attacker is needed: an interceptor that answers in 1 s, in a tenant with about 5 sign-ins per second, has the same effect.

**Should be:** The hash permit bounds concurrent Argon2 work. The gRPC twin states the rule and drops it right after the verify ('holding a scarce hash permit across it would shrink effective verify concurrency'); verify_current_password and the directory path do the same. A slow reactor should affect only its own tenant.

**Path in the code:**

- `crates/axiam-api-rest/src/handlers/auth.rs:811` (login): POST /api/v1/auth/login calls AuthService::login
- `crates/axiam-auth/src/service.rs:671` (AuthService::login): Permit taken from the process-wide semaphore
- `crates/axiam-auth/src/service.rs:692` (AuthService::login): complete_authenticated_login awaited with the permit still held
- `crates/axiam-auth/src/service.rs:1211` (AuthService::intercept_login_post_auth): Asks the tenant's login.post_auth reactor and waits for its answer
- `crates/axiam-amqp/src/reactor/transport.rs:359` (LapinReactorTransport::round_trip): Waits up to timeout_ms for a reply. The registration declares a durable queue, so a registration with no runtime attached waits the whole time instead of failing at once
- `crates/axiam-auth/src/crypto_gate.rs:39` (acquire_hash_permit): Every other caller times out after 5 s with ServiceUnavailable (503)

**Further evidence:**

- `crates/axiam-auth/src/service.rs:703`: drop(permit) only after the whole sign-in
- `crates/axiam-auth/src/service.rs:3216`: create_session_and_tokens, inside the same call, asks token.pre_issue as well
- `crates/axiam-auth/src/config.rs:934`: Default permit count is min(available_parallelism, 4)
- `crates/axiam-server/src/boot.rs:1152`: One semaphore for the whole process, shared with PKI, reset and gRPC
- `crates/axiam-core/src/models/reactor.rs:471`: MAX_TIMEOUT_MS is 5000 and is the tenant's choice
- `crates/axiam-api-rest/src/handlers/reactors.rs:349`: Registering a reactor needs only reactors:create in the caller's tenant
- `crates/axiam-auth/src/open_questions.rs:22`: Strongest existing bound: 4 open questions per account, not fewer than the default permits
- `crates/axiam-api-grpc/src/services/user.rs:586`: The gRPC twin documents the rule and drops the permit after the verify
- `crates/axiam-auth/src/service.rs:2747`: verify_current_password drops it after the verify

**Conditions:** Tenant admin (reactors:create) of any tenant on the deployment, with a few accounts whose passwords are known; or, without an attacker, a tenant with a slow login.post_auth or token.pre_issue interceptor. Standard profile with AMQP on (reactors composed) and a small hash permit count (default at most 4); a deployment that raised AXIAM__AUTH__MAX_CONCURRENT_HASHES needs proportionally more. Must be repeated to last. Semaphore order is FIFO, so other tenants are starved in proportion to the load: with 4 permits, above about 24 sign-ins per minute when both hooks wait 5 s (fail_open), or 48 when only one does. At the default 10 per minute per address that is 3 to 6 addresses.

**Observed:** Repository code: tenant B's sign-in 10 ms after the four gets 503 after 5000 ms; at 500 ms it succeeds after 4550 ms when one hook waits and gets 503 when both do. Sustained: at 60 tenant-A sign-ins per minute (one hook) 126 of 150 tenant-B sign-ins got 503; at 30 per minute (both hooks) 124 of 150; with a healthy reactor answering in 1 s and 300 per minute, 94 of 150. At 48 (one hook) or 24 (both) per minute there was no 503, only 1.6 to 1.8 s median delay. With the permit dropped after the verify every tenant-B sign-in succeeded at a median of 25 ms. Argon2, datastore and broker are stubs, not the real server. Output in (run evidence)

**Fix:** Drop the permit directly after spawn_blocking returns, before record_failed_login and complete_authenticated_login, and remove the later drop; upgrade_after_sign_in already takes its own permit. Also release it around the HIBP request in change_password_reporting_revocation and confirm_reset, which hold it across an outbound call of up to 5 s (separate, lower risk: only with the breach check on). Regression test: semaphore of 1, a reactor gate that blocks in login.post_auth, assert available_permits() is 1 while the gate waits.

`crates/axiam-auth/src/service.rs`:

```rust
            .map_err(|e| AxiamError::Crypto(e.to_string()))?;
        // The permit bounds Argon2 work only: never hold it across a reactor or
        // the datastore. (Delete the drop(permit) after complete_authenticated_login.)
        drop(permit);

        if !verdict.is_match() {
```

**Notes from the verifier** (written before the decisions in §5): No decision and no contract impact. Move one statement; delete the old drop at service.rs:703. The CA-02 comment there concerns upgrade_after_sign_in, which must stay after the success. T-571 covers only questions per account; amend it. Wrong-password path also stops holding the permit across record_failed_login, as gRPC already does. Hunter's claim of a total block is corrected: FIFO order makes it proportional.

#### F-07. Withdrawing consent for a self-registered client leaves its refresh tokens and unredeemed codes working

`axiam-oauth2/external-consent-withdrawal:grants-survive` · severity **medium** (likelihood medium, impact medium) · task TA-19

A DCR or CIMD client may act as a user only after that user consents. The withdrawal endpoint deletes the consent rows and nothing else. The refresh and code grants never read consent, so a client already holding a refresh token keeps minting user tokens after the withdrawal. Each rotation issues a new refresh token with a fresh lifetime (30 days by default), so the chain has no fixed end. It stops only when something else ends it: logout of that sign-in, a password change or reset, an account state change, or removal of the client. The consent screen tells the user the application 'then has to ask you again'. New authorizations do ask again; the grant already held does not.

**Should be:** The external client may act as the user only while the user's consent stands. external_consent.rs:19-21 says the DELETE revokes the consent record, the console says the application then has to ask again, and conformance row 115 says a thirty-day refresh does not outlive the consent behind it.

**Path in the code:**

- `crates/axiam-api-rest/src/handlers/gdpr.rs:1176` (withdraw_oidc_scope_consent): The user's own console sign-in withdraws consent for one client_id.
- `crates/axiam-db/src/repository/consent.rs:208` (SurrealConsentRepository::withdraw): Deletes the matching consent rows only; refresh-token and code tables are untouched.
- `crates/axiam-db/src/repository/oauth2_refresh_token.rs:356` (get_by_token_hash): The live-token lookup filters on tenant, hash, revoked and expiry; the withdrawal changed none of them.
- `crates/axiam-oauth2/src/token.rs:3246` (TokenService::handle_refresh_token): Checks client, tenant, token owner, account state, scopes and DPoP binding; no consent check.
- `crates/axiam-oauth2/src/token.rs:3543` (TokenService::handle_refresh_token): Mints a user access token for the bound resource, or axiam:user if none, then stores a successor refresh token.

**Further evidence:**

- `frontend/src/i18n/messages.ts:156`: Console text shown for these clients: 'You can withdraw this later. The application then has to ask you again.'
- `docs/compliance/oidc-conformance.md:341`: Row 115 says a thirty-day refresh does not outlive the consent. In context this is the UserInfo release of address and phone, which is re-checked on each call. These clients cannot hold those scopes, so the control does not cover them.
- `docs/admin/dynamic-client-registration.md:542`: The guide says the user withdraws the grant from the account page and does not say that issued tokens keep working.
- `crates/axiam-api-rest/src/handlers/oauth2.rs:2214`: External consent is resolved at /oauth2/authorize; the only other production call is native sign-in at line 5915. Neither is on the code or refresh grant.
- `crates/axiam-oauth2/src/token.rs:2437`: handle_authorization_code has no consent check either, so a code issued before the withdrawal still redeems within its lifetime (600 s by default).
- `crates/axiam-oauth2/src/client_grants.rs:111`: The existing per-client revocation covers every user of the client and runs only when the client is removed.
- `crates/axiam-auth/src/service.rs:2405`: Strongest other door: revoke_all_sessions ends all refresh tokens of the user, for every client. No per-client self-service route exists.
- `frontend/src/services/gdpr.ts:114`: withdrawScopeConsent has no caller in the console, so today a user withdraws through the API or an SDK only, although the console text at messages.ts:163 names the Privacy & Data page.
- `crates/axiam-oauth2/src/external_consent.rs:21`: States that the DELETE revokes the client's consent record; lines 15-16 say only the user can decide whether the client may act as them.
- `docs/guides/identity-for-agents.md:425`: The only document that touches the gap. For a consent withdrawal it says 'The next authorization asks again. This guide does not claim it recalls tokens already issued.' It disclaims an effect on issued tokens, but records no decision and does not say that the client can renew them without end.

**Conditions:** The tenant enabled dynamic registration or client metadata documents (both off by default). The user consented to the client earlier and later withdrew. The client registered the refresh_token grant and holds a live refresh token, or holds an unredeemed code.

**Observed:** Over 542 production files: the only withdrawal caller is withdraw_oidc_scope_consent, which calls no revocation. Production code of token.rs has zero consent references. No repository function revokes by user and client together, and the schema defines no database event that could cascade. With the extracted clauses, deleting the consent row leaves the dummy refresh token and code matching their live lookups. The server itself was not built or run (no crates offline). See (run evidence)

**Fix:** On withdrawal for an external client, after the consent rows are deleted, revoke that user's refresh tokens and delete that user's unredeemed codes, device grants and CIBA requests for the client; add repository operations keyed by tenant, user and client. Run the revocation even when no consent row was left, so a retry after a partial failure completes, and answer an error if it fails. To close the race with a mint in flight, have the code and refresh grants of external clients re-check after writing the refresh token that a live external-consent record exists for the user and client, whatever its scope set. Withdrawing address or phone consent for an administrator's client need not end its grant. Say in the console and the registration guide that an issued access token lasts until it expires, and replace the disclaimer in identity-for-agents.md:425 with the new behaviour. Regression: DCR client, consent, code exchange, withdraw, then refresh and a second outstanding code both answer invalid_grant, while another user's and another client's tokens still refresh.

**Notes from the verifier** (written before the decisions in §5): No document, residual or threat-model entry accepts this. client_grants.rs:53 covers the reverse case only. Compatibility: device and CIBA grants an administrator added to a DCR/CIMD client write no external-consent record, so a consent check on refresh must exempt them or it breaks them; the revocation on withdrawal has no such problem. Existing consent records of several scope sets for one client all count. Contract impact: state in the DELETE operation and in CONTRACT's privacy.withdraw_scope_consent that the client's grants end too; the response can stay as it is. Separate functional gap: the console has no control that calls the withdrawal, though its text sends the user to Privacy & Data; add it with this fix and correct dynamic-client-registration.md:542. Correct the wording of conformance row 115 to say it covers UserInfo.

#### F-08. Disabling, deleting or locking an account, resetting its password or logging out through the API sends no back-channel logout to relying parties

`backchannel-logout-only-from-end-session-and-saml-slo` · severity **medium** (likelihood medium, impact medium) · task TA-06

AXIAM documents that when a session ends through logout, administrative revocation or an incident response, every relying party registered for back-channel logout receives a logout token, and presents this as the way "revoke this account now" takes effect across a federation. Only two functions start the fan-out: RP-initiated end_session with a verified id_token_hint, and SAML single logout. These doors end sessions and never start it: POST /api/v1/auth/logout; PUT /api/v1/users/{id} to Inactive or Locked; user delete; SCIM active:false, password write and DELETE; password reset; password change (other sessions); MFA reset; the account-lock report and its unlock; an erasure request; directory deactivation; tenant suspension; tenant and organization deletion. A relying party that keeps its own session keeps serving the person or intruder until that session expires or it next needs AXIAM. AXIAM itself refuses the account at once and its refresh tokens are revoked.

**Should be:** website/src/docs/oauth2.ts:1082 promises a logout token on logout, administrative revocation or an incident response. claude_dev/logout-and-par-design.md:99-101 lists RP-initiated logout, /api/v1/auth/logout, admin revocation and user deletion. docs/api/logout.md opens with revoking a compromised account as the case that matters. The only documented exceptions are the unhinted cookie-hop logout (D-16: logout CSRF) and refresh-token replay; neither covers an authenticated logout or an administrator action. Best effort is documented for delivery, not for whether a delivery is attempted.

**Path in the code:**

- `crates/axiam-api-rest/src/handlers/users.rs:388` (update): PUT /api/v1/users/{id}: an administrator disables or locks a compromised account.
- `crates/axiam-api-rest/src/handlers/users.rs:569` (update): The status shuts the account out, so revoke_all_sessions is called.
- `crates/axiam-auth/src/service.rs:2392` (AuthService::revoke_all_sessions): Sessions and refresh tokens are revoked through the repositories only.
- `crates/axiam-db/src/repository/session.rs:1493` (invalidate_user_sessions): The session rows are deleted. Lines 1513-1514 then tell the revocation feed and the SSF sink; the session_client participants are not read and no logout token is sent.

**Further evidence:**

- `crates/axiam-api-rest/src/handlers/oauth2.rs:7624`: dispatch_backchannel_logout, the only place that selects participants and mints logout tokens.
- `crates/axiam-api-rest/src/handlers/oauth2.rs:7112`: Caller 1 of 2: end_session with a verified id_token_hint.
- `crates/axiam-api-rest/src/handlers/saml_idp_slo.rs:600`: Caller 2 of 2: SAML single logout.
- `crates/axiam-api-rest/src/handlers/auth.rs:908`: Console logout ends the lineage and never calls the fan-out.
- `crates/axiam-api-rest/src/handlers/users.rs:569`: Admin disable or lock revokes sessions without a fan-out.
- `crates/axiam-api-rest/src/handlers/account_lock_reports.rs:677`: The "it was not me" lock revokes sessions without a fan-out.
- `crates/axiam-scim/src/users.rs:1015`: SCIM deactivation revokes sessions without a fan-out.
- `crates/axiam-auth/src/password_reset.rs:523`: Password reset revokes sessions without a fan-out.
- `website/src/docs/oauth2.ts:1082`: Published promise: logout, administrative revocation or an incident response notifies every registered relying party.
- `claude_dev/logout-and-par-design.md:99`: Design: triggers include /api/v1/auth/logout, admin revocation and user deletion.

**Conditions:** A client registered backchannel_logout_uri (opt-in per client) and joined the session. The relying party keeps its own session and learns of the revocation no other way: it does not call AXIAM with the access token, and does not consume the SSF stream (off by default) or the revocation feed (opt-in).

**Observed:** An independently written call-graph scan over 7,245 production functions found exactly two callers of dispatch_backchannel_logout (end_session, end_sessions) and one minting site. None of the other functions that end sessions starts the fan-out, directly or by a port. This is a mechanical source-reachability result; the server was not run because no workspace crate builds offline.

**Fix:** Add a back-channel-logout port to the session store beside the SSF sink. On invalidate, invalidate_user_sessions, invalidate_user_sessions_except and invalidate_tenant_sessions, read the affected lineages' session_client rows before the DELETE and dispatch after it commits, without failing the revocation. Pass an explicit reason so that the documented exceptions (cookie-hop logout, refresh-token replay) stay silent, and so that end_session and SAML SLO do not send twice. The suspension and tombstone transactions delete sessions themselves, so collect their participants (and, for a deletion, the clients) before the status write. Bound the fan-out for tenant-wide revocations. Add one test per door that asserts a delivery. Until then, correct the published text.

**Notes from the verifier** (written before the decisions in §5): Decision needed: implement at every door, or narrow the published promise. A port in the session store must stay silent for the documented exceptions (cookie-hop logout D-16, refresh-token replay), which also go through SessionRepository::invalidate; authorization-code replay (oauth2/token.rs revoke_after_code_replay) and the race clean-ups in AuthService::refresh need an explicit choice. The logout token iss must be the tenant issuer where AXIAM__AUTH__TENANT_ISSUER_PATHS is on; session_client does not record the issuer, and SAML SLO already passes None. User deletion removes session_client rows in its own transaction, so read participants earlier. No route, spec or SDK change; RPs will receive more logout tokens (release note). Baseline: partial parity gaps exist elsewhere, but the published text here is explicit.

#### F-09. Federation callback sends the code to the provider named by state without checking which provider answered (IdP mix-up)

`federation-rp-callback-no-issuer-binding-mixup` · severity **medium** (likelihood low, impact high) · task TA-09

All OIDC and OAuth2 providers of a deployment share one SPA callback URL, and every callback takes only `state` and `code` (Apple's form also `user` and `error`). No component reads the RFC 9207 `iss` response parameter. When a user starts a sign-in at a hostile provider A, A's authorization endpoint can redirect the browser to honest provider H with AXIAM's client_id at H, the shared redirect_uri, A's state, and the nonce and PKCE challenge of a sign-in the attacker started at H. The code H issues comes back under A's state; AXIAM resolves config A and POSTs H's code to A's token endpoint. By the protocol, the attacker can then complete their own sign-in at H with that code: state, browser cookie, nonce, PKCE verifier, issuer and audience all match, so AXIAM would issue a session for the user at H. The missing check is proven mechanically over the complete caller graph; the resulting session was reproduced only in a protocol model. Threat T-65 (IdP mix-up) is recorded as mitigated by the state-to-config binding and the ID-token issuer check. Neither prevents this, because the code has left before any ID token exists. AXIAM's own SDK contract (21.4) tells relying parties with more than one issuer to compare `iss` for exactly this attack.

**Should be:** RFC 9700 section 4.4.2 (and T-65): a client that uses more than one authorization server must check the issuer of the authorization response, or use a distinct redirect URI per server, before it sends the code to a token endpoint.

**Path in the code:**

- `crates/axiam-api-rest/src/handlers/federation.rs:2473` (OidcPublicCallbackRequest): The callback body has `state` and `code` only; a received `iss` is not sent by the SPA and would be ignored by the server.
- `crates/axiam-api-rest/src/handlers/federation.rs:3094` (oidc_callback_public): The state row is consumed; the browser binding passes because this browser started the sign-in at A.
- `crates/axiam-api-rest/src/handlers/federation.rs:3113` (oidc_callback_public): The provider is taken from the state row alone.
- `crates/axiam-federation/src/oidc.rs:724` (verify_callback_identity_for): The code is sent to the token endpoint of that provider; ID-token verification follows at line 741 and the nonce check at 756.
- `crates/axiam-federation/src/oidc.rs:1053` (exchange_code_with_pkce): POST of the honest provider's code to the hostile token endpoint. The attacker replays it in their own flow, which passes every later check.

**Further evidence:**

- `frontend/src/services/ssoLogin.ts:51`: ssoCallbackUrl(): one callback URL per origin, used for every provider and tenant.
- `frontend/src/services/ssoLogin.ts:323`: completeOidc sends {state, code}; the callback page reads only code, state, error, handoff and link offer.
- `crates/axiam-api-rest/src/handlers/federation_login.rs:1103`: oauth2_callback_public has the same shape for OAuth2 providers.
- `crates/axiam-api-rest/src/handlers/federation_login.rs:1218`: The Apple form callback has the same gap and does not check that the state row was started for the form URL.
- `crates/axiam-api-rest/src/handlers/federation_account_links.rs:1063`: The account-link and step-up completions redeem the code in the same way.
- `crates/axiam-api-rest/src/handlers/federation_login.rs:469`: require_deployment_spa_origin checks only the origin of redirect_uri; nothing makes it distinct per provider.
- `crates/axiam-federation/src/oidc.rs:756`: Strongest later control: nonce equality. The attacker chose H's nonce by starting the flow that is injected into, so it matches; the PKCE challenge is reused the same way.
- `claude_dev/threat-model-stride.md:2116`: T-65 is marked Mitigated on the state binding and ID-token issuer check; the redemption of the code at the wrong provider is not considered or accepted.
- `sdks/CONTRACT.md:8362`: The project's own guidance: comparing `iss` is the entire defence against mix-up for a client that talks to more than one issuer.

**Conditions:** The attacker controls one provider of the deployment: a holder of federation:create in any tenant (the callback URL is shared by all tenants), or a compromised upstream provider. The victim starts a sign-in at the hostile provider in their own browser and is signed in (or signs in) at the honest one. The login page loads providers only for the workspace the person enters, so another tenant's hostile provider is not reachable by a link alone. The attacker redeems the code within its lifetime at the honest provider, and within the ten-minute life of their own state row.

**Observed:** Mechanical check, exit 0: none of the six callback types has an iss or issuer field; the only `iss` in the federation OIDC/OAuth2 code and handlers is the ID-token claim list (oidc.rs:956); in verify_callback_identity_for the code exchange (724) precedes ID-token verification (741) and the nonce check (756); the SPA has one callback URL constant and never reads iss. So a code returned under A's state is sent to A's token endpoint whichever provider issued it. Model run, exit 0: A receives H's code and the attacker's own callback returns a session for the victim. The compiled server was not run.

**Fix:** Give each provider its own redirect URI (for example /auth/sso/callback/{config_id}), have the SPA pass the config id of the path it was reached on, and refuse before redemption unless it equals the state row's federation_config_id. The start must build or check that path itself, because it only checks the origin today. This works for providers that do not send `iss`. In addition pass `iss` through, compare it with the discovered issuer when present (also on error responses), and require it when discovery advertises authorization_response_iss_parameter_supported. Apply it to the OIDC, OAuth2, Apple form_post, account-link and step-up callbacks, with a migration period for already registered URLs. As a small first step, compare `iss` when present. Correct T-65 in the threat model. Regression test: a code returned under provider A's state with provider H's issuer or path is refused and A's token endpoint receives no request.

**Notes from the verifier** (written before the decisions in §5): Decision needed: distinct redirect URIs force operators to re-register URLs at every provider; accept old URLs during a migration period (iss comparison meanwhile). federation-configs/callback-urls, docs/admin/federation-providers.md and the console form must show the new URL. Callback bodies gain optional fields: OpenAPI and registry regeneration plus SDK re-sync, additive. Apple needs its own per-config form URL. Update T-65 and website threat model. ASVS 5.0 10.2.2 applies.

#### F-10. One gRPC BatchCheckAccess call can request about 50,000 datastore queries

`grpc.batch_check_access.no_item_cap` · severity **medium** (likelihood medium, impact medium) · task TA-05

BatchCheckAccess accepts as many items as fit into 4 MiB. For each distinct resource the engine runs one ancestor query, and one more scope query when a scope is given. One call, which costs one rate-limit token, therefore starts a chain of about 50,000 to 100,000 sequential queries that ends only when it finishes or at the 30 s request timeout. The resources need not exist. The limiter admits 100 calls per second and address, so in principle up to about 3,000 chains can run at once against the datastore that all tenants share; its in-flight limit is off by default. The repository's own benchmark saturated the datastore with 50 concurrent callers. The REST form is known as H-127 (64 KiB, about 1,000 items); its recorded reason for a low priority, the body limit and the per-minute limiter, does not hold for gRPC, which is not recorded. The threat model lists T-82 and T-83 as mitigated by batch size limits that do not exist.

**Should be:** claude_dev/threat-model-stride.md T-82 and T-83: batch size is bounded so that one call cannot expand into thousands of graph traversals.

**Path in the code:**

- `crates/axiam-api-grpc/src/services/authorization.rs:167` (batch_check_access): Any verified user or machine token.
- `crates/axiam-api-grpc/src/services/authorization.rs:188` (batch_check_access): Every item is converted; there is no count check.
- `crates/axiam-authz/src/engine.rs:881` (evaluate_batch): The whole batch reaches the coalesced path.
- `crates/axiam-authz/src/engine.rs:940` (evaluate_batch): One get_ancestors query per distinct (tenant, resource), awaited one after another.
- `crates/axiam-authz/src/engine.rs:974` (evaluate_batch): One further query per resource when a scope is requested.

**Further evidence:**

- `crates/axiam-api-grpc/src/server.rs:87`: The only bound is the 4 MiB message size.
- `crates/axiam-api-grpc/src/server.rs:474`: 30 s timeout per request; the next line allows 256 concurrent requests per connection.
- `crates/axiam-db/src/connection.rs:262`: pool_max_in_flight defaults to 0, so concurrent datastore operations are not limited.
- `claude_dev/threat-model-stride.md:3208`: T-83 is recorded as mitigated by batch size limits.
- `crates/axiam-authz/src/config.rs:78`: The configuration text states a fixed, small number of round trips regardless of batch size, which holds only for items that share one resource.
- `claude_dev/authz-batch-investigation.md:15`: Benchmark: 50 concurrent callers drove the datastore to its CPU limit at 745 single checks per second.
- `crates/axiam-api-rest/src/handlers/network_decide.rs:796`: Internal caller of check_access_batch with one item per enabled segment of a site; a limit inside the engine would break it.

**Conditions:** A user or service account with at least one role assignment (without one the batch ends after one query). The caller reaches the gRPC listener: service-mesh clients by default, the internet when the shipped grpc_public ingress is applied.

**Observed:** 51,781 items (4,194,261 bytes) were accepted and caused 51,781 ancestor queries. With a scope, 49,932 items caused 49,932 ancestor and 49,932 scope queries. The load on a real datastore and the effect on other tenants were not measured.

**Fix:** Refuse a batch above a documented item count (for example 100) in the gRPC and REST handlers, before items are converted, with one shared constant. This also closes H-127. Do not put this limit into AuthorizationEngine::check_access_batch itself: POST /api/v1/network/decide passes one item per enabled segment of a site to it, segments per site are not limited, and a refused batch would deny every device of a large site. Optionally fetch all lineages in one query and charge the limiter by item count. Regression cases: limit + 1 items gives INVALID_ARGUMENT (400 on REST) and no datastore read; a network decision for a site with limit + 1 segments still works.

**Notes from the verifier** (written before the decisions in §5): Fix together with H-127 (REST), same constant. Decision needed: the item limit. It is a contract change (new 400 / INVALID_ARGUMENT); SDK batch helpers must document or chunk. The network decision route also uses check_access_batch, so check its item count against a limit placed in the engine. Correct T-82 and T-83 in the threat model.

#### F-11. Go SDK: unauthenticated aborted pushes stop the SSF receiver from judging genuine events

`axiam-go-sdk/ssf_receiver:unverified-caller-cancelled-key-fetch-opens-cooldown` · severity **medium** (likelihood medium, impact medium) · task TA-43

VerifySet looks up the signing key before it verifies the signature, and fetches keys with the caller's context. A caller who posts a forged SET and disconnects cancels that fetch; the receiver counts it as a JWKS failure and makes no new fetch for a minute. While the key cache is empty or older than 300 s, every genuine SET is then answered 503. An abort on a still-valid cache works too, because the unknown-kid refetch opens the same limit before the cache expires, so repeated aborts need no precise timing. AXIAM's push makes 5 attempts over 75 s by default and then dead-letters, so the receiver can miss a session-revoked event.

**Should be:** CONTRACT.md 34.2 P6 limits fetches so that a JWKS outage does not cost one fetch per SET. A disconnect by an unverified sender is not a JWKS outage and must not open the shared cooldown.

**Path in the code:**

- `axiam-go-sdk/README.md:2897` (SSF receiver push example): The documented push handler calls receiver.VerifySet(r.Context(), body)
- `axiam-go-sdk/ssf_receiver.go:653` (judge): keyFor runs on an attacker-chosen kid before the signature check at line 664
- `axiam-go-sdk/ssf_receiver.go:508` (keyFor): The cold or expired cache is filled with the caller's context
- `axiam-go-sdk/ssf_receiver.go:509` (keyFor): lastCounted is set; limited() then refuses fetches, and every SET stays unjudged for 60 s while the cache is empty or expired

**Further evidence:**

- `axiam-go-sdk/ssf_receiver.go:509`: r.lastCounted = r.now() on any fetch error, cancellation included
- `axiam-go-sdk/ssf_receiver.go:519`: The unknown-kid refetch on a valid cache also sets lastCounted; if it is aborted, the cache is not renewed and the limit is open when it expires
- `axiam-go-sdk/ssf_receiver.go:530`: The 60 s window applies to the whole receiver
- `crates/axiam-amqp/src/outbound/retry.rs:12`: DEFAULT_MAX_ATTEMPTS is 5; with a 5 s base doubling each time, the last attempt is 75 s after the first
- `crates/axiam-oauth2/src/ssf_delivery.rs:504`: A 5xx from the receiver consumes a retry attempt
- `axiam-csharp-sdk/Axiam.Sdk/Ssf/SsfReceiver.cs:551`: Sibling: FetchCountingFailureAsync excludes OperationCanceledException from counted failures
- `website/src/docs/integrate.ts:1539`: The website tells receivers to require the push Authorization header, which blocks the attack if done before VerifySet; the SDK README example does not do it

**Conditions:** The attacker can reach the push endpoint, which receives events from AXIAM over HTTP. The application does not check the push Authorization header before VerifySet. The website asks for that check, the header is optional on a stream, and the SDK README example omits it. Genuine SETs are lost only while the key cache is empty or older than 300 s; repeated aborts bring the receiver to that state by themselves. Aborts must be repeated so that the limit is open again whenever a retry arrives; closing the connection right after the body was enough to cancel the fetch.

**Observed:** Completed forged SETs did no harm: 120 of 120 genuine SETs were accepted over 30 simulated minutes. With aborted forged SETs, 101 of 120 were answered 503. One abort on an expired cache gave 503 for the next minute; one abort at cache age 290 s gave 503 once the cache expired. With the Authorization check first, all genuine SETs were accepted. See (run evidence) The earlier run (run evidence) shows all 5 attempts of the default retry schedule refused after two aborts. Dead-lettering was read in source, not run.

**Fix:** Fetch keys in a detached, single-flight call with its own timeout, as internal/jwks does, and count only the outcome of that call. In the README example, check the push Authorization header before VerifySet. Add regression tests that cancel the caller on an empty, an expired and a valid cache.

**Notes from the verifier** (written before the decisions in §5): T-405 accepts best-effort production by the transmitter, not loss caused by an anonymous sender at the receiver, so it does not cover this. P6 should say that a caller's cancellation is not a failed fetch. Both fetches in keyFor need the detached context (lines 508 and 520), and resolveJWKSURI discovery too. r.mu is held during the fetch, so also bound its time. C# excludes cancellation from failures, but line 535 still counts an aborted unknown-kid refetch: check that a later expiry refresh is unaffected (it is gated by _lastFailedFetch only).

#### F-12. Management manifest reports success and changes nothing when a role already holds the permission with another effect or wider scopes

`axiam-sdk/management-manifest:role-grant-effect-and-scope-drift-reported-converged` · severity **medium** (likelihood medium, impact medium) · task TA-41

Eight SDK manifest engines (Go, Rust, TypeScript, Python, Java, Kotlin, C#, PHP) compare a stated role grant with the server only by permission id. When the role already holds an allow and the manifest states deny, or states narrower scopes than the held grant, plan reports the grant as converged and apply reports it as unchanged, with no request sent. The operator is told the restriction is in force while every holder of the role keeps the access. The PHP manifest has no grant scopes, so there only the effect is affected. Swift, C and C++ manifests do not reconcile role grants and document that.

**Should be:** CONTRACT.md 27.6 rule 3: a field the manifest states and that differs from the server's value is drift, never NoChange. The Go GrantSpec documents deny as overriding every allow.

**Path in the code:**

- `axiam-go-sdk/management_manifest.go:86` (GrantSpec): The operator states Effect deny or Scopes for a grant
- `axiam-go-sdk/management_reconcile.go:338` (snapshot): Only g.Permission.ID is kept; Effect and ScopeIDs are discarded
- `axiam-go-sdk/management_reconcile_plan.go:341` (plan): A held permission id yields ChangeNone and a no-op step

**Further evidence:**

- `axiam-go-sdk/management_reconcile_plan.go:342`: ChangeNone pushed without comparing effect or scopes
- `axiam-go-sdk/management_models.go:3459`: ResolvedPermissionGrant carries effect and scope_ids, so the data was available
- `axiam-rust-sdk/src/management/manifest/mod.rs:329`: Rust snapshot maps each grant to g.permission.id only
- `axiam-rust-sdk/src/management/manifest/mod.rs:787`: Rust plan: list.contains(&pid) gives Change::NoChange and Step::Noop
- `sdks/CONTRACT.md:11666`: Rule 3 on stated fields that differ
- `axiam-typescript-sdk/src/management/manifest/engine.ts:516`: TypeScript: held.includes(permissionId) decides present; snapshot at line 299 keeps only the id
- `axiam-python-sdk/src/axiam_sdk/management/manifest/_engine.py:642`: Python: permission_id in granted gives no-change; snapshots at lines 1309 (sync) and 1733 (async) keep only the id
- `axiam-java-sdk/src/main/java/io/axiam/sdk/management/ManifestApi.java:528`: Java: granted.contains(permissionId) gives NO_CHANGE; snapshot at line 275 keeps only the id
- `axiam-kotlin-sdk/src/main/kotlin/io/axiam/sdk/management/ManifestApi.kt:457`: Kotlin: permissionId in granted; snapshot at line 295 keeps only the id
- `axiam-csharp-sdk/Axiam.Sdk/Management/ManifestApi.cs:486`: C#: granted.Contains(permissionId); snapshot at line 256 keeps only the id
- `axiam-php-sdk/src/Management/Manifest/ManifestApi.php:849`: PHP apply: a held permission id is skipped whatever its effect; plan does the same at line 148
- `crates/axiam-db/src/schema.rs:1742`: One grant edge per role and permission (unique index), so changing effect or scopes needs a revoke and a new grant

**Conditions:** An operator with role management permission applies the manifest. The role already holds the same permission with a different effect or a wider scope set. The operator relies on the plan or apply report.

**Observed:** Go, no grant held: change create, one grant POST. Allow held and deny stated, deny held and allow stated, unscoped allow held and one scope stated, scoped deny held and unscoped deny stated: each gave converged=true, no-change, unchanged and zero grant POSTs. The verbatim Rust block gave NoChange and Noop for the two restriction cases. Python, Java, Kotlin, C# and PHP were established by source; the TypeScript engine was run by agent h19 with the same result.

**Fix:** In the eight engines, keep effect and scope_ids in the snapshot and compare each one the manifest states (scope_ids as a set). On a difference emit Update for the role grant and apply it as a revoke followed by a grant, or refuse the step and name the drift until the server offers an atomic replace. Never report NoChange. State the rule in CONTRACT.md 27.6 and add a shared conformance test covering allow to deny, deny to allow, and narrowing.

**Notes from the verifier** (written before the decisions in §5): PER SDK (snapshot drops effect and scope_ids -> comparison by permission id): go: axiam-go-sdk/management_reconcile.go:338 -> axiam-go-sdk/management_reconcile_plan.go:341-342; effect and scopes both ignored. rust: axiam-rust-sdk/src/management/manifest/mod.rs:329 -> :787; both ignored. typescript: axiam-typescript-sdk/src/management/manifest/engine.ts:299 -> :516; both ignored. python: axiam-python-sdk/src/axiam_sdk/management/manifest/_engine.py:1309 (sync), :1733 (async) -> :642; both ignored. java: axiam-java-sdk/src/main/java/io/axiam/sdk/management/ManifestApi.java:275 -> :528; both ignored. kotlin: axiam-kotlin-sdk/src/main/kotlin/io/axiam/sdk/management/ManifestApi.kt:295 -> :457; both ignored. csharp: axiam-csharp-sdk/Axiam.Sdk/Management/ManifestApi.cs:256 -> :486; both ignored. php: axiam-php-sdk/src/Management/Manifest/ManifestApi.php:141 -> :148 (plan) and :841 -> :849 (apply); effect ignored; its manifest cannot state grant scopes (ManifestBuilder.php role(): permission key => effect), so scope drift cannot be stated. swift: manifest exists (axiam-swift-sdk/Sources/AxiamSDK/Management/ManagementManifest.swift) but reads and writes no role grants; not affected. c (axiam-c-sdk/src/management_manifest.c) and cplusplus (axiam-cplusplus-sdk/src/management_manifest.cpp): the same, not affected. This is the recorded posture (CONTRACT.md:12425 table; c README:2418; cplusplus README:2524). NOT ACCEPTED ANYWHERE: the 'present-or-absent only' comments in Rust (mod.rs:776) and TypeScript (engine.ts:509) and PHP's 'grants are additive' README justify leaving UNMENTIONED grants alone, not drift of a stated one; no residual row exists. DECISIONS: (1) an omitted effect should be silent under rule 3; (2) an empty scopes list is ambiguous: Go documents it as 'the whole resource', so either it is stated (then a scoped held grant is drift) or a nullable field is needed; (3) the reverse direction also fails (deny held, allow stated; scoped deny held, unscoped deny stated). SERVER: grants are unique per (role, permission) (schema.rs:1742) and there is no replace operation, so a second POST does not change the held grant; an SDK fix is revoke then grant, not atomic. Revoking a deny first widens access until the grant lands, so make the order and failure report explicit as 27.6.1 does for rebinds, or add an atomic replace. network: grants also pass the network gate and can be refused as stale. COMPATIBILITY: tenants with existing drift will see Update and real writes on the next apply; changelog it. Needs a CONTRACT 27.6 rule 3 clarification and a shared test.

#### F-13. Anonymous sign-ins with very long names fill the unknown-name lockout table

`auth.unknown_name_lockout.key_length_unbounded` · severity **low** (likelihood low, impact medium) · task TA-05

For a tenant with a directory and just-in-time provisioning, a sign-in name longer than 256 bytes is refused by AXIAM itself before the directory is contacted. That refusal is reported as InvalidCredentials, the same value as a wrong password, so the login service stores the full name in the lockout table. The name is limited only by the 64 KiB body limit, and idle entries are removed only when 50,000 names are stored. A full table would hold about 3 GB, against a shipped limit of 512 MiB per pod. One address can add about 0.6 MB per minute at the default 10 sign-ins per minute, so the attack needs many hours or many addresses (a /64 network counts as many, known as H-112). The original report assumed that the directory's answer decides this; it does not.

**Should be:** The module documents bounded memory and states that only failures the directory decided count. A name AXIAM refuses for its length must leave no state.

**Path in the code:**

- `crates/axiam-api-rest/src/handlers/auth.rs:702` (login): Anonymous; username_or_email is a String without a length rule.
- `crates/axiam-directory/src/client.rs:406` (DirectoryClient::run): A name over 256 bytes gives InvalidCredentials before any connection is opened.
- `crates/axiam-auth/src/service/directory.rs:945` (authenticate_unknown_name_against_directory): Every InvalidCredentials result is recorded under the name as typed.
- `crates/axiam-auth/src/unknown_name_lockout.rs:169` (UnknownNameLockout::record_failure): The name is stored as a map key; there is no byte bound.

**Further evidence:**

- `crates/axiam-directory/src/escape.rs:96`: The length check (LOGIN_NAME_MAX_LEN = 256) that produces the local refusal.
- `crates/axiam-auth/src/unknown_name_lockout.rs:55`: DEFAULT_CAPACITY is a number of names (50,000).
- `crates/axiam-api-rest/src/server.rs:262`: The body limit of the sign-in routes is 64 KiB.
- `k8s/server/deployment.yml:72`: Shipped container memory limit is 512 MiB.

**Conditions:** The tenant has an enabled directory with just-in-time provisioning (off by default) and a readable bind secret. Many hours of requests from one address, or many addresses; each attempt also costs one password hash.

**Observed:** A 256-byte name went on to the connection step; a 257-byte name gave InvalidCredentials. 500 names of 60 KiB were all recorded without a directory contact and held 30.8 MB. A full HTTP sign-in and the end of a deployed process were not run.

**Fix:** Refuse a sign-in name longer than the directory limit before the lockout table is read or written, with the same answer and dummy password check as an unknown user. Move LOGIN_NAME_MAX_LEN to axiam-core so that axiam-auth can use it. Also let record_failure ignore an over-long key, and prune idle entries on the existing limiter sweep. Regression case: a 257-byte name for a tenant with just-in-time provisioning gives 401 and leaves the table empty.

**Notes from the verifier** (written before the decisions in §5): Upgraded from needs_validation: the stated blocker (the directory's answer to a long filter) is not decisive, because AXIAM refuses the name locally with InvalidCredentials. No contract change if the answer stays 401. axiam-auth (layer 1) may not depend on axiam-directory (layer 3), so the constant belongs in axiam-core.

#### F-14. Notification events cover one route each, so the same act through a parallel route raises no alert

`axiam-core/notification_rule:one-door-per-event-parallel-doors-silent` · severity **low** (likelihood medium, impact low) · task TA-13

from_audit_action maps login_failure only from POST /auth/login and role_assigned only from POST /roles/{id}/users. A failed OPAQUE, passkey or MFA step raises no login_failure. Those handlers and the federation sign-in handlers also insert no AuditAttribution, so without a token their request rows land in the system partition with no organization, which no API caller can read: a tenant that uses OPAQUE has neither alert nor readable request row for sign-ins there. Two other rows do reach the tenant: login.account_locked_out at the lockout threshold and login.refused_account_status for an account that may not sign in. Granting or removing a role for a group or a service account, or adding a member to a group that holds roles, raises no role_assigned or role_unassigned.

**Should be:** An administrator who subscribes to 'Login failure' or 'Role assigned' is told of that act whichever supported route performs it (ASVS 5.0 6.3.4, equal strength on every pathway).

**Path in the code:**

- `crates/axiam-api-rest/src/handlers/opaque.rs:244` (opaque_login_finish): Public sign-in door that inserts no AuditAttribution; a failed KE3 answers 401.
- `crates/axiam-api-rest/src/audit_organization.rs:265` (path_scope): /api/v1/auth/... names no organization, so the row records none and list_system returns it to nobody.
- `crates/axiam-api-rest/src/handlers/roles.rs:1129` (assign_to_group): Second door to the same grant.
- `crates/axiam-core/src/models/notification_rule.rs:118` (NotificationEventType::from_audit_action): Only the password login path maps to LoginFailure.
- `crates/axiam-core/src/models/notification_rule.rs:153` (NotificationEventType::from_audit_action): Only the users sub-route maps to RoleAssigned.

**Further evidence:**

- `crates/axiam-api-rest/src/handlers/auth.rs:1126`: verify_mfa: no AuditAttribution is inserted for the second step either.
- `crates/axiam-audit/src/notification.rs:484`: A nil-tenant row is dropped before any rule lookup.
- `crates/axiam-api-rest/src/handlers/audit.rs:110`: The system read filters on the caller's organization, which these rows do not carry.
- `crates/axiam-core/src/models/notification_rule.rs:112`: Names a test notification_event_paths_match_served_routes as the guard of this table; no such test exists in the workspace.

**Conditions:** For the sign-in variant: OPAQUE enabled for the tenant, or passkey or MFA sign-in in use. For the grant variant: an insider who already holds roles:assign. Lockout still raises account_locked, so only attempts below the threshold stay silent; role grants still leave a readable row.

**Observed:** Password login failure maps to LoginFailure and the users route to RoleAssigned; the OPAQUE, passkey, MFA, group, service-account and group-member actions map to an empty list. With neither token nor attribution the row has a nil tenant and no organization. The opaque, webauthn and federation handler files contain no attribution. The HTTP routes were not run.

**Fix:** Insert AuditAttribution in every sign-in handler once the tenant is proven (OPAQUE start and finish, passkey, MFA verify, federation). Add their failure paths to LoginFailure and the group and service-account paths to RoleAssigned and RoleUnassigned. Regression: a table test that lists every sign-in and grant route from the route table and requires an event.

**Notes from the verifier** (written before the decisions in §5): audit_organization.rs documents that a row naming no organization is returned to nobody; that is a fail-safe for unverified requests, not an acceptance for sign-in doors that prove the tenant. Attribute only after the tenant is proven (sealed OPAQUE session, verified MFA challenge, stored WebAuthn or federation state). Decisions: whether an MFA or passkey failure is login_failure or a new event value (a new value changes the OpenAPI enum and the SDKs), and whether group membership counts as role_assigned. Expect more alerts for existing rules; the per-rule window bounds the mail. Write the missing route test the doc comment names. Depends on the token-tenant record: attribution must win over an unrelated token.

#### F-15. An authorization code or CIBA approval redeemed after its session was logged out, or after an MFA reset, still mints a rotating refresh token

`axiam-oauth2/code-and-ciba-redemption:ended-session-not-checked` · severity **low** (likelihood low, impact medium) · task TA-07

Logout revokes the refresh tokens already issued under the session lineage and then deletes the session. An administrator MFA reset does the same for all of a user's sessions and refresh tokens. Neither touches an authorization code (600 s by default, 60 s for fapi2 clients) or an approved CIBA request that has not been redeemed yet. Redemption checks the account status and the time of the last credential change, but never whether the session named by the grant still exists. Neither logout nor MFA reset moves credential_changed_at. A code issued just before the logout therefore yields access, ID and refresh tokens after it. The refresh grant does not look at the session either, so the new refresh token keeps rotating, each time with a fresh 30-day lifetime by default, until the user's tokens are revoked again, the credential is reset or the account is shut out. The access tokens name a dead session: AXIAM's session-checked REST API and introspection refuse them. Relying parties that take the ID token, and resource servers that verify the JWT locally, accept them. An approved device grant is in the same position for the MFA reset, but not for logout, because it names no session by design.

**Should be:** docs/api/logout.md states that a logout ends the session and revokes every OAuth2 refresh token issued under it, for every client and grant bound to it. The reset_mfa documentation says a grant from before the reset must not keep minting access tokens. credential_epoch.rs already closes the same gap for credential changes. The accepted posture on refresh tokens (they outlive session expiry) and the recorded residual on tenant suspension do not cover an explicit logout or an MFA reset.

**Path in the code:**

- `crates/axiam-api-rest/src/handlers/oauth2.rs:1761` (authorize): A browser holding the user's signed-in session obtains an authorization code
- `crates/axiam-oauth2/src/authorize.rs:668` (AuthorizeService): The code row stores the session it was issued from
- `crates/axiam-auth/src/service.rs:2344` (AuthService::logout): Revokes existing refresh tokens of the lineage and deletes its sessions; codes and CIBA approvals are not touched
- `crates/axiam-auth/src/mfa_methods.rs:354` (MfaMethodService::reset_mfa): Deletes sessions and revokes refresh tokens; the user update carries no password hash, so credential_changed_at does not move
- `crates/axiam-api-rest/src/handlers/oauth2.rs:2764` (token_inner): After the logout, the client presents the code or auth_req_id at the token endpoint; the handler reads no session
- `crates/axiam-oauth2/src/token.rs:2708` (handle_authorization_code): consume checks only hash, client, redirect URI, used and expiry
- `crates/axiam-oauth2/src/token.rs:2741` (handle_authorization_code): The one check after redemption covers account status and credential change, not the session
- `crates/axiam-oauth2/src/token.rs:2848` (handle_authorization_code): Creates the refresh token under the ended session
- `crates/axiam-oauth2/src/token_ciba.rs:288` (exchange_ciba): The CIBA grant does the same with approval.session_id

**Further evidence:**

- `crates/axiam-oauth2/src/token.rs:2854`: session_id: auth_code.session_id is stored without a liveness read; the only session-store access reachable from the handler is the code-replay revocation (line 2379)
- `crates/axiam-oauth2/src/token_ciba.rs:294`: session_id: Some(approval.session_id), also unchecked
- `crates/axiam-oauth2/src/credential_epoch.rs:4`: The strongest existing control: it names a password reset, a password change and a SCIM password write only
- `crates/axiam-db/src/repository/user.rs:1357`: On a user update, credential_changed_at is stamped only when password_hash is written; reset_mfa does not write it
- `crates/axiam-db/src/repository/oauth2_auth_code.rs:529`: Codes are deleted only on expiry or per client, never per session or user
- `crates/axiam-db/src/repository/oauth2_refresh_token.rs:634`: The logout revocation updates rows that exist at that moment
- `docs/api/logout.md:39`: Documented guarantee of a logout
- `crates/axiam-auth/src/config.rs:963`: Defaults: 30-day refresh lifetime and 600 s code lifetime (line 964)
- `crates/axiam-oauth2/src/token_ciba.rs:232`: The CIBA redemption compares only the credential change time with the approval time
- `crates/axiam-db/src/repository/oauth2_refresh_token.rs:52`: RESOLVE_LINEAGE reads the session when the token row is created, but falls back to the participant record or the bare session id when the session is gone; it never refuses
- `crates/axiam-oauth2/src/token.rs:3968`: Introspection does check the session, which limits the effect at AXIAM itself
- `crates/axiam-oauth2/src/token_exchange.rs:837`: Token exchange refuses a token whose session is gone, so the missing check is not a general design choice
- `claude_dev/residuals-after-1.9.0.md:68`: The nearest recorded residual covers tenant suspension only; it does not mention logout or MFA reset
- `crates/axiam-oauth2/src/device_service.rs:502`: The device grant has the same credential-time check only, so an approval from before an MFA reset is redeemable after it
- `crates/axiam-core/src/models/ciba.rs:218`: The approval evidence keeps only the session id, not its lineage; its documentation says that ending that session ends the tokens, as for a code grant
- `crates/axiam-api-rest/src/handlers/oauth2.rs:2559`: The participant record that carries a lineage is written for a code (failure is only logged) and for a native sign-in (line 5949), never for a CIBA approval

**Conditions:** The attacker had use of the victim's signed-in session (for example a stolen cookie or an unattended browser) before the logout, or holds an unredeemed code or auth_req_id with the client credential it needs. A client in the tenant holds the refresh_token grant with the authorization code or CIBA grant; for a stolen browser session, a public client with a redirect the attacker can read, and no consent prompt outstanding. The logout or MFA reset falls between issue and redemption: up to 600 s for a code by default (60 s for fapi2 clients), and the request lifetime for CIBA.

**Observed:** handle_authorization_code reaches 47 functions and one session-store access, the code-replay revocation. exchange_ciba reaches 44 and none. handle_refresh_token reaches three, all for replay records or ID token evidence, none of them an admission check. No statement voids a code or approval by session; codes go only on expiry or with their client. The schema has no event or cascade. The three session-ending methods name neither store, and no logout or MFA reset path stamps credential_changed_at. This is a mechanical check of the source; the server itself was not built or run.

**Fix:** In both redemptions, resolve the grant's session to its lineage and answer invalid_grant unless that lineage has a live session of the same user. Check the lineage and not the row, because a console refresh replaces the row. SessionRepository::lineage_of also answers from participant and refresh-token rows, so it does not prove liveness: a query for a live session by lineage is needed. The lineage must also be recorded on the grant when it is issued (on the code row at /oauth2/authorize and on the CIBA approval when the user approves), because it cannot always be recovered later: a console refresh deletes the old session row, a CIBA approval writes no session_client record, and the record written for a code is best effort. Without the stored lineage, a grant from an already rotated session that rotates once more would be refused although its user is still signed in, and logout could not match its refresh token by lineage. Pass the stored lineage to CreateRefreshToken.lineage_id. For rows written before the change, fall back to lineage_of and then to the session id. Repeat the check after the refresh token is written, as recheck_after_mint does for credentials, and revoke the new token if it fails. For MFA reset, additionally compare a per-user revocation time, or void the user's codes, CIBA approvals and device grants, because device grants name no session. Regression cases for code and CIBA: logout before redemption, MFA reset before redemption, logout between consume and create, and a control in which the approving session had already rotated once, rotates again, and redemption must still succeed. Add the device grant for MFA reset.

**Notes from the verifier** (written before the decisions in §5): Severity lowered from medium to low: the project rated the same effect without any time window low (F4-R12-01, release 1.2.0 review). The residual on tenant suspension is a different trigger and is not worse than recorded. The hunter's model was not relied on; it is a hand-written model. No decision is needed for logout: the documents already promise it. Compatibility: a redemption whose session lineage has expired or ended now gets invalid_grant, which is an existing error. This matters for CIBA approvals and for codes redeemed after a console refresh: check the lineage, not the row. Skip the check when the grant has no session_id. A session from before schema v115 has its own id as lineage. Update docs/api/logout.md and the T-entry with D-N39; no SDK change expected.

#### F-16. Replay of a rotated device-grant refresh token does not revoke the live successor

`axiam-oauth2/refresh-reuse:sessionless-grant-family-not-revoked` · severity **low** (likelihood low, impact medium) · task TA-08

When a rotated refresh token is presented again, the default policy revoke_session is meant to end the token family, successor included. A device-grant refresh token carries neither a session nor a lineage, so the replay is refused and audited as refused, and the successor stays valid. If a thief redeems a stolen device token before the device does, the device is locked out while the thief's chain renews at every rotation. The behaviour is written down: the T-254 threat entry, the T-254 decision record section 7 (line 268), the deployment README (5725-5727) and the 1.2.0 upgrade notes say a replayed token that names no session revokes nothing, and a unit test pins it. None of them says that a live successor remains, names the device grant in this connection, or cites an owner decision; the code comment gives a false reason (no family beyond the token itself), and T-37 claims revocation on every lane that refuses a replay. CIBA is not affected: its refresh token names the approving session. A password reset, disabling the account or deleting the client still ends the chain; logging out does not.

**Should be:** A refused replay under revoke_session should revoke every refresh token descended from the same grant, the live successor included, whether or not the grant has a browser session (RFC 9700 section 4.14.2; threat T-37).

**Path in the code:**

- `crates/axiam-api-rest/src/handlers/oauth2.rs:2750` (token): POST /oauth2/token with grant_type=refresh_token and a rotated token.
- `crates/axiam-oauth2/src/device_service.rs:549` (poll_at): The device grant stores the refresh token with session_id None and, at line 567, lineage_id None.
- `crates/axiam-oauth2/src/token.rs:3602` (handle_refresh_token): Rotation copies the empty session_id and, at line 3630, the empty lineage_id onto the successor.
- `crates/axiam-oauth2/src/token.rs:1327` (respond_to_refused_replay): With no session_id the function returns Refused before any revocation, leaving the successor live.

**Further evidence:**

- `crates/axiam-oauth2/src/token.rs:1327`: Early return for a row without a session.
- `crates/axiam-oauth2/src/device_service.rs:567`: No lineage is assigned at mint.
- `crates/axiam-oauth2/tests/token_service.rs:5599`: A test pins refused with nothing revoked, without modelling the live successor.
- `claude_dev/threat-model-stride.md:693`: T-37 states that every lane that refuses a replay invalidates the family, successor included.
- `claude_dev/t254-refresh-grace-decision.md:268`: Decision record states that a replayed token naming no session revokes nothing, without mentioning a live successor.
- `crates/axiam-oauth2/src/token.rs:1324`: Comment claiming there is no family beyond the token itself, which rotation contradicts.

**Conditions:** The attacker holds a current refresh token issued by the device grant and redeems it before the device does. The client holds the device_code and refresh_token grants and its refresh tokens are bearer tokens: a public client without DPoP binding. A confidential client also requires its credential.

**Observed:** Control grant with a session: RevokedSession, RT1 dead. Device grant: Refused, RT1 still live. The only revoking calls on the replay path are invalidate and revoke_all_for_session, both keyed on the session. The full server and database were not run.

**Fix:** Assign every grant without a session its own family identifier at mint, copy it at rotation, and on a refused replay by the verified presenter revoke all refresh tokens with that identifier. Apply the presenter check before the revocation as today. Rows already stored without an identifier need a fallback, such as assigning one at their next rotation to both predecessor and successor. Update the README, the T-254 record and the test that pins the current result.

**Notes from the verifier** (written before the decisions in §5): Severity lowered from medium to low. Owner decision needed: the outcome is documented (T-254, decision record section 7, README, 1.2.0 upgrade notes, a pinned test), but no D-N decision covers it; D-N12 only calls the device grant a no-session precedent. If the owner accepts it knowingly, correct the code comment and T-37 and record the live successor as a residual. A fix needs a family identifier on sessionless rows (existing rows: assign at next rotation), a revoke-by-family query with an index, the presenter check kept before it, and a decision on the audit response value, since revoked_session would be inaccurate. Update README, T-37, T-254 and the test g_c_a_replay_naming_no_session_revokes_nothing.

#### F-17. Art. 17 erasure leaves the provider subject and the account id in federated sign-in audit rows

`gdpr-erasure:native-login-audit-subject-survives` · severity **low** (likelihood low, impact low) · task TA-14

Each native sign-in with a provider ID token appends a federation.native_login audit row whose metadata holds user_id and external_subject: the Google, Apple or Facebook subject, or whatever claim attribute_map maps to it. The erasure scrub pseudonymize_actor touches only fixed columns and metadata keys, and none of these two is among them. After a completed erasure an accepted row therefore carries the pseudonym next to the account id and the provider's stable identifier of the person. A refused row that knew its subject has the nil actor, so the scrub does not match it at all and its ip_address stays too. The federation.identity_linked row has the same gap: its external_account is the email address the provider reported, in clear, when it reported one. The compliance document states that the original UUID no longer appears anywhere in the row. The external identifiers are the substantive part: the account id alone names an anonymized row, and the erasure's own record already pairs it with the pseudonym on purpose.

**Should be:** docs/compliance/gdpr-compliance.md section 2: after an erasure, audit rows about the person hold the pseudonym and no longer their identifiers, whoever is recorded as the actor.

**Path in the code:**

- `crates/axiam-api-rest/src/handlers/oauth2.rs:5966` (provider ID token grant at the token endpoint): A successful native sign-in of the later erased user calls NativeLoginAudit::accepted.
- `crates/axiam-api-rest/src/handlers/oauth2.rs:6116` (NativeLoginAudit::append): The row's metadata gets user_id and, on the next line, external_subject; the actor is the user when accepted and nil when refused.
- `crates/axiam-server/src/cleanup.rs:2765` (erasure pipeline step (d)): The erasure runs pseudonymize_actor as its only audit scrub.
- `crates/axiam-db/src/repository/audit.rs:739` (SurrealAuditLogRepository::pseudonymize_actor): The scrub's UPDATE writes named keys only; user_id and external_subject stay in the row and are returned to audit readers.

**Further evidence:**

- `crates/axiam-api-rest/src/handlers/oauth2.rs:6117`: external_subject is written in clear.
- `crates/axiam-api-rest/src/handlers/oauth2.rs:6101`: A refused sign-in is recorded with the nil actor, which the scrub's actor match does not reach.
- `crates/axiam-db/src/repository/audit.rs:713`: The redacted metadata keys: email, username, name, display_name, phone.
- `crates/axiam-db/src/repository/audit.rs:49`: The non-actor scrub covers only network_role and reactor actions.
- `crates/axiam-api-rest/src/handlers/federation_account_links.rs:669`: identity_linked rows carry external_account; the function returns the provider's email unmasked when known (line 253).
- `crates/axiam-db/tests/audit_repository_test.rs:490`: The repository's test asserts that a metadata key the scrub does not name (http_status) survives it.
- `docs/compliance/gdpr-compliance.md:200`: States that after erasure the original user UUID no longer appears anywhere in the row.

**Conditions:** A tenant with native sign-in enabled for a provider (off per provider by default), or, for the email variant, provider linking in use. The user signed in or linked that way, was later erased, and the audit retention (730 days by default) has not passed. The remaining identifiers are visible to readers of the tenant's audit log and its exports.

**Observed:** Outside test code only pseudonymize_actor's three UPDATEs and the retention DELETE change audit rows. None of the eleven federation.native_login keys is named by the scrub, so user_id and external_subject survive; for identity_linked, user_id and external_account survive. A repository test already pins that unnamed keys are left as they are. The scrub was not executed against a database, because the SurrealDB engine cannot be built offline.

**Fix:** In pseudonymize_actor also select rows of the federation.* (and account-lock and certificate) actions whose metadata.user_id is the subject, whoever the actor is; set metadata.user_id to the nil UUID, remove metadata.external_subject and metadata.external_account, and clear ip_address on native_login rows. Keep the SELECT-then-UPDATE form of ERASE_GRANTEE_SQL for its cost. Offer rows (federation_link_offer.rs) name the person only by resource_id and must be matched before query 2 clears it. Add a test with an accepted, a refused and an identity_linked row, and a source check that every audit producer's identifying key is known to the scrub. Rows of accounts already erased need a one-time pass.

**Notes from the verifier** (written before the decisions in §5): Raised from needs_validation: the claim is a missing key, provable from the full set of audit_log writes, and an existing test pins that unnamed keys survive. Scope widened to federation.identity_linked, where external_account may be an email address. Other rows with metadata.user_id: federation_account_links.rs, account_lock_reports.rs, federation_link_step_up.rs, federation.rs:2009, subject_credentials.rs:140. No contract change; docs/api/native-sign-in.md and gdpr-compliance.md need a line. audit_minimisation.rs keeps the external subject as evidence at collection time, which does not cover erasure; ask the owner only if the evidence must outlive an erasure.

#### F-18. The "it was not me" lock is not pushed to outbound SCIM targets, so the hijacked account stays active downstream until the next reconciliation

`lock-report-redeem-skips-scim-provisioning-sink` · severity **low** (likelihood low, impact medium) · task TA-15

When the owner reports an email change, redeem_notice sets status Locked and restores the previous address (or clears its verification) by writing the user row directly. That repository has no provisioning sink, unlike the user, group and account-deletion repositories. The later steps write only the password hash and the MFA fields, which do not count as provisioned fields. No SCIM reference is queued, so each downstream keeps active:true together with the address the intruder set, which was pushed when it was changed. An administrator lock through PUT /api/v1/users/{id} is queued at once. The daily reconciliation repairs it.

**Should be:** website/src/docs/integrate.ts:982: changes are reported by the stores after a write succeeds, so every writer is covered; a user who is disabled or otherwise not active is deprovisioned downstream. The rustdoc of SurrealUserRepository::with_provisioning_sink says the same. docs/admin/account-lock-reports.md, section "What the lock does not undo", lists the residuals of the lock and does not list this one.

**Path in the code:**

- `crates/axiam-api-rest/src/handlers/account_lock_reports.rs:422` (report_email_change): The account owner follows the public "this was not me" link.
- `crates/axiam-db/src/repository/account_lock_report.rs:298` (redeem_notice): The transaction writes status Locked and the previous email in raw SurrealQL (lines 361-370); afterwards only the record cache is told.
- `crates/axiam-api-rest/src/handlers/account_lock_reports.rs:535` (complete_lock): Credentials and sessions are wiped; the password and MFA updates touch no provisioned field.
- `crates/axiam-db/src/repository/user.rs:1769` (update_with_replaced_address): touches_provisioned_field (computed at line 1215) is false for the password and MFA writes, so notify_user_changed is not called and nothing is queued for the SCIM targets.

**Further evidence:**

- `crates/axiam-db/src/repository/account_lock_report.rs:362`: The status and email write.
- `crates/axiam-server/src/boot.rs:3876`: The repository is built with record caches only.
- `crates/axiam-db/src/repository/account_deletion.rs:435`: The sibling repository that also writes the user row does call the sink.
- `crates/axiam-scim/src/outbound/deliverer.rs:434`: A user who is not Active would be deactivated or removed downstream if a reference were queued.
- `crates/axiam-scim/src/outbound/reconcile.rs:92`: The first automatic repair is the reconciliation, once every 24 hours.
- `website/src/docs/integrate.ts:982`: Published promise that every writer is covered.

**Conditions:** The tenant has an enabled outbound SCIM target with the account in scope and already provisioned. The downstream application allows access independently of a new AXIAM sign-in (a live session, or its own login or password reset by email). The owner redeems the email-change notice link. The window lasts until the next reconciliation, a manual reconcile, or another provisioned write on the account.

**Observed:** Of the eight functions found writing user.status or user.email with a literal SurrealQL SET, seven notify the provisioning sink; redeem_notice is the only silent one. The four handler functions contain no provisioning call, and the only UpdateUser fields written afterwards are password_hash, password_unusable, mfa_enabled and mfa_secret, none of which is in the notification predicate. The datastore was not run.

**Fix:** Give SurrealAccountLockReportRepository a with_provisioning_sink, call user_changed after redeem_notice commits, and bind the sink in boot.rs. Add the case to crates/axiam-db/tests/provisioning_sink_test.rs. A source test that lists every raw UPDATE of user.status or user.email and requires a notification would stop the next one.

**Notes from the verifier** (written before the decisions in §5): Severity lowered from medium to low: narrow preconditions, bounded by the daily reconciliation. Small fix, no contract or API change. Call the sink after commit and only when the account was lockable; the deliverer re-reads the row, so one reference is enough.

#### F-19. Suspending a tenant ends all its sessions but sends no session-revoked event to its SSF streams

`tenant-suspension-omits-ssf-session-revoked` · severity **low** (likelihood low, impact low) · task TA-06

The suspension deletes every session in the status transaction and then calls invalidate_tenant_sessions, which publishes to the revocation feed and skips the SSF sink. Its rustdoc justifies the skip with "the tenant's streams are removed in the same request". That is true of tenant deletion only: a suspended tenant keeps its streams, and neither the emitter nor the push deliverer refuses a suspended tenant, so the event could be delivered. A push receiver therefore hears nothing. A poll receiver is refused with 403 tenant_suspended while the suspension lasts, so it can notice the suspension, but not from an event.

**Should be:** website/src/docs/integrate.ts:1734 and sdks/CONTRACT.md:15716 say session-revoked is sent for every revocation of a session, never for an expiry. The listed exceptions do not include suspension. D-52 names three repository paths, but it predates the enforcement of suspension and says nothing about it. docs/admin/tenant-suspension.md presents suspension as an answer to a compromise and does not state the gap.

**Path in the code:**

- `crates/axiam-api-rest/src/handlers/tenants.rs:655` (update): An organization principal sets status Suspended.
- `crates/axiam-db/src/repository/tenant.rs:1257` (update): The transaction deletes the tenant's sessions; the ssf_stream rows stay.
- `crates/axiam-api-rest/src/handlers/tenants.rs:737` (update): The follow-up pass uses the method written for deletion.
- `crates/axiam-db/src/repository/session.rs:514` (invalidate_tenant_sessions): Only publish_revocations is called; notify_sink is not.

**Further evidence:**

- `crates/axiam-db/src/repository/session.rs:505`: The comment that assumes the streams are gone.
- `crates/axiam-api-rest/src/handlers/tenants.rs:737`: Reuse of the method by the suspension.
- `crates/axiam-db/src/repository/session.rs:1514`: The per-user twin does tell the sink.
- `website/src/docs/integrate.ts:1734`: The documented trigger.
- `sdks/CONTRACT.md:15716`: Contract: session-revoked is emitted for every revocation of a session.

**Conditions:** SSF is enabled (off by default) and the tenant has a push stream carrying session-revoked. An organization principal suspends the tenant.

**Observed:** invalidate, invalidate_user_sessions and invalidate_user_sessions_except call notify_sink; invalidate_tenant_sessions and publish_session_revocations do not. The suspension transaction deletes sessions and leaves ssf_stream in place, tenants::update never uses the emitter, and neither the emitter nor the push deliverer checks for a suspended tenant. The server was not run.

**Fix:** On suspension, read (session id, user id) pairs before the status write, whether or not the revocation feed is on, and report them to the SSF sink after the write commits, in bounded batches with initiating entity admin. Keep the current behaviour for deletion and correct the rustdoc.

**Notes from the verifier** (written before the decisions in §5): tenant_session_ids_for_feed returns ids only and nothing at all when the revocation feed is off, so it needs a variant that also returns user ids and is gated on the sink too. Poll receivers cannot fetch the events until the suspension is lifted (403) and the buffer keeps at most 1,000 per stream for seven days, so the fix helps push receivers. The alternative is to document the exception (docs and CONTRACT section 32). Share the collection step with the back-channel logout fix.

#### F-20. C SDK management calls use a tenant or organization id that a concurrent sign-in or logout frees

`axiam-c-sdk/management/resolved-scope-id-use-after-free` · severity **low** (likelihood low, impact medium) · task TA-44

axiam_mgmt_resolved_tenant_id() and axiam_mgmt_resolved_org_id() return the client's own heap pointer without taking state_mtx and without copying. Every sign-in (password, WebAuthn, federated, device certificate) and every logout frees that string under state_mtx. On a client configured with slugs, a management call on one thread builds its request path from the freed string when another thread signs in or out between the two steps. An application that keeps the accessor's pointer across a logout reads freed memory on a single thread, although management.h says the pointer stays valid until the client is freed. The unlocked accessor was already present at the previous audit ref f782017.

**Should be:** client.h:20-21 states that concurrent calls on one client are supported, and management.h:204 states that the returned pointer is owned by the client and valid until the client is freed.

**Path in the code:**

- `axiam-c-sdk/src/management_ops.c:5906` (axiam_email_config_get_tenant): A public management operation (one of about 60 call sites) takes the resolved id as a path value.
- `axiam-c-sdk/src/management.c:193` (axiam_mgmt_resolved_tenant_id): Returns c->resolved_tenant_id with no lock and no copy when neither the scope nor the config names a UUID.
- `axiam-c-sdk/src/client.c:1115` (adopt_session): Another thread's sign-in frees the string; detach_session does the same at line 1719 on logout.
- `axiam-c-sdk/src/management.c:236` (axiam_mgmt_path): axiam_url_encode() reads the freed string while building the request path.

**Further evidence:**

- `axiam-c-sdk/src/management.c:197`: Unlocked, uncopied read of c->resolved_tenant_id.
- `axiam-c-sdk/src/client.c:1115`: free(c->resolved_tenant_id) during adoption.
- `axiam-c-sdk/src/client.c:1719`: free(c->resolved_tenant_id) during logout.
- `axiam-c-sdk/include/axiam/management.h:204`: Documented lifetime that the code does not keep.
- `axiam-c-sdk/include/axiam/client.h:20`: Documented support for concurrent calls.

**Conditions:** The client is configured with slugs, and neither the config nor the call scope names the UUID. A sign-in or logout on the same client overlaps a management call, or the application keeps the accessor's pointer across one.

**Observed:** Valgrind reported reads of a 37-byte block freed by adopt_session (client.c:1115) and by detach_session (client.c:1719), from axiam_mgmt_path called by axiam_email_config_get_tenant. With the ordinary glibc allocator and no Valgrind, the call returned AXIAM_OK after sending /api/v1/tenants/%C0%82%D3o~U/email-config, i.e. reused heap bytes in the tenant segment. Both controls were clean and sent the right path.

**Fix:** Resolve the ids into a copy made under state_mtx and free it after the path is built. Replace the public accessors with ones that return an owned copy, or correct the documented lifetime. Add a ThreadSanitizer test of a management call against login and logout on a slug-configured client.

**Notes from the verifier** (written before the decisions in §5): The accessors are public API returning const char*. Internal callers (60 sites, generated code: change the generator) can move to an owned copy without an ABI change; for the public accessors decide between a new copying function plus deprecation and a corrected lifetime comment. Workaround: configure tenant_id and org_id UUIDs. Device-certificate clients renew by signing in again, so they meet the condition in normal operation. No contract change. Fix together with the C++ record.

#### F-21. C++ SDK management calls copy a tenant or organization id without the lock while a sign-in replaces it

`axiam-cplusplus-sdk/management/resolved-scope-id-unlocked-read` · severity **low** (likelihood low, impact medium) · task TA-44

Transport::tenant_id() and Transport::org_id() read Impl::resolved_tenant_id and Impl::resolved_org_id without state_mtx. record_identity_locked() move-assigns the same optional strings under state_mtx on every sign-in, logout and close. A management call that overlaps one of them copies from a freed string buffer.

**Should be:** client.hpp:137-141 describes a Client shared across threads and offers max_concurrent_requests for that use; Client::logout() reads the same members under the lock.

**Path in the code:**

- `axiam-cplusplus-sdk/src/management_ops.cpp:1596` (EmailConfigApi::get_tenant): A public management operation (one of 60 call sites) resolves the tenant id for its path.
- `axiam-cplusplus-sdk/src/management_transport.cpp:138` (Transport::tenant_id): Passes impl_->resolved_tenant_id by reference with no lock; first_nonempty returns a reference into it.
- `axiam-cplusplus-sdk/src/client_impl.hpp:301` (Client::Impl::record_identity_locked): Another thread's sign-in or logout replaces the string and releases the old buffer.
- `axiam-cplusplus-sdk/src/management_transport.cpp:139` (Transport::tenant_id): The return value is copy-constructed from the released buffer.

**Further evidence:**

- `axiam-cplusplus-sdk/src/management_transport.cpp:139`: Unlocked read.
- `axiam-cplusplus-sdk/src/client_impl.hpp:301`: Move assignment under state_mtx only.
- `axiam-cplusplus-sdk/src/client.cpp:860`: logout() reads the same members under the lock.
- `axiam-cplusplus-sdk/include/axiam/client.hpp:138`: A Client shared across threads is a described use.

**Conditions:** The client is built with slugs, and neither the builder nor the call scope names the UUID. A sign-in, logout or close on a copy of the same Client overlaps a management call.

**Observed:** Three of three slug-configured runs sent requests with a wrong tenant segment (7, 3 and 1 of about 385000), for example /api/v1/tenants/1111f%7F%00%00%06%00%00%00%00%00%00%00globex%00-111111111111/email-config, which holds the contents of another heap string. The control with UUIDs sent none.

**Fix:** Take impl_->state_mtx in Transport::org_id and Transport::tenant_id and return a copy made under it. Add a ThreadSanitizer test of a management call against login and logout on a slug-configured client.

**Notes from the verifier** (written before the decisions in §5): Two-function fix; both already return std::string by value, so no API, ABI or contract change. Check that no caller holds state_mtx when it calls tenant_id()/org_id() (std::mutex is not recursive). The helgrind runs in the evidence saw no overlap and carry no weight.

#### F-22. C++ SDK reactor crashes on a deeply nested message before it checks the signature

`axiam-cplusplus-sdk/reactor/pre-mac-payload-recursion` · severity **low** (likelihood low, impact medium) · task TA-42

reactor_verify_event() rebuilds the canonical body to compute the MAC, and for the payload it calls nlohmann::json::dump(), which recurses once per nesting level. json::parse() is iterative and the SDK sets no size or depth limit, so a message with deeply nested arrays or objects exhausts the stack. The depth needed depends on the build and the stack: 75000 levels (150 KB) in this -O2 build with 8 MiB, and at most 5000 levels (10 KB) with a 512 KiB stack. This happens before the MAC comparison, so the sender needs no signing key. It ends the whole host process, and a try/catch cannot contain it. The C SDK does not share the fault because cJSON stops at 1000 levels.

**Should be:** CONTRACT section 8 gives the HMAC the task of authenticating messages across broker hops, and section 22.10 rule 2 has a body that cannot be verified produce no reply; reactor_serve() implements that by moving on to the next delivery.

**Path in the code:**

- `axiam-cplusplus-sdk/src/reactor.cpp:475` (reactor_serve): Every delivery body from the queue goes to reactor_verify_event as received.
- `axiam-cplusplus-sdk/src/reactor.cpp:402` (reactor_verify_event): canonical_event(message) runs to compute the expected MAC, before the comparison on the next line.
- `axiam-cplusplus-sdk/src/reactor.cpp:142` (canonical_event): message.at("payload").dump() recurses per nesting level until the stack is exhausted.

**Further evidence:**

- `axiam-cplusplus-sdk/src/reactor.cpp:142`: Recursive dump of the unauthenticated payload.
- `axiam-cplusplus-sdk/src/reactor.cpp:403`: The MAC comparison comes afterwards.
- `axiam-cplusplus-sdk/third_party/nlohmann/json.hpp:18964`: The compact dump() calls itself for the last (here the only) element of each array.
- `axiam-c-sdk/third_party/cjson/cJSON.h:137`: The C SDK's parser has a nesting limit of 1000.

**Conditions:** The sender can publish to the reactor's queue or exchange on the broker; it does not hold the tenant's signing key. The application runs a reactor with the C++ SDK, and neither its own AMQP transport nor the broker limits message size or nesting.

**Observed:** At depths 1000 and 20000 the unsigned delivery was refused and the signed one that followed was answered. At depth 75000 and above (arrays), and at 100000 (objects), the process ended with SIGSEGV on the first delivery and the signed event was never read. With a 512 KiB stack a 10 KB message at depth 5000 was enough.

**Fix:** Before canonicalization, refuse as kMalformed a body over a size limit or nested deeper than a small fixed bound (for example 128 levels), with a depth check in the json::parse callback or a scan of the raw bytes. The bound must be applied before line 142 and also covers the second dump at line 439. Add a test that a deeply nested unsigned delivery is refused and that reactor_serve handles the next one.

**Notes from the verifier** (written before the decisions in §5): Severity lowered from medium to low: the same publisher can already disturb this queue by flooding it, and the MAC is not bypassed. Raise it to medium if several tenants' reactors share one broker with accounts that can publish to each other's queues; broker ACLs are not visible in source. With manual acknowledgement, which the example README asks for, an unacknowledged message would normally be redelivered after a restart and could repeat the crash (not tested). The present code already existed at audit ref 6c0cef5. The dump() calls in ssf.cpp run only after the signature check. Consider stating a nesting bound in CONTRACT section 22.3 for all SDKs.

#### F-23. Go SDK: a revoked session can postpone the revocation-feed poll by aborting the request that triggers it

`axiam-go-sdk/internal/revocation:caller-cancelled-feed-poll-counts-as-attempt` · severity **low** (likelihood low, impact medium) · task TA-43

The Go guard polls /oauth2/revocations inside the request that first finds the cached set stale, with that request's context. If the client disconnects, the poll is cancelled but still recorded as an attempt, so no request polls again for a whole interval. The holder of a revoked, unexpired access token who aborts the first request of each interval stays admitted until the token's exp (15 minutes by default), as if the feed were off. One uncancelled poll ends this for good: later failures keep the set that lists the session.

**Should be:** CONTRACT.md 10.4 rule 2: 'Never on the request path. Poll on an interval, serve the guard from the cached set.' The README promises that a revoked session is rejected within one poll interval. Failing open on an unavailable feed is accepted (rule 3), but a disconnect by the client being judged is not a feed outage. The JWKS fetch in the same SDK detaches from the caller, and the C# feed does not record a caller-cancelled attempt.

**Path in the code:**

- `axiam-go-sdk/middleware/nethttp.go:219` (Middleware): The guard passes r.Context(), which net/http cancels when the client disconnects
- `axiam-go-sdk/internal/jwks/verifier.go:528` (verifyAccessToken): The verified token's sid is looked up in the feed with the same context
- `axiam-go-sdk/internal/revocation/feed.go:187` (IsRevoked): A stale set is refreshed synchronously with the caller's context
- `axiam-go-sdk/internal/revocation/feed.go:202` (Refresh): The cancelled fetch returns nil
- `axiam-go-sdk/internal/revocation/feed.go:205` (Refresh): lastAttempt is stamped anyway; the old set is served for the next interval

**Further evidence:**

- `axiam-go-sdk/internal/revocation/feed.go:205`: Unconditional f.lastAttempt = f.currentTime() after a failed fetch
- `axiam-go-sdk/internal/revocation/feed.go:234`: http.NewRequestWithContext(ctx, ...) with the caller's ctx
- `axiam-go-sdk/internal/jwks/verifier.go:286`: Sibling control: the JWKS fetch uses context.WithoutCancel and its own timeout
- `sdks/CONTRACT.md:3239`: Rule 2, never on the request path
- `axiam-csharp-sdk/Axiam.Sdk/Auth/RevocationFeed.cs:326`: Sibling control: a caller's cancellation is rethrown, so _lastAttempt is not stamped
- `axiam-go-sdk/README.md:1150`: Documented limits: 'It is not a control', and 'never fetched on the request path once warm', which the code does not hold to

**Conditions:** The relying party opted in to WithRevocationFeed and the deployment enabled the feed; both are off by default. The attacker holds a signed, unexpired access token; the revoked one is enough. An aborted request must be the first to reach the guard after every interval until exp; one ordinary request that polls first ends the bypass, so only guards with little other traffic are exposed for long.

**Observed:** Control: 401 in all three intervals. One abort per interval: 200 in all three, with no feed poll completed after the revocation. Aborts competing with ordinary traffic: 200 in the first interval, then 401 in the second and third. See (run evidence)

**Fix:** Poll outside the request: refresh in one detached background flight with its own timeout (context.WithoutCancel plus context.WithTimeout) and serve the cached set meanwhile. Do not stamp lastAttempt for a cancelled caller. Add a regression test that cancels the first caller.

**Notes from the verifier** (written before the decisions in §5): Severity lowered from medium to low. No API or wire change. A detached refresh keeps fail-open (10.4 rule 3). If the refresh becomes fully asynchronous, the first poll must still be waited for (bounded), or existing tests that expect a revoked sid refused after one poll will change. C# does not stamp on caller cancellation, but still polls on the request path. Consider a contract sentence: a caller's cancellation is not an attempt.

#### F-24. Unsigned messages stop the Python SDK reactor from receiving events

`axiam-python-sdk/reactor/pre-mac-exception-leaves-delivery-unsettled` · severity **low** (likelihood low, impact medium) · task TA-42

reactor_serve runs each delivery in its own task. verify_event re-serializes the unauthenticated body before it compares the MAC, and that step raises UnicodeEncodeError for a string with a lone surrogate. A very deeply nested body raises RecursionError one step earlier, in json.loads, whose except clause does not list that error (on Python 3.11 a narrow range of depths passes json.loads and fails in the re-serialization instead). Nothing catches either exception: the task ends and the delivery is neither acknowledged nor rejected. Each such message holds one prefetch slot. With the SDK's default prefetch of 10, ten unsigned messages of 52 bytes fill the window, and the broker sends the reactor no further events while reactor_serve keeps running and logs no refusal.

**Should be:** CONTRACT section 8 gives the HMAC the task of authenticating messages across broker hops, section 22.10 rule 2 has a body the runtime cannot decode produce no reply, and docs/admin/reactors.md asks for a consumer that does not wedge on a poison message. The SDK's own authorization requester nacks a delivery on any unexpected exception.

**Path in the code:**

- `axiam-python-sdk/src/axiam_sdk/amqp/_reactor.py:817` (_run_session): Every delivery from the queue is dispatched in a new task whose exception nobody reads.
- `axiam-python-sdk/src/axiam_sdk/amqp/_reactor.py:354` (dispatch_reactor_delivery): verify_event receives the parsed, unauthenticated body outside a try block.
- `axiam-python-sdk/src/axiam_sdk/amqp/_reactor_protocol.py:458` (verify_event): canonical_event_bytes runs before the MAC comparison.
- `axiam-python-sdk/src/axiam_sdk/amqp/_reactor_protocol.py:215` (_canonical_json): json.dumps(...).encode("utf-8") raises UnicodeEncodeError for a lone surrogate, so neither ack nor nack is reached.

**Further evidence:**

- `axiam-python-sdk/src/axiam_sdk/amqp/_reactor.py:346`: Only json.loads is guarded, and the clause does not list RecursionError, so a body nested 20000 deep escapes here; verify_event at line 354 is outside the try block.
- `axiam-python-sdk/src/axiam_sdk/amqp/_reactor.py:588`: The default prefetch is 10.
- `axiam-python-sdk/src/axiam_sdk/amqp/_authz_requester.py:448`: The sibling consumer catches every exception and nacks.
- `docs/admin/internal-queue-signing.md:29`: States that RabbitMQ authorizes publishing on the exchange, not the queue, so a per-queue rule does not stop a principal that may publish to the default exchange.
- `crates/axiam-amqp/src/reactor/transport.rs:584`: The server declares the reactor queue durable, with no dead-letter exchange or delivery limit, so the declaration does not remove a returned message.

**Conditions:** The sender has a broker account that can publish to the default exchange and knows the tenant and reactor ids in the queue name; it does not hold the tenant's signing key. The application runs reactor_serve from the Python SDK; the shown count of ten applies to the default prefetch.

**Observed:** Ordinary wrong MAC and nesting 1000: ten nacks, then all three signed events were handled and answered. Nine surrogate bodies: nine deliveries unsettled, signed events still handled. Ten surrogate bodies, or ten bodies nested 20000 deep: all ten unsettled, no signed event delivered, no handler call, no line on the SDK logger, reactor_serve still running. Python 3.13.18. The surrogate body raised in verify_event and the body nested 20000 deep raised in json.loads; on 3.12 and 3.13 nesting failed only in json.loads (from about 9993 levels), on 3.11.18 in verify_event at 982 to 984 levels and in json.loads from 985. The prefetch window was modelled; no RabbitMQ broker was used.

**Fix:** Settle every delivery: catch any exception from decoding and verification in dispatch_reactor_delivery, log its type and nack without requeue, as the authorization requester does. The handler must cover json.loads as well as verify_event. Make verify_event return malformed when canonicalization raises UnicodeEncodeError or RecursionError, as its return type promises. Add a test that sends more such bodies than the prefetch and then a genuine event.

**Notes from the verifier** (written before the decisions in §5): Severity set to low, as for axiam-cplusplus-sdk/reactor/pre-mac-payload-recursion: same sender, same effect, MAC not bypassed, and that sender can already disturb the queue by flooding it. Raise to medium if tenants' reactors share a broker where accounts can publish to each other's queues (ACLs not visible in source). Differs from C++: no crash and nothing else in the process stops, but it needs ten messages, is silent (no log, no exit for a supervisor to act on), and an exception handler fixes it. By standard AMQP behaviour an unsettled message is redelivered after the connection closes, so the effect can come back after a restart until the queue is purged; not tested. Also catch RecursionError around json.loads. No contract change needed; a nesting bound in CONTRACT 22.3 would serve all SDKs.

#### F-25. Rust SDK: login_opaque takes its sign-in ticket after login/start, so a logout or a newer login in between does not stop it

`axiam-rust-sdk/login_opaque:sign-in-ticket-taken-after-start` · severity **low** (likelihood low, impact medium) · task TA-49

Every sign-in takes a ticket that orders it against logout, close and other sign-ins. login_opaque takes it only after the login/start round trip and the Argon2id key stretching. A logout during that time does not cancel the sign-in, and the client ends signed in. A newer login adopted during that time is replaced by the older OPAQUE sign-in, so later calls run as the earlier person. In the optional-mode fallback the same delay lets the plaintext password be sent after the logout.

**Should be:** CONTRACT section 9 rule 10: a sign-in starts when the application calls the operation; one that completes after a logout signs nobody in, and one overtaken by a later-started adopted sign-in gets AuthError.

**Path in the code:**

- `axiam-rust-sdk/src/rest/opaque.rs:250` (AxiamClient::login_opaque): The application starts the sign-in; no ticket is taken.
- `axiam-rust-sdk/src/rest/opaque.rs:270` (AxiamClient::login_opaque): The login/start round trip, in which a logout or a newer login can complete.
- `axiam-rust-sdk/src/rest/opaque.rs:309` (AxiamClient::login_opaque): The ticket records the state after the logout and a number above the newer login's.
- `axiam-rust-sdk/src/client.rs:1493` (AxiamClient::adopt): Both checks pass and the client is signed in as the older sign-in's account.

**Further evidence:**

- `axiam-rust-sdk/src/rest/opaque.rs:525`: The fallback starts a fresh sign-in, with the password.
- `axiam-rust-sdk/src/rest/auth.rs:576`: Peer in the same SDK: login() takes the ticket before its request.
- `axiam-go-sdk/opaque_login.go:150`: Peer: Go takes the ticket on entry and passes it to the fallback. All nine other SDKs take it before login/start too.
- `sdks/CONTRACT.md:2476`: The normative start of a sign-in.
- `axiam-rust-sdk/tests/session_matrix_test.rs:1524`: One of two OPAQUE tests of the matrix; neither overtakes login_opaque by a logout or a login.
- `axiam-rust-sdk/src/client.rs:1564`: still_wanted() compares only the logouts since the ticket was taken, so a ticket taken after the logout passes.
- `axiam-c-sdk/src/client.c:1496`: Narrower relative in C: the password fallback calls axiam_login(), which takes a new number, so a sign-in started during the exchange but not yet adopted loses to the older one. A logout or an already adopted sign-in is caught at line 1472. Source only.
- `axiam-php-sdk/src/AxiamClient.php:2868`: The same renumbering in the PHP fallback, after assertCurrent() at line 2828; it needs fibers. Source only.

**Conditions:** A logout, or the adoption of a newer sign-in, happens between the call of login_opaque and its login/finish: one round trip plus the Argon2id computation. The application uses the opaque feature, and the tenant offers OPAQUE.

**Observed:** Both login() controls were refused with an authentication error, leaving nobody and B signed in. login_opaque returned success and left the client signed in as A after the logout, and as A in place of B. In the fallback case the password request was sent after the logout. With the ticket taken at the start, both cases were refused and login/finish was not sent.

**Fix:** Call ensure_open and take the ticket as the first steps of login_opaque, check it (ensure_wanted) before login/finish, and pass it to the fallback, which checks it before it sends the password. Add OPAQUE and its fallback to the overtaken-sign-in rows (8 and 20) of the session matrix. In C and PHP, let the fallback keep the outer sign-in's number.

`axiam-rust-sdk/src/rest/opaque.rs`:

```rust
self.ensure_open()?;
let sign_in = self.sign_in()?;
let (state, ke1) = ClientLoginState::start(password)?; // error mapping as before
// ... login/start, KSF ...
self.ensure_wanted(&sign_in)?;
// on KE2 failure under `optional`: self.login_with(sign_in, username_or_email, password).await
```

**Notes from the verifier** (written before the decisions in §5): No owner decision needed; no API change: an overtaken login_opaque now returns AxiamError::Auth instead of Ok. login_opaque also lacks ensure_open on entry, so on a closed client login/start (user name and KE1, no password) is still sent; the same edit fixes it. The other SDKs take the ticket before login/start (Go opaque_login.go:150, Java AxiamClient.java:2061, Kotlin AxiamClient.kt:1311, C# AxiamClient.cs:1356, Python _client.py:1548, PHP AxiamClient.php:2818, Swift AxiamClient.swift:1063, C client.c:1418, C++ client.cpp:673, TypeScript rest/client.ts:440). Only the fallback's renumbering is shared, by C (client.c:1496) and PHP (AxiamClient.php:2868): source only, a sign-in started later but adopted before the fallback's answer is overwritten. C# also renumbers (AxiamClient.cs:1415) but first refuses when any later change has started (:1410). Python keeps the outer ticket (_session.py:537-540). Peer source check: evidence-3.txt. The WebAssembly build uses the same function.

#### F-26. Revocation feed: guards that find the set stale together fetch one after the other, so a slow feed stalls signed requests

`axiam-sdk/revocation-feed:concurrent-stale-guards-refetch-serially` · severity **low** (likelihood low, impact low) · task TA-43

In the C++, Go, Rust, Java, Kotlin and C# SDKs a route guard with the optional revocation feed checks whether the held set is stale, then takes a lock and fetches. It does not check again after it has the lock. When N requests see a stale set at the same time, they make N fetches in a row, and the last request waits N times the fetch time. If the feed endpoint accepts connections but does not answer, each fetch lasts the timeout of the HTTP client in use (30 s by default in the C++, Go, Java and Kotlin SDK clients; the caller may supply another client), so by calculation the last of 20 requests waits ten minutes. The feed is meant to have no effect when it is unavailable. The Swift and TypeScript SDKs join one fetch and the C SDK stamps the attempt before it fetches, so they do not have the fault. The C++, Go and Java code was run; Rust, Kotlin and C# were read.

**Should be:** CONTRACT.md 10.4 rule 2: 'Never on the request path. Poll on an interval, serve the guard from the cached set.' Rule 3: a guard that cannot fetch the document behaves exactly as with the feature off. The code comments promise that a burst of guards 'produces one fetch rather than one each'.

**Path in the code:**

- `axiam-cplusplus-sdk/src/authenticator.cpp:335` (Authenticator): A request with a valid token that has a sid asks the feed, inside the request
- `axiam-cplusplus-sdk/src/revocation.cpp:80` (refresh_if_stale): Staleness is read under mtx_, which is released before the fetch
- `axiam-cplusplus-sdk/src/revocation.cpp:64` (refresh): Each caller waits for fetch_mtx_ and does not check again whether a fetch is still due
- `axiam-cplusplus-sdk/src/revocation.cpp:65` (refresh): fetch_once runs for every waiter; last_attempt_ is set only at line 68, after the fetch

**Further evidence:**

- `axiam-cplusplus-sdk/src/revocation.cpp:61`: Comment: a burst of guards produces one fetch rather than one each
- `axiam-cplusplus-sdk/include/axiam/revocation.hpp:133`: fetch_mtx_ 'collapses a concurrent burst into one fetch'
- `axiam-rust-sdk/src/token/revocation.rs:208`: Same shape: refresh takes the fetch lock and always fetches; the due check is at line 231, outside it
- `axiam-java-sdk/src/main/java/io/axiam/sdk/internal/RevocationFeed.java:242`: Same shape with a ReentrantLock
- `axiam-kotlin-sdk/src/main/kotlin/io/axiam/sdk/internal/RevocationFeed.kt:114`: Same shape with a ReentrantLock; it blocks the calling thread
- `axiam-csharp-sdk/Axiam.Sdk/Auth/RevocationFeed.cs:209`: Same shape with a SemaphoreSlim
- `axiam-swift-sdk/Sources/AxiamSDK/JWKS/RevocationFeed.swift:204`: Sibling control: joins the fetch in flight
- `axiam-c-sdk/src/revocation.c:178`: Sibling control: stamps the attempt before the fetch, so one caller fetches
- `sdks/CONTRACT.md:3239`: Rule 2, never on the request path
- `axiam-go-sdk/internal/revocation/feed.go:200`: Same shape, missing from the original record: Refresh takes fetchMu and always fetches; the check in refreshIfStale is outside it
- `axiam-typescript-sdk/src/node/revocationFeed.ts:162`: Sibling control: concurrent callers share one fetch in flight

**Conditions:** The relying party attached the revocation feed, which is off by default. Requests carry access tokens with a sid that pass the signature, time, tenant, issuer and audience checks; tokens refused by those never reach the feed. In the C++ SDK the sender-constraint check comes after the feed, so a bound token presented without its proof reaches it too. Several requests must find the set stale before the first fetch ends, at start or once per poll interval (30 s by default). The stall is long only while the feed endpoint is slow or does not answer; a healthy feed costs only extra fetches and short waits.

**Observed:** C++, Java and Go: 1 caller made 1 fetch and waited about 100 ms; 10 callers made 10 fetches and the slowest waited 1002 to 1004 ms. C++ gave the same result with a healthy feed and with a warm feed whose interval had passed. Rust, Kotlin and C# were not run.

**Fix:** Repeat the staleness check after taking the fetch lock and return if another caller has fetched meanwhile, or let one caller claim the attempt time before it fetches while the others answer from the held set. Better, poll in the background as rule 2 asks. Add a test in each SDK that starts several guards on a stale set with a slow feed and counts the fetches.

**Notes from the verifier** (written before the decisions in §5): Go must be added to the fix list: the original record missed it. Python has no fetch lock: N stale callers make N fetches in parallel, so waits do not add up (5 s limit), but the burst still fetches N times; fix it with the others. Even a single caller waits for its own fetch in every SDK read here, which departs from CONTRACT 10.4 rule 2 (never on the request path); the owner should decide between a re-check under the lock (small, keeps that wait) and background polling (meets rule 2). The Rust doc comment at revocation.rs:194 ('Never blocks on the network') is wrong today.

#### F-27. Java and Kotlin SDK: logout ends an earlier session when that session's refresh is still in flight, and reports success

`axiam-sdk/session-state:logout-uses-earlier-session-inflight-refresh` · severity **low** (likelihood low, impact low) · task TA-49

The SDK remembers the refresh on the wire so that a logout can wait for it and use its result. Adopting a new sign-in does not clear that record. If session A is refreshing, sign-in B is adopted and logout() is called before A's refresh is answered, the logout waits for A's answer and, if it is 200, replaces B's access token, access cookie and CSRF token with A's renewed ones. The server ends the session of the token presented, so it ends A and answers 204. logout() returns normally, while session B, the one the person asked to end, stays live at the server with its refresh token. The client itself holds nothing of B afterwards.

**Should be:** CONTRACT section 9 rule 9: logout waits only for a refresh of the same session, and success means that this session was ended. Python, TypeScript, Go, Swift and PHP clear the record on adoption; Rust and C++ keep it per session; C# waits the refresh out before the sign-in is sent.

**Path in the code:**

- `axiam-java-sdk/src/main/java/io/axiam/sdk/AxiamClient.java:1833` (AxiamClient.logout): The application logs out session B.
- `axiam-java-sdk/src/main/java/io/axiam/sdk/internal/SessionState.java:1022` (SessionState.guardSessionCookies): Session A's refresh was recorded when it was sent.
- `axiam-java-sdk/src/main/java/io/axiam/sdk/internal/SessionState.java:508` (SessionState.adopt): Adopting B changes generation and credentials; inFlight stays A's.
- `axiam-java-sdk/src/main/java/io/axiam/sdk/internal/SessionState.java:468` (SessionState.depart): B's departure carries A's pending answer without a generation check.
- `axiam-java-sdk/src/main/java/io/axiam/sdk/AxiamClient.java:1855` (AxiamClient.endAtServer): A's renewed token replaces B's; the logout names A's session and its 204 is reported as success.

**Further evidence:**

- `axiam-java-sdk/src/main/java/io/axiam/sdk/internal/SessionState.java:522`: adopt(): the generation moves; no statement of the method (508-545) touches inFlight.
- `axiam-kotlin-sdk/src/main/kotlin/io/axiam/sdk/internal/SessionState.kt:261`: Kotlin adopt() (252-275) moves the generation and has the same omission.
- `axiam-kotlin-sdk/src/main/kotlin/io/axiam/sdk/internal/SessionState.kt:311`: Kotlin depart() hands the answer over without a generation check.
- `axiam-kotlin-sdk/src/main/kotlin/io/axiam/sdk/AxiamClient.kt:1040`: Kotlin endAtServer() uses any successful answer in place of the held token, also when that token is still usable. Source and mechanical check only: no Kotlin toolchain.
- `crates/axiam-api-rest/src/handlers/auth.rs:908`: The server ends the session of the presented token, so A's renewed token ends A.
- `axiam-python-sdk/src/axiam_sdk/_session.py:589`: Peer: Python clears the record in adopt().
- `axiam-c-sdk/src/client.c:1845`: Weaker variant in C: axiam_logout reads the last flight's status and CSRF token without comparing refresh_epoch. B's logout then carries A's CSRF token, is refused with 403 and is reported as failed. Reachable only with a caller-supplied transport; the bundled one runs one request at a time.
- `sdks/CONTRACT.md:2441`: The rule limits the wait to a refresh of the same session.
- `axiam-java-sdk/src/test/java/io/axiam/sdk/SessionMatrixTest.java:837`: The matrix tests the wait without a sign-in in between; the combined case is untested.

**Conditions:** A refresh of session A is on the wire while sign-in B is adopted and logout is called, and that refresh then succeeds. If it is refused, the right session is ended. One client instance signs in a second time without logging out first, then logs out.

**Observed:** In the case, logout() returned normally, the wire showed logout(bearer=A2) answered 204, and B was still live at the model server. The three controls (no second sign-in; refresh answered before the logout; refresh refused) ended the right session. The source check found no statement that clears or compares the record in the Java and Kotlin adopt() and depart().

**Fix:** Java and Kotlin: set inFlight to null in adopt() and wherever else the generation moves, and in depart() pass the answer only when the attempt's generation equals the current one. C: in detach_session, treat a flight as the logout's own only when refresh_epoch equals the epoch being ended. Add 'refresh A on the wire, login B, logout: B's token is sent' to every session matrix and to the contract's required test 17.

**Notes from the verifier** (written before the decisions in §5): No owner decision needed; no wire or API change. Contract: rule 9 already says 'of the same session'; add the combined case to required test 17. Other SDKs: C shares the missing comparison in a weaker, visible form (client.c:1689-1690 and 1842-1851: B's logout carries A's CSRF token, 403, reported as failure, B stays live; executed with the C sources and a caller-supplied transport, evidence-4.txt; the bundled transport serialises requests under one lock, transport_curl.c:433-659, so it is not reachable there). Not affected: Go session_state.go:210, TypeScript session.ts:555, Python _session.py:589 and :513, Swift AxiamClient.swift:931, PHP Session.php:565, Rust token/manager.rs:213, C++ client.cpp:856 (per session), C# RefreshGuard.cs:192-207 (waits the refresh out). Peer source check: evidence-3.txt. Kotlin's fix needs a test run in CI.

#### F-28. One unsigned message ends the Node process that runs a TypeScript SDK reactor

`axiam-typescript-sdk/reactor/pre-mac-stringify-recursion-unhandled-rejection` · severity **low** (likelihood low, impact medium) · task TA-42

verifyEvent re-serializes the unauthenticated body with JSON.stringify before it compares the MAC. JSON.parse accepts very deep nesting, but JSON.stringify recurses and throws RangeError. dispatchReactorDelivery guards only JSON.parse, and reactorServe attaches finally but no catch to the returned promise, so the error becomes an unhandled rejection. Node's default is to exit the process with code 1. A 10 KB unsigned message is enough at the default stack size, and it ends everything else the process does. If the application installed its own unhandledRejection handler, the process survives, but the delivery stays unsettled.

**Should be:** CONTRACT section 8 gives the HMAC the task of authenticating messages across broker hops, section 22.10 rule 2 has a body the runtime cannot decode produce no reply, and docs/admin/reactors.md asks for a consumer that does not wedge on a poison message. The SDK's own authorization requester wraps its whole delivery handler so that no body escapes it.

**Path in the code:**

- `axiam-typescript-sdk/src/amqp/reactor/runtime.ts:604` (reactorServe): Every delivery from the queue reaches the consume callback.
- `axiam-typescript-sdk/src/amqp/reactor/runtime.ts:219` (dispatchReactorDelivery): verifyEvent is called outside the try block that guards JSON.parse.
- `axiam-typescript-sdk/src/amqp/reactor/protocol.ts:213` (canonicalEventBytes): JSON.stringify recurses over the unauthenticated body, before verifyPayload, and throws RangeError.
- `axiam-typescript-sdk/src/amqp/reactor/runtime.ts:613` (reactorServe): The promise has finally but no catch, so the rejection is unhandled and Node exits.

**Further evidence:**

- `axiam-typescript-sdk/src/amqp/reactor/protocol.ts:252`: Canonicalization runs before the MAC comparison on the next line.
- `axiam-typescript-sdk/src/amqp/reactor/runtime.ts:208`: The catch covers only the JSON parse.
- `axiam-typescript-sdk/src/amqp/authzRequester.ts:367`: The sibling consumer states and applies the rule that nothing thrown by a body may reach the dispatcher.
- `docs/admin/internal-queue-signing.md:29`: States that RabbitMQ authorizes publishing on the exchange, not the queue, so a per-queue rule does not stop a principal that may publish to the default exchange.
- `crates/axiam-amqp/src/reactor/transport.rs:584`: The server declares the reactor queue durable, with no dead-letter exchange or delivery limit, so the declaration does not remove a returned message.

**Conditions:** The sender has a broker account that can publish to the default exchange and knows the tenant and reactor ids in the queue name; it does not hold the tenant's signing key. The application runs reactorServe from the TypeScript SDK and has not installed its own unhandledRejection handler or changed Node's default mode.

**Observed:** Depths 10 and 2000: the unsigned body was nacked and the signed event was answered. Depth 5000 (10044 bytes): RangeError from canonicalEventBytes, exit code 1, nothing settled, the signed event never read. With an application unhandledRejection handler the process stayed up and answered the signed event, but the unsigned delivery was left unsettled. Node v22.24.0, default stack size; the broker client was a stand-in.

**Fix:** Wrap decoding and verification in dispatchReactorDelivery so that any throw becomes a malformed refusal with nack, and add a catch to the promise in reactorServe that logs the error type. Add a test that an unsigned, deeply nested delivery is nacked and the next genuine event is served.

**Notes from the verifier** (written before the decisions in §5): Severity set to low, as for axiam-cplusplus-sdk/reactor/pre-mac-payload-recursion: same sender, same effect, MAC not bypassed, and that sender can already disturb the queue by flooding it. Raise to medium if tenants' reactors share a broker where accounts can publish to each other's queues (ACLs not visible in source). Differs from C++: about 10 KB suffices at default settings (C++ needed about 150 KB with an 8 MiB stack), but the error is catchable: a try/catch or an application unhandledRejection handler contains it. By standard AMQP behaviour an unsettled message is redelivered after the connection closes, so the effect can come back after a restart until the queue is purged; not tested. No contract change needed.

#### F-29. Java Spring guard ignores type-level AXIAM annotations declared on a base class or interface

`java-sdk/spring-interceptor/type-level-annotation-not-inherited` · severity **low** (likelihood low, impact medium) · task TA-46

AxiamAuthorizationInterceptor looks up a type-level @AxiamRequireRole, @AxiamRequireScope, @AxiamRequireAccess or @AxiamRequireAuth with Class.getAnnotation on the concrete controller. The annotations are not @Inherited, so one placed on an abstract base controller or an implemented API interface, or carried by a composed type annotation, is not found. With none found, preHandle returns true and the handler runs with no role, scope or access check, and nothing is logged. The same annotation on an overridden or composed-annotated method is found through Spring's getMethodAnnotation, so the two placements behave differently.

**Should be:** The annotation Javadoc says that at the type level it guards every handler on the controller. Method-level lookups already honour superclass and interface methods, and a guard that does not apply should not fail open silently.

**Path in the code:**

- `axiam-java-sdk/src/main/java/io/axiam/sdk/spring/AxiamAuthorizationInterceptor.java:173` (AxiamAuthorizationInterceptor.preHandle): Every MVC request to an application controller reaches the interceptor.
- `axiam-java-sdk/src/main/java/io/axiam/sdk/spring/AxiamAuthorizationInterceptor.java:381` (AxiamAuthorizationInterceptor.resolve): Type-level lookup sees only annotations present on the concrete class.
- `axiam-java-sdk/src/main/java/io/axiam/sdk/spring/AxiamAuthorizationInterceptor.java:187` (AxiamAuthorizationInterceptor.preHandle): All four lookups are null, so the request proceeds unchecked.

**Further evidence:**

- `axiam-java-sdk/src/main/java/io/axiam/sdk/spring/AxiamAuthorizationInterceptor.java:381`: Class.getAnnotation on the bean type
- `axiam-java-sdk/src/main/java/io/axiam/sdk/spring/AxiamAuthorizationInterceptor.java:186`: No annotation found means allow
- `axiam-java-sdk/src/main/java/io/axiam/sdk/annotations/AxiamRequireRole.java:43`: Targets TYPE and METHOD, with no @Inherited
- `axiam-java-sdk/src/main/java/io/axiam/sdk/annotations/AxiamRequireRole.java:37`: Documents that the type level guards every handler on the controller

**Conditions:** Caller holds any valid access token of the tenant under the SDK's default filter chain; none is needed on a path the application's own chain permits. The application puts the AXIAM annotation on a controller base class, interface or composed annotation, and has no other check on that handler.

**Observed:** Directly annotated class and method cases: refused 403, or 401 with no identity. Base class (role, access, scope, auth), interface (role) and composed type annotation (role): preHandle returned true and no check ran. HandlerMethod is a stand-in because Spring jars are absent offline; the type-level lookup is the JDK's own Class.getAnnotation.

**Fix:** Resolve the type-level annotation with AnnotatedElementUtils.findMergedAnnotation(handlerMethod.getBeanType(), type), which covers superclasses, interfaces and composed annotations. @Inherited alone does not cover interfaces or composed annotations. Add tests for the base-class, interface and composed cases for all four annotations.

**Notes from the verifier** (written before the decisions in §5): Decision for the maintainer: the fix makes routes that are open today start refusing (intended, but note it in the changelog). No CONTRACT.md change is strictly required; a sentence in section 11 on type-level inheritance would settle it for all SDKs. Keep the precedence: method level first, then the merged type-level lookup. Prefer findMergedAnnotation (nearest wins) and not @Inherited alone. SIBLING, same pattern: axiam-php-sdk/src/Attributes/AttributeResolver.php findAttribute/findAttributes use ReflectionClass::getAttributes on the concrete class only, so a Symfony #[RequireAuth]/#[RequireRole]/#[RequireScope]/#[RequireAccess] on a parent controller is not found and AxiamAccessAttributeListener returns without a check. Observed for #[RequireAuth] in evidence-2.txt with the unmodified resolver. PHP attributes are not inherited by language convention, so treat it as a fix-together item, not a separately scored finding. C# derives from the inherited AuthorizeAttribute and is not affected. Not recorded as accepted in the threat model, decision logs or residuals file. The current test covers only a directly annotated class (AxiamAuthorizationInterceptorTest.java:263, :426). Containment: the default filter chain still requires authentication for every request, so the loss is authorization, not authentication, unless the application permits the path.

### 10.2 Needs validation

#### V-01. One tenant's SMTP server can hold the only mail consumer and stop mail for every tenant

`axiam-amqp.mail_consumer.smtp-send-no-overall-deadline-blocks-all-tenants` · task TA-16

A tenant administrator with email_config:write chooses the SMTP host for mail about that tenant (the organization must have an email configuration). Mail of all tenants goes through one consumer per server process, which awaits each send, and the backoff after a failed one, before it takes the next message. Neither the consumer, EmailService nor SmtpProvider sets a deadline of its own on the send; the HTTP providers have one (10 s, in the shared guarded client). If lettre's asynchronous transport does not bound the whole exchange, an SMTP server that accepts and stays silent, or drips a multi-line greeting, holds the loop, and password reset, verification, password-changed and email-change mail of every tenant waits. With a bound per attempt the effect is a delay instead: up to three attempts plus 10 s and 20 s of backoff for each mail the tenant causes. If a send is held beyond the broker's delivery acknowledgement timeout and then returns, the loop sees the closed channel, ends, and boot.rs raises FatalStop, which stops the process; if it never returns, the process keeps running without mail. The minimal profile's in-process worker awaits sends the same way, without a FatalStop. The project accepted the in-loop backoff sleep (at most 20 s per retry); an unlimited send to a peer chosen by a tenant is not covered by that decision, the threat model or the residuals file.

**Path in the code:**

- `crates/axiam-api-rest/src/handlers/email_config.rs:370` (set_tenant_email_config): A tenant principal with email_config:write stores an SMTP provider override; the address guard only requires an allowed (public) address.
- `crates/axiam-db/src/repository/email_config.rs:921` (get_effective_config): The tenant override replaces the organization's provider for mail about that tenant.
- `crates/axiam-amqp/src/mail_consumer.rs:695` (start_mail_consumer): One loop takes the next delivery of the shared axiam.mail.outbound queue only after the current one is finished.
- `crates/axiam-amqp/src/mail_consumer.rs:732` (start_mail_consumer): The send is awaited in the loop, with no timeout around it.
- `crates/axiam-amqp/src/mail_consumer.rs:357` (send_with_retry_and_audit): svc.send(..).await, again without a limit.
- `crates/axiam-email/src/providers/smtp.rs:143` (SmtpProvider::send): transport.send(email).await talks to the tenant's server; the transport is built (line 69) without a timeout setting, and no overall deadline exists.
- `crates/axiam-server/src/boot.rs:3061` (mail consumer task): After the loop ended because its channel was closed, FatalStop is raised and the server stops for all tenants (only if the held send returns after the broker closed the channel).

**Further evidence:**

- `crates/axiam-email/src/providers/smtp.rs:69`: builder_dangerous(..).port(..).credentials(..).tls(..).build(): no .timeout(); a scan finds no timeout or deadline anywhere in crates/axiam-email/src.
- `crates/axiam-pki/src/ssrf.rs:318`: Sibling control: the guarded HTTP client used by the HTTP mail providers has a 10 s timeout; SMTP does not go through it.
- `crates/axiam-amqp/src/mail_consumer.rs:55`: The comment names the single-consumer trade-off for the backoff sleep (10 s, then 20 s); it does not cover a send that does not end.
- `crates/axiam-amqp/src/mail_consumer.rs:698`: A closed channel ends the consumer loop.
- `crates/axiam-amqp/src/authz_consumer.rs:398`: Sibling control: the authz consumer was given exactly this kind of limit, because one queue that never confirms must not stop it for all tenants.
- `docs/deployment/README.md:4597`: Documents that the server stops when the broker closes the channel of the mail consumer.
- `crates/axiam-amqp/src/mail_inprocess.rs:209`: The minimal profile's worker also awaits each attempt before the next message.
- `claude_dev/security-audit-2026-11-14-fix-plan.md:712`: The recorded partial acceptance concerns only the consumer's in-loop sleep.

**Unknown:**

- lettre 0.11.26 is not available offline: whether its Tokio transport bounds reads after connect (greeting, EHLO, STARTTLS, TLS handshake), and whether a slow multi-line reply can outlast that bound. It decides between an unlimited hold and a delay per mail.
- For the process stop only: the effective delivery acknowledgement timeout of the deployed RabbitMQ. No repository configuration sets it.

**Local test:** In a build with dependencies: point SmtpProvider (STARTTLS and implicit TLS, loopback listener admitted for the test only) at a listener that accepts and sends nothing, then at one that sends '220-x' lines at intervals below any per-operation timeout. Record whether send() returns within 120 s. Then queue one such mail for tenant A and one normal mail for tenant B through run_mail_worker and record when B's is attempted. Unlimited hold is confirmed if send() is still pending at 120 s.

**On a test installation:** On a disposable instance with a disposable broker whose consumer_timeout is short: hold one send beyond it, release it, and check whether 'Mail consumer channel is closed' is followed by the FatalStop of 'AMQP mail consumer'. Then never release it, and check that the process stays up while mail is no longer consumed.

**Notes from the verifier** (written before the decisions in §5): Provisional severity: medium for an unlimited hold, low if lettre bounds the exchange. Needs tenant-admin rights and an organization email configuration. Fix, worth making whatever lettre does: tokio::time::timeout around the whole SMTP exchange in SmtpProvider::send, so the consumer, the in-process worker and the email-config test route are all covered (for example 30-60 s, message containing 'timed out' so error_class_for reports timeout). This leaves a delay of up to three timeouts plus 30 s per mail; owner decision whether to add per-tenant fairness (a few concurrent sends, at most one per tenant, or backoff outside the loop). Aborting after DATA can send a mail twice. No contract impact.

#### V-02. A different spelling of the same route or id keeps a security event from matching its notification rule

`axiam-core/notification_rule:raw-path-spelling-misses-event-map` · task TA-13

The row's action holds the request path as the client spelled it, and from_audit_action compares it literally after replacing plain UUID or hex segments. If the router matches percent-decoded segments, POST /api/v1/auth/%6cogin and DELETE /api/v1/users/%39d2f... (an id with one digit escaped) reach the normal handlers while login_failure and user_deleted map to nothing; the same holds for urn:uuid:<id> if the id parser accepts it. The row is still written, but the alert is suppressed and an exact action filter misses it. An anonymous caller passes the credential-presence and CSRF checks for the encoded sign-in path by sending any Authorization: Bearer value and no cookie.

**Path in the code:**

- `crates/axiam-audit/src/middleware.rs:723` (AuditMiddlewareService::call): The path is req.path(), as sent.
- `crates/axiam-api-rest/src/middleware/authz.rs:286` (AuthzMiddlewareService::call): A path that is not literally public passes when any Authorization header is present.
- `crates/axiam-api-rest/src/middleware/csrf.rs:275` (CsrfMiddlewareService::call): A bearer-only request is exempt whatever its path.
- `crates/axiam-audit/src/middleware.rs:878` (AuditMiddlewareService::call): The action is built from that spelling.
- `crates/axiam-core/src/models/notification_rule.rs:227` (is_dynamic_segment): None of %6cogin, %39d2f... or urn:uuid:<id> is normalised, so the event list is empty.

**Further evidence:**

- `crates/axiam-audit/src/middleware.rs:1044`: Source comment implies actix decodes ordinary escapes and keeps only %25.
- `crates/axiam-core/src/models/notification_rule.rs:118`: The literal path the login_failure arm needs.

**Unknown:**

- Whether actix-router 0.5.9 with actix-web 4.25.1 matches /auth/%6cogin to the /login resource while ServiceRequest::path() returns the undecoded spelling: the crates are not available offline and no repository test sends an escaped spelling to a matched route.
- Only for the urn:uuid: spelling: whether uuid 1.30.0 accepts it through web::Path<Uuid>. The escaped-digit spelling depends on the first blocker alone.

**Local test:** With the crates available, wrap the login and user-delete routes in AuditMiddleware with a recording sink on the in-memory test application. Send POST /api/v1/auth/%6cogin with Authorization: Bearer x and a wrong dummy password, and DELETE /api/v1/users/ for a dummy user with its first digit percent-encoded and again as urn:uuid:<id>. Check for each that the handler answered (401 invalid credentials, 204), that the recorded action keeps the client's spelling, and that from_audit_action returns an empty list for it. A 404 refutes the spelling concerned.

**Notes from the verifier** (written before the decisions in §5): Fix is cheap whatever validation shows: classify on req.match_pattern() and normalise its {placeholder} segments, falling back to the path when nothing matched. Keep the recorded action format stable, or announce the change, because readers filter on it. Fix together with the parallel-doors record, which edits the same table.

#### V-03. An unsigned message whose payload is not an object may abort a Swift SDK reactor

`axiam-swift-sdk/reactor/pre-mac-non-container-payload-abort` · task TA-42

ReactorProtocol.verifyEvent passes the unauthenticated payload to JSONSerialization.data(withJSONObject:) before it compares the MAC, and checks only that a payload is present. For a top-level value that is not an array or object, such as 1, a string or null, Foundation is expected to raise an Objective-C exception (Apple platforms) or a fatal error (Linux), and try? catches neither. If so, one short unsigned message ends the process. The path in the source is confirmed; only the Foundation behaviour is open.

**Path in the code:**

- `axiam-swift-sdk/Sources/AxiamSDK/Reactor/ReactorRuntime.swift:82` (reactorServe): Every delivery body from the caller-supplied transport goes to verifyEvent as received.
- `axiam-swift-sdk/Sources/AxiamSDK/Reactor/ReactorProtocol.swift:199` (verifyEvent): payload is accepted with any JSON type.
- `axiam-swift-sdk/Sources/AxiamSDK/Reactor/ReactorProtocol.swift:211` (verifyEvent): JSONSerialization.data(withJSONObject: payload) runs before the MAC comparison, without fragmentsAllowed or isValidJSONObject.

**Further evidence:**

- `axiam-swift-sdk/Sources/AxiamSDK/Reactor/ReactorProtocol.swift:211`: try? handles thrown Swift errors only.
- `axiam-swift-sdk/Sources/AxiamSDK/Reactor/ReactorProtocol.swift:229`: The MAC comparison comes afterwards.
- `axiam-swift-sdk/Sources/AxiamSDK/Guard/DpopVerifier.swift:463`: Another caller in the SDK wraps the value in an array, which avoids the case.

**Unknown:**

- No Swift toolchain or Foundation is available here and the sandbox has no network, so the behaviour of JSONSerialization for a top-level value that is not a container, without fragmentsAllowed, was not observed on macOS or Linux.

**Local test:** With the Swift 6.2 toolchain, in a throwaway test process on Linux and again on macOS, call ReactorProtocol.verifyEvent with a dummy 32-byte key and a body in which tenant_id, event, correlation_id, nonce and issued_at are dummy strings, timeout_ms is 500, key_version is 2, hmac_signature is "00" and payload is 1; repeat with payload "x" and null. The claim holds on a platform if the process aborts there, and fails if the call returns a refusal. Use payload {} as the control: it must return badSignature.

**On a test installation:** Not needed; the local test decides it.

**Notes from the verifier** (written before the decisions in §5): If it holds, rate it low like the C++ record. The fix is safe without waiting for the test: require payload to be [String: Any] at line 199 and return .malformed otherwise; the server always sends an object, so compatibility is unaffected. Add payload 1, "x" and null to ReactorTests.

#### V-04. TLS resumption keeps accepting a client certificate after it has expired

`mtls-resumption-skips-client-leaf-expiry` · task TA-17

The listeners check a client certificate's validity dates only in the full-handshake verifier. A resumed TLS 1.3 session skips that verifier, and sessions are discarded only when a trust anchor is removed. If each resumption yields a new session carrying the original certificate, as the code comment states, a client that keeps resuming (within the ticket key's lifetime) is admitted after its certificate expires. Two consumers rely on the handshake alone for expiry. First, the gRPC listener set to required; a valid bearer token is still needed, so only the extra certificate gate is lost. Second, self_signed_tls_client_auth at the token endpoint for a certificate AXIAM did not issue: only the thumbprint is compared. That covers self-signed certificates under optional_self_signed, and also certificates of an external CA under optional or required, where trust_of reports a chain without checking again. The client must hold the certificate's old session secrets, so this extends the access of a former legitimate holder or of someone who stole the client's state; it gives a stranger nothing. Device sign-in, AXIAM-issued certificates at the token endpoint and externally issued tls_client_auth certificates are checked by date again.

**Path in the code:**

- `crates/axiam-server/src/tls.rs:1785` (verify_client_cert): A full handshake verifies the certificate, dates included, and opens a resumable session.
- `crates/axiam-server/src/tls.rs:1264` (ResumableSessions): Tickets (REST) or in-memory sessions (gRPC) restore the certificate without the verifier; only an anchor removal discards them.
- `crates/axiam-server/src/tls.rs:1701` (trust_of): The restored certificate is classified without an enforced date check: under optional and required it is reported as chained with no work; under optional_self_signed an expired one becomes SelfAsserted.
- `crates/axiam-oauth2/src/mtls.rs:490` (authenticate_mtls_client): The self-signed method accepts the certificate on its thumbprint; the inventory lookup then answers NotIssuedHere, which passes.

**Further evidence:**

- `crates/axiam-server/src/tls.rs:1734`: The date check for self-asserted certificates; its only production call is in verify_client_cert, line 1816.
- `crates/axiam-server/src/tls.rs:1529`: forget_all runs only when an anchor leaves the set.
- `crates/axiam-server/src/tls.rs:2523`: The gRPC listener uses the same session store.
- `crates/axiam-server/tests/mtls_resumption.rs:25`: The existing test covers a removed CA, not an expired leaf.
- `crates/axiam-oauth2/src/token.rs:1751`: The status check after the match reads AXIAM's inventory only.
- `crates/axiam-server/src/tls.rs:1257`: The code's own statement that rustls restores the certificate from the session and hands out a new session each time.
- `docs/security-profiles.md:189`: Documents that a resumed session skips the client-certificate check and that only a CA leaving the store ends sessions; it does not mention or accept leaf expiry.
- `docs/pki/README.md:1611`: Documents that a certificate AXIAM did not issue is decided by its thumbprint under self_signed_tls_client_auth, so no later check catches expiry.

**Unknown:**

- The rustls 0.23.49 source and the other crates are not available offline, so it was not observed that rustls puts the original peer certificate into the session it issues after a resumption, and that it does not itself check that certificate's expiry or cap the session's total age.

**Local test:** In a checkout with the crates available, extend crates/axiam-server/tests/mtls_resumption.rs using its connect helper. Build a gRPC configuration set to required and, in a separate test binary because the REST verifier is process-global, a REST configuration set to optional_self_signed; repeat the REST case with optional and a leaf of a test CA. Use a dummy client leaf valid for about 5 seconds. Connect (expect Full), connect again before expiry (Resumed), wait until it has expired, then connect twice more with the same client configuration. The defect is confirmed if either late connection answers Resumed and the server connection's peer_certificates() still returns the expired leaf. Control: a new client configuration with the same leaf and no stored session must fail the full handshake. Then repeat against the token endpoint with a client registered for the leaf's thumbprint; a 200 after expiry confirms the second consumer.

**Notes from the verifier** (written before the decisions in §5): Expected severity low if confirmed: gRPC client auth and the REST self-signed mode are opt-in, and only the certificate's former holder benefits. Fix without waiting for the proof is cheap: check the leaf's notBefore/notAfter in lift_verified_client_certificate (REST) and in the gRPC accept path after each handshake, resumed or not; no contract impact. H-108's fix covers anchors only.

#### V-05. Signed-in SAML link accepts a caller-chosen ACS URL, so an assertion delivered elsewhere can be linked to the caller

`saml-link-caller-chosen-acs-url` · task TA-10

A tenant user starts a signed-in SAML link with acs_url set to a host they control, confirms with their own password, and gives the resulting IdP URL to another person. If the IdP honours the AssertionConsumerServiceURL of the unsigned request, that person signs in again at the IdP (the request carries ForceAuthn) and their assertion, which names the caller's host as Recipient, reaches the first user. The first user posts it to /api/v1/federation/saml/acs with the same acs_url. The Recipient and Destination checks pass because they compare with the caller's own value, and the other person's IdP identity is linked to the first user's account. That person's later SSO sign-ins then enter that account. An identity already linked elsewhere is refused with 409, so only a person who has not yet signed in to AXIAM through this provider is affected. The public ACS is not affected: it uses the server-built URL. The earlier audit noted the caller-chosen acs_url while this route linked nothing; it now links. The documentation states that the response is checked against 'that request's ACS URL' and does not say that the caller chooses it freely, so no acceptance is recorded.

**Path in the code:**

- `crates/axiam-api-rest/src/handlers/federation.rs:2148` (saml_authn_request): acs_url from the request body is only checked for being non-empty; the OIDC sibling at line 1820 requires the deployment's SPA origin for its redirect_uri
- `crates/axiam-federation/src/saml.rs:237` (authn_request): the caller's URL becomes AssertionConsumerServiceURL of an unsigned request the IdP answers
- `crates/axiam-api-rest/src/handlers/federation.rs:2197` (saml_authn_request): the same value is stored as the expected ACS URL of the caller's link row
- `crates/axiam-api-rest/src/handlers/federation.rs:2305` (saml_acs): the stored caller value is passed as the expected Destination and signed Recipient
- `crates/axiam-federation/src/saml.rs:1595` (check_bearer_confirmation_data): the signed Recipient is compared with that same caller value
- `crates/axiam-api-rest/src/handlers/federation_account_links.rs:617` (bind_identity): the asserted NameID is linked to the caller's account unless another account already holds it

**Further evidence:**

- `crates/axiam-api-rest/src/handlers/federation.rs:2148`: is_empty is the only validation of acs_url; the mechanical check found no origin check and no use of saml_acs_url in this handler or in saml_acs
- `crates/axiam-api-rest/src/handlers/federation.rs:1820`: the OIDC link start confines its return URL to the deployment
- `crates/axiam-api-rest/src/handlers/federation_link_step_up.rs:564`: the SAML step-up start uses the server-built ACS URL, so only this route takes the value from the caller
- `crates/axiam-api-rest/src/handlers/federation.rs:2283`: the ACS compares the body's acs_url with the stored caller value only
- `crates/axiam-federation/src/saml.rs:215`: the AuthnRequest is built without a signature, so a conforming IdP must check the ACS URL against its registration (SAML Core 3.4.1, Profiles 4.1.4.1); this is the strongest preventing layer and lies outside the source
- `docs/api/federation-account-linking.md:311`: documents the pair without stating that acs_url is unconstrained or accepted as such

**Unknown:**

- Whether a deployed IdP posts to an AssertionConsumerServiceURL that is not registered for the service provider (exact match, wildcard or no check). An IdP that enforces registration prevents the misdelivery.
- The saml feature and its crates cannot be built offline, so the link through saml_acs was not executed.

**Local test:** In the api-rest suite with the saml feature (see federation_account_link_test.rs:1551-1600), call /federation/saml/authn-request as a dummy user with acs_url https://attacker.example.test/acs and record that it answers 200; then post a fixture assertion signed for that Recipient and InResponseTo and record whether a link row for the asserted NameID exists. Regression after the fix: an acs_url outside the allowed list answers 400 before the step-up is spent, and the server-built ACS URL and listed URLs still work.

**On a test installation:** On a test tenant of each SAML IdP in use, owned by the operator, send the SP's AuthnRequest with an unregistered AssertionConsumerServiceURL that points to a host of the operator, using a test account, and confirm that the IdP refuses it.

**Notes from the verifier** (written before the decisions in §5): Suggested severity if validated: low (first-time users only, second person must sign in again at the IdP, IdP misconfiguration needed). Decision needed: callers complete this flow at their own ACS, so restricting to the server ACS and SPA origins breaks applications hosted elsewhere; an operator list (new setting, or per provider) is needed. Several tests pass FIXTURE_ACS_URL / SPA_CALLBACK. Behaviour change must be recorded in CONTRACT section 19247 ff. and docs/api/federation-account-linking.md. The metadata route (acs_url query) only prints the value and needs no change.

#### V-06. SAML service provider never checks the Issuer of the Response or the Assertion

`saml-sp-assertion-issuer-not-checked` · task TA-10

verify_saml_response_for checks signature, placement, InResponseTo, Destination, audience, Recipient, validity and replay, but never reads `Issuer` of the Response or the Assertion. The IdP entity ID is parsed from metadata and then used nowhere, and the configuration holds none. Trust rests on the pinned signing certificate alone, which is sufficient when the certificate belongs to one IdP entity. Where one signing key serves several IdP entities (a multi-tenant SaaS IdP), a person who administers another entity under the same key can assert a NameID of their choice to this SP: they register AXIAM's entity ID and ACS URL there, start a sign-in to get the InResponseTo value, and present the response. A NameID equal to a linked account's opens that account; the attacker has to know it, which is easy for e-mail NameIDs and hard for opaque persistent ones. The OIDC path does enforce the issuer, including per-tenant templated issuers.

**Path in the code:**

- `crates/axiam-api-rest/src/handlers/federation_login.rs:1378` (saml_acs_form_public): Public form ACS; the response is posted by the browser.
- `crates/axiam-federation/src/saml.rs:619` (handle_saml_response_for): Hands the response to the verifier, then provisions or links.
- `crates/axiam-federation/src/saml.rs:658` (verify_saml_response_for): All checks run here; none reads an Issuer.
- `crates/axiam-federation/src/saml.rs:1085` (verify_signature): The signature is checked against idp_signing_cert_pem alone.
- `crates/axiam-federation/src/saml.rs:994` (provision_or_link_user): The NameID resolves the linked account and a session follows.

**Further evidence:**

- `crates/axiam-federation/src/saml.rs:844`: Audience is checked, but any administrator of an IdP entity can set the audience of their own application.
- `crates/axiam-federation/src/saml_metadata.rs:234`: entityID is parsed and required from metadata, and never compared with an assertion.
- `crates/axiam-federation/src/saml.rs:233`: The only Issuer in the non-test file is the one AXIAM writes into its own AuthnRequest.
- `crates/axiam-core/src/models/federation.rs:1003`: The configuration stores the signing certificate and no IdP entity ID.
- `claude_dev/threat-model-stride.md:208`: T-5 accepts the configured IdP as an authority on the basis of pinned keys; it does not consider a key shared by several entities.

**Unknown:**

- Whether a SAML IdP configured in a deployment signs for several customer entities with one key, and lets their administrators choose audience, ACS URL and NameID, is a fact about that provider, outside the repository.
- The SAML crates cannot be built offline, so acceptance of a foreign Issuer was not executed.

**Local test:** With libxml2 and the crates available, copy the scd_valid_response.xml fixture, set another saml:Issuer, sign it with the fixture key and run it through handle_saml_response_for: it is expected to be accepted. Regression after the fix: the same response is refused before the replay row is written, one with the right Issuer passes, and a Response Issuer that differs from the Assertion Issuer is refused.

**On a test installation:** For each configured SAML provider, the owner checks whether its signing certificate is specific to their account or application, or shared with other customers of the provider (compare the certificate in two test accounts' metadata).

**Notes from the verifier** (written before the decisions in §5): Suggested severity if validated: medium (high impact, narrow provider condition). Fix even without validation: it is a small check required by SAML Profiles 4.1.4.2 and matches ASVS 5.0 6.8. Fix: store idp_entity_id on the configuration (filled from metadata, editable) and require the Assertion Issuer, and the Response Issuer when present, to equal it, before the replay insert. Prefer the stored value: metadata is unsigned by default and is not fetched at the ACS today. Compatibility: some IdPs send an Issuer that differs from their metadata entityID, so existing rows need a warn-first period or an explicit value. Additive OpenAPI field, so spec, registry and SDK re-sync.

#### V-07. A tenant user can preset the SCIM match keys of a person not yet provisioned, so an identity provider may adopt the user's account

`users.update:self-writable-scim-match-keys` · task TA-02

PUT /api/v1/users/{self} passes metadata through unfiltered and lets a user choose any free username. metadata.scim.externalId is the exact value GET /scim/v2/Users?filter=externalId eq matches on, and username is what userName eq matches on. A user can therefore claim a future hire's externalId and userName. A provisioning client that searches before it creates then receives the attacker's account as the only match. If it links it, later PUT/PATCH and group pushes address the attacker's account, which keeps the attacker's password (PUT does not write it), so the attacker receives the groups and roles meant for that person. The e-mail does change to the person's address, so a password reset goes to that person, but the attacker's password, MFA and sessions stay valid until somebody resets. The self update can also blank the externalId an identity provider wrote, or duplicate another user's.

**Path in the code:**

- `crates/axiam-api-rest/src/handlers/users.rs:388` (update): Self update, no permission required.
- `crates/axiam-api-rest/src/handlers/users.rs:470` (update): metadata: req.metadata goes into UpdateUser; username likewise at line 467.
- `crates/axiam-db/src/repository/user.rs:1294` (update_with_replaced_address): The whole metadata object is replaced; no reserved key is protected.
- `crates/axiam-db/src/repository/user.rs:951` (EXTERNAL_ID_FILTER): The tenant-wide search matches metadata.scim.externalId.
- `crates/axiam-scim/src/users.rs:485` (list): The externalId search returns the attacker's account to the provisioning client as a match (the only one if nobody else holds the value); userName eq does the same at line 468.

**Further evidence:**

- `crates/axiam-scim/src/scim_metadata.rs:6`: The module states that everything under the scim key is what SCIM writes.
- `crates/axiam-api-rest/src/handlers/tenants.rs:305`: Sibling control: tenant metadata refuses reserved keys; user metadata has no equivalent.
- `crates/axiam-scim/src/users.rs:864`: PUT on the matched id builds this UpdateUser: username, e-mail, status, metadata, phone and address, but no password_hash, so the account's credential and sessions stay with the attacker.
- `crates/axiam-scim/src/groups.rs:541`: A group push adds whatever user id the client linked.
- `crates/axiam-scim/src/outbound/deliverer.rs:790`: AXIAM's own outbound client adopts the single downstream user whose externalId is its id after a 409, so an AXIAM downstream is affected too if the attacker knows the upstream user id.
- `docs/api/scim-provisioning.md:152`: Documented: externalId is not kept unique and duplicates are both returned. That the described user can write it is not documented as accepted.

**Unknown:**

- Whether the deployed identity provider looks a user up by userName or externalId and links an existing match instead of failing or asking an operator; this is client behaviour outside the repository.
- Whether the provider pushes groups that carry roles in the tenant for the affected person; without them the attacker gains only the relabelled account.
- Whether the attacker can learn or guess the person's future userName or externalId before provisioning; AXIAM does not disclose it.

**Local test:** In an environment that can build the workspace, extend scim_external_id_search_test: as an ordinary user PUT the own account with metadata.scim.externalId='hr-42' and username='new.hire', then as the provisioner GET with both filters and assert that the user's id is returned; then PATCH a role-bearing group with that id and check the user's roles.

**On a test installation:** In a test tenant connected to the provider in use, preset the keys on a dummy account, assign the dummy person in the provider, and observe whether it links the existing account and adds it to the pushed group.

**Notes from the verifier** (written before the decisions in §5): Fix is cheap whatever the provider does: on a self update keep the stored metadata.scim object (or refuse a change to it), inside the write. Refusing breaks clients that send the whole metadata back only if the value differs, so compare rather than reject on presence. Username self-change is an intended feature; restricting it for SCIM-managed accounts is a product decision.

## 11. Hardening notes

Not vulnerabilities, but observations with a benefit. They come from the hunters and were **not** verified independently; the executor checks each one first.

128 notes. The task column says where each one is handled.

| ID | Task | Note |
|---|---|---|
| N-001 | TA-03 | grant.pre_assign is not asked when a deny grant or a deny-carrying role assignment is removed, although under deny-override that widens access; document the limit or add an event for removals. |
| N-002 | TA-03 | PUT /api/v1/roles/{id} with is_global true widens every resource-scoped holder of the role to the whole tenant and asks no four-eyes hook; consider covering it with grant.pre_assign or naming it in reactors.md. |
| N-003 | TA-37 | docs/admin/reactors.md should list every write that asks no hook in one place: SCIM user updates, directory sync profile updates and POST /users/{id}/unlock for user.pre_update. |
| N-004 | TA-37 | docs/admin/reactors.md and CONTRACT 22.1: document the broker account of a reactor runtime (configure nothing, write only amq.default, read only ^axiam\.reactor\.q\.<tenant>\.<reactor>$), and deny other SDK accounts read on axiam.reactor.q.*. protocol.rs:25-27 says a compromised reactor cannot bind itself to another tenant's key; only the broker's rights, not AXIAM, enforce that. The audit of 2026-11-14 already asked for this documentation. |
| N-005 | TA-37 | docs/deployment/README.md 'The rights of the broker account' gives AXIAM's own rights (read axiam.*). Say there that it must not be reused for reactors or SDK producers. |
| N-006 | TA-22 | boot.rs:2736, 2769, 3061: FatalStop is raised after the consumer returns; a panic inside a consumer task skips it and leaves the server running without that consumer. Raise it from a drop guard. |
| N-007 | TA-22 | authz_reply_queue_broker_test: add direct reply-to names with a dotted but undecodable token, and assert that the shared connection survives. |
| N-008 | TA-36 | k8s/rabbitmq/statefulset.yml still passes sysctl keys through RABBITMQ_SERVER_ADDITIONAL_ERL_ARGS, the form docker/rabbitmq-tls.conf says never worked; use the same conf.d fragment (peer-owned path, fails closed). |
| N-009 | TA-32 | Every anonymous request except /health and /ready, also a 401 or 404 on any path, writes one audit row that is kept 730 days, and most such requests pass no limiter (axiam-audit/src/middleware.rs:730). A flood grows the table and can fill the 4 096-row queue so that other rows go to the dead-letter file. The loss is counted and accepted in T-108; a separate small queue or sampling for unauthenticated 401/404 rows would protect authenticated rows (ASVS 5.0 16.2, 16.4). |
| N-010 | TA-21 | GET /ready runs one query per pooled handle on every anonymous call, and GET /oauth2/revocations (off by default) reads and hashes the whole live set per call despite max-age=15; answer both from a value cached for one or two seconds. |
| N-011 | TA-21 | With AXIAM__RATE_LIMIT__KEY=client_id (gateway and mesh profiles) an anonymous caller gets a new bucket on /oauth2/token, revoke and introspect for each invented client_id. The documentation names this mode opt-in; an address backstop as on the federation routes would close it. |
| N-012 | TA-21 | /oauth2/par has only the in-process governor per address, so its limit multiplies with the number of replicas until the client is authenticated. |
| N-013 | TA-21 | server.rs states that userinfo needs no limiter because token issuance is limited; one token can call it without limit for its whole life. The cost is one read. |
| N-014 | TA-05 | Threat model T-82 and T-83 say batch size limits exist; correct the text or add the limit. |
| N-015 | TA-33 | MDS3 chain (axiam-pki/src/mds/blob.rs): nameConstraints, extended key usage, unrecognised critical extensions and certificate revocation are not checked under the public GlobalSign R3 root, and a leaf without SAN is matched on CN. A name-constrained or non-TLS sub-CA under R3 could therefore vouch for mds.fidoalliance.org; the attacker would also have to control the TLS-protected fetch or the local file. Refuse unknown critical extensions, enforce nameConstraints and serverAuth EKU, drop the CN fallback, and check revocation as FIDO MDS3 section 3.2 describes. |
| N-016 | TA-30 | No mail is sent when a passkey, security key or TOTP authenticator is added or removed; only an SSF event is emitted, and there is no template kind for it (NIST SP 800-63B-4 authenticator binding notification; OWASP ASVS 5.0 V6.3.7). |
| N-017 | TA-30 | Adding or replacing a factor needs the current password but not the factor the account already has, so a session plus the password replaces TOTP (NIST SP 800-63B-4: bind at the highest AAL available to the account). |
| N-018 | TA-30 | Adding or removing a factor leaves the account's other sessions alive and the response does not offer to end them (OWASP ASVS 5.0 V7.4.3). |
| N-019 | TA-20 | AttestationCaCache is invalidated only in the process that ingested the BLOB; other replicas keep the old attestation roots until restart or a policy change there. Revocation status is still read from the database, so only root additions and removals lag. |
| N-020 | TA-33 | Comments in axiam-auth/src/webauthn.rs describe webauthn-rs 0.5.5 behaviour while Cargo.lock has 0.6.3; re-verify the cited library guarantees (UV on the discoverable ceremony, none/self attestation refusal). |
| N-021 | TA-37 | Deleting a tenant removes its SCIM targets and links in the tombstone, so accounts provisioned downstream stay active with nothing left to remove them. The target-delete page warns about this; docs/admin/README.md ("tombstone, then purge") does not. Say so there, or offer to deprovision first. |
| N-022 | TA-06 | POST /api/v1/auth/account/delete revokes sessions outside with_cause, so its session-revoked events carry no initiating_entity. |
| N-023 | TA-30 | Neither the self-service unlink nor the administrator's unlink (handlers/federation.rs delete_link, whose comment names cutting off a compromised provider account) ends sessions or OAuth2 refresh tokens obtained through that link, and the response and API page do not say so. Offer or perform it (ASVS 5.0 7.4.3). |
| N-024 | TA-30 | The link step-up asks for the password only, also for an account with a second factor, and a linked provider then signs in without a local second factor (documented for federated sign-ins). Require the enrolled factor when linking (ASVS 5.0 7.5.1, 6.3.4). |
| N-025 | TA-28 | The native link still accepts requests without state, so nonce origin and freshness are unchecked. Documented compatibility path; set an end date or a tenant switch. |
| N-026 | TA-09 | POST /api/v1/federation/oidc/callback completes a browser-link row started by /users/me/federation-links/start without checking its stored browser binding. It needs the same account's console session, so no boundary is crossed; enforce the binding whenever the row carries one. |
| N-027 | TA-10 | saml_acs does not refuse a transient NameID as the offer path does (provisioning.rs), so it can store a link that a later sign-in will not match. |
| N-028 | TA-28 | create_invitation does not refuse the caller's own account, so a managed person who holds users:update can invite themself past the managed-account rule. |
| N-029 | TA-15 | account_lock_reports.rs unlock: two reviewers unlocking one report at the same time with different outcomes can leave the account on the losing reviewer's address, verified and Active, while the report records the winner's outcome and the loser gets 409. UpdateUser::resolves_lock_report skips the open-report check instead of requiring that the report is still open. Let the update transaction require the report to be open, or resolve it in that transaction. |
| N-030 | TA-15 | account_lock_reports.rs unlock: if revoke_all_sessions or invalidate_subject fails after the user write, the account is already Active while the report stays open. The password is unusable, so only a linked provider can sign in until the retry. Same fix: one transaction. |
| N-031 | TA-04 | change_password_reporting_revocation (service.rs:2580) and confirm_reset (password_reset.rs:446) hold a hash permit across the HIBP request (5 s limit). A slow but successful HIBP answer does not open the breaker. Release the permit around the call. |
| N-032 | TA-31 | Default minimum password length is 12 (core/src/models/settings.rs:1474). NIST SP 800-63B-4 section 3.1.1.2 asks for 15 when the password is the only factor; MFA is not enforced by default. |
| N-033 | TA-31 | Lockout is only ever temporary (5 failures, 15 min, capped at 1 h in config.rs:1003-1006), so failures are not bounded in total. NIST SP 800-63B-4 section 3.2.2 allows at most 100 consecutive failures before the authenticator is disabled. |
| N-034 | TA-26 | Inventory, AXIAM signs with Ed25519 or P-256: (1) jwt-signing: access, ID, logout and purpose tokens and SSF SETs, Ed25519 only, no second algorithm (keyring.rs JwtPublicKey, oidc.rs id_token_signing_alg_values_supported ["EdDSA"]); (2) x509-issuance: Ed25519 is one of the caller's choices beside RSA-4096, P-384 and P-521; (3) pgp-signature: audit batches, Ed25519 is the current type, RSA-4096 the alternative; (4) apple-client-secret: ES256, dictated by Apple. |
| N-035 | TA-26 | Inventory, AXIAM only verifies Ed25519 or P-256: client-jws (private_key_jwt, DPoP, signed CIBA: PS256, ES256, EdDSA; no ES384), federation-id-token (ES256, EdDSA beside others), webauthn (offers ES384, RS256, ES256), tls-peer-signature, x509-chain-signature. SAML input also accepts ECDSA with the curve of the key. OPAQUE uses ristretto255 (key agreement, not a signature). |
| N-036 | TA-26 | Migration of JWT signing to ES384 before 2027-12-31 (NIST timeline of 2026-12-30: Ed25519 disallowed for new signatures afterwards; issue #1109 is the known postponed row): JwtPublicKey needs a P-384 variant with its own algorithm, kid, SPKI parser and decoding key; signer and the pair check a P-384 private PEM; the verifiers call Validation::new(EdDSA) but the ring already replaces the list; Jwk must gain y and optional members per kty (crv P-384, alg ES384); discovery must publish the algorithms of the ring; crypto_policy.rs, docs and CONTRACT must change. All eleven SDKs verify EdDSA only today, so they must accept ES384 one release before the server signs with it; the pending-key state gives the publication order, but SDKs must skip unknown JWK types instead of failing the set. |
| N-037 | TA-26 | Migration to ML-DSA in JOSE (RFC 9964): needs kty AKP in the JWKS, support in jsonwebtoken or a separate signer, and SDK library support. ML-DSA-44 signatures are 2420 bytes, about 3.2 KB in base64url, so access-token cookies exceed the 4 KB browser limit together with the claims, and proxy and gRPC metadata limits need review. Plan ES384 as the first step; ML-DSA fits SETs and signed audit batches earlier than browser cookies. |
| N-038 | TA-26 | client-jws accepts PS256, ES256 and EdDSA only: add ES384 for client assertions, DPoP and signed CIBA requests before P-256 and Ed25519 are disallowed, else RSA-PSS is the only compliant choice of a client. |
| N-039 | TA-34 | keyring.rs is_usable: a retired key also accepts tokens with an iat after the change, because nothing records when it stopped signing. With no end date (accepted decision D3) an old private key that was not destroyed can sign until the setting is emptied. An optional check that refuses a retired-key token whose iat is later than the end date minus the maximum token lifetime, or a mandatory end date, would shorten it (ASVS 5.0 11.1.x key lifecycle). |
| N-040 | TA-34 | compat_1_8 is still the default of AXIAM__AUTH__AT_REST_FORMAT, so new installations write values without row binding (known AAD-less posture). New installations have nothing to stay compatible with and could start in envelope_only. |
| N-041 | TA-34 | at_rest.rs: the binding of export_job.encrypted_blob covers tenant and job but not the owner (user_id), and the documented limits (same-row replay, unencrypted columns) remain. Adding user_id to the binding would cost a new label; low value, since a datastore writer has stronger options. |
| N-042 | TA-28 | DELETE /api/v1/organizations/{org_id} (handlers/organizations.rs:370) takes AuthenticatedUser and has no step-up, while creating an organization requires ConsoleSignIn. It also ends the caller's own account, an act CONTRACT 34.11(a) reserves to a console sign-in (users.delete on oneself). Use ConsoleSignIn; OWASP ASVS 5.0.0 7.5.1 also suggests re-authentication. |
| N-043 | TA-28 | private_key_jwt accepts the token-endpoint URL and an audience array from non-FAPI clients (private_key_jwt.rs, AudiencePolicy::AnyOf). RFC 7523bis makes the issuer the only client-assertion audience: offer an issuer-only setting per tenant, then make it the default. |
| N-044 | TA-28 | The external-client consent record (external_consent.rs, version) covers the scope set only and the consent page does not show the RFC 8707 resource. With several listed resources a client approved for one can get a token for another without a prompt. Add the resource to the version and the page. |
| N-045 | TA-14 | gdpr.rs download_account_export: decide gdpr:export in the export job's tenant, not the X-Axiam-Tenant tenant (defence in depth; the job is only reachable with the mailed random token). |
| N-046 | TA-31 | users.rs create and the SCIM password writes do not apply the tenant's effective password policy (NIST SP 800-63B-4 section 3.1.1.2; ASVS 5.0 V6.2). |
| N-047 | TA-01 | PUT /api/v1/users/{id} and the SCIM email writes do not run validate_email_format, which create does (ASVS 5.0 V2.2.1). |
| N-048 | TA-30 | Self-service account deletion asks for a console sign-in but no fresh re-authentication; the mailed cancel link bounds the effect (ASVS 5.0 V7.5.1). |
| N-049 | TA-31 | PUT /api/v1/users/{id} with status Active reactivates a Locked account under users:update, while POST /users/{id}/unlock needs users:admin; align or document. Open lock reports stay protected on both. |
| N-050 | TA-14 | Other audit rows (federation link and unlink, account-lock report, certificate revocation) also keep metadata.user_id after erasure; clear it with the same fix. |
| N-051 | TA-17 | RFC 5280 6.1.3 / NIST SP 800-57 lifecycle: long-lived connections keep the peer certificate judged at connect time; expiry is not re-read per request (documented for anchors). |
| N-052 | TA-33 | RFC 5280 6.1.3: leaf issuance under a tenant signing CA, and the token endpoint's standing check for AXIAM-issued leaves (axiam-oauth2/src/mtls.rs, InventoryCertificateLookup::standing), read the immediate issuer only. A revoked or expired parent organization CA is not noticed there; with an operator-owned bundle that still carries it, tls_client_auth keeps working, while device sign-in walks the whole chain. |
| N-053 | TA-33 | RFC 5280 6.3: neither listener consults a CRL at the handshake (documented as planned). |
| N-054 | TA-33 | With client_auth=off and an operator client_ca_path, review whether live flagging and the next boot choose the same anchor source. |
| N-055 | TA-33 | RFC 5280 4.2.1.3 and 4.2.1.9: generated organization root CAs should state keyUsage and a path length bound; source reading suggests they do not, not executed. |
| N-056 | TA-33 | No limit on flagged anchors per organization on the shared listener. |
| N-057 | TA-35 | crates/axiam-email/src/template_check.rs scan_html: event-handler attributes (on*) and javascript: hrefs pass although <script> is refused. Mail clients drop them and the author already controls the mail server at that level, so no boundary is crossed; refuse every attribute starting with "on" and allow only https, http and mailto in static hrefs (ASVS 5.0 1.2.x output handling, defence in depth). |
| N-058 | TA-35 | crates/axiam-email/src/template_check.rs stands_alone: "https://x.test/?u=<!-- -->{{action_url}}" passes, because each text run is judged alone. A client that removes comments before it turns addresses into links would join the two, and a click would send the token to the other host. Carry the last character across comments and inline tags and require white space or a block tag. |
| N-059 | TA-35 | crates/axiam-core/src/ip_class.rs classify_v6: 5f00::/16 (IANA special-purpose, SRv6 SIDs, not globally reachable) is classed Global. Add it, or admit only 2000::/3 and the NAT64 well-known prefix. |
| N-060 | TA-35 | crates/axiam-api-rest/src/handlers/webhooks.rs validate_webhook_url/is_global_ip keeps a second, narrower address list beside ip_class. Delivery is protected by the shared guard, so only the early 400 is weaker; call axiam_core::ip_class::is_disallowed_ip instead. |
| N-061 | TA-36 | SonarQube jobs with id-token: write run code of same-repository pull requests: axiam-java-sdk/.github/workflows/sonarqube.yml runs ./mvnw test-compile, C# builds the solution, C and C++ run cmake configure. This reopens part of what the N11 fix removed (sdk-ci-java.yml: 'Unreviewed code must not be able to mint a signing identity'). Dependabot branches are same-repository branches, so a bad dependency update could also reach it, if the host grants them the token. Not a finding: an author with branch write can already edit a workflow, and the documented verification pins another workflow and a tag. Fix: build in a job without id-token and hand the classes or compile database over as an artifact, or run the scan only on pushes to main. |
| N-062 | TA-36 | infra/axiam-tech-vm/host/install.sh stage_images pulls server and frontend by tag and never runs cosign verify, although the release pipeline signs them and the git tag signature is checked. Whoever can move a GHCR tag would get code onto the VM unnoticed. Fix: verify with the exact release identity, then pin the digest in the compose override. Also compare the tag name inside the signed tag object with AXIAM_TAG, because git verify-tag accepts an older signed tag under a new ref name. |
| N-063 | TA-36 | .github/workflows/release.yml moves major.minor, latest (GHCR and Docker Hub) and the GitHub 'Latest' flag for every stable tag without comparing versions. A backport such as 1.8.x after 1.9.0, or a late approval of an older Docker Hub job, moves latest back to older code. Fix: move latest only if the version is the highest stable one. |
| N-064 | TA-36 | docker/docker-compose.prod.yml mounts the whole .secrets/vault-tls directory into axiam-server and the whole broker-tls directory into axiam-server and RabbitMQ. scripts/gen-vault-tls.sh and gen-broker-tls.sh leave the server keys there with mode 0644, so axiam-server can read the private keys of Vault's and the broker's listeners, and the CA keys (0600) are present in the mounts. axiam-server needs ca.pem only; k8s already projects only ca.crt. Fix: mount the single file and keep CA keys outside the mounted directory (ASVS 5.0.0 chapter 13.2). |
| N-065 | TA-36 | axiam-csharp-sdk/.github/workflows/docs-publish.yml installs docfx without a version in a job with contents: write; axiam-kotlin-sdk/gradle/wrapper/gradle-wrapper.properties has no distributionSha256Sum although the publish job hands the Gradle build the GPG and Central credentials; axiam-python-sdk installs grpcio-tools without hashes in the publish job. Pin version and hash. |
| N-066 | TA-36 | axiam-swift-sdk/.github/workflows/sdk-ci-swift.yml passes COCOAPODS_TRUNK_TOKEN to a step of a job without an environment, and that step only prints what it would run. Remove the secret until a push exists, then use a protected environment. |
| N-067 | TA-36 | Workflow-level contents: write in axiam-kotlin-sdk/.github/workflows/docs.yml should move to the publishing job; the verify job already narrows it. |
| N-068 | TA-36 | infra/axiam-tech-vm/host/axiam-tech-data never prunes replaced-*.tar.gz, so full copies of replaced databases stay on the VM after a restore or stack-undo. Prune them like the other archives, or document their removal. |
| N-069 | TA-36 | k8s/network-policy/server-egress.yml allows TCP 443 to 0.0.0.0/0 without excluding 169.254.0.0/16 and 127.0.0.0/8. The application's SSRF guard is the control in force; adding the ranges gives a second one. |
| N-070 | TA-10 | crates/axiam-federation/src/saml.rs:844: several AudienceRestriction elements are accepted if any one names the SP; SAML Core 2.5.1.4 requires each of them to match. |
| N-071 | TA-09 | crates/axiam-api-rest/src/handlers/federation.rs:1438 (SP 800-63C-4, IdP plus subject as account key): links are keyed by configuration id, so changing metadata_url or attribute_map.external_subject (even to an '@' literal) re-points every existing link. Certificate changes get their own audit row; these do not. Add rows, or require new links after an issuer change. |
| N-072 | TA-02 | crates/axiam-federation/src/provisioning.rs:288: a mapped username is checked only against usernames, by exact case. One that equals another account's email makes password sign-in by that email resolve to the new account, because auth/service.rs looks up usernames first. Reuse find_identity_collision, as the directory path does. |
| N-073 | TA-24 | crates/axiam-federation/src/token_exchange.rs:602 (H-088, same row): raw `sub` and mapped subjects share one key space, so a raw sub equal to someone's mapped external_subject would resolve to that person. This depends on the IdP's sub values. |
| N-074 | TA-09 | crates/axiam-federation/src/jwks_cache.rs:120: keys are cached by configuration id, not by jwks_uri, so the old provider's keys stay trusted for up to an hour after metadata_url changes. Put the URI in the key. |
| N-075 | TA-47 | CONTRACT section 6: TypeScript (REST), Python, Java, C#, PHP and Go accept a non-loopback http:// base URL, while Rust, Kotlin, Swift, C and C++ refuse it. C# AxiamGrpcChannel also accepts an http:// target and would send bearer metadata over h2c. The value is supplied by the integrator and the contract does not require the refusal; the earlier fix plan left this undecided. Decide once in the contract, then fan out. |
| N-076 | TA-43 | CONTRACT section 6.3 rule 1: the Python RevocationFeed default fetch (axiam-python-sdk/src/axiam_sdk/_revocation_feed.py, httpx.get) uses the default httpx context, so it has neither the TLS 1.3 floor nor the custom CA. Verification stays on. Build it from the SDK's own strict context. |
| N-077 | TA-43 | CONTRACT sections 6 and 10.4: the opt-in revocation feed does not use the client's custom CA by default in TypeScript (revocationFeed.ts passes empty TLS options), Python, and Go (NewRevocationFeed with a nil client). Behind a private CA it never loads, and section 10.4 makes that silent. Accept a CA or inherit the client's, and report repeated poll failures. |
| N-078 | TA-47 | CONTRACT section 6 (line 997, a custom CA is added to the verification chain): Go (new CertPool), Swift (trustRoots), PHP (verify path), and C and C++ (CAINFO_BLOB) set the custom CA in place of the default bundle, as the known TypeScript residual does. This narrows trust, so it is not a weakness; align the wording or the behaviour. |
| N-079 | TA-47 | CONTRACT section 6: Java and Kotlin accept a caller-supplied OkHttpClient and keep its hostnameVerifier, although the Java javadoc says an override can never weaken TLS verification. Go likewise clones a caller's http.Transport and replaces TLSClientConfig but keeps a caller-set DialTLSContext. Caller-owned objects; reset these fields or correct the documentation. |
| N-080 | TA-47 | CONTRACT section 12: discovery-supplied endpoints such as token_endpoint are not checked for an https to http downgrade in general (Rust checks jwks_uri only; section 21.3.1 vector C covers mTLS aliases only). The document arrives over verified TLS from the configured issuer, so this is defence in depth. |
| N-081 | TA-47 | CONTRACT section 6: the Rust gRPC scheme guard (axiam-rust-sdk/src/grpc/channel.rs) is skipped when the base URL does not parse. No bypass was found, because the transport library then rejects the URL; make the parse failure an error. |
| N-082 | TA-43 | CONTRACT.md 10.4 rules 2 and 3 (Go): NewRevocationFeed(nil, ...) uses a client with no timeout and holds fetchMu during the fetch, so a hung feed endpoint can block guarded requests; set a default timeout |
| N-083 | TA-43 | CONTRACT.md 10.4 rules 3 and 5 (Go): the held revocation set never ages out, and Retry-After, ETag and Cache-Control are not honoured |
| N-084 | TA-47 | OpenID Connect Discovery 1.0 section 4.3 (Go and Rust): OidcDiscover does not compare the document's issuer with the configured base URL |
| N-085 | TA-45 | axiam-csharp-sdk Axiam.Sdk/Auth/DpopVerifier.cs:342 records the proof jti until exactly iat + leeway, while the freshness check is inclusive and the store reads its own later clock. A captured proof could be accepted again at the very end of the window (RFC 9449 section 11.1). Java adds a 5 s REPLAY_MARGIN (DpopVerifier.java:63,333) and Kotlin has one too; port it. Source review only. |
| N-086 | TA-46 | Java, Kotlin and C# decide whether a caller-built request may carry the session by comparing the host only, not scheme and port (SessionState.isBaseHost, IsForeignHost), although docs say same-origin. Compare the full origin as Java NoResend.sameOrigin does. |
| N-087 | TA-46 | PHP guards (Laravel AxiamMiddleware, Symfony AxiamAuthSubscriber) decide the CSRF-safe method from getMethod(), which honours a _method override, so a POST with _method=GET skips the token check. The route is then matched as GET and server cookies are SameSite=Strict, so no bypass was shown. Also require the real method to be safe (OWASP ASVS 5.0 V3.5). |
| N-088 | TA-46 | PHP AccessEnforcer::UUID_PATTERN has no D modifier, so an id with a trailing newline passes the local check; the server refuses it. Add D. |
| N-089 | TA-46 | Symfony AxiamAccessAttributeListener enforces nothing when a controller cannot be reflected, where the Laravel equivalent denies. Deny or log in Symfony too. |
| N-090 | TA-46 | PHP attribute guards read the method and the class, not parent classes; state this next to the attribute documentation. |
| N-091 | TA-44 | axiam-c-sdk/src/client.c:1442 and :1533 return err->kind without a NULL check, unlike the rest of the SDK: axiam_login_opaque() with err == NULL crashes when login/start fails, for example with a 404 (observed,; the enrollment line has the same code and was not run. client.h does not say whether err may be NULL. |
| N-092 | TA-44 | axiam-c-sdk/src/json_build.c add_check_fields ignores allocation failures of cJSON_AddStringToObject, so under memory exhaustion an access check could be sent without its scope or subject_id; fail the call instead. |
| N-093 | TA-44 | axiam-c-sdk/src/client.c axiam_batch_check does not zero out_results before parsing: a 2xx answer with fewer results than asked returns AXIAM_OK and leaves the remaining entries uninitialised. Zero them so that unread entries say denied. |
| N-094 | TA-44 | axiam-c-sdk/src/transport_curl.c frees the client private key after a plain memset, which a compiler may remove; use axiam_secure_zero as elsewhere in the SDK. |
| N-095 | TA-28 | RFC 8707 / RFC 9700 section 2.3: refresh does not re-check the bound resource against the client allowed_resources (token.rs:3518, resource.rs resolve_bound), so withdrawing an audience does not affect outstanding refresh tokens, unlike a withdrawn scope. A code comment records this as deliberate; the operator documentation does not mention it. |
| N-096 | TA-08 | RFC 9700 section 4.14.2: two concurrent redemptions of one refresh token refuse the loser, but that second use is neither recorded as a replay nor revokes the family (token.rs, retirement NotFound branch). |
| N-097 | TA-08 | The bulk refresh-token revocations are not retried on a datastore write conflict; a conflict with a concurrent rotation would leave the replay response at revocation_failed, which is audited (oauth2_refresh_token.rs). |
| N-098 | TA-28 | RFC 7591 section 5: the DCR policy lookup checks that the tenant exists but not that it accepts principals, so a suspended tenant can still take registrations (handlers/dcr.rs effective_policy). |
| N-099 | TA-02 | ProfileClaims lets a self-written metadata.scim value win over metadata.oidc, which directory sync writes, so a managed user can assert another display name, picture or locale to relying parties and SAML SPs. No code treats these as identity keys, but managed accounts should have read-only provisioned profile fields. |
| N-100 | TA-02 | user.pre_update: when the request carries no metadata, a reactor patch to a metadata.* key builds a new object and the repository replaces the stored one with it, dropping metadata.scim.externalId and other keys. Merge into the stored object instead. |
| N-101 | TA-02 | SCIM, directory and REST writers replace the whole metadata object from an earlier read, so concurrent writers can lose each other's keys. Write only the sub-keys that change. |
| N-102 | TA-02 | SCIM userName eq compares exactly although RFC 7643 section 4.1.1 defines userName as case-insensitive, and uniqueness is on the raw value, so case variants of one name can become separate accounts. |
| N-103 | TA-01 | Outbound SCIM sends a self-changed, unverified address to downstream targets, as userName too when user_name_from is email. Consider holding the address until it is verified. |
| N-104 | TA-20 | DATA-ISOLATION-AND-LIFECYCLE.md, Stale authorization and derived copy use: crates/axiam-db/src/session_validation_cache.rs has no generation check, so a session read that began before a logout can insert its positive answer after the logout's drop and be served for up to the TTL (5 s default) on the same replica. The module text, boot.rs and docs/deployment/README.md say revocation on a single replica is immediate. Reuse the decision cache's generation, or correct the text. |
| N-105 | TA-20 | DATA-ISOLATION-AND-LIFECYCLE.md, Stale authorization and derived copy use: in crates/axiam-db/src/session_validation_cache.rs, removal leaves the key in the stripe's order queue and re-insertion adds another; slots are popped only when live entries exceed the stripe limit, so the queue grows slowly with session churn. Compact it as the decision cache does. |
| N-106 | TA-28 | DATA-ISOLATION-AND-LIFECYCLE.md, Stale authorization and derived copy use: gRPC UserService.GetUser and ReactorAdminService do not look at audience or sub_kind. The project has accepted that service-account tokens reach them (claude_dev/security-analysis-2026-08-02.md 19.5, 23.5), but that record discusses device tokens and four services. A user token narrowed to axiam:m2m by RFC 8693 exchange, which REST refuses everywhere and ValidateCredentials refuses too, also passes with the user's full RBAC. Refuse aud axiam:m2m with sub_kind other than service_account on those two services; the reactor service's module text says decisions are identical on both transports. |
| N-107 | TA-20 | DATA-ISOLATION-AND-LIFECYCLE.md, Stale authorization and derived copy use: the reactor routing table in crates/axiam-amqp/src/reactor/gate.rs can be refilled by a load that began before an invalidation, so a deleted reactor may be dispatched to for up to 5 s on the replica that deleted it. A generation check closes it. |
| N-108 | TA-32 | Dead-letter lines keep the full client address even with AXIAM__AUDIT__MINIMISE on: minimisation runs inside SurrealAuditLogRepository::append (audit.rs:593, :611) on a copy, while loss.rs records the original entry. The erasure scrub does not reach that file either. Apply the minimisation before dead-lettering. |
| N-109 | TA-27 | audit_consumer.rs records the nonce (line 277) before the append (line 337). An event dead-lettered because the append failed is refused as a replay when it is replayed within the freshness window. |
| N-110 | TA-32 | Dead-letter rows of the system partition carry no organization when the channel is full, so after a replay no API caller can read them (documented in PendingAuditOrganization). |
| N-111 | TA-42 | CONTRACT section 22.2 has reactors verify by re-serializing the event, which section 8 no longer allows for the authorization messages. Genuine events are refused when the payload holds certain values: PHP for U+2028 in a string and for 1.0 or 1e-7, TypeScript for 1.0 and integer-like object keys, Python for 1e-7. A user can put these in their own metadata through PUT /api/v1/users/{own id}. The effect is that the caller's own update is refused under the default fail_closed, or skips the hook under fail_open, which docs/admin/reactors.md already limits to optional hooks. Verify over the received bytes instead. |
| N-112 | TA-42 | axiam-csharp-sdk/Axiam.Sdk/Reactor/ReactorProtocol.cs:216 uses ToJsonString() with the default encoder, which by the SDK's own note in Amqp/Hmac.cs escapes non-ASCII text and & < > '. Events for a username such as one with an accent would then fail verification, and replies with such a reason would be refused by the server. Not run here (no .NET toolchain). |
| N-113 | TA-42 | axiam-typescript-sdk/src/amqp/reactor/runtime.ts:595 registers no 'error' listener on the connection or channel, unlike authzRequester.ts:475 and :479; an emitted error without a listener ends a Node process. |
| N-114 | TA-42 | axiam-rust-sdk reactor runtime: a panic in the synchronous part of a handler closure happens before catch_unwind is applied to its future; call the closure inside the guarded block. |
| N-115 | TA-42 | axiam-swift-sdk/Sources/AxiamSDK/Reactor/ReactorRuntime.swift serves deliveries one at a time and does not bound the handler by timeout_ms, so one slow handler delays later events past their windows. |
| N-116 | TA-48 | CONTRACT 20.2 rule 1: UMA Protection API calls take an explicit PAT, but a signed-in client replaces it with its own session token in Java (rest/AuthInterceptor.java, the Authorization header is set whenever a session token is held), Kotlin (internal/AuthHeaderInterceptor.kt line 93) and C# (Rest/AxiamHttpMessageHandler.cs ApplyHeaders); a 401 replay does the same in Java and C#. The server refuses such a token with 403, so it fails closed, but UMA does not work in a signed-in client. The Rust client sends the PAT with its session cookies, and the server reads the cookie first. Keep a caller-set Authorization header, send no session cookie, and test while signed in. The C++ SDK already sends these calls without a session. |
| N-117 | TA-43 | CONTRACT 34.2 P6: in the C# (SsfReceiver.cs line 535), Kotlin (SsfReceiver.kt line 422) and Swift (SsfReceiver.swift line 718) receivers, an unknown-kid refetch opens the one-minute limit before the fetch. If the caller is cancelled, no keys arrive but the limit stays open, and a SET signed with a newly published key is refused as invalid_key, a final verdict. It needs an application that passes request cancellation to verifySet and does not check the push Authorization header first, plus a key rotation within the cache lifetime. Known in Go with a wider effect. Fetch in a detached task, as Rust does, or undo the limit on cancellation. |
| N-118 | TA-43 | CONTRACT 34.2 P1: ssf.poll in C# (SsfReceiver.cs, the catch filter that excludes OperationCanceledException) and Kotlin (SsfReceiver.kt line 270) records SETs one by one and rethrows a cancellation. SETs already recorded in the batch are not returned, the next poll reports them as replayed, and the README tells the application to acknowledge those, so the event is lost. Swift returns the recorded events with the interruption. Return them, or judge the whole batch before recording as Java and Rust do. |
| N-119 | TA-43 | CONTRACT 10.4 rule 2: all seven SDKs of this unit fetch the revocation feed inside the request that finds it stale. The Rust doc comment of is_revoked says it never blocks on the network, which is not so. Poll in the background or correct the text. |
| N-120 | TA-43 | CONTRACT 34.2 P6: the Swift SSF receiver has no single flight across the await in key(for:), so parallel SETs on an empty or expired cache each fetch the JWKS. Join one fetch, as JwksVerifier.swift does. |
| N-121 | TA-49 | Java AxiamClient.ssoComplete and completeFederationSession do not call ensureOpen() before beginSignIn(): a federation sign-in started after close() is sent and adopted on a closed client. |
| N-122 | TA-49 | C# AxiamHttpMessageHandler checks the session pin before it attaches the credentials; check again afterwards, as its replay path does. |
| N-123 | TA-49 | Python login_opaque (sync and async) sends login/finish, or the password of the optional-mode fallback, without checking that a logout has not overtaken the sign-in; adoption is refused later, but the request goes out. Java and C# check first. |
| N-124 | TA-49 | Rust login_opaque does not call ensure_open() before login/start, so a closed client still sends one request. |
| N-125 | TA-40 | Add to CONTRACT section 9's required tests: refresh of A in flight, login B, logout, A's refresh succeeds; the logout must name B. |
| N-126 | TA-26 | RFC 7517 section 4.2: jose::candidate_keys does not read a registered key's use or key_ops, so a key published as use=enc can verify a client assertion or a signed CIBA request. |
| N-127 | TA-28 | RFC 9449 section 11.1: a DPoP proof's jti has no length limit of its own (dpop.rs), while a signed CIBA request's jti is capped; the value is stored in the replay table. The request header limit is the only bound. |
| N-128 | TA-19 | The console never calls withdrawScopeConsent or listConsents: PrivacyPage.tsx has no consent list or withdraw control, although messages.ts:163 and gdpr-compliance.md:669 send the user to Privacy & Data. Today a withdrawal is possible only through the API (GDPR Art. 7(3)). |
