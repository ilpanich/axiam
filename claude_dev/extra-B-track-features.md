# Extra B-Track Features — X1–X6 (formerly "deferred" B6 items, now scheduled)

> Prepared 2026-08-07; X6 added 2026-08-12 from issue
> [#302](https://github.com/ilpanich/axiam/issues/302) per operator
> decision. Extends
> [`improvement-after-run5-benchmark.md`](improvement-after-run5-benchmark.md):
> the five items its §B6 recorded as deferred are hereby activated as
> tasks X1–X5, per operator decision. Same conventions as the parent
> plan: every task carries detailed instructions, required tests / docs
> / examples, acceptance criteria, and the cheapest-adequate model
> recommendation (Opus 5 vs Sonnet 5). The parent plan's guiding
> constraints (security ≥ current posture, performance within ±2% on
> untouched hot paths, low resource footprint) apply verbatim.
>
> Operator-pinned requirements honored below:
> - **X1** (Actions-style scripting) is built as **AMQP-wired external
>   actors** implementable in any SDK language, with SDK runtime
>   support + code + examples + docs across the SDK fleet, and a DB
>   configuration section. Feature name chosen here: **Reactors**.
> - **X5** (FAPI) prepares for the certification tests **and** includes
>   the ready-to-send **fee-waiver letter to the OpenID Foundation**
>   (§X5.4).

Cross-plan dependencies (why the waves at the end look the way they do):

| Needs first | From parent plan |
|---|---|
| X1 production guidance | A6 (AMQP TLS) — actors talk to the broker across trust boundaries |
| X2 policy evaluation | B1 (deny-override) — UMA decisions must respect deny rules |
| X4 | B3 (token exchange core) — X4 extends its grant |
| X5 certification run | B5 (PAR, logout triad) — FAPI 2.0 requires PAR |

---

## X1 — **Reactors**: AMQP-native extension actors (Zitadel-Actions parity, done the AXIAM way)

**Positioning.** Zitadel Actions embed user JavaScript in the IAM
process; Keycloak SPIs load user JARs into the JVM. Both put third-party
code inside the security kernel. AXIAM's variant keeps the kernel
closed: a **Reactor** is an external process, written in **any SDK
language**, that subscribes to well-defined hook events on the AMQP bus
and answers back (veto / mutate / observe) under a signed,
timeout-bounded, field-allow-listed protocol. This is both the safer
design and the one AXIAM's stack is already shaped for (RabbitMQ is in
every deployment; contract §8 HMAC + replay protection already secures
the bus; A6 adds transport TLS).

**Name.** `Reactors` (an actor that *reacts* to bus events). Wire
prefix `axiam.reactor.*`, DB table `reactor`, SDK helper family
`reactor_*`. Consistent, grep-able, not overloaded by Zitadel
("Actions") or Keycloak ("SPI", "Authenticators").

### X1.1 Event model

Two hook classes, declared per event in one server-side registry
(`crates/axiam-amqp/src/reactor/events.rs`, single source of truth
exported into docs and the SDK contract):

1. **Interceptors** (synchronous request/response; can veto or mutate
   within an allow-list). v1 set — deliberately small:
   - `token.pre_issue` — enrich/veto token issuance. Mutable fields:
     **custom claims under the `ext.` namespace only**; standard claims
     (`iss`, `sub`, `aud`, `exp`, `iat`, `nbf`, `jti`, scopes) are
     immutable to reactors. Veto ⇒ `invalid_grant` with audited reason.
   - `login.post_auth` — after credentials verify, before session
     issuance: veto (fraud/geo checks) or require step-up
     (`require_mfa`). Cannot mutate identity fields.
   - `user.pre_create`, `user.pre_update` — validate/normalize
     profile fields (mutable: profile attributes only, never
     credentials, tenant, or role fields).
   - `grant.pre_assign` — veto role/permission assignments (four-eyes
     workflows). Veto-only, no mutation.
   - **Explicitly NOT hookable in v1:** `authz.check` and every other
     hot-path decision (the 1 000–12 000 req/s paths from the
     benchmark matrix). A reactor round-trip is milliseconds; the
     check path budget is microseconds. Recorded in docs as a design
     decision with the benchmark numbers as rationale.
2. **Listeners** (async, fire-and-forget observation): every event the
   webhook system emits is also publishable to the reactor exchange
   (`mode: listen`). Listeners never block, never reply, and exist so
   an actor can maintain state without polling. (Webhooks remain the
   HTTP-push alternative; docs get a "webhook vs listener reactor"
   table.)

### X1.2 Wire protocol (contract §16, normative)

- **Topology:** topic exchange `axiam.reactor.events`; routing key
  `<tenant_id>.<event>` (e.g. `t_123.token.pre_issue`). Each reactor
  registration materializes a server-declared, durable, per-reactor
  queue `axiam.reactor.q.<tenant_id>.<reactor_id>` bound to its
  subscribed patterns — actors consume, they never declare topology.
  Replies go to a direct reply queue named in `reply_to`, correlated by
  `correlation_id` (standard AMQP RPC), consumed by the server.
- **Message security:** contract §8 v2 HMAC applies **in both
  directions** — the server signs events with the tenant signing key;
  the reactor signs replies with the same key; nonce + `issued_at`
  replay protection verbatim. An unsigned or stale reply is discarded
  as if timed out. A6's TLS requirement applies to actor connections in
  production.
- **Reply schema (interceptors):**
  `{ decision: "allow" | "deny" | "mutate", reason?, patch?, require_mfa? }`
  where `patch` is a flat map validated against the **per-event mutable
  field allow-list** (unknown or forbidden field ⇒ the entire reply is
  rejected and the failure policy applies — no partial application).
- **Timeouts & failure policy:** per-registration `timeout_ms`
  (default 500, hard max 5 000) and `failure_policy`:
  `fail_closed` (deny the underlying operation) or `fail_open`
  (proceed as if `allow`). **Defaults pinned by hook class:**
  veto-capable security hooks (`login.post_auth`, `grant.pre_assign`)
  default `fail_closed`; enrichment hooks (`token.pre_issue` claim
  additions) default `fail_open` *for the mutation* but a configured
  veto reactor on the same event stays `fail_closed`. Every timeout is
  audited and surfaced as a metric.
- **Ordering / multiplicity:** multiple interceptor reactors on one
  event run **sequentially in registration priority order**, each
  seeing the prior patch (documented, deterministic); total event
  budget = min(sum of timeouts, 5 000 ms). Deny short-circuits.

### X1.3 DB configuration (SurrealDB)

New tenant-scoped table `reactor` via `axiam-core` model +
`axiam-db` repository (indexed on `(tenant, enabled)` with the standing
`EXPLAIN` CI guard):

```
reactor {
  id, tenant, name, description,
  events: [string],           // patterns from the registry only (validated)
  mode: "intercept" | "listen",
  priority: int,              // interceptor ordering
  timeout_ms: int,            // ≤ 5000
  failure_policy: "fail_open" | "fail_closed",
  enabled: bool,
  created_at, updated_at, last_seen_at,  // last consumed heartbeat
}
```

REST CRUD under `/api/v1/reactors` (new handler module, OpenAPI'd,
admin-permission-gated), gRPC admin service addition, and a frontend
page (folds into parent-plan C4: list + editor + per-reactor health
showing `last_seen_at`, recent timeouts/vetoes from audit). Reactor
create/update/delete fires the existing cache-invalidation hooks so the
server's in-memory routing table refreshes within the measured 262 ms
event-path contract.

### X1.4 Server-side dispatch

New module `crates/axiam-amqp/src/reactor/` (dispatcher + reply
correlator on the existing `AmqpManager` connection, reusing the
publisher-confirm and DLQ conventions; interceptor calls exposed to
`axiam-auth`/`axiam-oauth2` via a small `ReactorGate` trait in
`axiam-core` so those crates stay broker-agnostic). Per-tenant
concurrency cap on in-flight interceptions (default 64) so a slow actor
cannot exhaust the token path; breach ⇒ failure policy applies
immediately (documented as back-pressure semantics).

### X1.5 SDK support (all 11 repos; contract §16)

- **Full reactor runtime** — the eight managed-runtime SDKs (rust,
  typescript, python, java, kotlin, csharp, go, php): a
  `reactor_serve(config, handlers)` helper (per-language naming per
  contract §1 conventions) that connects (TLS per A6, §6 policy),
  consumes the reactor queue, verifies §8 HMAC + replay, decodes the
  event, dispatches to a user-supplied handler
  (`fn(event) -> Allow | Deny(reason) | Mutate(patch)`), signs and
  publishes the reply, and handles reconnect/heartbeat
  (`last_seen_at`). Graceful shutdown drains in-flight events.
- **Deferred runtimes** (swift, c, cpp — a §8 AMQP carve-out of their own;
  the §12.6 deferral this once rode alongside was lifted in contract 1.11):
  no bundled runtime in v1 (no maintained AMQP client we
  are willing to vendor on embedded targets); they get the **normative
  wire-protocol chapter** so integrators can hand-roll, plus a C++
  example against a commonly-used AMQP library as a non-normative
  sample. Revisit after demand.
- **Examples (each runtime SDK, in `examples/reactor/`):** the same
  canonical scenario everywhere so docs can cross-link: *"enrich
  `token.pre_issue` with a `ext.department` claim fetched from an HR
  lookup, and veto logins from embargoed regions on
  `login.post_auth`."* CI-smoke-run against the compose stack like all
  parent-plan F3 examples.
- **Docs per SDK:** a "Writing a Reactor" page (runtime setup, handler
  contract, failure-policy implications, idempotency note for
  listeners).

### X1.6 Tests, bench, acceptance

- Server: dispatcher unit tests (timeout, malformed/unsigned/stale
  reply, forbidden patch field, priority chaining, deny short-circuit,
  concurrency-cap breach, DLQ on listener poison); integration test
  with a real containerized reactor (rust example) through RabbitMQ;
  invalidation test (registry update visible ≤ TTL).
- Contract: §16 conformance checklist (verify-sign round-trip vectors
  added next to the §8 fixtures in
  `crates/axiam-amqp/tests/fixtures/`).
- Bench: one labeled cell — `oauth2_client_credentials` with a no-op
  `token.pre_issue` interceptor attached — published honestly as "the
  cost of hooking token issuance" (expected: + one AMQP RTT ≈ 1–3 ms
  p50 on the bench box). Hot-path cells must show **zero** delta with
  reactors configured on other events (routing is a hash lookup).
- Acceptance: example reactor runs from all eight runtime SDKs against
  the e2e stack; failure-policy matrix behaves as pinned; audit trail
  complete.

**Model: Opus 5** for §X1.1–X1.4 (event registry semantics, wire
protocol + contract §16 text, dispatcher — third-party code influencing
token contents is the most security-sensitive surface in this document)
· **Sonnet 5** for the eight-SDK runtime fan-out, CRUD/UI, examples,
docs (contract §16 pins everything). F4 security review mandatory.

---

## X2 — UMA 2.0 permission tickets (Keycloak authorization-services parity)

**Scope decision (mine).** Implement the **UMA 2.0 Grant** and the
**Federated Authorization** resource/permission APIs on top of the
existing RBAC engine; **defer interactive claims-gathering** (the
`request_submitted` / redirect dance) to v2 — it is rarely exercised by
API-to-API consumers and Keycloak deployments overwhelmingly use the
non-interactive path. Party-to-party sharing UIs are likewise deferred.

**Instructions.**

1. **Endpoints** (new module in `axiam-oauth2`, discovery at
   `/.well-known/uma2-configuration`):
   - **Resource registration API** (`/uma2/rreg/resource_set`,
     PAT-protected — a Protection API Token is an ordinary AXIAM access
     token carrying the new `uma_protection` scope): CRUD mapping 1:1
     onto the existing `resources` table + `resource_scopes` from the
     scopes model; the UMA `_id` is the AXIAM resource id — **no
     parallel resource store**.
   - **Permission API** (`/uma2/perm`): resource-server posts the
     (resource, scopes) tuples it requires → server mints a
     **permission ticket**: tenant-scoped SurrealDB record, single-use,
     TTL 60 s (config), opaque 256-bit handle. Indexed, `EXPLAIN`-guarded.
   - **Token endpoint**: `grant_type=urn:ietf:params:oauth:grant-type:uma-ticket`
     with `ticket` (+ optional `claim_token` restricted to **AXIAM
     access tokens only** in v1). Evaluation: resolve the requesting
     party from the presented token, run the tickets' (resource, scope)
     pairs through **the existing authz engine** (deny-override aware
     once B1 lands — a deny rule must veto an RPT exactly as it vetoes
     a live check), and on success issue an **RPT**: a standard AXIAM
     access token carrying a `permissions` claim
     (`[{resource_id, resource_scopes, exp}]`). Partial grants:
     follow the spec — deny the ticket, return `need_info`-less
     `access_denied` in v1 (no claims gathering).
   - **RPT introspection**: extend the existing RFC 7662 endpoint to
     include the `permissions` array for RPTs (Keycloak-compatible
     shape, eases migration).
2. **Semantics to pin in code comments + docs:** RPT lifetime =
   min(subject token remaining, configured max, 300 s default);
   tickets are single-use and bound to the requesting resource-server
   client_id; RPTs are **not** refresh-tokenable in v1 (re-run the
   grant); revocation via the normal token paths + decision-cache
   invalidation contract.
3. **Rate limiting:** `/uma2/perm` and the uma-ticket grant join the
   machine-endpoint family (A1's fixed buckets) with their own flood
   scenario (parent E4).
4. **SDK support** (contract §17, fan-out via parent D6): resource
   registration + permission-ticket helpers for the resource-server
   side (`uma_register_resource`, `uma_request_ticket`,
   `uma_exchange_ticket`), and middleware sugar: on 403, emit the
   `WWW-Authenticate: UMA` challenge with a fresh ticket (spec §3.2),
   client-side helper consumes it. Examples: one resource-server +
   client pair per flagship SDK (rust, typescript, python, java, go).
5. **Frontend:** none beyond existing resource/scope pages (UMA reuses
   them); add a read-only "UMA" badge on resources registered via the
   Protection API (provenance field).

**Tests.** Grant-flow integration tests (happy path, expired ticket,
reused ticket, wrong client, deny-rule veto, scope subset/superset);
introspection shape test against a recorded Keycloak RPT introspection
fixture (compat check); property test: an RPT can never carry a
(resource, scope) pair the live engine would deny at mint time.

**Docs.** "UMA 2.0 in AXIAM" concept page (what maps onto what — one
table), resource-server how-to, Keycloak-migration notes.

**Acceptance.** The five-SDK example pair runs e2e; conformance against
the UMA 2.0 Grant + FedAuthz spec sections listed in the design header;
deny-override veto test green (post-B1).

**Model: Opus 5** for the grant/ticket semantics + engine integration
(step 1 token-endpoint logic and step 2 pinning — authorization
issuance again) · **Sonnet 5** for rreg CRUD, introspection extension,
SDK helpers, docs, examples.

---

## X3 — WebAuthn attestation policy enforcement (FIDO Metadata Service)

**Current state.** `axiam-auth` uses `webauthn-rs` 0.5; registration
accepts authenticators without attestation-metadata policy (the code
notes attestation metadata as future work). Enterprises need "only
FIDO-certified / non-revoked / explicitly-allowed authenticators may
register".

**Instructions.**

1. **MDS3 ingestion** (new module in `axiam-pki` — it is a
   trust-anchor/certificate concern, and the crate already owns CA
   handling): fetch the FIDO Alliance MDS3 BLOB (JWT), verify its
   signature chain against the **vendored FIDO root certificate**
   (pinned in-repo with an update procedure documented — never fetched
   dynamically), parse via the `fido-mds` crate (same author/ecosystem
   as webauthn-rs; evaluate once — if unmaintained, parse the JWT
   payload directly, schema is stable), store parsed entries in a
   server-global (not tenant) SurrealDB table keyed by AAGUID with the
   BLOB `no.` (serial) and `nextUpdate`. Refresh: weekly background
   job + admin-triggered endpoint; **offline deployments** ship the
   vendored BLOB snapshot from the release image and log staleness
   past `nextUpdate` (never hard-fail on staleness — policy decides).
   All outbound fetch goes through the existing SSRF guard patterns
   (`axiam-federation/src/ssrf.rs` — lift the helper to a shared crate
   or duplicate the checks; do not skip them).
2. **Per-tenant policy** (extends tenant WebAuthn config in
   `axiam-auth/src/config.rs` + tenant settings storage):
   ```
   webauthn_attestation_policy {
     mode: "none" | "indirect" | "direct_required",
     require_fido_certified: bool,          // any certification level
     min_certification: option<enum>,       // L1 | L1+ | L2 | L3
     allowed_aaguids: [uuid] | null,        // null = all except blocked
     blocked_aaguids: [uuid],
     block_revoked_status: bool (default true),  // MDS status REVOKED /
                                                 // USER_KEY_*_COMPROMISE
     unknown_aaguid: "allow" | "deny" (default allow when mode=none,
                                       deny when direct_required)
   }
   ```
3. **Enforcement at `finish_registration`:** request attestation
   conveyance per `mode`; resolve AAGUID → MDS entry; apply the policy
   table above; verify the attestation chain against the MDS-provided
   attestation roots via webauthn-rs's attestation-CA-list support.
   Denials return a distinct, user-actionable error ("this security key
   model is not permitted by your organization") and are audited with
   AAGUID + reason. **Existing credentials are never auto-revoked** on
   policy change: ship an admin **compliance report** endpoint + UI
   panel (list credentials violating current policy, with per-credential
   admin revoke) — policy is enforced at registration time; retroactive
   enforcement is a human decision.
4. **Frontend (with parent C1/C4):** policy editor in tenant security
   settings (mode, toggles, AAGUID pickers with MDS-sourced friendly
   names); credential lists gain authenticator model names/icons from
   MDS metadata (nice UX win for free); compliance report panel.
5. **Passkey caveat, documented prominently:** consumer passkey
   providers (iCloud Keychain, Google Password Manager) return
   `none`-attestation by design; `direct_required` policies will block
   them. The docs must present the trade ("hardware-key-only
   enterprise posture" vs "passkey-friendly consumer posture") and the
   default stays `mode: none` — current behavior unchanged unless
   opted in.

**Tests.** BLOB verification vectors (valid chain, broken chain, stale
`nextUpdate`); policy matrix unit tests (every field × allow/deny
outcome, incl. unknown AAGUID and revoked status); registration
integration tests with recorded attestation objects (YubiKey direct
attestation fixture, packed/none formats); compliance-report test.

**Docs.** Admin guide "Authenticator policies" (incl. the passkey
caveat + MDS refresh/air-gap operations); threat-model update.

**Acceptance.** A `direct_required + require_fido_certified` tenant
rejects a none-attestation registration and accepts the YubiKey
fixture; default-config tenants behave exactly as today (regression
suite green untouched).

**Model: Sonnet 5** (webauthn-rs and the MDS ecosystem do the
cryptographic heavy lifting; policy semantics are pinned above) — with
the BLOB-chain verification and enforcement diff included in the **F4
Opus 5 security review**.

### X3 implementation notes (established 2026-08-08, before starting)

Two questions decide how expensive this task is. Both are now answered
against the pinned dependency tree rather than assumed, so the
implementation does not have to discover them halfway through an auth
migration.

**1. There is no credential-storage migration. This was the big risk.**

`finish_attested_passkey_registration` returns `AttestedPasskey`, not
`Passkey`, which reads like a change of stored shape for every existing
credential. It is not. In `webauthn-rs` 0.5.5 (`src/interface.rs`) both
types are newtypes over the *same* inner `Credential`:

```rust
pub struct Passkey         { pub(crate) cred: Credential }
pub struct AttestedPasskey { pub(crate) cred: Credential }
```

Both derive `Serialize`/`Deserialize` with no container attributes, so
they serialize to identical JSON (`{"cred": …}`), and the crate ships
`impl From<AttestedPasskey> for Passkey`. So:

- the attested path converts its result to `Passkey` and writes the
  existing encrypted `passkey_json` column unchanged;
- `start_authentication` / `finish_authentication` keep using the
  `Passkey` API for attested and non-attested credentials alike;
- **no schema migration, no dual-format read path, and no window in
  which some credentials are unreadable.**

Attestation therefore changes only the *registration* ceremony, which is
exactly what the policy is about. Note the one behavioural difference the
crate documents: attested keys always enforce user verification.

The `attestation` feature this needs is in `webauthn-rs`'s **default**
feature set and the workspace does not set `default-features = false`, so
`start_attested_passkey_registration` is already compiled in — same
situation as A6's rustls backend. `webauthn-attestation-ca` is already in
`Cargo.lock` transitively.

**2. The vendored trust anchor is GlobalSign Root CA – R3, and its
fingerprint is verifiable.**

The MDS3 BLOB's signing chain roots in GlobalSign Root CA – R3. Fetched
from `https://secure.globalsign.com/cacert/root-r3.crt`, it presents:

```
subject = OU = GlobalSign Root CA - R3, O = GlobalSign, CN = GlobalSign
SHA-256 = CB:B5:22:D7:B7:F1:27:AD:6A:01:13:86:5B:DF:1C:D4:
          10:2E:7D:07:59:AF:63:5A:7C:F4:72:0D:C9:63:C5:3B
```

which matches the long-published fingerprint for that root. Vendoring it
is therefore defensible on evidence rather than on a single unverified
download, and **the documented update procedure must pin that SHA-256**:
re-fetching the file is not the check, matching the digest is. This
matters more than usual here — the vendored certificate is the root of
trust for every attestation decision the policy makes, so a swapped
anchor silently converts "only FIDO-certified authenticators" into "any
authenticator whose attestation an attacker can mint".

**3. What is genuinely blocked in a sandbox.** The registration
integration tests need *recorded attestation objects* — the plan names a
YubiKey direct-attestation fixture plus packed/none formats. Those must
come from real hardware or a vendor-published test vector; they cannot be
synthesized, and a test that fabricates them would assert the code
against its own assumptions. Either capture them from a device or lift
them from `webauthn-rs`'s own test corpus, and say in the test which.

---

## X4 — External-IdP token exchange (RFC 8693, cross-domain)

**Positioning.** Parent-plan B3 ships token exchange for **AXIAM-issued**
subject tokens. X4 extends the same grant to accept subject tokens from
**trusted external IdPs** — the "accept a partner's Entra/Okta/Keycloak
token at the mesh edge, emit a scoped AXIAM token" enterprise pattern.
Strictly gated on B3.

**Instructions.**

1. **Trust configuration, per federation provider** (extends the
   existing `axiam-federation` OIDC provider records — reuse
   `discovery_cache`/`jwks_cache`/`ssrf` infra, no new fetch paths):
   `token_exchange { enabled: false (default), accepted_audiences:
   [string] (non-empty required), subject_mapping: "linked_only" |
   "jit_provision" (default linked_only), scope_map: { external claim/
   scope → AXIAM scopes } (deny-by-default: unmapped ⇒ dropped),
   max_token_age_secs }`.
2. **Validation pipeline** for `subject_token_type=…:jwt` with an
   external `iss`: issuer must exactly match an enabled provider;
   signature via cached JWKS (existing kid-retry rollover behavior);
   `exp`/`iat`/`nbf` with bounded skew; `aud` ∩ `accepted_audiences`
   non-empty; token age ≤ `max_token_age_secs`. Subject resolution via
   the existing federated-identity link (`iss`+`sub` → AXIAM user);
   unlinked ⇒ reject (or JIT-provision when explicitly configured —
   reuses the federation JIT path, audited as such).
3. **Security invariants (pinned, tested):**
   - **No transitive exchange:** tokens minted by any exchange carry a
     provenance claim (`ext_exchange: {iss}` alongside B3's `act`);
     the grant rejects subject tokens bearing it — an exchanged token
     can never be re-exchanged, ours or theirs.
   - **Never widen:** requested scopes ⊆ scope_map output ⊆ the
     resolved user's actual permissions at mint time (the engine is
     consulted; deny-override applies post-B1).
   - External **refresh/ID tokens are rejected** as subject tokens
     (access tokens / assertion-style JWTs only, by `typ`/claims
     shape); `actor_token` from external issuers unsupported in v1.
   - Lifetime = min(subject remaining, provider max, B3 configured
     max). Every exchange audited with full provenance.
4. **Ops surface:** provider config CRUD already exists — extend DTOs +
   frontend federation pages (parent C4) with the `token_exchange`
   block; discovery metadata unchanged (grant already advertised by
   B3).
5. **SDK:** B3's `oauth2_token_exchange` helper already carries the
   parameters; contract gains a short §15 addendum (external subject
   tokens: what to pass, which errors mean "issuer not trusted") — no
   new per-SDK surface. One example (typescript + go): partner-token →
   AXIAM-token at an API gateway.

**Tests.** Validation-pipeline matrix (each invariant violated in
isolation ⇒ specific error); JWKS rollover mid-flight; JIT on/off;
transitive-exchange rejection both directions; scope-map property test
(output scopes ⊆ map range ∩ user permissions); fixtures with tokens
minted by a real Keycloak container in the e2e suite (cross-vendor
proof).

**Docs.** "Federated token exchange" guide (trust-config walkthrough,
threat notes: why deny-by-default scope maps, why no transitivity);
threat-model update.

**Model: Opus 5** for steps 2–3 (a cross-domain trust boundary; a
plausible-but-wrong validation order here is a cross-tenant/cross-org
privilege escalation) · **Sonnet 5** for config CRUD/DTOs, frontend,
example, docs. F4 review mandatory.

---

## X5 — FAPI 2.0 certification: readiness, conformance harness, and the OIDF fee-waiver letter

**Target.** **FAPI 2.0 Security Profile (Final)** certification for
AXIAM as an OpenID Provider (the current certifiable FAPI profile;
FAPI 1.0 Advanced remains available but new certifications should
target 2.0). Message Signing (JARM etc.) is a separate optional
certification — explicitly out of scope for this pass.

### X5.1 Gap analysis (grounded in the current tree)

Verified present: authorization code + PKCE, refresh rotation, EdDSA
JWTs, TLS 1.3 stack, mTLS listener (p3 profile), PAR planned in
parent-plan B5. Verified **absent** (grep of `axiam-oauth2`/
`axiam-auth`): `private_key_jwt` client auth, mTLS **client** auth for
the token endpoint (`tls_client_auth`/`self_signed_tls_client_auth`),
sender-constrained access tokens (no `cnf` claim anywhere), DPoP, RFC
9207 `iss` authorization-response parameter. FAPI 2.0 requires, beyond
what B5 delivers:

| Requirement | Status | Work |
|---|---|---|
| PAR, mandatory for FAPI clients | B5 (parent) | gate `require_par` on the FAPI client profile |
| Client auth: `private_key_jwt` **or** mTLS | **both landed** | **Both families complete.** mTLS: both RFC 8705 methods (`tls_client_auth` matching a registered subject DN / SAN, `self_signed_tls_client_auth` matching a registered `x5t#S256`). `private_key_jwt` (RFC 7523 §2.2 / OIDC Core §9): registered `jwks` **or** `jwks_uri` (RFC 7591 §2 — exactly one), signature verified under the *registered* key with `alg` taken from the key rather than the header, `iss`/`sub`/`aud`/`exp` enforced per RFC 7523 §3, and a single-use `jti` decided by a `UNIQUE` index violation. `jwks_uri` is fetched through `axiam_federation::jwks_cache::JwksCache` — the same TTL, stale-while-revalidate and SEC-054 SSRF guard a federated IdP's JWKS goes through, because it is the same threat surface. §X5.4's letter covers both variants |
| Sender-constrained tokens: mTLS certificate binding (`cnf.x5t#S256`, RFC 8705) **or** DPoP | **both landed** | mTLS binding landed first — the certificate is already verified in-process by the handshake, so issuance adds no cryptography beyond one SHA-256. DPoP (RFC 9449) now landed too: `cnf.jkt`, proof verification at the token endpoint and at resource-server validation, the `DPoP` token type, and the `DPoP-Nonce` challenge path. **The two are in different cost classes and the measured figures below say so; the earlier "~1%" headline remains withdrawn** |
| Resource servers verify the binding — **gRPC** | **landed** (contract 1.17) | The X5 work landed REST-first, and a sweep of the gRPC surface found the omission was not cosmetic: `IntrospectTokenResponse` carried no `cnf`, so a mesh resource server introspecting over gRPC got `active: true` for a bound token and **could not tell it was bound** — forced into exactly the downgrade rule 9 exists to prevent, and unable to satisfy rule 9 detail 4 even in principle. Both gRPC token responses now carry `cnf` and `token_type`; introspection also gains the RFC 7662 §2.2 fields it never had (`scope`, `client_id`) plus `permissions` (X2 UMA) and `ext_exchange_iss` (X4). The interceptor enforces certificate binding against the peer chain, and **refuses** `jkt`-bound tokens because a tonic interceptor sees neither `htm` nor `htu` — the rule-9 answer for a transport that genuinely cannot verify |
| Resource servers verify the binding | **server side landed**, SDK fan-out contract 1.16 | `cnf` exposed via introspection (RFC 8705 §3.3 / RFC 9449 §6.1) and `axiam_auth::token::verify_token_binding` for local validation — the successor to `verify_certificate_binding`, handling a `cnf` carrying `jkt`, `x5t#S256`, both, or neither. **Both present is a conjunction**; **neither is a refusal, not a pass.** The narrower `verify_certificate_binding` is retained for a validator that genuinely cannot check a proof, and it *refuses* a `jkt`-bound token rather than passing it. SDK middleware (§10.1 rule 9) is contract 1.16's fan-out |
| RFC 9207 `iss` in authz responses | **landed** | emitted on every authorization response, success and error alike, for every client — not gated on the profile, because mix-up is the attack a client does not know it is under |
| Authorization code single-use, strict redirect_uri equality, `response_type=code` only, no token in any URL | partially verified | audit + tests; enforce strictly under the FAPI profile |
| ID token / JWT algs: PS256/ES256/EdDSA only, no `none`, keys ≥ 2048 | EdDSA already | conformance-tightening pass + tests |
| Refresh-token & code lifetimes, `exp` bounds per profile | mostly | profile-driven config bundle |

#### What sender-constraining actually costs (measured 2026-08-14)

The row above originally claimed certificate-bound tokens cost **~1%** and made
that a headline — *certificate-bound tokens at IoT prices*. That number was
never measured. It has now been measured as far as this environment allows, and
the claim is corrected rather than the measurement.

**Every number in this subsection is a criterion micro-benchmark measured
in-process.** None of them is an end-to-end measurement, and none of them may be
turned into a percentage of a request. That rule is the whole reason this
subsection exists, and the DPoP figures added below are held to it exactly as
the mTLS ones are.

**Measured** (criterion, in-process, `cargo bench -p axiam-auth`; the bench is
`bench_certificate_binding` in `crates/axiam-auth/benches/auth_bench.rs`):

| Operation | Time | Note |
|---|---:|---|
| `issue_access_token_bound`, unbound | 38.99 µs | the A of the A/B |
| `issue_access_token_bound`, certificate-bound | 42.17 µs | the B |
| **delta at the mint** | **+3.17 µs (+8.1%)** | one extra claim inside the signed payload |
| `thumbprint_s256` over a 1 KiB DER leaf | 0.88 µs | the per-request SHA-256 |
| `verify_certificate_binding` (resource server) | 0.067 µs | the check at point of use |
| **total added per bound token** | **≈ 4.05 µs (≈ +10% of an isolated mint)** | |

**What this establishes.** The mechanism is cheap in absolute terms — four
microseconds — and the reason the original argument gave is correct: no
certificate is verified per request, because the handshake already did it. The
whole added cost is one SHA-256 and ~60 more bytes through an EdDSA signature.

**What it does not establish, and why the headline is withdrawn.** ~1% was a
claim about *end-to-end request cost*, and this is a measurement of the *mint in
isolation* — no TLS, no serialization, and crucially none of the two database
round-trips a real token request makes. Whether 4 µs is ~1% or ~10% of a request
depends entirely on what fraction of that request the mint represents, and this
tree has not measured that. It could plausibly land at ~1% end-to-end; it is not
entitled to say so.

`benchmarks/`'s **`bench-quick`** exists to settle it: an A/B between two clients
differing in exactly that one registered field, on one server over one set of
mTLS connections. It has not been run — the environment X5 was implemented in
has no docker daemon and no k6. Until it is:

- do not publish "~1%", "at IoT prices", or any end-to-end percentage;
- the defensible public claim is the measured one — **certificate binding adds
  ~4 µs per token and no per-request asymmetric cryptography** — with the
  micro-benchmark cited;
- and note that `bench-quick` itself yields an indicative single-window number,
  not a matrix cell. A headline belongs to `bench-matrix`.

##### DPoP is a different cost class, and the docs should say so with a number

`bench_dpop_binding` (same file, added with X5.1's second half) is the
counterpart A/B. It exists because the two sender-constraining mechanisms are
**not** interchangeable on cost:

| Operation | Class | What pays for it |
|---|---|---|
| mTLS binding, per request | one SHA-256 | the handshake already proved possession, once, for the whole connection |
| DPoP, per request | **one asymmetric signature verification** | there is no connection to amortise over; every request carries a freshly signed proof |

The bench measures four cells: the DPoP-bound mint
(`issue_access_token_bound` with a `cnf.jkt`), the resource-server check
(`verify_token_binding`), the RFC 7638 JWK thumbprint, and an Ed25519 JWS
verification.

**The numbers are not published here yet, and that is deliberate.** `cargo bench
-p axiam-auth` has not been run in this environment for the second half — the
disk-quota rules in `CLAUDE.md` make a criterion run across the workspace
expensive, and publishing a figure this document has not seen produced would be
the exact mistake the `~1%` withdrawal above exists to prevent a repeat of.
What *is* established without running anything, because it is a property of the
mechanisms rather than of a measurement:

- the mint cost of a `jkt` confirmation is the same shape as an `x5t#S256` one
  (one more claim inside the same signed payload, ~50 bytes), so the ~3 µs delta
  measured above is the right order for it too;
- the resource-server check is the same constant-time string comparison, ~0.07 µs;
- and the per-request signature verification is **new work that certificate
  binding does not do at all**. An Ed25519 verify is conventionally on the order
  of tens of microseconds — an order of magnitude above everything else in this
  table — but *this tree has not measured it*, so no figure is asserted.

Two further honesty notes about the bench itself, both recorded in its doc
comment:

1. The signature cell is a **lower bound**. `axiam-auth` may not depend on
   `axiam-oauth2` (it sits below it), so the bench performs the verification with
   the same `jsonwebtoken` call `verify_dpop_proof` makes, with the decoding key
   prepared *outside* the loop. The real path additionally parses the header,
   builds a `DecodingKey` from the embedded JWK, computes the thumbprint
   (measured separately) and checks six claims.
2. `benchmarks/`'s `bench-quick` is still the thing that would settle the
   end-to-end question, for DPoP as for mTLS, and it still has not been run —
   the environment has neither a docker daemon nor k6.

**The defensible public claim**, therefore: *certificate binding adds no
per-request asymmetric cryptography; DPoP adds one signature verification per
request. A client that can do mTLS should.* No percentage, from either half,
until `bench-quick` runs.

One design change came directly out of setting up this A/B: the X.509 parse that
extracts a subject DN and SANs is now **lazy** (`PresentedCertificate::identity`)
rather than performed on construction. Only `tls_client_auth` needs those fields;
an mTLS deployment whose clients authenticate with secrets was otherwise paying
for a DN parse per token request in exchange for nothing.

Implementation vehicle: a per-client **`profile: "fapi2"` flag** that
bundles the constraints (require PAR + PKCE S256, require
private_key_jwt or mTLS auth, require sender-constraining, forbid the
relaxed behaviors) so ordinary clients are untouched and the FAPI
posture is one switch — same philosophy as the rate-limit postures.

### X5.2 Conformance harness

Run the **OpenID Foundation conformance suite** (open source,
`gitlab.com/openid/conformance-suite`, ships a docker-compose) locally
against a dev AXIAM: add `benchmarks/`-style tooling —
`just conformance-up / conformance-run / conformance-report` targets, a
pinned suite version, an AXIAM test-plan config file
(`fapi2-security-profile-final` OP test plan, both client-auth
variants), and a runbook doc (`claude_dev/fapi-conformance-runbook.md`)
recording how to run, read failures, and re-run single tests. Iterate
to green **before** any formal submission; keep the final HTML report
artifacts in-repo under `docs/conformance/` (they are the evidence for
the certification submission and good marketing in the benchmark
tradition of publishing the receipts).

### X5.3 Certification submission (after green)

Formal self-certification flow: run the certified test plan on the
release image (digest-pinned, matching the benchmark provenance
culture), submit results + certification request to OIDF, publish the
certification mark on the website. Fees at time of writing:
non-member per-profile fees (hundreds to low-thousands USD; member
rates lower) — hence §X5.4. Do not pay before the waiver answer
arrives.

### X5.4 Fee-waiver letter (deliverable, ready to adapt and send)

Rewritten 2026-12-31 after the six-plan run on 1.9.0, against the Foundation's
[open-source fee waiver policy](https://openid.net/certification/open-source-project-certification-policy/)
(updated 2026-10-29). It replaces a draft that covered FAPI 2.0 only and did not
state the policy's criteria. Placeholders are in angle brackets.

> To: certification@oidf.org
> Subject: Open-source fee waiver request: AXIAM 1.9.0, OpenID Connect and FAPI 2.0 (OP)
>
> Dear OpenID Foundation Certification Team,
>
> I am the primary maintainer of **AXIAM**, an open-source identity and access
> management server, and a member of the OpenID Foundation. I would like to
> request a waiver of the certification fees under the Open-Source Project
> Self-Certification Fee Waiver Policy, for one deployment of AXIAM 1.9.0 as an
> OpenID Provider, covering two specifications: **OpenID Connect** and
> **FAPI 2.0**.
>
> **How the project meets the policy**
>
> - **Membership.** I am a Foundation member in good standing
>   (<member name as registered>).
> - **Affiliation.** I maintain AXIAM and operate the deployment under test,
>   https://id.axiam.tech.
> - **No compensation.** None of the project's primary maintainers is
>   compensated for work on AXIAM. I work on it as a volunteer, in my own time.
> - **Open source.** AXIAM is published under the Apache License 2.0 at
>   https://github.com/ilpanich/axiam.
> - **Resources.** The project has no corporate sponsor and no revenue, so the
>   fees for two specifications would be a personal expense.
>
> **Test results**
>
> We have completed all the plans on www.certification.openid.net (suite 5.3.7,
> 31 December 2026). Every module is `FINISHED`, and none is `FAILED` or
> `INTERRUPTED`:
>
> | Profile (OP) | Plan ID | Modules | Passed | Review | Warning | Skipped |
> |---|---|---:|---:|---:|---:|---:|
> | Basic | 2NWdnONeeL00g | 35 | 30 | 4 | 0 | 1 |
> | RP-Initiated Logout | 4YRn6TlnsDcak | 11 | 3 | 8 | 0 | 0 |
> | Back-Channel Logout | PWdhkz2IAloYf | 2 | 2 | 0 | 0 | 0 |
> | FAPI 2.0 Security Profile Final, mTLS + mTLS, CA-issued certificate | TAyTcJj2oVsZ2 | 38 | 36 | 1 | 1 | 0 |
> | FAPI 2.0 Security Profile Final, mTLS + mTLS, self-signed certificate | UhnDCDFsbWerx | 38 | 36 | 1 | 1 | 0 |
> | FAPI 2.0 Security Profile Final, private_key_jwt + DPoP | BPvdsCAjcwGMn | 53 | 50 | 1 | 1 | 1 |
>
> The screenshots requested by the `REVIEW` modules have been uploaded.
> Read-only links to the six plans are at the end of this message, and I am
> happy to answer any question about them.
>
> **Scope: could you please confirm two points?**
>
> 1. The policy asks for all relevant profiles of a specification at once. We
>    believe the list above is complete. AXIAM supports only the authorization
>    code flow, so the Implicit and Hybrid profiles do not apply, and it does
>    not implement Form Post, Session Management or Front-Channel Logout. It
>    signs ID tokens with EdDSA and does not offer RS256, which the Config and
>    Dynamic profiles require. For FAPI 2.0, it does not implement Message
>    Signing.
> 2. Would you like the two mTLS runs submitted as one package or as two? They
>    use the same variant and differ only in how the client certificate is
>    trusted.
>
> If the waiver is granted, I will submit all the packages together. Our results
> are published in the project's repository, including the runs that were not
> clean, so that other open-source implementers can learn from them:
> https://github.com/ilpanich/axiam/tree/main/docs/conformance
>
> Thank you for considering this request, and for keeping the conformance suite
> open to everyone. It has already helped us find and correct real defects in
> AXIAM.
>
> Kind regards,
> <Full name>
> Maintainer, AXIAM
> <Contact email>
>
> Read-only links to the test plans (valid until <expiry date>):
> <six private links, one per line, each with its profile name>

**Before sending (operator):**

- Every statement under "How the project meets the policy" is the sender's own
  declaration. Send it only if each one is true as written.
- **Never commit the private links.** Whoever holds one can read the whole plan,
  including the client secrets and private keys in its configuration. Delete the
  test clients first, and create the links with the longest validity offered.
- The waiver is granted once per project per year, for all the relevant profiles
  of each specification together. A later request within the year costs $100.

### X5.5 Tests, docs, acceptance

**Tests.** Per-gap unit/integration tests as listed in the X5.1 table
(binding verification matrix: right cert, wrong cert, no cert, DPoP
proof replay/nonce, private_key_jwt assertion vectors incl. rejected
algs); the conformance suite itself is the integration gate — its
pinned test-plan run wired into a manually-triggered CI workflow (too
slow for every PR).

**Docs.** "FAPI 2.0 profile" operator guide (enabling `profile: fapi2`,
client onboarding for both auth methods, sender-constraining with mTLS
— cross-linked to the IoT mTLS docs); SDK contract §10.1 addendum
(middleware must verify token binding when `cnf` present — fan-out via
D6); conformance runbook (§X5.2).

**Acceptance.** Conformance suite green on both client-auth variants
against a digest-pinned release image; no regression on non-FAPI
clients (full matrix cells within ±2%); letter sent (operator);
submission prepared.

**Model: Opus 5** for X5.1's protocol work (client auth, token
binding, DPoP — every one is a token-security mechanism where subtle
mistakes are CVEs) · **Sonnet 5** for the conformance harness/justfile
tooling, iteration on suite findings of the mechanical kind, docs. The
letter is delivered above (no further model spend).

---

## X6 — Single-use redemption becomes a guarantee (final fix for issue #302)

**Scope.** Close [#302](https://github.com/ilpanich/axiam/issues/302):
under concurrency, the three single-use consume paths —
`permission_ticket.consume`, `device_grant.redeem`,
`pushed_auth_request.consume` (all in `crates/axiam-db/src/repository/`)
— admit more than one redemption with residual probability. A double
redemption respectively yields two RPTs from one authorization
decision, two token sets from one user approval, or a replayable
RFC 9126 `request_uri`. The issue's acceptance bar is the task's:
*single-use becomes a guarantee rather than a high-probability
behaviour, for all three paths.*

### X6.1 What is already established — do NOT re-test any of it

Everything below is measured and recorded; re-running these
experiments is wasted spend. The record lives in #302, the
`SCHEMA_V31`/`SCHEMA_V32` comments in `crates/axiam-db/src/schema.rs`
(including the 2026-08 addendum), and `tools/surreal-race-probe/README.md`.

1. **Four in-datastore mechanisms were tested; none reaches zero on
   `kv-mem`** (per-path wrong-outcome rates: v30 transaction 1/320;
   claim on a record ID 30/1200; claim on a `UNIQUE` index 3/320 —
   *worse* than the defect; v31/v32 per-attempt nonce with read-back,
   the current mechanism, 1/640). The issue's own conclusion stands:
   no fifth query-layer mechanism will get there. Do not propose one.
2. **The defect is engine-specific.** The probe re-measured the v30
   shape on SurrealDB 3.2.3: `kv-mem` silently admits two winners
   (23/1200 rounds) while aborting 54% of contended attempts — it
   arbitrates, then occasionally misses, silently. The engines AXIAM
   actually deploys did not miss once: **0/40 000 attempts on
   `surrealkv`** (compose and the k8s StatefulSet), 0/9 600 on
   `rocksdb`. With the nonce shape, `kv-mem` still leaks (6/1200);
   the persistent engines are again at zero.
3. **Contended regression tests already exist** for all three paths
   (plus authorization-code consume and refresh-token revoke) in
   `crates/axiam-db/tests/permission_ticket_test.rs`, running on
   surrealkv via `tests/common`.
4. **What is still open, precisely:** 0-in-40 000 is strong evidence,
   not proof; SurrealDB documents no conflict-detection guarantee, so
   a version bump could take the behaviour away silently; and nothing
   *enforces* that a deployment runs a persistent engine. The
   guarantee exists in practice and is enforced nowhere. X6's job is
   to enforce it, not to rediscover it.

### X6.2 Resolution (pinned)

Convert the measured engine guarantee into an enforced, gated
invariant, layered so a double redemption requires two independent
engine failures rather than one:

1. **Engine attestation at startup.** `axiam-server` connects over the
   wire, so first determine whether the storage engine is detectable
   from the client (system metadata / `INFO FOR ROOT` / version
   surface — investigate, don't assume). If detectable: hard-fail
   startup on a `memory` datastore unless an explicit dev-only
   override (`AXIAM__DB__ALLOW_MEMORY_ENGINE=true`) is set, with the
   refusal message naming #302. If not detectable over the wire:
   enforcement moves wholly to the deployment layer — compose and the
   k8s StatefulSet already pin `surrealkv:`; add a startup WARN that
   the engine cannot be attested and a MUST-level operator requirement
   in the deployment docs. Either way, "never run `memory` in a real
   deployment" stops being a code comment and becomes a control.
2. **Restore the explicit transaction around the guarded `UPDATE`, on
   top of the nonce — layered, not either/or.** Today each statement
   runs as its own auto-transaction: on surrealkv the nonce shape
   measured 0 aborts, meaning the engine is not arbitrating at all and
   correctness rests entirely on read-back ordering. The v30
   transaction shape makes the deployed engine abort losers (54% of
   contended attempts, 0 double winners); the nonce read-back —
   which **must stay outside the transaction**, in a separate query
   after commit (the snapshot-isolation trap in `SCHEMA_V31`: inside
   the transaction every racer sees its own write and believes it
   won) — then catches any silently missed conflict. Keep the
   existing `is_transaction_conflict(...) → Ok(None)` mapping (a
   loser's abort is "someone else redeemed first", not a 500), and
   keep `WHERE consumed = false` (it is what makes a later,
   non-concurrent replay match nothing). Apply identically to all
   three repositories.
3. **The probe becomes a version-bump gate.** Add a CI job (manually
   triggerable, plus auto-required whenever `Cargo.lock` changes the
   `surrealdb` / `surrealdb-core` / `surrealkv` version) that runs
   `tools/surreal-race-probe` against surrealkv at the established
   scale (≥ 5000×8, both `tx` and `nonce` shapes) and fails on any
   double-winner round; record results in a version-pinned
   `RESULTS.md` next to the probe. This converts "a bump could change
   it silently" into "a bump cannot merge without re-measuring".
4. **The test that fails the old mechanism reliably** (issue
   acceptance) is the probe itself: `mem tx 1200 8` reproduces ≥ 1
   double-winner round dependably, where the in-tree integration test
   needed coverage instrumentation plus a saturated machine. Document
   this in the probe README as the canonical falsifier; do not add a
   flaky-by-design `kv-mem` test to CI. The three `_serialises` /
   `_yield_exactly_one_winner` tests on surrealkv remain the
   regression suite and must stay green with the layered mechanism.
5. **Say the new truth.** Update the module headers of the three
   repositories and the `SCHEMA_V31`/`SCHEMA_V32` comments: single-use
   is guaranteed **conditional on an attested persistent engine**,
   with the transaction as the arbitrating layer and the nonce as the
   audited backstop; on `kv-mem` it remains explicitly not guaranteed
   (which the startup guard now makes an operator's deliberate
   choice). #302 requires the "not guaranteed" wording to stay until
   the fix lands — this task is what finally changes it. Update the
   triage note for intermittent CI reds accordingly.
6. **Escalation path — recorded, NOT built.** If the probe gate ever
   goes red on a future engine bump, the pinned fallback is
   single-writer serialisation in front of the datastore via a
   RabbitMQ single-active-consumer redemption queue (broker already in
   every deployment; the three paths are rare, human-timescale
   operations that tolerate one AMQP RTT; works across the server's
   2 k8s replicas where in-process locking would not). It is
   disproportionate today against 0/40 000 plus a layered mechanism
   and the parent plan's low-footprint constraint — build it when the
   measurement says to, not before.

### X6.3 Tests, docs, acceptance

**Tests.** Layered-mechanism contended suite green on surrealkv for
all three paths (existing tests, re-pointed at the new shape, round
counts unchanged or raised); startup-attestation unit tests (memory
engine refused, override honored, persistent engine accepted — or, if
attestation proves impossible over the wire, a test pinning the WARN);
CI gate proven by a dry-run bump PR; probe `RESULTS.md` committed with
version pins.

**Docs.** Deployment guide: persistent-engine requirement (MUST) +
attestation/override semantics; threat-model update; probe README
gains the gate procedure and the canonical-falsifier note.

**Acceptance.** All three paths carry transaction + nonce; attestation
(or its documented impossibility + deployment-layer pinning) in place;
probe gate wired into CI and green at ≥ 5000×8 on surrealkv; module
comments updated to the conditional-guarantee wording; #302 referenced
by the closing PR and closed after merge per repo guidelines.

**Model: Opus 5** (operator-pinned; this is single-use credential
arbitration — a plausible-but-wrong mechanism here mints a token it
shouldn't, twice) · F4 security review mandatory.

---

## Sequencing (extends the parent plan's wave table; X-waves start after parent wave 3)

| Wave | Tasks | Gate |
|---|---|---|
| X-a | X1 design + protocol + dispatcher (Opus), X3 (full), X5.1 protocol work (Opus) | contract §16 merged; F4 review of X1/X3/X5.1 |
| X-b | X1 SDK fan-out ×8 + examples, X2 (needs B1 merged), X5.2 conformance harness + iteration | X1 e2e green; conformance first full run |
| X-c | X4 (needs B3 merged), X2 SDK helpers, X5.2 iterate-to-green, X6 (no cross-plan dependency — schedulable earlier if a slot opens) | F4 review of X2/X4/X6; X6 probe gate green |
| X-d | X5.3 submission prep + §X5.4 letter sent (operator), bench cells (X1 hook cost, binding overhead), docs/examples sweep | conformance green on release image |

## Model recommendation summary

| Task | Model | One-line rationale |
|---|---|---|
| X1 Reactors — events/protocol/dispatcher/§16 | **Opus 5** | External code influencing token contents; protocol is normative for 8 SDKs |
| X1 Reactors — SDK runtimes, CRUD, UI, examples | Sonnet 5 | Contract-pinned fan-out |
| X2 UMA — grant semantics + engine integration | **Opus 5** | Authorization issuance semantics |
| X2 UMA — rreg CRUD, introspection, SDK helpers, docs | Sonnet 5 | Spec-pinned plumbing |
| X3 WebAuthn attestation policy (all) | Sonnet 5 (+F4 review) | webauthn-rs/MDS do the crypto; policy matrix pinned in-task |
| X4 external-IdP exchange — validation/invariants | **Opus 5** | Cross-domain trust boundary |
| X4 — config/UI/example/docs | Sonnet 5 | Extends existing federation surface |
| X5 — client auth, mTLS/DPoP token binding | **Opus 5** | Token-security mechanisms; mistakes are CVEs |
| X5 — conformance harness, iteration, docs | Sonnet 5 | Tooling + suite-driven fixes |
| X5 — fee-waiver letter | — | Delivered in §X5.4 |
| X6 single-use guarantee (#302 closure) | **Opus 5** | Redemption arbitration for single-use credentials; a wrong mechanism double-mints tokens |

Same division of labor as the parent plan: Opus 5 owns every place
where a plausible-but-wrong answer mints a token it shouldn't; Sonnet 5
executes everything the contracts, specs, and this document have
already pinned.

---

## X7 — OpenID Connect **Basic OP** certification, coexisting with FAPI 2.0

**Plan:** [`basic-op-gap-plan.md`](basic-op-gap-plan.md) (X7.1–X7.8 shipped
in earlier phases and were audited against their specification in Phase 23 W1
(T23.1.1–T23.1.3) and W2 (T23.1.4, with decision D-12); the text below is the
plan as written). **Target:** the OpenID Foundation
`oidcc-basic-certification-test-plan` in its
`[server_metadata=discovery][client_registration=static_client]`
configuration, certification profile "Basic OP", **without** loosening any
FAPI 2.0 property and **without** changing the behaviour of any client
registered today.

Two findings settle the shape of the work (both cited in the plan):

- **RS256 is not required.** The only module asserting it
  (`OIDCCIdTokenSignature`) is `@VariantNotApplicable` for static-client runs,
  and the suite's generic signature check verifies Ed25519 keys. EdDSA-only
  stays; no RSA key enters the JWKS; no SDK `alg` pin changes.
- **Gap 0 was missing from the gap list:** `/oauth2/authorize` has no browser
  login hop and its cookie is `SameSite=Strict`, so an RP-initiated redirect
  never sees a session. Every `prompt`/`max_age`/`id_token_hint` module is
  unreachable until a path-scoped `SameSite=Lax` OP-session cookie and a
  `return_to` login hop exist, both behind a per-client `browser_sso` flag.

### X7.0 Escalations — **answered by the maintainer, 2026-09-07**
**A.** Accept `client_secret_basic` server-side — the Basic plan's default
variant for 37 of 38 modules; reverses `CONTRACT.md` rule 3's *rationale* but
needs **no SDK code change** (SDKs keep `client_secret_post`). **Answer: yes.**
**B.** Publish an RSA key in the JWKS — recommended **no**; not needed.
**Answer: no.** EdDSA-only stays.

### X7.1 Gates first, honouring nothing (plan §8 W1)
Per-client `authn_request_params: ignore | honour` (default `ignore`),
`browser_sso` (default off), typed `AuthnRequestParams` parser on both the
query and PAR carriers, `validate_registration` arms
(`AuthnParamsOnFapiClient`, `SensitiveScopesOnFapiClient`),
`enforce_authorization_request` rules (security-bearing parameters refused on
`fapi2`; everything ignored on `standard`/`ignore` exactly as today), explicit
`request_not_supported` / `request_uri_not_supported`, discovery statics.
Profile-confusion matrix M1–M9 and the two golden-path pins P1/P2 land here.
FAPI conformance run must equal the W0 baseline.

### X7.2 Session evidence (W2) · X7.3 Login hop + OP cookie (W3)
Schema v50: `session.authenticated_at`, `amr`, `browser_token_hash`, copied
across refresh rotation; `auth_time`/`acr`/`amr` snapshotted on the
authorization code and emitted on the honour lane only. Then the
`axiam_op_session` cookie (`HttpOnly; Secure; SameSite=Lax; Path=/oauth2/authorize`),
principal resolution behind `browser_sso`, SPA `/login?return_to` with
same-origin-path validation on both sides, `reauth` mode. FAPI run #2 must
equal baseline.

### X7.4–X7.6 Honour lane (W4–W6)
`prompt` (`none`/`login`/`consent`/`select_account`), `max_age` with
`max_age=0` ⇒ always reauthenticate by type, `id_token_hint`, ACR derived from
session evidence by a function that cannot see the request
(`urn:axiam:acr:1fa` / `urn:axiam:acr:mfa`; essential unmet ⇒
`unmet_authentication_requirements`), then the cosmetic four (`login_hint`
prefill with no server lookup, allow-listed `display`/`ui_locales`,
`claims_locales` accepted), POST userinfo (RFC 6750 §2.2, required by the
plan), optional POST authorize.

### X7.7 Sensitive scopes (W7) · X7.8 `client_secret_basic` (W8, decision A: yes)
Schema v51 user `phone_number`/`address`; tenant switch off by default;
per-client registration; per-user per-client consent record via the existing
`ConsentRepository`; userinfo-only release; audit. Then the new
`ClientAuthMethod` variant with RFC 6749 §2.3.1 form-urlencoding before
base64, header redaction test, SEC-093 dispatch on the registered method;
the FAPI gate refuses it through the existing `is_strong()` arms.

### X7.9 Basic OP harness and final runs (W9)
`conformance/plans/oidcc-basic-static.json`, `register-clients.sh` variant,
`docs/conformance/` report, `docs/compliance/oidc-conformance.md` rows; FAPI
and Basic plans both green on a digest-pinned image.

**Not doing (plan §9):** request objects (reject cleanly; `request_uri` is an
SSRF vector superseded by PAR), Dynamic OP (would make RS256 mandatory),
Implicit/Hybrid OP (tokens in URLs; `code`-only is a FAPI 2.0 property),
RS256/RSA keys.

**Model:** Opus 5 for the gate arms, session evidence, `acr_for`, the
`client_secret_basic` parser and cookie/principal resolution (each is a place
where a plausible-but-wrong answer mints something it should not); Sonnet 5
for SPA changes, harness, docs and discovery statics.
