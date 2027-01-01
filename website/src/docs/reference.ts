import type { Sdk } from "../types";
import { SDKS } from "../data";
import { CONTRACT_VERSION, contractLink } from "../contractAnchors";
import type { DocCodeTab, DocPage } from "./types";
import { DOCS_VERIFIED_RELEASE } from "../version";

/**
 * Every minor version of the contract since 1.39 is one amendment (1.40 to the
 * current one, each with its own `§34.x` section or Breaking Changes Log entry
 * in `sdks/CONTRACT.md`), so the count follows `CONTRACT_VERSION` instead of
 * being typed into the prose.
 */
const CONTRACT_AMENDMENTS_SINCE_1_39 = Number(CONTRACT_VERSION.split(".")[1]) - 39;

/**
 * Conformance, as each SDK's own README states it.
 *
 * Transcribed from the eleven `## Contract conformance` statements and scope
 * tables at `1.0.0-beta07` / contract 1.36, in `sdks/CONTRACT.md` section
 * order, and re-read against the READMEs of the contract 1.60 ports (no cell
 * changed: §28 – §33 were added to every SDK and are not columns here). It is a snapshot for orientation: each SDK's README is the source, and
 * the contract itself is what any of them is measured against.
 *
 * `"—"` means the SDK does not ship that section; anything else is shipped, with
 * the qualification the README gives it.
 */
const YES = "✓";
const NO = "—";

/**
 * Evidence links for the compliance page.
 *
 * The Security section links its claims to the file that backs them; this page
 * asserted the same claims with a bare path in prose, which a reader cannot
 * click and cannot check. Same base as `security.ts` uses, kept local because
 * `reference.ts` has no other reason to import it.
 */
const GH_BLOB = "https://github.com/ilpanich/axiam/blob/main";
const COMPLIANCE = `${GH_BLOB}/docs/compliance`;
const API_DOCS = `${GH_BLOB}/docs/api`;
const ADMIN_DOCS = `${GH_BLOB}/docs/admin`;

const CONFORMANCE: { id: string; cells: string[] }[] = [
  { id: "rust", cells: [YES, YES, YES, YES, YES, YES, YES, YES, YES, YES] },
  { id: "typescript", cells: [YES, YES, YES, YES, YES, YES, YES, YES, YES, YES] },
  { id: "python", cells: [YES, YES, YES, YES, YES, YES, YES, YES, YES, YES] },
  { id: "java", cells: [YES, YES, YES, YES, YES, YES, YES, YES, YES, YES] },
  { id: "csharp", cells: [YES, YES, YES, YES, YES, YES, YES, YES, YES, YES] },
  { id: "php", cells: [YES, YES, YES, YES, YES, YES, YES, YES, YES, YES] },
  { id: "go", cells: [YES, YES, YES, YES, YES, YES, YES, YES, YES, YES] },
  { id: "kotlin", cells: [YES, NO, "reactor exchange only", YES, YES, YES, YES, YES, YES, YES] },
  { id: "swift", cells: [YES, NO, NO, YES, YES, YES, "transport yours", YES, YES, YES] },
  { id: "c", cells: [YES, NO, NO, YES, YES, YES, "transport yours", YES, YES, YES] },
  { id: "cpp", cells: [YES, NO, NO, YES, YES, YES, "transport yours", YES, YES, YES] },
];

const byId = (id: string): Sdk | undefined => SDKS.find((s) => s.id === id);

/**
 * The languages the samples below are shown in, in that order.
 *
 * Rust leads because the server, the OPAQUE core and the reference SDK are all
 * Rust — a reader comparing an SDK against the thing it talks to reads it first.
 */
const SAMPLE_IDS = ["rust", "typescript", "python", "go", "java"];
const SAMPLES: Sdk[] = SAMPLE_IDS.map(byId).filter((s): s is Sdk => Boolean(s));

const tabs = (pick: (sdk: Sdk) => string): DocCodeTab[] =>
  SAMPLES.map((sdk) => ({ label: sdk.name, code: pick(sdk) }));

/**
 * "Reference" — the compliance posture and the SDK overview.
 *
 * The compliance page is the one place where the hedges are load-bearing: every
 * claim here is a self-assessment backed by a test-evidence matrix in the
 * repository, not a certification. Removing a hedge would make the page the
 * least trustworthy thing on the site.
 */
export const REFERENCE_PAGES: DocPage[] = [
  {
    slug: "compliance",
    section: "Reference",
    navLabel: "Standards & compliance",
    title: "Standards & compliance",
    intro:
      "Which specifications AXIAM implements, how conformance is evidenced, and — just as importantly — what the evidence is not.",
    verifiedRelease: DOCS_VERIFIED_RELEASE,
    blocks: [
      { type: "h", id: "honesty", text: "What these claims mean" },
      {
        type: "warn",
        text: "Everything on this page is a **self-assessment backed by test evidence**, not a third-party certification. Each conformance matrix in the repository maps a normative MUST to the test that exercises it, so a claim can be checked rather than believed. That is stronger than a marketing bullet and weaker than an audit — treat it accordingly.",
      },
      { type: "h", id: "protocols", text: "Protocol conformance" },
      {
        type: "table",
        proseFirstCol: true,
        headers: ["Specification", "Coverage", "Evidence"],
        rows: [
          [
            "RFC 6749 — OAuth 2.0",
            "Authorization code, client credentials and refresh grants, with the error semantics.",
            `[OAuth2 RFC compliance matrix](${COMPLIANCE}/oauth2-rfc-compliance.md) — MUST by MUST, naming the test for each row.`,
          ],
          [
            "RFC 7636 — PKCE",
            "S256 challenge on the authorization code grant.",
            `[Same matrix](${COMPLIANCE}/oauth2-rfc-compliance.md).`,
          ],
          [
            "RFC 7009 — Token revocation",
            "`/oauth2/revoke`.",
            `[Same matrix](${COMPLIANCE}/oauth2-rfc-compliance.md).`,
          ],
          [
            "RFC 7662 — Token introspection",
            "`/oauth2/introspect`.",
            `[Same matrix](${COMPLIANCE}/oauth2-rfc-compliance.md).`,
          ],
          [
            "RFC 7592 — Dynamic client registration management",
            "The client configuration endpoint: a self-registered client reads, replaces and deletes its registration with its registration access token.",
            `[Same matrix](${COMPLIANCE}/oauth2-rfc-compliance.md).`,
          ],
          [
            "RFC 8628 — Device authorization grant",
            "The full non-interactive path.",
            `[Device flow reference](${API_DOCS}/device-flow.md).`,
          ],
          [
            "RFC 8693 — Token exchange",
            "Delegation and impersonation, narrowing-only.",
            `[Token exchange reference](${API_DOCS}/token-exchange.md).`,
          ],
          [
            "RFC 9126 — Pushed authorization requests",
            "`/oauth2/par`, requirable per client.",
            `[Integration test suite](${GH_BLOB}/crates/axiam-api-rest/tests/par_test.rs), over [the PAR implementation](${GH_BLOB}/crates/axiam-oauth2/src/par.rs).`,
          ],
          [
            "RFC 8417 / 8935 / 8936 — Security Event Tokens, push and poll",
            "AXIAM as a Shared Signals Framework transmitter: signed SETs, delivered by push or by poll. The rows cover what the transmitter owes; the receiver's obligations are the SDKs' helper's, tested in the SDK repositories.",
            `[OAuth2 RFC compliance matrix](${COMPLIANCE}/oauth2-rfc-compliance.md).`,
          ],
          [
            "OpenID Connect Core 1.0 & Discovery 1.0",
            "ID tokens, userinfo, discovery. `alg: none` is excluded from the discovery document and rejected at verification.",
            `[OIDC Core conformance matrix](${COMPLIANCE}/oidc-conformance.md).`,
          ],
          [
            "OIDC RP-Initiated & Back-Channel Logout 1.0",
            "Session-scoped logout in both directions.",
            `[Logout reference](${API_DOCS}/logout.md).`,
          ],
          [
            "OpenID Connect CIBA Core 1.0",
            "Poll and ping modes; push and `user_code` are not offered. `unknown_user_id` is never sent — a deliberate deviation, so a client cannot enumerate users — and one MUST is enforced but not yet tested, so it is recorded as Partial. No FAPI-CIBA conformance is claimed.",
            `[OAuth2 RFC compliance matrix](${COMPLIANCE}/oauth2-rfc-compliance.md), and [CONTRACT §33](${contractLink("33")}).`,
          ],
          [
            "UMA 2.0",
            "Protection API and the ticket grant.",
            `[UMA reference](${API_DOCS}/uma.md), and [CONTRACT §20](${contractLink("20")}).`,
          ],
          [
            "FAPI 2.0 Security Profile (Final)",
            "An opt-in constraint bundle that a client cannot half-apply.",
            `[FAPI 2.0 profile guide](${ADMIN_DOCS}/fapi2-profile.md).`,
          ],
          [
            "SCIM 2.0 — RFC 7643 / 7644",
            "Users and Groups CRUD plus PATCH; bulk and complex filters deliberately unsupported.",
            `[SCIM provisioning reference](${API_DOCS}/scim-provisioning.md).`,
          ],
          [
            "WebAuthn / FIDO2",
            "Registration and authentication, with MDS3-backed attestation policy.",
            `[Authenticator policy guide](${ADMIN_DOCS}/authenticator-policies.md).`,
          ],
          [
            "RFC 9807 — OPAQUE",
            "One audited implementation bound by every SDK, tested against shared vectors.",
            `[Shared test vectors](${GH_BLOB}/sdks/opaque-test-vectors.json), and [CONTRACT §23](${contractLink("23")}).`,
          ],
        ],
      },
      { type: "h", id: "oidf", text: "The OpenID Foundation conformance suite" },
      {
        type: "p",
        text: "Since `1.0.0-beta13` AXIAM is run against the OpenID Foundation's own conformance suite, not only against the MUST matrices maintained here. Four plans: the OIDC Core **Basic OP** plan, and the three **FAPI 2.0 Security Profile (Final)** variants — mTLS, self-signed and `private_key_jwt`.",
      },
      {
        type: "table",
        headers: ["Plan (2026-12-29)", "Modules", "PASSED", "REVIEW", "SKIPPED", "WARNING", "FAILED"],
        rows: [
          ["`oidcc-basic-static`", "35", "30", "4", "1", "0", "0"],
          ["`fapi2-security-profile-final-mtls`", "38", "35", "2", "0", "1", "0"],
          ["`fapi2-security-profile-final-self-signed`", "38", "35", "2", "0", "1", "0"],
          ["`fapi2-security-profile-final-private-key-jwt`", "53", "48", "2", "2", "1", "0"],
        ],
      },
      {
        type: "warn",
        text: "**164 modules, none ending** `FAILED` **— and that is not a certification.** It is a self-run. The `REVIEW` and `WARNING` verdicts are published rather than counted as passes: a `REVIEW` is a screenshot-evidence module the suite cannot decide automatically and a human must judge, and the one `WARNING` per FAPI plan is the `claims` module, which reports claims AXIAM withholds from FAPI clients and extra ones it adds. `conformance-run` itself exits non-zero on them. No submission has been made.",
      },
      {
        type: "p",
        text: `The table is the 2026-12-29 run: the AXIAM deployed at \`id.axiam.tech\`, tested by the Foundation's hosted suite, version 5.3.6. The same ten modules end \`REVIEW\` and the same one per FAPI plan ends \`WARNING\` as on 2026-09-25; the module counts moved with the suite's version. One mTLS module failed twice, because the sign-in came after the 60-second request had expired, and passed when re-run. Each of the ten \`REVIEW\` modules uploaded one screenshot, and all ten are [published and matched to the condition they answer](${GH_BLOB}/docs/conformance/evidence/2026-12-29/README.md). The earlier runs stand in the archive beside it.`,
      },
      {
        type: "p",
        text: `On 2026-10-05 the [\`fapi-conformance.yml\`](${GH_BLOB}/.github/workflows/fapi-conformance.yml) workflow — dispatched by hand, never on a pull request — ran the three FAPI plans end to end in CI for the first time. Every module that finishes without a browser passed, matching the 2026-09-25 baseline with nothing \`FAILED\`; the rest, the \`REVIEW\` and \`WARNING\` modules among them, waited for a browser an unattended runner does not have and gave no verdict. That run is a **smoke run** built from the checkout, not evidence: it is not what the table above shows.`,
      },
      {
        type: "p",
        text: `Every report is committed in full, green and red alike — including the first run of 2026-09-08, whose 66 non-passing modules and one real assertion failure are still there to read. That failure was the identity cache letting a certificate-bound token pass as a bearer one: no internal review had found it, and the model records it as the Critical it was. [Read the receipts](${GH_BLOB}/docs/conformance/README.md) for the method and the hedges, and [the latest run](${GH_BLOB}/docs/conformance/index.md) for the reports themselves.`,
      },
      { type: "h", id: "security", text: "Security standards" },
      {
        type: "table",
        proseFirstCol: true,
        headers: ["Standard", "Posture", "Evidence"],
        rows: [
          [
            "OWASP ASVS 4.0.3 Level 2",
            "Control-by-control checklist over V2, V3, V4, V6, V7, V8, V9, V10 and V14. Every in-scope control carries an explicit status — Pass, N/A or Deferred — with a deferral tracked by finding id rather than left blank; at 1.0.0 none is Deferred.",
            `[ASVS L2 checklist](${COMPLIANCE}/asvs-l2-checklist.md), with every finding and its fix in the [findings register](${COMPLIANCE}/FINDINGS.md).`,
          ],
          [
            "GDPR",
            "Data export (Art. 15), erasure (Art. 17) and consent (Art. 7) endpoints, with audit-actor pseudonymisation so an append-only trail can coexist with a right to erasure. An export file is encrypted at rest with AES-256-GCM; `POST /api/v1/pgp-keys/{id}/encrypt` can re-encrypt a downloaded one for an OpenPGP recipient. OIDC scope-release consent is per client and per exact scope set, withdrawable in one call with no confirmation step (Art. 7(3)), and re-checked on **every** release rather than once at issuance. Every personal-data column of the user record is classified in one declared inventory that both erasure statements and the export render from, and a test introspects the live schema after migrations and fails on any column the inventory does not classify — so adding a column is a failing build rather than a subject who keeps a telephone number after erasure.",
            `[GDPR compliance record](${COMPLIANCE}/gdpr-compliance.md) — export completeness, erasure durability and consent, article by article.`,
          ],
          [
            "ISO 27001",
            "Targeted through access control, cryptography and audit logging — the technical controls, not the management system, which is an organizational matter AXIAM cannot supply.",
            `[Security audit](${GH_BLOB}/claude_dev/security-audit.md) — which also states the ISMS certification scope it deliberately excludes.`,
          ],
          [
            "EU Cyber Resilience Act",
            "Secure-by-default posture and a private vulnerability-disclosure process.",
            `[Security audit](${GH_BLOB}/claude_dev/security-audit.md) for the essential-requirements mapping; [SECURITY.md](${GH_BLOB}/SECURITY.md) for the disclosure process.`,
          ],
        ],
      },
      { type: "h", id: "crypto", text: "Cryptography at a glance" },
      {
        type: "table",
        proseFirstCol: true,
        headers: ["Use", "Algorithm"],
        rows: [
          ["Password hashing", "Argon2id, OWASP-recommended parameters, with a server-side pepper"],
          ["Password-authenticated key exchange", "OPAQUE (RFC 9807), ristretto255-SHA512, Argon2id or scrypt as the client KSF"],
          ["Token signing", "EdDSA (Ed25519) by default, or ES384 (P-384)"],
          ["Secrets at rest", "AES-256-GCM — MFA secrets, CA keys, federation secrets, OPRF seeds, email"],
          ["Webhook signatures", "HMAC-SHA256 (`v1`) and, since 1.8.0, HMAC-SHA-512 over the delivery id and event type too (`v2`)"],
          ["Audit signing & payload encryption, on request", "OpenPGP"],
          ["Certificates", "X.509 with RSA-4096, Ed25519, ECDSA P-384 or ECDSA P-521"],
          ["Transport", "TLS 1.3 minimum; the native listener is TLS 1.3-only by policy"],
        ],
      },
      { type: "h", id: "supply", text: "Supply chain & CI" },
      {
        type: "list",
        items: [
          "The OpenAPI document is **drift-gated** — a PR fails if the committed spec diverges from a fresh export from the server — and carries its own SHA-256 content digest at `info.x-axiam-spec-digest`, verified on every commit, so a vendored copy can be checked for currency exactly rather than by comparing version strings.",
          "The protobuf contract is guarded by `buf lint` and `buf breaking` on every change.",
          "Crate-layering invariants are enforced in CI: dependencies point inward, and adding a crate without placing it in the layering table is itself a failure.",
          "Remediation records are verified to resolve to commits reachable from the default branch — a claimed fix on an unmerged branch does not count as shipped.",
          "Every SDK is tested against the same cross-language behavioural contract and the same OPAQUE test vectors.",
        ],
      },
      {
        type: "cards",
        cards: [
          {
            title: "The security model →",
            body: "Threat model, trust boundaries and shared responsibility.",
            to: "security",
          },
          {
            title: "Production hardening →",
            body: "What compliance leaves to you, as a checklist.",
            to: "docs",
            doc: "hardening",
          },
        ],
      },
    ],
  },

  {
    slug: "sdks",
    section: "Reference",
    navLabel: "Client SDKs",
    title: "Client SDKs",
    intro:
      "Eleven official client libraries, all conforming to one cross-language behavioral contract — so an integration ported between languages keeps the same semantics.",
    verifiedRelease: DOCS_VERIFIED_RELEASE,
    blocks: [
      { type: "h", id: "contract", text: "One contract, many languages" },
      {
        type: "p",
        text: `AXIAM ships SDKs for Rust, TypeScript, Python, Java, C#, PHP, Go, Kotlin, Swift, C and C++. Each lives in its own repository, and each vendors the same artifacts from this one — [CONTRACT.md](${GH_BLOB}/sdks/CONTRACT.md), [openapi.json](${GH_BLOB}/sdks/openapi.json), [management-registry.json](${GH_BLOB}/sdks/management-registry.json), since contract 1.75, [webhook-signature-vectors.json](${GH_BLOB}/sdks/webhook-signature-vectors.json) and, since 1.77, [conformance-vectors.json](${GH_BLOB}/sdks/conformance-vectors.json) — alongside the protobuf definitions. Behaviour is therefore identical whichever language you pick, and a difference between two SDKs is a bug in one of them rather than a matter of taste.`,
      },
      {
        type: "p",
        text: "The contract is not a style guide. It specifies the error taxonomy, CSRF behaviour, the cookie-jar requirement, tenant and organization context, TLS policy, the redacting secret type, the AMQP HMAC construction, the single-flight refresh guard, route-guard interfaces, declarative authorization helpers, OIDC relying-party helpers, webhook verification, the device grant, token exchange, retry policy, deterministic shutdown, telemetry hooks, UMA, FAPI 2.0, Reactors, OPAQUE, WebAuthn, the account-lifecycle and MFA-enrolment operations, pushed authorization requests, and the management API.",
      },
      {
        type: "p",
        text: `The last of those is generated rather than written. \`management-registry.json\` classifies the spec's operations into 30 namespaces and names the 218 that make up the administrative surface (202 at contract 1.62, 207 at 1.75, 216 at 1.76), deliberately excluding the protocol endpoints that have their own hand-written sections; each SDK ships a generator over it and a CI job that regenerates and diffs, so a new endpoint reaches all eleven by regeneration rather than by eleven people remembering. See [CONTRACT §27](${contractLink("27")}) and [Managing AXIAM from an SDK](#/docs/rest).`,
      },
      { type: "h", id: "matrix", text: "What each SDK ships" },
      {
        type: "table",
        proseFirstCol: true,
        headers: [
          "SDK",
          "REST core §1–§7, §9–§13",
          "gRPC",
          "AMQP §8",
          "Device & exchange §14–§15",
          "Retry, memo, shutdown, telemetry §16–§19",
          "UMA §20",
          "Reactors §22",
          "OPAQUE §23",
          "WebAuthn, lifecycle, PAR §24–§26",
          "Management API §27",
        ],
        rows: CONFORMANCE.map((row) => [byId(row.id)?.name ?? row.id, ...row.cells]),
      },
      {
        type: "p",
        text: "Read the columns as *what the library gives you*, not as tiers. The REST core is universal — every SDK carries the method-naming map, the three error types, CSRF and cookie handling, required tenant context, strict TLS with mTLS, the redacting secret type, single-flight refresh, route guards, declarative authorization, the OIDC relying-party helpers and the webhook verifier. Reactors reach all eleven: the eight managed runtimes bundle an AMQP client, and Swift, C and C++ ship the same protocol core over a transport you supply.",
      },
      {
        type: "note",
        text: "Two nuances the table cannot hold. **Kotlin's AMQP is reactor-only** — it implements the v2 HMAC and transport rules for the reactor exchange, but not the async-authz and audit-ingestion message types. And **§21's DPoP posture differs per SDK**: PHP and Swift verify proofs but do not generate them, and C and C++ decline proof verification and reject `jkt`-bound tokens outright, which is what the route-guard rules require of them. CONTRACT §21.9 is the per-SDK index.",
      },
      {
        type: "warn",
        text: "This table was transcribed from the eleven SDK READMEs at `1.0.0-beta07` and re-read against their contract 1.60 ports; it is a snapshot for orientation. The sections added since — §28 to §33 — are in all eleven, as the table below records. Each README's conformance statement is the SDK's own claim and the thing to check before you depend on a section.",
      },
      {
        type: "p",
        text: "A release ships the surface it derives from the spec it vendors: tagging an SDK re-vendors the contract, the OpenAPI document and the management registry, then regenerates that SDK's §27 management surface from them and stages exactly what the generator wrote. A missing generator stops the release rather than tagging a tree the SDK's own drift-check would reject.",
      },
      { type: "h", id: "recent", text: "What moved in contract 1.40–1.62" },
      {
        type: "p",
        text: `This repository's contract is at **${CONTRACT_VERSION}**. There have been ${CONTRACT_AMENDMENTS_SINCE_1_39} amendments since 1.39 (every minor version from 1.40 on). Of the thirteen up to 1.52, six changed SDK code: 1.43 and 1.44, each released at that SDK's \`1.0.0-beta14\`; 1.45, whose fan-out merged in all eleven repositories on 2026-09-13; 1.48, which all eleven now implement; 1.50, a one-field type change; and 1.51, the dogfooding remediation, ported in all eleven. 1.52 changes no wire behaviour. It writes one answer to each question the 1.51 ports had answered differently; each SDK's C-12 fix PR brought that SDK to it, and a follow-up PR per SDK re-vendored the contract. All of those are merged. The six Phase 23 contracts, 1.53 to 1.58, carried four management namespaces — the directory, SAML service providers, SSF streams and outbound SCIM targets, which bring the registry to 190 operations across 28 namespaces — the SSF receiver helper and the CIBA client helper into all eleven repositories on 2026-10-09, the four REST-only SDKs (Kotlin, Swift, C and C++) taking the receiver and CIBA helpers as well. They are merged on each default branch, not yet in a tagged SDK release. The drift check reports every repository at 1.58. 1.59 is the cross-SDK review of those ports: every section is implemented in all eleven, and every port has defects its required tests had let through, recorded with one follow-up per SDK; each SDK re-vendored 1.59 with its fixes. 1.60 is the 1.0.0 release's contract: it answers the questions those follow-ups raised and adds the release's few optional fields, and all eleven SDKs port it in one pull request each, to ship with their 1.0.0. 1.61 is the 1.0.1 patch release's contract: additive and clarifying only, with three fields for the SDKs to model (a certificate's \`user_id\`, a stream update's \`expected_updated_at\`, and the pending-request list's \`total_pending\` and \`truncated\`) and the rest informative; the eleven SDKs re-sync it for their 1.0.1. 1.62 is the 1.1.0 release's contract. It adds a management namespace, \`network\` (twelve operations, bringing the registry to 202 across 29), which is also a manifest namespace, and three things for the SDKs to port besides: the device grant's client authentication, a change-taking form for an SSF stream and two request-member rules; the eleven SDKs re-sync it for their 1.1.0. The contracts since then are recorded in the contract's own change log; 1.75 is first implemented by AXIAM 1.8.0 (207 operations across 29 namespaces); 1.76 by AXIAM 1.9.0. It adds the \`email_templates\` namespace and one \`privacy\` operation, bringing the registry to 216 operations across 30 namespaces. 1.77, the newest, is implemented by AXIAM 1.10.0 and brings the registry to 218 operations. It settles what the SDKs owe after the 1.10.0 security round, among it \`ES384\` beside \`EdDSA\`, \`https\` only, and the limits a reactor checks before the signature, and adds conformance vectors: see [CONTRACT §34.21](${contractLink("34.21")}).`,
      },
      {
        type: "table",
        proseFirstCol: true,
        headers: ["Version", "What changed", "SDK code?"],
        rows: [
          [
            "1.40",
            `[§21.3 rule 2](${contractLink("21.3")}) — an SDK making a call **over mTLS** must prefer the discovery document's RFC 8705 §5 alias for that endpoint. An **absent** member means *no separate host*, not *unsupported*; only the seven back-channel endpoints (the six of contract 1.43 and, since 1.58, CIBA's \`bc-authorize\`) are ever aliased and an SDK must not synthesise one for the front channel; and \`issuer\` is never aliased, so \`iss\` is still compared against the document's own value and not against the host that was called.`,
            "no, at 1.40",
          ],
          [
            "1.41",
            "§5 rule 3's rationale: no SDK sends a client secret in the `Authorization` header, whatever the client is registered for, because that is the channel intermediaries log.",
            "no",
          ],
          [
            "1.42",
            "§21.5's two informative discovery members.",
            "no",
          ],
          [
            "1.43",
            `[§21.3 rule 2 clause 4](${contractLink("21.3")}) — an alias's **query component is preserved**, neither appended to nor stripped. AXIAM's aliases carry the tenant as a query component, so an SDK that appends its own \`?tenant_id=\` produces a pair the server cannot deserialise, and one that rebuilds the URL from host and path drops whatever else the deployment put there. *Displacing* the existing \`tenant_id\` with the one the caller authenticated against is correct and expected. §21.3.1 publishes three test vectors **inside the contract** — A a two-listener deployment, B a single-listener one with the member absent, C a malformed alias, which an SDK must **refuse** at the point of use rather than fall back from.`,
            "**yes**",
          ],
          [
            "1.44",
            `[§10.4](${contractLink("10.4")}) — the optional revocation-feed poller. **SHOULD**, disabled by default.`,
            "**yes**",
          ],
          [
            "1.45",
            `Three additions, none of which changes what an existing name means. \`certificates.sign_csr\` joins the [§27](${contractLink("27")}) management surface — \`POST /api/v1/certificates/sign-csr\`, taking the \`certificates\` namespace from 4 operations to 5 and the surface from 159 to 160 — and §27.5 states that an SDK **must not** reuse \`GeneratedCertificate\` for its response, since that type's key field is mandatory and would always be absent here. \`webauthn_setup_register_start\` / \`_finish\` join [§24](${contractLink("24")}) and [§25](${contractLink("25")}): the WebAuthn twin of \`mfa_setup_enroll\` / \`mfa_setup_confirm\`, enrolling a passkey or a security key as a first factor from the same setup token. And [§5.2 rule 4](${contractLink("5.2")}) documents the \`403\` \`mfa_enforced\` refusal of a self-service \`reset-mfa\` where the caller's tenant enforces MFA.`,
            "**yes** — merged in all eleven repositories on 2026-09-13",
          ],
          [
            "1.46",
            `[§26.2 rule 3](${contractLink("26.2")}) now states **both forms** a spent-\`request_uri\` refusal can take: delivered directly as \`invalid_request\` when the request named no registered \`redirect_uri\`, or redirected to the relying party as \`error=invalid_request_uri\` with the request's own \`state\` when it did. Rule 2 is unchanged and is what keeps this additive — an SDK's authorization URL carries exactly \`client_id\` and \`request_uri\`, so the direct form is the only one it can reach. An SDK written against 1.45 is conformant against 1.46 with no edit.`,
            "no — vendored by all eleven",
          ],
          [
            "1.47",
            "`token_endpoint_auth_methods_supported` gains `none`, and `openapi.json` gains the `none` enum value on the OAuth2-client schemas with `client_secret` becoming optional on the creation response — absent, never empty, for a client registered as public. An advertised method is a statement about the deployment, not an instruction to a client: an SDK configured with a secret keeps sending it.",
            "no — vendored by all eleven",
          ],
          [
            "1.48",
            `[§28](${contractLink("28")}) — the MCP resource-server helpers. An SDK guarding an MCP server can publish its RFC 9728 protected-resource metadata document, serve it unauthenticated at the path RFC 9728 §3.1 derives from the resource, and attach an RFC 6750 \`WWW-Authenticate\` challenge to the 401s its guard already emits — the three things that start an MCP client's discovery. **SHOULD-level and off by default**: with the \`resource_metadata_url\` option unset a guard is byte-for-byte what it was, which [§28.9](${contractLink("28.9")}) makes a required regression. Setting it makes the [§10.1](${contractLink("10.1")}) row 6 audience check mandatory, because a resource server that announces itself must check that a token was minted for it. The same version folds in the RFC 8707 \`openapi.json\` additions T21.3 recorded unnumbered for it to carry.`,
            "**yes** — implemented in all eleven",
          ],
          [
            "1.49",
            `[§28.11](${contractLink("28.11")}) — the cross-SDK review of the eleven §28 ports, with no open row. The main clarification is that [§28.3](${contractLink("28.3")}) rule 1 binds the metadata document's media type rather than the exact \`Content-Type\` header, because Fastify appends a \`charset\`. It also fixed the vendoring rule: an artefact is re-synced from a **merged** \`main\`, never from a phase branch.`,
            "no — vendored by all eleven",
          ],
          [
            "1.50",
            `[§27.5](${contractLink("27.5")}) — \`oauth2_clients.create_registration_token\`'s \`initial_access_token\` is a one-time bearer credential and is now \`Sensitive\`. Source-breaking only for a caller that read the field as a plain string, which was the leak.`,
            "**yes** — vendored by all eleven",
          ],
          [
            "1.51",
            `The dogfooding remediation. [§6.1](${contractLink("6.1")}) specifies \`authenticate_device()\`, whose token is now bound to the device's certificate. [§5.2](${contractLink("5.2")}) makes the acting-tenant helper a SHOULD, REST only. [§1.1.1](${contractLink("1.1.1")}) adds \`validate_token\` / \`introspect_token\` over gRPC, reading \`cnf\`. [§27.6.1](${contractLink("27.6.1")}) adds resource metadata, resource-scoped role bindings with \`inherit\`, and service accounts to the manifest. [§27.13](${contractLink("27.13")}) records the new \`Server\` certificate type, \`subject_alt_names\`, \`inherit\` and which management operations a service account may call. Every new request field is optional.`,
            "**yes** — ported in all eleven",
          ],
          [
            "1.52",
            `The C-12 cross-SDK review of the eleven 1.51 ports, recorded in [§27.14](${contractLink("27.14")}) with no open row. Six clarifications, no wire change. [§10.1](${contractLink("10.1")}): every public entry point that turns a token into an identity is a rule 9 guard. [§17.1](${contractLink("17.1")}): the acting tenant is part of the decision-memo key. [§27.13](${contractLink("27.13")}): a \`SubjectAltName\` with neither branch or both is refused client-side. [§6.1](${contractLink("6.1")}) rule 11 covers the device credential's lifecycle: it is used for every request, held until replaced, and never refreshed. [§5.2](${contractLink("5.2")}) says where the acting-tenant header goes, which responses set the gate, and that tenant ids compare as UUIDs. [§27.6.1](${contractLink("27.6.1")}) covers manifest bindings: stated values, rebind outcomes as data, and \`plan\` reporting an Update. Every SDK had at least one defect against those rules, and four recurred across unrelated codebases: a device credential that outlived a later login, a refresh guard that reached the device token on gRPC or on re-authentication, tenant ids compared as strings, and a malformed \`200\` on the device login adopted as an empty credential.`,
            "**yes** — one C-12 fix PR per SDK",
          ],
          [
            "1.53",
            `[§28.12](${contractLink("28.12")}) — RFC 7592's client configuration endpoint reaches the SDKs as three SHOULD-level operations, \`read_client_registration\`, \`update_client_registration\` and \`delete_client_registration\`, with \`registration_access_token\` \`Sensitive\` from the first version.`,
            "**yes** — merged in all eleven repositories on 2026-10-09",
          ],
          [
            "1.54",
            `[§30](${contractLink("30")}) — the \`directory\` management namespace for a tenant's LDAP / Active Directory identity source: six operations (\`get\`, \`set\`, \`update\`, \`delete\`, \`link_account\`, \`get_sync_status\`), with the write-only \`bind_secret\` \`Sensitive\` from the first version.`,
            "**yes** — merged in all eleven repositories on 2026-10-09",
          ],
          [
            "1.55",
            `[§29](${contractLink("29")}) — the \`saml\` management namespace for AXIAM as a SAML 2.0 identity provider: eleven operations over the identity provider, its registered service providers, SP metadata import and the tenant's signing credential, none of them \`Sensitive\`, because the registry holds no secret and \`SamlIdpCredential\` has no key member.`,
            "**yes** — merged in all eleven repositories on 2026-10-09",
          ],
          [
            "1.56",
            `[§32](${contractLink("32")}) — AXIAM as a Shared Signals Framework transmitter: the \`ssf\` management namespace (five stream operations, with \`authorization_header\` \`Sensitive\` from the first version) and the [§32.7](${contractLink("32.7")}) receiver helper (\`verify_set\`, \`poll\`), SHOULD in the seven full-surface SDKs, with its verification order, reason codes and replay window.`,
            "**yes** — merged in all eleven repositories on 2026-10-09",
          ],
          [
            "1.57",
            `[§31](${contractLink("31")}) — AXIAM as a SCIM 2.0 client of downstream service providers: the \`scim_targets\` management namespace (\`list\`, \`create\`, \`get\`, \`update\`, \`delete\`, \`reconcile\`), with \`ScimTargetInput.credential\` \`Sensitive\` from the first version, bringing the registry to 190 operations across 28 namespaces (202 across 29 since 1.62).`,
            "**yes** — merged in all eleven repositories on 2026-10-09",
          ],
          [
            "1.58",
            `[§33](${contractLink("33")}) — the client's half of CIBA Core 1.0, poll and ping with no push: \`ciba_initiate\`, \`ciba_poll\`, \`ciba_await\` and \`ciba_handle_ping\`, SHOULD in the seven full-surface SDKs and MAY in the other four, with the signed request as [§33.2](${contractLink("33.2")})'s optional form, \`ciba_initiate\` never retried, and [§21.3.1](${contractLink("21.3.1")})'s alias vectors amended in place to seven members.`,
            "**yes** — merged in all eleven repositories on 2026-10-09",
          ],
          [
            "1.59",
            `[§34](${contractLink("34")}) — the cross-SDK review of the 1.53 – 1.58 ports: the posture tables filled from the merged code, twelve clarifications (among them: \`poll\` never keeps a \`jti\` it does not return; a \`5xx\` on \`ciba_poll\` is transient whatever its body; "never retried" includes an HTTP library's transparent re-send), and forty-two divergences with one follow-up per SDK. No wire change.`,
            "**yes** — the eleven follow-ups (ilpanich/axiam#576 … #586)",
          ],
          [
            "1.60",
            `The 1.0.0 release's contract: one testable answer to each question of ilpanich/axiam#588 and of the ports' first phase ([§34.4](${contractLink("34.4")})); the [§32.7](${contractLink("32.7")}) replay store made fallible — a store that cannot answer gives no verdict and raises \`NetworkError\`, a breaking change to Rust's \`ReplayStore\` and Go's store interface; optional \`expected_updated_at\` on [§31](${contractLink("31")})'s target input and \`window_minutes\` on the notification-rule models; [§15.2](${contractLink("15.2")}) rule 9, an \`actor_token\` must have been issued to the exchanging client; the federation configuration's optional \`allow_sha1_signatures\` and metadata signing certificate, with an explicit \`null\` clearing a nullable member; four optional discovery members for revocation and introspection; and [§35](${contractLink("35")}), certificate revocation lists, informative.`,
            "**yes** — one pull request per SDK, shipping with its 1.0.0",
          ],
          [
            "1.61",
            `The 1.0.1 release's contract, recorded in [§34.5](${contractLink("34.5")}): an optional \`user_id\` on a certificate and on certificate issue and CSR signing ([§27.11](${contractLink("27.11")}) rule 5), an optional \`expected_updated_at\` on an SSF stream update with the three meanings of \`events_requested\` ([§32.2](${contractLink("32.2")})), the pending-request list's \`total_pending\` and \`truncated\` ([§33.3](${contractLink("33.3")}) rule 16), and informative notes on what the server now does (the SHA-1 escape hatch, a managed client's scopes, the revocation list's cache lifetime, a CA's revocation under Vault custody). No operation is added.`,
            "**yes** — three fields per SDK; one pull request each, shipping with its 1.0.1",
          ],
          [
            "1.62",
            `The 1.1.0 release's contract, recorded in [§34.6](${contractLink("34.6")}): the \`network\` management namespace ([§36](${contractLink("36")}), twelve operations, the registry at 202 across 29) and its place in the manifest ([§27.6.2](${contractLink("27.6.2")})), the device grant's client authentication at both endpoints ([§14.1](${contractLink("14.1")})), a change-taking form for an SSF stream ([§32.2](${contractLink("32.2")})), an untyped request \`user_id\` and "an assigned \`null\` is none" ([§27.11](${contractLink("27.11")}) rule 5), and informative corrections.`,
            "**yes** — one pull request per SDK, shipping with its 1.1.0",
          ],
        ],
      },
      { type: "h", id: "revocation-feed", text: "The revocation-feed poller (§10.4)" },
      {
        type: "p",
        text: `A deployment may publish \`GET /oauth2/revocations\` — the hashed ids of sessions revoked within the last access-token lifetime — and an SDK route guard **SHOULD** poll it, which narrows the revocation window from one token lifetime to one poll interval. An entry is the base64url-unpadded SHA-256 of the \`sid\` claim's exact string, hashed as read: an SDK that parses it to a UUID and re-renders it makes the guard's answer depend on its own UUID parser. Four rules are normative wherever an SDK implements it at all.`,
      },
      {
        type: "list",
        items: [
          "**Default off.** The caller opts in. An SDK that polled by default would change what every existing integration does on upgrade, for a feature the deployment may not even serve.",
          "**Never on the request path.** Poll on a bounded interval (recommended 30–60 s, never shorter than 15 s) and serve the guard from a bounded cached set.",
          "**Never fail closed on the feed.** An unreachable feed, a non-`200`, an unparseable body or an `alg` other than `SHA-256` must behave **exactly** as with the feature off — and specifically **not** as an empty list, which asserts that nothing has been revoked and is a guard silently honouring no revocations while appearing to honour them.",
          "**It only ever rejects.** Every §10.1 local rule still runs first and still decides; a token with no `sid` — client credentials, an RPT, a token exchange — is never matched against the feed at all.",
        ],
      },
      {
        type: "note",
        text: `All eleven SDKs implement it, each with tests pinning those cases, and [§10.4.1](${contractLink("10.4.1")}) records the attachment point per SDK. [§21.10](${contractLink("21.10")}) does the same for the alias handling, and reads \`yes\` in both columns for every SDK. As in §21.9, **an unrecorded row is not a supported answer** — \`declines\`, with a reason, is; silence is not.`,
      },
      {
        type: "table",
        proseFirstCol: true,
        headers: ["SDK", "Attach the poller with"],
        rows: [
          ["Rust", "`JwksVerifier::with_revocation_feed`"],
          ["TypeScript", "`VerifiableSession.revocationFeed`"],
          ["Python", "`JwksVerifier(revocation_feed=…)`"],
          ["Go", "`JWKSVerifier.WithRevocationFeed`"],
          ["Java", "the three-argument `JwksVerifier`"],
          ["Kotlin", "`Builder.revocationFeed`"],
          ["C#", "`JwksVerifier(revocationFeed:)`"],
          ["PHP", "the sixth `JwksVerifier` argument"],
          ["Swift", "`AxiamConfig.revocationFeedEnabled`"],
          ["C", "`axiam_client_enable_revocation_feed`"],
          ["C++", "`AuthenticatorOptions::revocation_feed`"],
        ],
      },
      {
        type: "warn",
        text: "Both halves are opt-in, and neither alone does anything: the server has to publish the feed (`AXIAM__AUTH__REVOCATION_FEED_ENABLED`) and your guard has to attach the poller. Attaching it cannot admit anything local verification would have refused — it only ever rejects — and a guard that cannot reach the feed behaves exactly as one without it.",
      },
      { type: "h", id: "packages", text: "Canonical package names" },
      {
        type: "p",
        text: "Install under exactly these names. Eleven public registries are eleven chances for a typosquat, so pin versions, commit lockfiles and keep dependency scanning on — the threat model carries this as an open, shared-responsibility item.",
      },
      {
        type: "table",
        proseFirstCol: true,
        headers: ["SDK", "Registry", "Package", "Install"],
        rows: SDKS.map((sdk) => [
          sdk.name,
          `[${sdk.registry}](${sdk.registryUrl})`,
          `\`${sdk.pkg}\``,
          `\`${sdk.install}\``,
        ]),
      },
      { type: "h", id: "login", text: "Connect and check" },
      {
        type: "p",
        text: "The shape is the same everywhere: construct a client with an explicit tenant and organization, sign in, ask a question about a resource. Tokens land in `HttpOnly` cookies and the SDK forwards the CSRF token — browser code never touches a token.",
      },
      {
        type: "codegroup",
        caption: "login and an authorization check",
        tabs: tabs((sdk) => sdk.quickstart),
      },
      { type: "h", id: "guards", text: "Guarding a route" },
      {
        type: "p",
        text: "Each SDK expresses the same guard in the idiom of its framework — decorator, dependency, middleware, annotation, attribute or macro. The check runs **before** the handler body, so a denied request never reaches your code, and a guard with no tenant configured fails closed rather than admitting everything.",
      },
      {
        type: "codegroup",
        caption: "declarative route guards",
        tabs: tabs((sdk) => sdk.guardExample),
      },
      { type: "h", id: "guarantees", text: "What every SDK guarantees" },
      {
        type: "list",
        items: [
          "**Tenant is an explicit constructor parameter.** There is no default tenant and no ambient context to get wrong.",
          "**Secrets are wrapped in a redacting type** that cannot be printed, logged or serialised by accident.",
          "**Browser code never touches a token.** Tokens live in `httpOnly` cookies; the SDK forwards the CSRF token for you.",
          "**Concurrent 401s collapse into one refresh**, not N — the single-flight guard is normative, not an optimisation.",
          "**TLS is strict by default**, with mTLS supported everywhere including the SDKs that ship REST only.",
          "**One OPAQUE implementation** is bound by all of them — compiled in, through WebAssembly, or behind a C ABI. No SDK implements OPAQUE itself.",
          "**Declarative route guards** in the idiom of the language — attribute, annotation, decorator, macro or middleware.",
          "**A webhook verifier** that takes the raw bytes, compares in constant time and fails closed. See [Webhooks](#/docs/webhooks).",
        ],
      },
      { type: "h", id: "pick", text: "Pick your language" },
      {
        type: "cards",
        cards: [
          {
            title: "All SDKs →",
            body: "Install snippets, quickstarts and guard examples for every language.",
            to: "sdks",
          },
          {
            title: "Error reference →",
            body: "The three error types and the status mapping every SDK implements.",
            to: "docs",
            doc: "errors",
          },
        ],
      },
    ],
  },
];
