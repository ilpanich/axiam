import type { DocBlock } from "./docs";
import { THREAT_MODEL_SUMMARY } from "./threatModelSummary";
import { SECURITY_VERIFIED_DATE, SECURITY_VERIFIED_RELEASE } from "./version";
import { threatHash } from "./securityLinks";

/**
 * Content model for the Security section.
 *
 * The prose is the public-facing security write-up maintained at
 * `claude_dev/threat-modeling-and-security.md`; every claim in it is backed by
 * verified code, so this module transcribes it rather than paraphrasing. Three
 * things are deliberately preserved from the source and must survive any edit:
 *
 * - the hedges ("in AXIAM's own request path", "self-assessment, not a certified
 *   audit", the no-third-party-audit caution) — they are load-bearing and scoped on purpose;
 * - the absence of extra claims — a plausible additional bullet would be the one
 *   line on the page that nothing verifies;
 * - the shared-responsibility section — it is what makes the rest credible, and
 *   it doubles as a deployment hardening checklist.
 *
 * The threat counts are not written out by hand: they are interpolated from
 * `threatModelSummary.ts`, which is generated from the Threat Dragon model, so
 * the page cannot drift from the model it describes.
 */

const GH = "https://github.com/ilpanich/axiam";
const GH_BLOB = `${GH}/blob/main`;

/** The security advisory form GitHub exposes for private vulnerability reports. */
export const SECURITY_ADVISORY_URL = `${GH}/security/advisories/new`;
export const SECURITY_POLICY_URL = `${GH_BLOB}/SECURITY.md`;

/** Per-framework compliance evidence, checked in control by control. */
const COMPLIANCE = `${GH_BLOB}/docs/compliance`;
/** The committed OpenID Foundation conformance receipts, green and red alike. */
const CONFORMANCE = `${GH_BLOB}/docs/conformance`;
/** The compliance self-assessment the ISO 27001 and CRA mappings live in. */
const AUDIT = `${GH_BLOB}/claude_dev/security-audit.md`;

export interface SecSection {
  id: string;
  /** Sidebar entry. */
  navLabel: string;
  /** Sidebar grouping. */
  group: string;
  title: string;
  blocks: DocBlock[];
  /**
   * Renders the interactive Threat Dragon browser after this section's blocks.
   */
  explorer?: boolean;
}

const {
  total,
  open,
  mitigated,
  notApplicable,
  diagramCount,
  areas,
  categories,
  severities,
  openRisks,
} = THREAT_MODEL_SUMMARY;


export const SEC_SECTIONS: SecSection[] = [
  /* ---- Overview --------------------------------------------------------- */
  {
    id: "glance",
    navLabel: "At a glance",
    group: "Overview",
    title: "Security at a glance",
    blocks: [
      {
        type: "p",
        text: "AXIAM is an identity and access-management platform, so it is itself a piece of security infrastructure: a weakness here is a weakness in every application that trusts it. The project treats that seriously. Security is not a feature bolted on at the end — it is designed in, verified continuously, and documented honestly, including the risks AXIAM cannot close on its own.",
      },
      { type: "p", text: "Three principles run through the whole system:" },
      {
        type: "list",
        items: [
          "**Secure by default.** The safe configuration is the one you get out of the box. Authorization is default-deny, TLS 1.3 is the floor for external traffic, tokens live in `HttpOnly` cookies, secrets are encrypted at rest, and a missing encryption key fails startup rather than silently substituting a weak one.",
          "**Defense in depth.** No single control is load-bearing. Tenant isolation is enforced at the handler, the query and the graph-traversal layers; a stolen token is short-lived, signature-pinned and revocable; a forged message must pass transport, signature and freshness checks before it is acted on.",
          "**Honest about the boundary.** A threat AXIAM cannot close from inside the application — backup encryption, cluster RBAC, per-service broker credentials — is written down as an open item with guidance, not quietly assumed away.",
        ],
      },
      {
        type: "p",
        text: `The system is verified against a **STRIDE threat model of ${total} threats** and a compliance self-assessment covering **OWASP ASVS Level 2, ISO/IEC 27001:2022, the EU Cyber Resilience Act and GDPR**, with its OAuth2/OIDC surface checked against the relevant RFC and OpenID conformance matrices and run against the OpenID Foundation's conformance suite, with the receipts published green and red alike.`,
      },
    ],
  },

  {
    id: "model",
    navLabel: "The threat model",
    group: "Overview",
    title: "The threat model",
    blocks: [
      {
        type: "p",
        text: "AXIAM maintains a formal threat model in **OWASP Threat Dragon** format, built with the **STRIDE** methodology (Spoofing, Tampering, Repudiation, Information disclosure, Denial of service, Elevation of privilege). It is a design-level model: it reasons about the system's data flows and trust boundaries, and records the specific control that answers each threat — or marks the threat open and says why.",
      },
      {
        type: "table",
        proseFirstCol: true,
        headers: ["", ""],
        rows: [
          ["Methodology", "STRIDE, per-element"],
          ["Tool", `OWASP Threat Dragon (model schema v${THREAT_MODEL_SUMMARY.version.split(".")[0]})`],
          ["Diagrams", String(diagramCount)],
          ["Threats identified", String(total)],
          ["Mitigated / Open", `${mitigated} / ${open}`],
          ["Not applicable (specified, not built)", String(notApplicable)],
        ],
      },
      {
        type: "p",
        text: "Every threat is examined against the STRIDE categories that apply to its element type (actor, process, data store or data flow). A threat is marked **mitigated** only where a control exists in the codebase and can be pointed at; where the residual risk is accepted, deferred, or belongs to whoever deploys AXIAM, it stays **open** and explains itself. An honest open item is more useful than an optimistic closed one. A third status, **not applicable**, is used for one thing only: entries written for a surface AXIAM does not have, so that a build would start from them. They count in the total and in neither of the other two, and each becomes mitigated or open in the commit that builds what it describes. It is never a way to park a threat against something that exists: where a recipe AXIAM ships stands in for part of that surface (the operator-run FreeRADIUS recipe of `1.0.1`), the entries it answers are judged for the recipe, and are mitigated or open like any other; and where AXIAM builds part of it (the decision route and network management API of `1.1.0`), the entries of what it built are judged for that code.",
      },
      { type: "h", id: "coverage", text: "Coverage by area" },
      {
        type: "table",
        proseFirstCol: true,
        headers: ["Area", "Threats", "Open", "Not built"],
        rows: areas.map((a) => [
          a.title,
          String(a.total),
          String(a.open),
          String(a.notApplicable),
        ]),
      },
      {
        type: "p",
        text: "The concentration of open items in *Deployment* and *Client SDKs* is deliberate and expected: those are the two areas where security is a shared responsibility between AXIAM and the people who run and integrate it. The five diagrams of AXIAM's own request path — authentication, OAuth2 and tokens, federation, authorization, PKI — carry **four** open items at model 2.47.0, all residuals that land at least partly outside AXIAM: a key extracted from a device (T-94), a partner's IdP populating the user table under opt-in just-in-time provisioning (T-161), a leaked SAML signing key that service providers pinned (T-306) and a service provider's own session outliving the AXIAM session (T-380). Four more closed at model 2.38.0: a relying party's access token approving a device authorization (T-447, #549), a locked account told apart from an unknown name (T-469, #564), no published certificate revocation list (T-102, #565) — each issuing CA whose key AXIAM holds now publishes one, and the OAuth2 mTLS client methods read a certificate's status as device sign-in does — and a revocation that never reached Vault's own list for a CA whose key Vault's PKI engine holds (T-470), now forwarded there. The directory identity source carries none: its last open item — with just-in-time provisioning on, a sign-in for a name AXIAM holds no account for reached the directory with no AXIAM counter in front of it (T-332) — closed with a failure counter per tenant and login name, as the trade-off before it, a tenant's directory host held to no address policy (T-300), closed with the connector's address guard. Three entered with the SAML identity provider's issuer: a leaked signing key outlives its retirement at service providers that pinned the certificate (T-306), credential rotation waited for a promote verb (T-309) — closed when the registry routes added it, in one transaction, with the next credential published in the IdP metadata first — and a `SessionIndex` shared by every SP of one sign-on let colluding SPs correlate it (T-312) — closed when single logout gave every SP a random index of its own, recorded before signing; a fourth that entered with it — whether an email `NameID` may carry an address AXIAM never verified — was decided by the SSO endpoint, which asserts an address only when it was verified or the account activated (T-313). The Low item the SSO endpoint added — a `RelayState` and the pending sign-on handle reaching the request log through the request tracer's record of the query string (T-325) — closed when the tracer began redacting query values, which also took `/oauth2/authorize`'s `state`, reset tokens and search terms out of the log. The one it briefly carried, the 60-second grace a rotated refresh token keeps, was recorded open at 1.0.0-beta13 rather than absorbed and then closed by a decision: the grace now applies only to the FAPI 2.0 profile that requires it and sender-constrains every token, and a rotated token presented again is marked and audited whichever way it is answered (T-254). And the two Medium items that had sat on the token service and on the SDK route guard since the first version of the model — the fifteen-minute revocation window, seen from each side — closed together at 1.0.0-beta14, when the optional revocation feed the server publishes gained a poller in all eleven SDKs (T-39, T-143). The twenty-eight SAML identity provider entries of model 2.25.0 (T-357 … T-384) were open for a reason none of these had: they were written before the code they describe, so they closed as the registry routes, the metadata endpoint and single logout landed — all but T-380, a service provider's own session outliving the AXIAM session, which is accepted. The Shared Signals Framework transmitter (model 2.27.0, T-385 … T-401) added four of the same kind on the *Audit, webhooks, email & notifications* diagram: the push endpoint at delivery time, event flooding of a receiver and the poll buffer stayed open until the delivery task built them on the controls already decided — it did, in model 2.28.0, and T-392, T-394 and T-395 are mitigated, each with the tests its mitigation names — leaving a replayed SET open until the SDK receiver helper that de-duplicates its `jti` shipped (T-388) — it did, in all eleven SDKs with contract 1.58 on 2026-10-09, each with its replay test, and T-388 is mitigated at model 2.37.0. The delivery entries of model 2.29.0 add one more, and it is accepted rather than deferred: an SSF event that cannot be produced or queued is lost with a log line and nothing else, because a logout must not fail when a receiver's queue is down (T-405). Model 2.36.0 adds a tenth diagram of a different kind: the RADIUS front end the G-11 spike declined, drawn so that a future build starts from its twenty-one entries (T-448 … T-468) — among them the limiter and lockout it must carry from its first commit, an Access-Reject that is no user oracle, a per-NAS secret sealed, write-only and bound to its address, a required `Message-Authenticator`, and the MD5-only attributes treated as the weakness they are. The native front end is not built, so most of its threats are recorded **not applicable** rather than open or mitigated; since `1.0.1` an operator-run FreeRADIUS recipe (`docs/pki/freeradius.md`, with an `eapol_test` end-to-end) stands in for it, and the entries it answers are judged for the recipe: four are mitigated for it (T-449, `Message-Authenticator` required; T-454, an upstream image referenced by digest and nothing vendored; T-456, EAP-TLS only and TLS 1.3 only; T-459, one tenant's signing CA as the only anchor) and two are open for it, with their bounds stated in the guide (T-450, the EAP-TLS keys under MD5 obfuscation on plain UDP, where RadSec is the operator's choice; T-462, the revocation lag of a fetch interval plus 300 s plus `Session-Timeout`, with no way to end a session already admitted). Fifteen stayed not applicable at `1.0.1`, each saying why. Since `1.1.0` (the Live profile, formerly D4) AXIAM decides for the recipe once per authentication and manages network segments and their reply profiles itself, and the entries of what it built are judged for that code: five more of the diagram's entries are mitigated for the decision route (T-457, T-461, T-463, T-464, T-468), and ten enter (T-478 … T-487) — at `1.1.0` six mitigated and four open: three Low residuals of the network write gate (T-481, T-483, T-484) and the price of a check per authentication, AXIAM's availability being the network's (T-486); `1.1.1` closed two of the residuals (T-483 and T-484), so two stay open (T-481, T-486). Ten stay not applicable: the native listener, EAP state machine and NAS registry, and three decision entries the Live profile does not build. The same pass re-judged T-102 and reopened it: AXIAM publishes no certificate revocation list, so a relying party that validates AXIAM-issued certificates itself cannot learn of a revocation, and inside AXIAM only device authentication by certificate reads a certificate's status (not the TLS handshake, nor OAuth2 `tls_client_auth`) — closed at model 2.38.0, when each issuing CA began publishing a list and `tls_client_auth` began reading status (#565). The W6 F4 review (model 2.36.1) corrected that last point and added T-469: the lockout branch of the password login answers without the equalising verify, so a locked account is told apart from an unknown name — closed at model 2.38.0, when that branch and every gRPC `ValidateCredentials` refusal began costing one verify under the same permit (#564). The 1.0.0 release wave also closes T-117 (#551): each rule mails one event type at most once per window and counts the rest, the next mail carrying the count, off the audit worker's path and with one datastore write per replica and window rather than one per event (R1W2-01); and T-108 (#553): a request-audit row that is dropped or fails to append is counted, shown on `/health/jobs` and, where a dead-letter file is configured, kept in it, within a byte budget that keeps a reserve for the GDPR records (R1W2-02). Model 2.47.0 (`1.4.0`) records the source audit of 2026-11-14 and its fix plan: thirty-four entries enter, T-496 … T-529, every one mitigated with the test its fix names, so the open count is unchanged. Among them: a suspended tenant that went on issuing and accepting credentials (T-510); a WebAuthn or MFA ceremony token, signed with the access-token key, accepted as an access token (T-500); a tenant administrator reading the system audit partition, rewriting the organization's security baseline or exporting a sibling tenant's audit trail (T-497 … T-499); the gRPC `UserService` answering any same-tenant token (T-509); unsigned messages acted on from the server's own queues, and unsigned authorization responses (T-511, T-512); the SSRF pin bypassed through an environment proxy (T-507); and eight SDK-side entries carried to the eleven SDKs by contract 1.68 (T-516 … T-523).",
      },
      { type: "h", id: "coverage-stride", text: "Coverage by STRIDE category" },
      {
        type: "p",
        text: "Each element is examined against the STRIDE categories that apply to its type — an actor can be spoofed or repudiate an action, a data flow can be tampered with, disclosed or flooded, a process can be all six — so the distribution below follows the shape of the system rather than a quota. Every threat is counted once, under the category recorded against it in the model.",
      },
      {
        type: "table",
        proseFirstCol: true,
        headers: ["Category", "Threats", "Open", "Not built"],
        rows: categories.map((c) => [
          c.name,
          String(c.total),
          String(c.open),
          String(c.notApplicable),
        ]),
      },
      { type: "h", id: "coverage-severity", text: "Coverage by severity" },
      {
        type: "table",
        proseFirstCol: true,
        headers: ["Severity", "Threats", "Open", "Not built"],
        rows: severities.map((c) => [
          c.name,
          String(c.total),
          String(c.open),
          String(c.notApplicable),
        ]),
      },
      {
        type: "p",
        text: `Severity records the impact if the threat were realised, so it does not change when the threat is mitigated: a closed Critical stays Critical, because that is the weight the control carries. The ${open} still-open items are listed one by one in the [open risk register](#open-risks), each with the element it sits on and where responsibility for it lands.`,
      },
    ],
  },

  {
    id: "diagrams",
    navLabel: "Diagrams & threats",
    group: "Overview",
    title: "Diagrams & threats",
    explorer: true,
    blocks: [
      {
        type: "p",
        text: `All ${diagramCount} data-flow diagrams below are rendered directly from the Threat Dragon model kept in the repository — the same JSON the maintainers edit. Pick a diagram, then click any element or flow to read the threats recorded against it, each with its STRIDE category, severity, status and the control that answers it (or, for an open item, the residual risk and who owns it).`,
      },
    ],
  },

  {
    id: "boundaries",
    navLabel: "Trust boundaries",
    group: "Overview",
    title: "Trust boundaries",
    blocks: [
      {
        type: "p",
        text: "Ten trust boundaries recur across the system as built, and the table closes with an eleventh that is drawn but whose native side is not built: the RADIUS front end the G-11 spike declined, for which an operator-run FreeRADIUS recipe has stood in since `1.0.1`, and which since `1.1.0` asks AXIAM's own decision route once per authentication. A data flow that crosses one is a place where authentication, authorization, validation and transport protection all have to be re-established — nothing is assumed across a boundary.",
      },
      {
        type: "table",
        proseFirstCol: true,
        headers: ["Boundary", "Separates", "What must hold on every crossing"],
        rows: [
          [
            "Public Internet ↔ AXIAM",
            "Browsers, SDK callers, IoT devices, external IdPs",
            "TLS 1.3 — terminated by the server itself on the documented topology — authentication, rate limiting keyed on a peer address derived by a stated rule, CSRF on cookie requests, input validation; forwarded headers (`X-Forwarded-For`, `X-Client-Certificate`) trusted only from a proxy the deployment runs; the authorization endpoint's own `SameSite=Lax` session cookie read only for a client that opted into browser sign-on, and `Secure` whatever the deployment says",
          ],
          [
            "AXIAM ↔ data tier",
            "Application pods ↔ SurrealDB, RabbitMQ, Vault / Secrets",
            "Private network, credentialed connections, TLS-only AMQP, parameterised queries, tenant scoping at the repository layer",
          ],
          [
            "Tenant ↔ tenant",
            "Every tenant's data from every other's",
            "Tenant context derived from the verified session or JWT — never from request input — and enforced on every query and graph traversal; cross-tenant reach only as an explicit organization-scope claim — narrowable to named tenants per role assignment — verified to stay inside the caller's organization and reach",
          ],
          [
            "AXIAM ↔ third parties",
            "Outbound to IdPs, email providers, webhook receivers",
            "SSRF guard with resolve-and-pin, HTTPS enforcement, response-size caps, HMAC signatures on deliveries",
          ],
          [
            "AXIAM ↔ tenant directory",
            "AXIAM ↔ a tenant's own LDAP or Active Directory server (G-3)",
            "TLS before any bind or search — `ldaps://`, or StartTLS that fails closed — verified against the tenant's anchors and the URL's host; referrals never followed; filters built only through RFC 4515 escaping; no DN ever constructed; a bounded per-tenant pool; a read-only bind account",
          ],
          [
            "AXIAM ↔ SAML service providers",
            "AXIAM's SAML identity provider ↔ the applications a tenant registered to receive assertions (G-2)",
            "Assertions always signed with the tenant's own credential and posted only to a registered ACS URL; an SP's requests and logout messages trusted only as far as its registered certificate verifies them, per node and SHA-2 only; logout messages signed by AXIAM only for a session holder or a verified SP (D-38); every browser route the same `404` when SAML is unavailable or off (D-20)",
          ],
          [
            "AXIAM ↔ SSF receivers",
            "AXIAM's Shared Signals Framework transmitter ↔ the relying parties a tenant administrator registered a stream for (G-5)",
            "Every SET signed with the deployment key, `typ: secevent+jwt`, the tenant issuer and the stream's audience, unique across the deployment (D-47); signed only at delivery for an enabled stream that carries the event (D-48, D-51); pushed only to an endpoint under the webhook outbound address policy, with a sealed credential that never follows the endpoint to another origin (D-49); inbound stream management and polling only with an OAuth2 client-credentials token carrying `ssf.manage`, and only for the streams bound to that `client_id` (D-50)",
          ],
          [
            "AXIAM ↔ SCIM downstreams",
            "AXIAM's outbound SCIM client ↔ the SCIM 2.0 service providers a tenant administrator registered as targets (G-6)",
            "Every request — the OAuth2 token request too — only to an `https` host resolved fresh to globally routable addresses and pinned, with no redirect followed (`guarded_fetch_no_redirect`, `allow_private = false`); a sealed credential bound to the URL it was registered for and opened only after the target is read again unchanged (D-57); only references on the queue and a fixed attribute set on the wire; nothing a downstream answers written into AXIAM's directory, and no downstream account touched unless its `externalId` is an id of this tenant (D-58)",
          ],
          [
            "CIBA consumption device ↔ authentication device",
            "The device a CIBA client runs on, which names a user but holds none of the user's credentials ↔ the user's own device, where AXIAM authenticates them (G-7)",
            "The client authenticated exactly as at the token endpoint and never standing in for the user: only the request's own user, after a full sign-in, moves it to approved, with the `acr` derived from that sign-in; the hint resolving silently (no `unknown_user_id`); the binding message the only content shown on both sides, bounded and printable; the `auth_req_id` stored hashed and redeemable once, by the client that started it; prompts throttled per user; a ping only to a registered `https` endpoint under the outbound address policy",
          ],
          [
            "Server ↔ SDK / admin UI",
            "The server contract from its client implementations",
            "One cross-language contract — TLS policy, secret redaction, CSRF, AMQP HMAC — enforced by CI drift and protobuf gates",
          ],
          [
            "NAS ↔ AXIAM — native side not built",
            "The switches, access points and VPN gateways a tenant would register ↔ a RADIUS front end AXIAM does not have (G-11, declined 2026-10-06); the operator-run FreeRADIUS recipe of `1.0.1` terminates RADIUS in its place, and since `1.1.0` asks AXIAM's decision route per authentication",
            "Specified for any native build, from its first commit: `Message-Authenticator` required on every profile with a shared secret and verified before anything else; the per-NAS secret sealed, write-only and bound to the address it was registered for; the tenant the authenticated NAS's alone; one Access-Reject for every failure; the listener's own limiter and the console's lockout. Built for the decision route (`1.1.0`): mutual TLS that ends at AXIAM and a certificate-bound FreeRADIUS service account as the only caller; the caller's tenant the only tenant; one negative answer whatever the cause; a reply rendered from a closed dictionary and clamped to the tenant's cap; the listener exposed to the FreeRADIUS servers alone",
          ],
        ],
      },
      { type: "h", id: "assets", text: "The assets worth protecting" },
      {
        type: "table",
        proseFirstCol: true,
        headers: ["Asset", "Protection", "Compromise would mean"],
        rows: [
          [
            "JWT signing key (Ed25519)",
            "Secret provider — Vault in production — never in the image",
            "Any identity in any tenant forged",
          ],
          [
            "Organization CA private key",
            "Per-CA custody: AES-256-GCM at rest, or held in Vault",
            "Any user/service/device certificate minted",
          ],
          [
            "Tenant signing CA private key",
            "Same per-CA custody; path-length-zero intermediate",
            "One tenant's certificates minted; revocation scoped to that tenant",
          ],
          [
            "Password hashes",
            "Argon2id, per-user salt, pepper",
            "Offline cracking of credentials",
          ],
          [
            "OPAQUE setup key & per-tenant OPRF seeds",
            "Secret provider; seeds AES-256-GCM encrypted at rest",
            "Stolen OPAQUE records become dictionary-attackable",
          ],
          ["MFA secrets", "AES-256-GCM encrypted at rest", "Second factor defeated"],
          [
            "Refresh tokens & sessions",
            "Stored hashed, single-use rotation; a 60-second grace after rotation for FAPI 2.0 clients only, and any presentation after rotation is marked and audited",
            "Sustained impersonation",
          ],
          [
            "Client & webhook secrets",
            "Hashed / encrypted, redacted from logs",
            "Service-account impersonation; forged events",
          ],
          [
            "Directory bind secret",
            "AES-256-GCM at rest under an optional key; write-only, never returned or logged",
            "The tenant's directory readable by whoever holds it",
          ],
          [
            "SCIM target credentials",
            "AES-256-GCM at rest; write-only, never returned or logged; sent only to the URL it was registered for",
            "The tenant's downstream directory writable as AXIAM",
          ],
          [
            "CIBA request identifiers",
            "Stored as SHA-256 only; a ping request's identifier and notification token AES-256-GCM at rest; redeemable once, by the client that started the request",
            "A user's approval turned into tokens by someone else",
          ],
          [
            "SAML IdP signing key",
            "RSA-4096, AES-256-GCM at rest under `pki_encryption_key`; one credential per tenant, rotated by a promote verb",
            "Assertions for any user of the tenant, accepted by every service provider that pinned the certificate",
          ],
          [
            "SSF push credentials",
            "AES-256-GCM at rest under `pki_encryption_key`; never sent to another origin than the endpoint's",
            "Forged event deliveries accepted by a receiver's push endpoint",
          ],
          [
            "Network policy — segments, reply profiles, the `Session-Timeout` cap",
            "A reserved resource subtree and permission namespace; every write through one gate that bounds it to what the writer may grant, conditional on the version read and audited with the values before and after",
            "Devices re-placed onto other VLANs: a quarantine lifted, a fleet moved onto a privileged segment",
          ],
          [
            "FreeRADIUS decision credential",
            "A `Service` certificate whose key lives on the FreeRADIUS host, never in AXIAM; its token bound to that certificate and accepted only over mutual TLS that ends at AXIAM; `network:decide` granted per site",
            "Placement answers for that server's sites, and audit volume up to its allowance, until the certificate is revoked",
          ],
          [
            "Authorization graph",
            "Private data tier, API-only mutation, audited",
            "Silent privilege escalation",
          ],
          ["Audit log", "Append-only, OpenPGP-signed", "Loss of accountability"],
        ],
      },
    ],
  },

  /* ---- How AXIAM defends each layer ------------------------------------- */
  {
    id: "auth",
    navLabel: "Authentication & sessions",
    group: "How AXIAM defends each layer",
    title: "Authentication & sessions",
    blocks: [
      {
        type: "list",
        items: [
          "**Passwords** are hashed with **Argon2id** at OWASP-recommended parameters (~19 MiB memory cost, per-user salt, server-side pepper). Plaintext passwords are never stored or logged.",
          "**Login is enumeration-safe and brute-force-resistant**: an unknown user, a bad password and an account serving a lockout return the same uniform failure, and each costs one Argon2id verify (two while a previous pepper is configured) under the same bounded hash permit — against a dummy hash when there is no real one to check, never the locked account's own, and produced by the production hashing path so it carries the production parameters and pepper (until `1.4.0` it was a constant whose verify cost about a fifth of a real one, T-504) — so neither timing nor, under load, the `503` status distinguishes them, and gRPC `ValidateCredentials` equalises every refusal the same way; failed attempts drive an atomic, exponential-backoff lockout that is shared by every credential-checking path — REST, OPAQUE and gRPC alike — and metered against the organization's own effective threshold (org baseline, tenant override), with the deployment default only as a fail-safe floor when settings cannot be resolved.",
          "**Rate limits are sized by what an operation costs, not by one global number.** A password verification is thousands of times more expensive than a permission check, so it gets its own much tighter ceiling — and that ceiling is deliberately *not* derived from the throughput knobs, so tuning a cluster for authorization volume cannot widen credential guessing as a side effect. The internet-facing human endpoints (login, registration, password reset, MFA) keep strict per-IP limits under every deployment profile, enforced structurally: the tuning presets are prevented from touching them at all. Every request path is bounded, including infrastructure endpoints like health and reflection — there is no unmetered route. That last sentence was not true of one route until `1.0.0-beta17`: the device login, `POST /api/v1/auth/device`, was registered with no limiter at all while every neighbouring auth resource carried both layers — although its happy path makes the server complete a TLS handshake with a client certificate, the most expensive work an unauthenticated caller can ask of it. It now carries both, as `/auth/login` does, under `AXIAM__RATE_LIMIT__DEVICE_LOGIN_PER_MIN` — 60 per minute per IP by default, which holds nine hundred devices re-authenticating once per token lifetime behind one address — and it sits in the machine family rather than the human one, so the `gateway` and `mesh` presets scale it to 300 and 3 000 for a fleet behind one NAT.",
          "**MFA** is built in — TOTP today, WebAuthn/passkeys for phishing-resistant, origin-bound second factors. TOTP codes are single-use within their window (replay is rejected with an atomic compare-and-set), and the MFA challenge is a distinct, single-use, no-authority token so the second factor can never be skipped by replaying it. Passkeys also work as a **usernameless, one-step sign-in** (discoverable credentials), and that path re-establishes every gate the password step would have run: account status and lockout are checked, the operator's login-veto hook still fires, and the anonymous start endpoint touches no storage — so it cannot be used to probe which workspaces or accounts exist. A completed passkey ceremony also leaves the browser in the same session posture as a password login — the same `HttpOnly` cookie triple and CSRF token — while non-browser clients adopt the token pair from the response body, as the SDK contract has them do. And enrolling a passkey is enrolling a *factor*: from the moment a WebAuthn credential exists, the next sign-in demands a second factor — an abandoned, unconfirmed TOTP enrollment is dropped rather than silently promoted alongside it — and removing the last credential turns the requirement back off. A passkey or a security key can also be the *first* factor: forced first-login enrolment under a tenant that requires MFA runs the same WebAuthn registration ceremony from the same setup token as the TOTP path, under the attestation and user-verification policies the tenant already applies, and a setup token adds an account's first factor and never a second — an account that already has one is refused, on both paths. Resetting MFA evicts every factor, the WebAuthn credentials as well as the TOTP secret, in the same call that revokes the sessions; and a user cannot reset their own account below a tenant's MFA floor — where the tenant enforces MFA, the self-service reset is refused with its own error code, `mfa_enforced`, and an administrator does it for them. Since `1.4.0` a TOTP re-enrolment is staged and promoted only when confirmed, so restarting an enrolment never invalidates the authenticator the user already has; setup tokens are single-use and refused for an account that already holds a factor; the WebAuthn second-factor finish runs the same sign-in gate as the first step; and wrong second-factor codes count toward the per-account lockout, which for an MFA account only a completed second factor resets, never the password alone (T-527).",
          "**User verification on a WebAuthn ceremony is a policy, not a library constant.** `webauthn_user_verification` is an organization baseline every tenant inherits and may only tighten — `required` > `preferred` > `discouraged` — and it defaults to `preferred`, so a security key with no PIN can be enrolled as a *second* factor and the server records whether verification happened. Two ceremonies ignore the setting on purpose: usernameless passkey sign-in keeps `required`, because there the credential is the only factor and possession alone must never be a complete login, and attested registration keeps the `required` the library imposes. A relaxed setting weakens no existing credential — the policy a credential was enrolled under is recorded and honoured for the rest of its life — and the setting is a required field on the settings write, so a client cannot relax it by omission.",
          "**Tokens**: access tokens are **EdDSA (Ed25519) JWTs**, 15 minutes long. The verifier pins the algorithm and never reads it from the token header, so `alg:none` and HMAC-key-confusion attacks are rejected outright. Since `1.4.0` every kind of JWT also names itself: an access token is signed with `typ: at+jwt` and a `kid`, the WebAuthn-ceremony, MFA-challenge and MFA-setup tokens carry types of their own, and each verifier requires its own type — so a ceremony token, signed with the same key, is refused wherever an access token is expected, on REST, gRPC and introspection (T-500; `AXIAM__AUTH__REQUIRE_ACCESS_TOKEN_TYP`, on by default). Refresh tokens are opaque, server-stored and **single-use with rotation**: the rotated token is revoked and a second presentation is refused. A client registered on the FAPI 2.0 profile is the exception — there the rotated token is retired on a 60-second grace clock rather than destroyed, which is §5.3.2.1-9's recovery for a client whose rotation response was lost, and is affordable there because that profile binds every token to a key the client must also hold. Two genuinely concurrent rotations still cannot both find a live row. And a refresh token presented **after** it was rotated is never silent, inside the window or outside it: it is counted on the session it belongs to and written to the audit log as `oauth2.refresh_token_replayed`, saying how it was answered, and never carrying the token itself. Since `1.2.0` a replay outside the grace also **revokes the session it belongs to** and every refresh token issued under it, the successor included. Only the token's own client, passing the token's sender constraint, triggers that, so a thief presenting a stolen token cannot use it to sign its owner out; an organization that needs the older refuse-and-audit answer sets `oauth2.refresh_reuse_response` to `refuse` (T-37, T-254). In the browser, tokens live only in `Secure` / `HttpOnly` / `SameSite=Strict` cookies — never in `localStorage`, never in a URL — and logout's removal cookies are built from the same setters they clear, so the protective attributes are mirrored by construction rather than restated.",
          "**Sign-out can reach a token before it expires, without a round trip per request.** An access token is self-contained, so a logout, a role removal or an account disable does not reach a token already in a caller's hands until it expires — up to fifteen minutes, and the documented answer has been gRPC introspection, at a network round trip per request. Since 1.0.0-beta14 a deployment can instead publish an optional revocation feed (`GET /oauth2/revocations`, off by default): the base64url SHA-256 of each session id revoked within the last token lifetime — never an id, a subject, a tenant or a timestamp — bounded by the revocation rate over fifteen minutes rather than by history, and cacheable like the JWKS beside it. Every SDK route guard can poll it and refuse a revoked session within one poll interval. It narrows the window and is deliberately not a control: a guard that cannot fetch the feed behaves exactly as it does without it, the feed can only ever turn an accept into a reject, and local verification still decides.",
          "**Logging out ends the sign-in, not only the cookie.** Since `1.2.0` a single-session logout — `/auth/logout`, RP-initiated logout and SAML single logout — revokes every OAuth2 refresh token issued under the session, for every client and grant bound to it. It revokes them before it deletes the session, so a logout whose writes fail is reported as failed, never as signed out, and repeating it with the same credential completes it. Since `1.2.1` every session carries a **lineage** key, minted at sign-in and copied by every console refresh, so the logout also reaches the grants authorized before a refresh, an `id_token_hint` from before a refresh ends the live console session, and back-channel logout reaches every client that joined (T-249). An administrator's MFA reset revokes the user's refresh tokens as a password reset does.",
          "**Password reset** uses CSPRNG-generated, single-use, short-lived tokens (never time-ordered UUIDs), delivered over an authenticated POST, and consuming a reset invalidates every existing session. Since `1.4.0` a reset, a password change or a SCIM password write also deletes the user's OPAQUE record in the same transaction — before, with OPAQUE optional, the old password still opened an OPAQUE login — and moves a credential version that pending MFA and WebAuthn ceremonies, refresh rotation and the authorization-code, device and CIBA grants are checked against, so nothing the old credential produced outlives it (T-503). An optional **Have I Been Pwned** k-anonymity check (only a five-character hash prefix leaves the server, behind a circuit breaker) blocks known-breached passwords.",
          "**OPAQUE (RFC 9807) is available as an augmented PAKE** — off by default, enabled per organization or tenant, with a tenant able to tighten but never relax the organization baseline. With it enabled, the plaintext password never reaches the server at all: not a TLS-terminating proxy, not a request-body log, not a heap dump. Stolen OPAQUE records are not offline-attackable at KDF cost the way a hash corpus is — recovering a password additionally requires the tenant's OPRF seed, which is AES-256-GCM encrypted at rest under a key held in the secret provider. Unknown identities receive a stable, well-formed decoy response so the flow is enumeration-safe, and a failed exchange accrues toward the same lockout as a failed password. One audited implementation (`axiam-opaque`, with C-ABI and WebAssembly builds) serves all eleven SDKs and the admin UI, instead of eleven hand-written PAKEs.",
          "**SCIM provisioning uses purpose-bound long-lived tokens.** Okta and Entra can only present one static bearer string, so AXIAM mints one that is accepted on `/scim/v2/*` and nowhere else, carries no permissions of its own (the resolved tenant user's RBAC still decides), is stored hashed with the plaintext returned exactly once, and is expiring, revocable and audited. Deprovisioning a user through SCIM also revokes their live sessions and refresh tokens. A provisioning write that loses a datastore race is retried, and one that stays lost answers `503` with `Retry-After: 1` rather than `500` — which an identity provider reads as a failed sync and answers by re-sending the whole record. That answer is rendered by the SCIM endpoint's own error type, which for a day after the rest of the change still fell through to `500`; it has carried the `503` since 2026-09-13, with a test over the wire.",
        ],
      },
    ],
  },

  {
    id: "authz",
    navLabel: "Authorization & tenant isolation",
    group: "How AXIAM defends each layer",
    title: "Authorization & tenant isolation",
    blocks: [
      {
        type: "p",
        text: "Tenant isolation is the core guarantee of a multi-tenant IAM, so it is enforced redundantly rather than at one chokepoint:",
      },
      {
        type: "list",
        items: [
          "**Tenant context comes from the verified session or JWT, never from request input.** A caller cannot name a tenant it does not belong to. The organization claim in a token is derived server-side from the tenant record on both login and refresh — it is never accepted from the client.",
          "**Cross-tenant reach is an explicit claim, never an inference.** Organizations hold their estate-wide principals in one reserved organization scope — itself a tenant, so every isolation control applies to it. The engine reads a subject's grants across a tenant boundary only under an explicit organization-scope claim (`SubjectScope`), which an ordinary tenant principal cannot express at all, and only *global* grants carry across: a resource-scoped grant names a resource in the organization scope, and a same-named resource in another tenant is a different thing. The claim is produced in exactly one place, after resolving the tenant record and checking it is the organization's reserved scope, and the `X-Axiam-Tenant` header an organization-level principal switches tenants with is verified to stay inside its own organization — failing closed when it cannot be verified. Revoking an organization-level role sweeps the decision cache in every tenant, not just the one the revocation happened in.",
          "**Organization-level actions require an organization-scoped principal, not merely the permission.** Creating organizations or tenants, every CA operation, the FIDO metadata refresh and — since `1.4.0` — reading the system audit partition, reading or rewriting the organization's security baseline and its email configuration, and reading or exporting another tenant's record and audit trail are refused to any caller whose record does not live in the organization's reserved scope — keyed on where the principal lives, not on what its roles carry, and failing closed when that cannot be resolved. The grant data agrees with the guard: tenant roles are seeded *without* the organization-level actions, a boot-time reconciler revokes ones seeded earlier, and a consistency test reads the handler sources to prove every withheld action is scope-guarded. Deployment-wide rosters honour the same boundary — an organization sees only itself in the organization listing, and the tenant roster answers each administrator with exactly the tenants it reaches. The `1.4.0` additions closed a real gap: those actions had been seeded to ordinary tenant administrators with no guard, so one tenant's administrator could weaken the MFA, password and lockout baseline every sibling tenant inherits, or read their unauthenticated traffic and audit trails; the reconciler revoked the grants at the first boot of `1.4.0`, and a consistency test now lists every `/organizations/{org_id}` route with its guard and compares the list with the router both ways (T-497 … T-499).",
          "**A suspended tenant stops at every door.** Until `1.4.0` a tenant's `Suspended` status was stored and shown but enforced nowhere, so suspending a compromised tenant stopped nothing. One predicate is now checked wherever a credential is issued or accepted — password login and refresh, every OAuth2 grant and token exchange, device login, WebAuthn, federated sign-in (before any user, link or session is provisioned), SCIM tokens, the REST extractor, gRPC and the AMQP authorization consumer — and suspending deletes the tenant's sessions and revokes its refresh tokens in the same transaction as the status write. The organization's own tenant cannot be suspended, and a password sign-in learns of the suspension only after the password verified — for a locked account, not even then (T-510).",
          "**Cross-tenant reach can be narrowed to named tenants.** A role assignment can carry a `tenant_scope` confining an organization-level account to particular tenants of its organization. The rule is written once and enforced at every door: the engine's single and batch paths filter per decision, organization-wide actions are refused to a confined account, the `X-Axiam-Tenant` switch refuses tenants outside the account's reach, and `/auth/me` reports `reachable_tenant_ids` and withholds the `*` wildcard so the admin UI never offers a control the server would refuse. Existing assignments are untouched by the migration — an unrestricted grant stays unrestricted until an administrator narrows it.",
          "**What a grant reaches is what the model says it reaches.** An assignment that names no resource is tenant-wide — the meaning the field has always been documented to carry, and one the engine had failed to honour, leaving such grants silently inert and nudging administrators toward wider ones. Tenant-wide, not organization-wide: an unscoped assignment in an organization's own tenant does not reach its member tenants. A grant on a scope constrains the resource that scope lives on and is inherited whole by everything beneath it, with denies inheriting by the same rule — and it never widens sideways (a grant on `billing` does not reach `payroll`) or to a scope on an unrelated resource, both pinned by tests. Because the first of these turns previously dormant assignments into live grants at upgrade, the upgrade note says how to find them first.",
          "**One acting-tenant resolution, for every extractor.** The organization-reach check that lets an organization-level principal act on one of its tenants is implemented once and shared by both request extractors, including the one the authorization-check endpoints bind — a second copy of that check, or a path without it, is exactly how a guard drifts on one route and not the others.",
          "**Repository queries are tenant-scoped and parameterised.** Every SurrealQL statement uses bind parameters — no query is assembled by string concatenation of user input — and carries a `tenant_id` predicate. Cross-tenant graph edges are stripped during permission resolution rather than followed. The isolation is enforced twice over: an edge that would cross tenants cannot be *written* in the first place, and every traversal that reads one — including group membership, the indirect path by which roles are inherited — re-checks the tenant at read time rather than trusting the write-time guard. Counts are held to the same rule as rows: until `1.4.0` the two group member counts lacked the tenant predicate and could report another tenant's members (T-505).",
          "**The authorization engine is RBAC, default-deny, with explicit deny-override.** A route with no declared permission is refused, not allowed. Roles cascade down a resource hierarchy with bounded, cycle-safe traversal — unless the assignment was made with `inherit: false`, which stops it at the resource it names, for allows and denies alike — and a grant carries `effect: \"allow\" | \"deny\"` — an explicit deny overrides every allow, at any depth of the hierarchy and at equal specificity, so adding a deny rule can never widen access and can never be undone by adding allows (asserted by an exhaustive property test). The `inherit` flag, new in `1.0.0-beta17`, is only safe if every path reads it, so it is read in the one function the single and the batch evaluation paths share and in both the direct and the group-inherited queries — a flag honoured on one path would leave a non-inheritable allow cascading on the other. It is refused with `400` where the engine would ignore it, on a tenant-wide assignment and on a global role, and it can be changed only by unassigning and assigning again, each of which flushes the subject's cached decisions. That matters in one direction especially: `false` on an allow narrows access, but `false` on a deny re-opens every descendant the deny covered, so the admin console makes the change a confirmed act rather than a toggle. An absent flag reads as `true`, so every existing assignment keeps its meaning; and making a role global after assigning it non-inheritably widens that assignment to everywhere, as it widens every assignment of the role — the console names those assignments and asks first.",
          "**The performance caches are short-lived, and a change is immediate on the replica that makes it.** AXIAM caches authorization decisions and session validation, keyed per tenant, and — since `1.4.0` — the tenant, OAuth2 client and user records the token endpoints re-read. Each is invalidated by the mutations that could change its answer, so revoking a role or a session, suspending a tenant or deactivating an account takes effect on the next request on the replica that handled it. Since `1.4.0` they are **on by default, with a 5-second TTL** (the decision and session caches shipped off before), so with more than one replica a change made on one is seen by the others within five seconds — for decisions, at once if the broadcast below is enabled. A deployment that needs every replica's next request to see a revocation sets `AXIAM__AUTH__SESSION_VALIDATION_CACHE_TTL_SECS=0`, `AXIAM__AUTHZ__DECISION_CACHE_ENABLED=false` and `AXIAM__DB__RECORD_CACHE_TTL_SECS=0`; start-up logs say which state is in force. The record caches hold positive answers only, a cached account never carries its password hash or MFA secret, and a credential check never reads from them.",
          "**Revocation propagates across replicas, and a cache that cannot hear it switches itself off.** The decision cache can broadcast invalidations to every replica over the message broker (opt-in, `AXIAM__AUTHZ__DECISION_CACHE_BROADCAST_ENABLED`). Those messages are signed with the same per-tenant authenticated envelope as the rest of AXIAM's messaging — nonce, timestamp and constant-time verification — so a party with broker access but no signing key cannot forge one, and a forged message could in any case only *drop* cache entries, never grant access. The design fails safe in both directions: a replica starts out not trusting its cache and only begins using it once it is successfully subscribed, and if a privilege-narrowing change cannot be broadcast, the change itself fails rather than leaving other replicas stale.",
          "**Three protocols, one engine.** REST middleware, gRPC `CheckAccess` and the async AMQP path all evaluate the same policy. The gRPC interceptor authenticates the caller and derives the tenant from its verified identity, so a service account cannot ask about a subject outside its own tenant. Since `1.4.0` the gRPC `UserService` is authorized like the rest: `GetUser` requires `users:get` unless callers read themselves, and `ValidateCredentials` answers only a service account holding `users:validate_credentials` — a permission seeded to no role, so an existing caller needs an explicit grant — and audits every answer; before, any same-tenant token could read any user and test any password (T-509). The asynchronous path answers in kind: an AMQP authorization response carries the tenant, echoes the request's nonce and is HMAC-signed under the tenant's subkey (T-512).",
          "**Automation authenticates as itself on the management API.** Until `1.0.0-beta17` no management route accepted a service-account token: a service account could authenticate and then reach only the authorization checks, so automation that provisions a tenant was handed a human administrator's password instead — every role that person holds, revocable only by locking the person out, and audited as the person. Eight permission families now admit a service account: resources, scopes, permissions, roles and their assignments, groups, service accounts, certificates and webhooks. Admitted is not allowed — each route is authorized by the roles assigned to the account, and an account with no role is refused every one of them with `403`. Every other management route keeps a human audience and still refuses a machine token, each family to be argued on its own; a sweep over the permission registry and the OpenAPI document drives every route with real service-account tokens and pins both directions. Widening the surface closed four latent gaps in the extractor that would have mattered only once it carried real weight: a user's token narrowed to the machine audience by token exchange was accepted as a machine, with no session behind it; the user half was a copy that read the session id from the wrong claim; the per-tenant path binding now applies to both kinds; and `X-Axiam-Tenant` resolves for a service account through the same function as for a user, while no service account counts as an organization principal for issuance, so the organization CA stays human-only. The audit log now tells a machine's write from a person's.",
        ],
      },
    ],
  },

  {
    id: "oauth2",
    navLabel: "OAuth2 & OpenID Connect",
    group: "How AXIAM defends each layer",
    title: "OAuth2 & OpenID Connect",
    blocks: [
      {
        type: "p",
        text: "AXIAM is a full OAuth2 authorization server and OIDC provider, checked against the RFC 6749 / 7636 / 7009 / 7662 MUST matrices and OIDC Core/Discovery conformance, and — since `1.0.0-beta13` — run against the OpenID Foundation's conformance suite itself: the OIDC Core Basic OP plan and the three FAPI 2.0 Security Profile (Final) variants, 165 modules with zero `FAILED` in the latest full sweep of all four plans, on 2026-09-18 — 150 `PASSED`, 10 `REVIEW` with the screenshot each module uploaded published beside the receipts, 3 `WARNING`, 2 `SKIPPED` — receipts published green and red alike. That is a self-run against a working-tree build, not a certification, and the `REVIEW` and `WARNING` verdicts are published rather than counted as passes.",
      },
      {
        type: "list",
        items: [
          "**Authorization Code with PKCE (S256 only)** — the `plain` method is rejected, and since `1.4.0` a `code_verifier` presented for a code issued without a challenge is refused rather than ignored (RFC 9700 §2.1.1); public clients prove possession with the verifier rather than a secret. The implicit grant is not offered.",
          "**Redirect URIs are matched exactly** — no wildcards, no prefix matching, no normalisation of the `redirect_uri` that could widen the match, closing the open-redirect class. The one relaxation is the port of a loopback redirect, which RFC 8252 requires — below.",
          "**Single-use authorization codes** bound to client and redirect URI; **refresh rotation** that can only narrow scope, never widen it, and that revokes the predecessor — except on the FAPI 2.0 profile, where §5.3.2.1-9's 60-second grace applies and every token is sender-constrained. A rotated refresh token presented again is audited either way, and outside the grace revokes its session (see *Authentication & sessions*); since `1.2.0` a replayed code revokes the refresh tokens issued under its session as well as the session itself. `state` and `nonce` required and verified.",
          "**Introspection and revocation require client authentication** and are scoped to the caller's own tenant; unknown tokens return the uniform inactive response — and since `1.4.0` so does a user token whose session has been logged out or has expired, on REST and gRPC alike (T-525). A pushed request's `request_uri` is checked against the presenting client before it is spent, so another client cannot burn it.",
          "**userinfo is scope-filtered**; JWKS publishes the active key plus a bounded rotation-overlap window.",
          "**Clients can authenticate without a copyable secret, and tokens can be bound to their holder.** Mutual-TLS client authentication (RFC 8705) and `private_key_jwt` assertions (with a single-use `jti` and a hard lifetime cap) replace the shared `client_secret`; certificate-bound and DPoP (RFC 9449) access tokens make a leaked token useless without the private key that presented it — and a token obtained through token exchange inherits the sender-constraint the exchanging client proved, so the exchange path cannot be used to launder a bound token into a bearer one. Every authorization response carries the RFC 9207 `iss` parameter, closing the authorization-server mix-up class. Assertion and proof verification derives the algorithm from the key material, never from the token header. The authorization code itself can be bound to a DPoP key (`dpop_jkt`, from either carrier RFC 9449 §10.1 names), and a code whose key the caller cannot demonstrate is refused *before* it is consumed, so a wrong caller cannot burn it. A self-signed client certificate (RFC 8705 §2.2) can be admitted under an opt-in listener policy, and the trust level it earned — chained to an anchor, or self-asserted — travels with it to every consumer, so it can authenticate exactly one thing: the client whose thumbprint an administrator registered. An mTLS host separate from the issuer is published as RFC 8705 §5 aliases — absent by default, never covering the front channel, and failing closed rather than silently dropped when misconfigured.",
          "**A bound token is checked against** *this* **request, every time.** Signature and expiry are facts about a token and are cached; which certificate the connection presented and which proof accompanied it are facts about the request, and the extractors every protected route runs re-derive them even when the cached identity is used — the cache had once let a bound token pass as a bearer one, which the conformance suite found and the model records as the Critical it was. A DPoP proof is single-use at the resource endpoints as well as at the token endpoint, recorded through the same store *after* it verifies so that forged proofs cannot burn a victim's key, and refused when it cannot be recorded. Every OAuth2 access token names its session in `sid`, so a password or MFA reset revokes the tokens in flight — and so a replayed authorization code revokes the session it minted, as RFC 6749 §10.5 asks, with the cost stated: a legitimate client retrying after a lost response is signed out exactly as an attacker would be.",
          "**Relying parties reach a sign-in page, and only the ones that opted in.** `/oauth2/authorize` can answer an anonymous browser — a relying party's redirect is a cross-site navigation on which the `Strict` API cookie never travels — through a per-client `browser_sso` switch, off by default, and an OP session cookie scoped to that one path, `HttpOnly`, `Secure` whatever the deployment flag says, and `SameSite=Lax` because it must be: it travels on a top-level navigation and not inside a frame, so hidden-iframe probing fails closed. The `return_to` is exactly the authorization endpoint plus a query, validated by the builder, by the deployment-origin rule and by the SPA before it navigates; a hop carries a marker so a chain is at most two authorization requests and one sign-in page; and with the switch off the answer is the same `401` object it always was, byte for byte. A user's access token minted for an OAuth2 client is never taken as that user's sign-in there: since `1.4.0` such a request falls through to the sign-in page, as the device and CIBA approval routes already refused it, so a relying party holding a user's token cannot mint a code for another client (T-501).",
          "**A parameter AXIAM will not honour is refused, never silently dropped.** `prompt`, `max_age`, `acr_values` and `id_token_hint` change what a token *means*; a server that accepts them and acts on none has told the relying party it got a guarantee it did not get. A per-client honour lane makes them mean what they say — the `acr` claim is computed from the session's own authentication evidence through a function no request parameter can reach, `max_age` allows no leeway in the relying party's disfavour, and `prompt=none` from an anonymous browser is refused — while a FAPI 2.0 client is refused them outright, and request objects are rejected rather than half-implemented. Authentication evidence is dated by the upstream provider for a federated login and copied, never restamped, across refresh. The cosmetic parameters are honoured without becoming an oracle: `login_hint` is carried and looked up by nothing, `ui_locales` is matched on the server against the five shipped locales, `display` is allow-listed.",
          "**Sensitive claims sit behind four gates, re-asked on every call.** The `address` and `phone` scopes release data AXIAM holds for no purpose of its own, so an organization must enable them (a tenant may only disable), the operator must register them on the client, the end user must consent per client and per exact scope set, and the client must not be on the FAPI profile that collects no consent — all four checked at every UserInfo call, so withdrawal takes effect on the relying party's *next* request with the token it already holds. They are returned from UserInfo only, never in an ID token; the `claims` parameter cannot name them into release; and a release is audited by claim name, never by value. Withdrawal is one call, with no confirmation step (Art. 7(3)). Erasure and export now name every personal-data column explicitly — the alternative was an erased subject holding a telephone number indefinitely — and the compliance document warns whoever adds the next column.",
          "**Discovery describes a tenant without enumerating tenants.** The document can name the tenant it describes in its endpoint URLs — from the caller, or from a configured default that states a fact in a document and is not a fallback in a handler, so no endpoint's behaviour changed — and an unknown tenant is answered identically to a known one apart from the value it echoes. Errors reach the relying party by redirect when the target is registered, are rendered as a page for a person only on an explicit `Accept: text/html`, and that page echoes nothing the request carried.",
          "**A request that cannot succeed is refused before anyone is asked to sign in for it.** The authorization endpoint could not look at a pushed request while answering an anonymous browser — a `request_uri` is single-use and is spent only once there is a principal to spend it for — so a handle that was already used, expired, or issued to a different client sent a person through a sign-in and was refused on the way back. It is now read first, by a read that spends nothing: a handle that is merely unfinished still reaches the sign-in page, so a `request_uri` may still be presented twice before the first authorization completes, and the single-use decision stays exactly where it was. A missing or unsupported `response_type` is decided the same way, before the hop, and only when no `request_uri` is present, because with PAR the pushed value is the authoritative one. Both refusals reach the relying party — as `invalid_request_uri`, the code it can act on by pushing again — only on a `redirect_uri` that client registered, compared exactly, with the request's own `state`; anything else is answered in place, and a handle issued to a different client keeps `invalid_request`, so the two failures stay distinguishable. On the FAPI 2.0 profile a pushed `state` or `nonce` is bounded at 256 characters, six times what a 32-byte value needs, because an unbounded opaque value is a payload channel; the `standard` profile is deliberately left alone, since a cap is a breaking change for a client that packs data into `state`, and there the exposure is an authenticated client reflecting text into its own registered redirect under a 16 KiB body cap. Measured per module against the OpenID Foundation suite, eight modules moved from `REVIEW` to `PASSED`, and the 2026-09-18 full sweep carries all eight as passes.",
          "**Basic client authentication is accepted, and not recommended.** The OpenID Foundation's Basic OP plan runs 37 of its 38 modules with `client_secret_basic`, so AXIAM accepts it — decoded as RFC 6749 §2.3.1 actually specifies, kept out of every log AXIAM writes, and never a second way in for a client registered for the body channel. AXIAM's own SDKs never send it, the operator guide says to audit what your ingress logs first, and the strong methods remain the recommendation.",
          "**Machine tokens and user tokens are not interchangeable.** Every machine credential — a service account's client secret, or an IoT device's client certificate — yields a token with a machine audience, while a human login yields a user audience; each is rejected where the other is expected, in both directions. Without that split, one device certificate would silently unlock every endpoint built for people. It is enforced at the request-extraction layer rather than left to individual handlers, so a new route inherits it by default, and the endpoints machines legitimately need — the authorization checks and, since `1.0.0-beta17`, the eight management families described under authorization — accept either principal while still recording which kind it was, so a device is never written into the audit trail as a person.",
          "**Public clients hold no secret, and a loopback redirect is widened by a port and by nothing else.** Since `1.0.0-beta16` a client can be registered with no credential at all (`token_endpoint_auth_method: \"none\"`, RFC 6749 §2.1) — the shape a desktop or command-line tool, a single-page application or a mobile app actually has. No secret is minted, the creation response carries no `client_secret` member rather than an empty one, PKCE is what proves possession, and a public client is refused the credential-bearing grants, the FAPI 2.0 profile, any mTLS or `private_key_jwt` binding and token introspection, and cannot be moved across the public/confidential line by an update. RFC 8252 §7.3 requires a loopback redirect to accept whatever port the operating system hands the client, and that is the one relaxation of exact matching: it applies only when the *registered* URI is `http` on `127.0.0.1`, `[::1]` or `localhost`, each of the three matches only itself, and scheme, host, path, query, fragment and any userinfo must still be identical. Every `https` registration keeps byte-for-byte matching, and one function serves the authorization endpoint, PAR and code redemption, so the rule cannot be applied at one and forgotten at another. The T21.8 security review drove seven host, path, encoding and scheme spellings against the live endpoint and found no widening (V1). It did find six refusal paths that still compared exactly, so an error raised before the matcher was rendered as a page nobody was reading instead of reaching the desktop client's ephemeral port; that was filed and fixed the same day (MCP-01, `b8bc508`), and `http://[::1]/…`, which a validator comparing the host without its brackets had refused at registration, can now be registered.",
          "**A token is addressed at the resource that will receive it.** RFC 8707 resource indicators work end to end since `1.0.0-beta16`: a `resource` on the authorization, PAR, device and token endpoints names the service a token is for, and the access token carries that URI as its `aud` — which is what lets an MCP server, a partner API or one service in a mesh check that a token was issued for *it*. A client may name only resources registered in its `allowed_resources`, compared after normalisation and never by prefix; the resource travels with the grant — onto the code, the device grant and the refresh token — so a refresh re-mints the same audience and can never widen it; introspection reports `aud`; and token exchange reads the same list. AXIAM's own endpoints still accept only AXIAM's two audiences, so a token minted for another resource server is refused there. The T21.8 review found the one way through that boundary, and it was closed in the task: `axiam:user` and `axiam:m2m` are well-formed absolute URIs, so they could be registered and requested as resources, and `client_credentials` could thereby mint a token carrying the *user* audience from a grant with no user in it. The whole `axiam` scheme is now reserved, checked after parsing so a change of case cannot slip past it, and every door answers `invalid_target` (MCP-02, `013903d`).",
          "**Clients nobody registered in advance are admitted on the tenant's terms.** Dynamic client registration (RFC 7591, `POST /oauth2/register`, since `1.0.0-beta16`) is the first endpoint in AXIAM that writes for a caller holding no credential, so it is off by default: a tenant on `disabled` answers `403` shaped like every other refusal and advertises no registration endpoint. A tenant can open it in `initial_access_token` mode — the caller presents a single-use token an administrator minted, single-use under concurrent redemption (review V3), so the quota cannot be spent by somebody with no credential — or in `anonymous` mode. Either way the request is narrowed on every axis a caller can influence: redirect URIs pass the same validator the admin API uses and then the tenant's host allow-list, a glob anchored on label boundaries whose `*` matches only a whole leftmost label; grants are narrowed to the authorization code and refresh, so a self-registered client never reaches `client_credentials` or token exchange; scopes are narrowed to the tenant's list, which may not include `address` or `phone`; the profile is forced to `standard`; a self-registered client cannot choose its own audiences but inherits the tenant's list, and `anonymous` mode is refused while that list is empty; and the first authorization always goes through the consent screen, so an end user always sees a client no administrator created. Every client records how it came to exist (`managed_by`: `admin`, `dcr` or `cimd`). Registrations are rate-limited per IP at 5 a minute — the smallest limit in AXIAM — bounded per tenant, swept when unused, and audited attempt by attempt. The review found the quota was also an availability budget: in `anonymous` mode a stranger could fill it in about four minutes and hold it for the 30-day unused-client window. That was filed and fixed the same day (MCP-05, `c4d9ea2`): a registration nobody has authorized, in a tenant in `anonymous` mode, is reclaimed an hour after it was created. Two residuals are stated rather than closed: the quota has no per-address share, and concurrent registrations can overshoot the ceiling by the number in flight — cheap to recover from now, rather than cheap to cause.",
          "**A client ID that is a URL is fetched only from a publisher the tenant trusts.** With client ID metadata documents enabled — off by default, since `1.0.0-beta16` — a `client_id` that is an `https` URL is resolved by fetching the JSON document published there, so an unauthenticated request chooses the fetch target, which is the whole exposure. The fetch goes through the same SSRF guard as every other outbound fetch — every resolved address classified, IPv4-in-IPv6 embeddings folded before classification (the canonicalisation gap SEC-094 recorded, re-verified on this path by the review), the validated address pinned into a client built for that one fetch, redirects re-checked hop by hop, a size cap, a content-type check and a timeout — and it goes only to a host on the tenant's trusted-publisher list, checked before the fetch so an untrusted host is never contacted. Enabling the feature is refused while that list is empty. The review found the list admitted `*`, which means the same as empty; that was filed and fixed the same day (MCP-03, `0a273ec`), and a wildcard over a whole top-level domain is refused with it — a floor, not a public-suffix check, so trusting shared hosting stays an operator's decision. It also found that the client rows a document creates were bounded by no quota and swept by nothing (MCP-04, `0b216c6`): they now count against the registration ceiling separately, checked before the fetch so a tenant at its ceiling is not an outbound amplifier either, and are swept once nobody has presented the document for the unused-client window. A client materialised from a document is always consent-gated, never on the FAPI profile, holds no secret, and never overwrites a registration an administrator created.",
          "**A tenant can have an issuer of its own, and one key set still cannot cross tenants.** An issuer may not carry a query string (RFC 8414 §2), so AXIAM's `?tenant_id=` convention could not be published as one tenant's issuer, and an MCP client deriving discovery from a protected-resource document always landed on the deployment's default tenant. Since `1.0.0-beta16` a deployment can opt into per-tenant path issuers, `{root}/t/{tenant_id}` (`AXIAM__AUTH__TENANT_ISSUER_PATHS`, off by default; with it off nothing is mounted and every existing document is byte-identical), with discovery served at all three conventional forms — and the RFC 8414 `/.well-known/oauth-authorization-server` path is always served beside the OIDC one. One key set signs every tenant, which RFC 8414 permits, so the signature alone no longer distinguishes tenant A's token from tenant B's, and two checks carry the isolation instead: a token whose `iss` names a different tenant from its `tenant_id` claim is refused, and a principal whose tenant is not the one the path names is refused in the extractor every route passes through, with the same `401` an uncredentialed request gets, so the holder of a tenant-A token is not told tenant B exists. A `tenant_id` query parameter on a tenant path is refused outright, so the two selectors can never both be present, and introspection is tenant-scoped independently. The review confirmed both checks against live routes (V2); its one informational finding — the query guard compares the raw query string where the extractor decodes it — is accepted because the request is refused either way, and that refusal is pinned by a test (MCP-06).",
          "**A backchannel sign-in is the user's decision, and nothing else's.** Since Phase 23 (G-7) AXIAM serves OpenID Connect CIBA, poll and ping: a client that knows whom it wants authenticated calls `POST /oauth2/bc-authorize`, authenticating exactly as at the token endpoint, and the user approves on their own device after a full sign-in. A hint that names nobody — or a user who may not sign in, or one under brute-force lockout — is answered exactly like a real one and simply expires, so the endpoint is not a user oracle; an `id_token_hint` must be one this deployment issued to this very client. The request identifier is stored hashed and redeemed once, on the same two-layer single-use arbiter authorization codes use, only by the client that started it; every transition between the user deciding and the client polling is conditional on what each read. The endpoint has its own rate-limit bucket, the grant is counted by the token endpoint's, each request carries its own polling interval, and a user is sent at most three prompts a minute. A client that registers a signing algorithm sends every request as a signed JWT, verified against the keys it registered under exactly that algorithm, with its audience, lifetime and single-use `jti` checked and nothing outside the JWT read; a `fapi2` client may hold the grant only that way, with strong client authentication and sender-constrained tokens, as the FAPI-CIBA profile requires. A self-registered client can obtain the grant only with an administrator's initial access token.",
          "**A native app's provider ID token is accepted once, for the app it was issued to, and only where an operator said so.** Since `1.2.0` a mobile app that signed its user in with the provider's own SDK can exchange that ID token at the token endpoint (`urn:axiam:params:oauth:grant-type:provider-id-token`). The grant is off per OIDC provider until an operator enables `native_login` and lists the app's client IDs, and a client must list it among its grant types. The token's audience must be a listed client ID (its `azp` where it has one); its `nonce` claim must be the SHA-256 of the raw nonce the app presents, and a claim equal to the raw value is refused; and each token is accepted once in the whole deployment, keyed on the bytes its signature covers, so a second encoding of an ECDSA signature is the same token. Every refusal is one `invalid_grant`, every interactive-sign-in gate applies, and the grant is rate limited at the login ceiling. It is not token exchange, which still refuses ID tokens. Trust is per tenant rather than per client — a residual recorded, not closed (T-489 … T-492).",
          "**A provider hint steers the sign-in page and cannot probe it.** `axiam_idp_hint` on `/oauth2/authorize` and `/oauth2/par`, and a client's registered `default_idp`, are resolved on the server against the tenant's own enabled providers, and the sign-in page receives only the matched provider's id. A hint that names nothing — unknown, disabled or another tenant's — is ignored and the response is byte-identical to one without it, so the parameter tells a caller nothing about which providers a tenant has; a `default_idp` the tenant cannot see is refused at write time. It changes nothing that is issued, the page's automatic start never loops, and on a re-authentication hop it only highlights the provider (T-493, T-494).",
          "**An exchanged token names who exchanged it.** Since `1.2.0` a token issued by token exchange carries the RFC 9068 `client_id` of the client that ran the exchange and an `axiam_exchanged` marker no other token carries, and an exchanged token is never accepted as an `actor_token` — so a foreign token cannot be laundered through one exchange into the actor of the next (T-471).",
        ],
      },
    ],
  },

  {
    id: "federation",
    navLabel: "Federation (SAML & OIDC)",
    group: "How AXIAM defends each layer",
    title: "Federation (SAML & OIDC)",
    blocks: [
      {
        type: "p",
        text: "Inbound federation is a deliberate delegation of trust to an external IdP, hardened against the classic federation attacks:",
      },
      {
        type: "list",
        items: [
          "**SAML** verifies the signature over the *exact* element it then consumes (XML Signature Wrapping defence) — **every** signature in the response, each on its own, with a signature accepted only as the enveloped child of the response or of its single assertion and the assertion required to carry its own (D-23) — rejects unsigned or multiply-signed responses, checks `Conditions`, `NotBefore`/`NotOnOrAfter`, `InResponseTo` and the audience — required since `1.4.0`, and required to name this service provider, so an assertion that names no audience can no longer be relayed from another SP — compares `Destination` and `Recipient` with the ACS URL stored at sign-in start on both ACS bindings (T-508), and refuses replayed assertion IDs. Every received signature — at the assertion consumer, at AXIAM's own SSO and logout endpoints and on IdP metadata — may name only the `enveloped-signature` transform and the c14n canonicalisations without comments, checked before any signature is evaluated (no XSLT, XPath or XPointer, which the XML-security library would otherwise run before checking the signature), and verification runs off the request workers under the crypto gate (T-477).",
          "**OIDC federation** requires `state` and `nonce` from server-side flow state (never from the request body), binds the federation-config id into `state` to stop IdP mix-up, and validates the issuer. The authentication instant a federated login reports is the provider's own `auth_time` or `AuthnInstant`, never AXIAM's clock, so a provider replaying a session it established hours ago is not recorded as a fresh login. Since `1.2.1` a request for a fresh sign-in is forwarded upstream — `prompt=login` to an OIDC provider (with `max_age=0` for Google and Apple), `ForceAuthn=\"true\"` to a SAML IdP, `auth_type=reauthenticate` to Facebook — and an upstream `auth_time` or `AuthnInstant` from before the start is refused; a provider that asserts no instant is accepted on the request alone (T-493).",
          "**Every outbound IdP fetch** — discovery, token exchange, JWKS, SAML metadata — goes through one **SSRF guard** that resolves DNS fresh, rejects private, loopback, link-local and ULA addresses, **pins the validated IP for the actual connection** (closing the DNS-rebind window), enforces HTTPS on every hop including redirects, and caps the response body. Since `1.4.0` the pinned client ignores any proxy configured in the environment, which would otherwise re-resolve the name and undo the pin (T-507), and the cloud metadata address — in its IPv4-translated IPv6 spelling too — is refused even where a deployment allows private addresses (T-526).",
          "**AXIAM's SAML SSO endpoint decides everything it can before anyone signs in.** A service provider's `AuthnRequest` (HTTP-Redirect or HTTP-POST) is refused before the sign-in page — with an error page that posts nowhere — if it declares a DTD (so no external entity or entity expansion ever reaches the parser), inflates past 64 KiB, is stale, replays a request `ID` the SP already used, comes from an SP the tenant did not register, carries a signature that does not verify (over the exact query octets on Redirect; as the root's one enveloped signature on POST), or names an ACS URL or index the SP did not register. What it decided is held server-side under an opaque handle bound to the browser by a cookie, so a copied link is useless in another browser; the same login hop and OP-session cookie as OpenID Connect sign the user in, a `ForceAuthn` request is satisfied only by a sign-in newer than the request, and the handle is spent exactly once before the signed response is posted by a page whose own content-security policy lets it submit to that ACS origin and nowhere else. A tenant with the IdP switched off answers the same empty `404` as a path that does not exist.",
          "**AXIAM as a SAML identity provider signs one shape of document.** The issuer (G-2) signs every assertion with the tenant's own RSA-4096 credential — never an expired, retired or other tenant's one — and the response too when the service provider asks, then re-reads its own output and verifies every signature before it leaves: one assertion, references that name the element they sit in, values escaped so no display name or group name can become markup. The default `NameID` is a pairwise identifier (an HMAC under a dedicated key), different at every service provider and not reversible to the account; the authentication context comes from the session's own evidence, never from the request; failure responses carry a status code and nothing else, and are never signed, so the key cannot be harvested as a wrapping gadget.",
          "**Registry management, metadata and single logout follow the same rules.** They were specified before the code (contract §29, D-37 … D-42) and have landed since (T23.2.5, T23.2.4), each control with its tests; this item said \"specified next\" until the 2026-10-09 close-out corrected it. Service providers are registered by a human administrator through validated writes; an SP's metadata is imported as a draft the administrator reviews — fetched only through the SSRF guard, refused if it declares a DTD, and never trusted because it was signed or because it came from a URL; the IdP's metadata is unsigned and publishes the next signing certificate before it is promoted; single logout accepts only signed logout messages from a registered SP, revokes the AXIAM session before telling the other service providers, and signs its own logout messages only for the session's holder or a verified SP — detached from the XML on the Redirect binding, so they cannot serve as a wrapping gadget. A service provider's own session can still outlive the AXIAM session, because SAML has no back channel through the browser; that is accepted and recorded (T-380).",
          "**Attribute-to-role mapping is an explicit, tenant-scoped allow-list** set by an AXIAM administrator; unmapped IdP attributes are discarded, so an IdP cannot self-assign privileged roles.",
          "**The public login surface is designed for the fact that it is public.** The providers listing a login page renders its buttons from is unauthenticated, and it answers `200` with an empty list for an unknown organization exactly as for a known one with nothing configured, so it cannot be used to enumerate which organizations a deployment hosts; it returns only what a button needs, under the same per-IP budget as the sign-in endpoints.",
          "**Cross-site returns get a session through a handoff code that can only be delivered home.** SAML and Apple return cross-site, where `SameSite=Strict` cookies would not travel, so the return carries a 256-bit, single-use, 60-second code stored only as a hash and exchanged same-origin for the session. Where that code may be delivered is not the caller's choice: the redirect is confined to the deployment's own issuer origin plus any operator-named SPA origin, compared as origins so a path, port or scheme cannot smuggle a second host past it, and enforced at login start, at the mint and on the error redirect — because on these two flows the identity provider never sees the SPA URL, so nothing else would have checked it. The **same rule governs the OIDC and plain-OAuth2 flows**, where the provider does see the URL and does compare it against its registered set: that comparison is only as strict as each provider's registration hygiene, and it is not a control this deployment owns, so it sits behind AXIAM's own rule as a second layer rather than in place of it.",
          "**A federated sign-in completes only in the browser that started it.** Login CSRF — an attacker starting a sign-in with their own provider account and getting the victim's browser to finish it — is closed since `1.2.1`. Every public start operation sets a `__Host-axiam_fed_bind` cookie (`HttpOnly`, `Secure`, `SameSite=Strict`, 256 random bits) and records only its digest on the login state, and the OIDC, OAuth2 and SAML callbacks and the handoff redemption refuse a request that does not carry it, with the uniform `401` and before any code is redeemed or assertion used. On the SAML and Apple cross-site returns the binding rides on the handoff code to its same-origin redemption (T-495).",
          "**The plain-OAuth2 variant states its downgrade instead of hiding it.** Providers that issue no ID token (GitHub, Facebook) authenticate by a userinfo call with no signature, `nonce` or `aud`. AXIAM refuses that protocol for every provider that supports OIDC properly, makes server-side PKCE mandatory on it, takes its three endpoints only from operator configuration — never from anything the provider says at runtime — through the same SSRF guard as every other fetch, and adopts an email address only when the provider affirmatively marks it verified. A templated issuer such as Entra's `common` authority requires an explicit list of accepted tenants, refused at write time and again at sign-in without one, so \"every Microsoft account on earth\" can never be the accidental default. An organization's provider inherited by its tenants provisions the user in the *requesting* tenant, and an uploaded button icon is raster-only and size-bounded before it is served to every visitor.",
        ],
      },
    ],
  },

  {
    id: "directory",
    navLabel: "Directory (LDAP & AD)",
    group: "How AXIAM defends each layer",
    title: "Directory (LDAP & Active Directory)",
    blocks: [
      {
        type: "p",
        text: "A tenant can point AXIAM at its own LDAP or Active Directory server, so its people sign in with their directory password. AXIAM reads the directory and never writes to it, and the directory, not AXIAM, decides whether a password is right:",
      },
      {
        type: "list",
        items: [
          "**Nothing crosses the boundary in the clear.** The URL must be `ldaps://`, or `ldap://` with StartTLS; plaintext is refused when the configuration is saved, again when it is used, and again at the one place a socket is opened. With StartTLS, a server that refuses the upgrade gets no bind at all. Verification is never switched off: the tenant's own CA certificates are the whole trust store (only an empty list means the public roots), and the certificate must name the URL's host. TLS 1.2 is the floor, because Active Directory on older Windows Server releases has no TLS 1.3 on LDAPS.",
          "**A login name is data, never filter syntax.** It reaches the search only through RFC 4515 escaping into the tenant's single `{username}` placeholder; AXIAM never builds a distinguished name, binding as the one the directory returned; and exactly one entry must match, zero and two being the same failure.",
          "**The password is checked by the directory, on a connection of its own.** An empty password, which many servers accept as an anonymous \"success\", is refused before any packet. The connection bound as the user is closed afterwards and never pooled, and referrals are never followed.",
          "**AXIAM's own brakes sit in front of the directory.** A locked or suspended account is refused before the directory hears anything, so AXIAM cannot be used to lock a user out of Active Directory; a failed bind counts toward AXIAM's lockout exactly as a wrong password does; and a directory that is down or misconfigured fails closed — a directory account never falls back to a local password, and every refusal is the same generic answer.",
          "**A tenant's directory cannot be aimed at AXIAM's own network.** The host is resolved once and every address must pass a rule the operator sets: loopback, link-local (the cloud metadata service), unspecified, multicast and special-purpose addresses are always refused, as is AXIAM's own listener port on this host, and a private address only inside the networks the operator listed. The connection is pinned to the address that was checked, the certificate is still verified against the URL's host, and the check repeats at every connection, so re-pointing the name later buys nothing.",
          "**A slow or hostile directory cannot take AXIAM down.** Connections are pooled per tenant with a hard cap, a fast refusal instead of a queue, and connect, per-operation and end-to-end timeouts. Every message a directory sends is measured against a deployment cap and checked — well-formed, at most sixteen levels deep — before the LDAP library parses it, so a server cannot make the shared connector buffer without limit or crash its parser.",
          "**A directory administrator cannot take over an AXIAM account or grant AXIAM roles.** A first sign-in creates an account only for a name and address no existing account holds — never linking one — and linking an existing account is an explicit administrator act that revokes every session, passkey and certificate it held. Directory groups reach AXIAM groups only through a table a tenant administrator writes, by exact distinguished name, never by a matching name; a membership the mapping did not create is never touched, and a lookup that cannot be completed refuses the sign-in rather than keeping memberships the directory may have removed.",
          "**The sync job only ever takes access away.** Accounts whose entry vanished or was disabled become `Inactive` with their sessions and directory memberships revoked; nothing re-enables, creates, links or deletes. A run that would deactivate more than a tenth of a tenant's directory accounts applies nothing and reports itself failed, and only a completed full lookup by the entry's immutable identifier can conclude that an entry is gone.",
          "**No local password can open a directory account.** A password change, a reset (the request answers a directory account exactly as an unknown address), a SCIM provisioner's password write and an OPAQUE registration or login are all refused for it, and the account holds only an unusable random hash — so disabling the person in the directory is not undone by a credential AXIAM kept.",
          "**The bind secret is write-only.** It is encrypted at rest under an optional key; without the key the feature is unavailable rather than insecure.",
        ],
      },
    ],
  },

  {
    id: "pki",
    navLabel: "PKI & device identity",
    group: "How AXIAM defends each layer",
    title: "PKI, certificates & device identity",
    blocks: [
      {
        type: "list",
        items: [
          "Certificates are **per-tenant, issued beneath the organization CA** — optionally through a **tenant signing CA**, a path-length-zero intermediate signed by the organization CA whose revocation is scoped to exactly that tenant, so one tenant's compromised issuance no longer burns the estate-wide trust anchor. Keys are RSA-4096, Ed25519, ECDSA P-384 or ECDSA P-521 from the platform CSPRNG — P-384 for a server certificate a browser validates, since browsers refuse Ed25519 and P-521 TLS leaves. **Private keys are never stored server-side** — returned exactly once at issuance, delivered only over TLS 1.3 — and issuance **refuses a certificate that would outlive its issuer**, quoting the achievable validity instead of silently truncating. A tenant CA minted from a customer's own CSR keeps only the CSR's subject: the constraints (CA:TRUE, path length zero, certificate-signing key usage) are stated by AXIAM, and the request's self-signature is verified as proof of possession. A leaf certificate can be issued from a CSR too — for a key born in an HSM, an offline ceremony or a device's own secure element and never seen by AXIAM: the request's signature is verified as proof of possession, the key must be Ed25519, ECDSA P-384/P-521 or RSA with a *measured* modulus of at least 4096 bits rather than the algorithm the caller states, a request asking for `subjectAltName`, `keyUsage` or `extendedKeyUsage` is refused by name rather than silently rewritten (Vault's `sign-verbatim` would otherwise honour them, so a silent strip would hold on one custodian and not the other), every other requested extension is discarded, and a CSR asking to be a CA comes back a leaf. The response carries no key field, because there is no key to carry.",
          "**A signing CA issues only for the tenant it signs for.** Both leaf paths resolved the issuing CA by organization alone and never read the `tenant_id` the CA row carries, so until `1.0.0-beta17` a tenant administrator holding `certificates:generate` could issue under a sibling tenant's signing CA, or directly under the organization anchor, and the leaf chained to the root every relying party in the organization trusts — the boundary the product is built on, crossed with no bug in the caller. The first external integration, `axiam-domo-demo`, rode one such certificate to a full MQTT session. The CA is now matched against the tenant being acted on and against where the caller's own record lives, immediately after the lookup and ahead of the status and validity checks, so a CA the caller may not use answers `404` exactly as one that does not exist, and a refusal cannot be used to learn that a CA exists, is revoked or has expired. The organization administrator minting under its own anchor is unchanged. Certificates already issued across the boundary are not revoked on upgrade — revocation is an operator's act, and the PKI guide carries the reach table. The model had claimed this binding since `1.0.0-alpha44`, which is when tenant signing CAs made it possible; nothing made it compulsory, and the entry that said so (T-98) is corrected in place rather than deleted, because a claim the code did not keep is worth more as a record than as a deletion.",
          "**A certificate says what it is for, and a server certificate names only what the tenant may name.** In `1.0.0-beta17` AXIAM issues certificates a TLS *server* can present: a `Server` type, the only one that carries subject alternative names, requested through an explicit `subject_alt_names` field — a CSR that asks for a `subjectAltName` is still refused, so nothing a caller's CSR says reaches the name list. A leaf naming a host under the organization root is trusted by every relying party that trusts that root, so the new threat is a tenant administrator minting one for a name that is not theirs. The fence is `server_cert_allowed_names`, an organization list of DNS suffixes, exact hosts and IP prefixes: empty by default, which refuses every `Server` request until someone lists names; tighten-only for a tenant, through the same settings interlock as every other override; and computed as the intersection on every read when the organization later shrinks its list, so a tenant never keeps a withdrawn name. Every SAN and the common name must be admitted, on both leaf paths and both custodians, and trailing dots, Unicode labels, partial wildcards and IPv4-mapped IPv6 are refused. Every leaf now also carries a per-type usage profile — `clientAuth` for user, service and device certificates, `serverAuth` for server ones — so a server certificate fails the client-certificate verifiers, cannot be bound to a service account and cannot log a device in, and a rustls client trusting only the organization root accepts the issued leaf for its name and refuses it for any other. Leaves issued before carry neither extension and behave as before until rotated. Two limits are stated rather than implied: the fence is AXIAM's and is not yet embedded in the tenant CA as X.509 `nameConstraints` (deferred, D-7), so it does not bound a compromised AXIAM or a Vault token used outside it; and under Vault custody a `Server` certificate is issued by `POST /certificates` only, because `sign-verbatim` offers no channel for the names of a caller's CSR, so that request is refused. The `subject` a caller sends is a common name: one `CN=` prefix is understood and stripped, and a full distinguished name is refused rather than silently reduced.",
          "**CA signing keys live where you choose, and the choice is recorded per CA**: sealed AES-256-GCM into a separate, access-controlled table with the key held outside the datastore, held in HashiCorp Vault, or generated inside Vault's PKI engine and never exported at all. A deployment that configured Vault inherits it for CA custody rather than silently falling back to database rows; an explicit database choice beside a working Vault is called out at startup; and an existing key can be moved between custodians without re-issuing anything beneath it, in a copy-record-release order that can never leave the CA without its key. RSA-4096 CA keys generate under every custodian: the PKI guide said, until `1.0.0-beta17`, that generating one fails outside Vault custody, and the code disagreed. The real cost is time — RSA-4096 key generation is a probabilistic prime search, seconds on a server and tens of seconds on small ARM hardware — so a client timeout sized for Ed25519 will fire. Every Vault client carries its token in an `X-Vault-Token` header and refuses redirects, so a Vault address that answers `3xx` is an error naming the host rather than a hop that takes the token elsewhere (T-476).",
          "**mTLS device authentication verifies the full chain** to the tenant/org CA after the fingerprint lookup, checks the issuing CA is active and within its validity window, and enforces the certificate's own validity period and live revocation status on every connection — a fingerprint match alone is never enough. The chain must also reach a CA an administrator has **enabled as an mTLS trust anchor** — on the proxy-terminated path exactly as on the native listener, where the client-CA bundle is built from the flagged anchors. The walk climbs the issuing chain (a tenant signing CA is deliberately an unflagged intermediate), requires every CA on the way to be active and in date, and is depth-bounded, so un-flagging a CA — the documented way to stop trusting it — takes effect everywhere. A certificate the listener admitted *without* a chain — possible only under the opt-in policy the OAuth2 self-signed client method needs — is refused here outright: device identity is chaining to a flagged anchor, and nothing else. The certificate must also be bound to a service account, `Device` certificates included — and the device guide said, through `1.0.0-beta16`, that a `Device` certificate needed no bind, which was wrong in the expensive direction: a fleet commissioned by the guide failed every login with no obvious cause. It now gives the order: service account, certificate, bind, login. Every refusal on the device login — an unknown, untrusted, self-asserted or unbound certificate — is a `401`; the unbound case had been a `403`, reached by matching the text of an error message, and the bodies stay distinct. Since `1.4.0` the bound service account must also be active: a disabled, locked or unverified account is refused with the same `401`, where it had kept minting tokens, and the refusal is audited under the tenant the certificate proved (T-502).",
          "**A revocation reaches every place AXIAM authenticates by a certificate, and every relying party that fetches the list.** Device sign-in and both OAuth2 mTLS client methods (`tls_client_auth`, `self_signed_tls_client_auth`) look the presented certificate up by fingerprint and refuse one AXIAM issued that is revoked or expired, or whose issuing CA is (#565); a certificate AXIAM did not issue is decided by its thumbprint under `self_signed_tls_client_auth`, and under `tls_client_auth` only when the chain the listener verified ends at a CA of the client's own organization — a leaf AXIAM issued must come from the client's own tenant (T-475). Each issuing CA whose key AXIAM holds publishes a signed RFC 5280 certificate revocation list at the unauthenticated, rate-limited `GET /pki/v1/{org_id}/ca/{ca_id}/crl`, with `nextUpdate` a configured interval ahead (a day by default), the same bytes, CRL number and `ETag` from every replica, and caching headers to the next scheduled re-sign (at most half that interval — so a shared cache on a relying party's fetch path may serve the list from before a revocation for that long, and the FreeRADIUS recipe fetches directly or through a cache told `no-cache`; #645, T-462), and every certificate AXIAM signs from then on names that list in a CRL distribution point — so a FreeRADIUS server, a VPN gateway or a peer service learns of a revocation at its next fetch (T-102, mitigated). Two things are deferred to `1.0.x`: neither listener's TLS handshake consults the list (the handshake alone authenticates nothing, but a token bound to the certificate before the revocation lives out its fifteen minutes), and there is no OCSP responder. A CA whose key Vault's PKI engine holds publishes no list AXIAM signs: Vault publishes it, and a revocation in AXIAM is forwarded there, retried by the cleanup job until Vault accepts (T-470, mitigated). Deleting a tenant revokes its certificates and signing CAs, and the purge keeps each revoked one until eight days after it expires, so they stay on their issuers' lists for as long as a list names them (R1W1-01, #608). Earlier revisions of the threat model described a CRL before one existed.",
          "**A device's token is as strong as its handshake.** A device authenticates by a TLS handshake with a client certificate — the strongest thing it can prove — and until `1.0.0-beta17` got back a plain bearer token, so a token read off the device's flash, out of a log or at an egress proxy authenticated as that device for its whole lifetime, with no key required. The machinery to close it was already in use: OAuth2 mTLS clients' tokens carry the RFC 8705 `cnf.x5t#S256` confirmation, and the device path was the one mint site that omitted it. The device token now carries the thumbprint of the certificate rustls verified for the connection, and no enforcement code changed, because both the REST extractors and the gRPC interceptor already refused a `cnf`-bearing token whose evidence does not match. The claim is made only where AXIAM itself verified the certificate: behind a proxy that forwards `X-Client-Certificate` the certificate is absent from every later request, so a bound token would be one AXIAM refuses on first use, and the device token stays a bearer token there — the PKI guide says so and names the remedy, terminating mTLS at AXIAM. Over gRPC the certificate reaches the interceptor only when that listener verifies client certificates (under transport, below). A token minted before the change carries no `cnf` and is accepted as before until it expires.",
          "**An organization CA can anchor mTLS directly.** Flagging it exports only the public certificate into the client-verification bundle — the signing key is never copied — and the bundle is rewritten as the whole flagged set on every change and hot-reloaded into the live verifier, so unflagging or revoking a CA removes its anchor instead of leaving one a restart would still trust. Client verification stays optional, and an operator's own explicitly configured bundle is never overridden.",
          "**OpenPGP keys** sign the audit trail and encrypt GDPR data exports, so both are independently verifiable and confidential.",
          "**WebAuthn attestation policy (X3)** verifies the FIDO Alliance's MDS3 metadata BLOB against a **digest-pinned vendored trust anchor** — chaining to the public GlobalSign root alone would only prove \"some GlobalSign EV customer\", so the leaf's SAN DNS identity and the CA/`basicConstraints` status of every issuer in the chain are checked too. Ingestion rejects a rollback to an older BLOB serial and never hard-fails on a stale one (logged, not blocking) — but an operator can now bound how stale is acceptable: past `AXIAM__PKI__MDS_MAX_STALE_DAYS` beyond the BLOB's own `nextUpdate`, attested registration is refused rather than decided on metadata too old to trust (off by default, because the right bound is a property of the deployment). This is opt-in (`AXIAM__PKI__MDS_ENABLED=false` by default, zero outbound calls) and enforced only at registration — existing credentials are never auto-revoked on a policy change.",
        ],
      },
    ],
  },

  {
    id: "network",
    navLabel: "Network access (RADIUS)",
    group: "How AXIAM defends each layer",
    title: "Network access (802.1X & RADIUS)",
    blocks: [
      {
        type: "p",
        text: "AXIAM does not speak RADIUS. An operator-run FreeRADIUS terminates RADIUS and EAP-TLS against one tenant's signing CA (the recipe of `1.0.1`), and since `1.1.0` asks AXIAM, once per authentication, where a device belongs. What AXIAM runs for that is one decision route and a network management API; what FreeRADIUS runs is configuration this repository ships and tests end to end against the pinned upstream image.",
      },
      {
        type: "list",
        items: [
          "**The decision answers one kind of caller.** `POST /api/v1/network/decide` accepts only a service account's token bound to a certificate (RFC 8705 `cnf.x5t#S256`), presented over a mutual TLS connection that AXIAM's own listener verified with that same certificate — a proxy that terminates TLS cannot stand in. The certificate must still resolve to the same active account on every request, so a revoked FreeRADIUS certificate stops at its next request, not at its token's expiry. `network:decide` is checked on both nodes of the site, and a credential for one site answers nothing about another (a `403`, audited); the site key comes from FreeRADIUS's own client configuration, never from the packet (T-468).",
          "**A refusal is one answer.** Exactly `{\"allow\":false}`, whatever the cause — unknown, revoked, expired, unbound or another tenant's certificate, an inactive account, no candidate segment — after the same reads and one batch check. Three timing residuals are stated, each visible only to the authenticated caller, never to a device at a NAS (T-457). The certificate is resolved in the caller's tenant only; on the recipe's side FreeRADIUS trusts one tenant's signing CA and nothing above it (T-459).",
          "**A reply is rendered from a closed dictionary.** A reply profile is a typed record of `axiam-radius-reply/1` — eight attributes, no vendor attribute, no free-form string, the administrative `Service-Type` values refused — and the VLAN is the segment's, never a profile field. Every profile is re-validated before it is rendered and clamped to the tenant's current `Session-Timeout` cap; one that no longer validates makes its segment no candidate and is audited. FreeRADIUS, in turn, never copies an attribute because AXIAM named it: the shipped mapping sets each dictionary attribute by name, number and shape, and refuses anything malformed (T-461, T-487).",
          "**Placement is RBAC, and quarantine is a deny.** A device's service account holds `network:join` on a segment of a reserved `/network` resource subtree; quarantine is a deny of it on the access branch, which deny-override makes beat every allow, so granting more cannot release a device and the device can never release itself. No candidate is an Access-Reject, never a default VLAN.",
          "**Network policy is bounded by what its writer may grant.** Every write — a segment, a profile, the cap, and every role assignment, permission grant or certificate binding that touches the `network:` namespace — passes one gate in `axiam-authz`: you confer `network:join` only where you hold `network:grant`, delegate only the meta permissions you hold, and never widen your own placement. Network roles are never global and never assigned to a group, the generic resource routes cannot reach the reserved subtree, and every write is conditional on the version read and audited before and after (T-478 … T-480, T-482, T-485). One Low residual of the gate is open and filed for `1.1.x` (T-481); `1.1.1` closed two more (T-483, T-484).",
          "**The audit trail carries no personal data from the network.** One append-only row per decision, with the certificate's fingerprint, the site and the internal reason — never its subject — and the request body is closed, so a MAC address or a RADIUS `User-Name` cannot reach AXIAM. Volume is bounded by the caller's own allowance, 6 000 decisions a minute by default (T-463, T-464).",
          "**What the recipe's configuration carries.** `Message-Authenticator` required on every client and globally, against Blast-RADIUS (T-449); EAP-TLS only and TLS 1.3 only, with no TLS session cache (T-456); a missing or expired revocation list refuses every device; nothing of FreeRADIUS vendored (T-454). Three residuals are the operator's and are in the [open risk register](#open-risks): the EAP-TLS keys under MD5 obfuscation on plain UDP, for which RadSec is the answer (T-450); a session already admitted lasts until `Session-Timeout`, with no CoA (T-462); and in the Live profile AXIAM's availability is the network's, with its listener exposed to the FreeRADIUS servers alone (T-486).",
        ],
      },
    ],
  },

  {
    id: "audit",
    navLabel: "Audit & accountability",
    group: "How AXIAM defends each layer",
    title: "Audit & accountability",
    blocks: [
      {
        type: "list",
        items: [
          "The audit log is **append-only** — no UPDATE or DELETE paths — and batches are **OpenPGP-signed**, making tampering or selective deletion detectable rather than merely difficult.",
          "Every state-changing and authorization action is recorded with actor, actor type, IP, outcome and timestamp; **both allow and deny decisions** are captured, so probing shows up in the trail. Records are structured fields, not formatted strings, so log-injection cannot forge a synthetic entry. Actor type means what it says: until `1.0.0-beta17` every authenticated entry read `user`, and now that service accounts reach the management API a service account's request is recorded as `service_account`, from the signed `sub_kind` claim, so the trail tells a machine's write from a person's.",
          "**Retention is bounded by default**: a background sweep prunes audit records older than 730 days through the table's only deletion path — deployment-wide, never reachable from any HTTP handler, so \"prune old records\" cannot become \"delete the evidence\". Set the window to match your lawful basis, or `0` to disable; either state is logged at startup.",
          "**Collection is bounded too, where a lawful basis needs it.** `AXIAM__AUDIT__MINIMISE` (off by default) truncates a client address to its `/24` or `/48` prefix and reduces a user-agent to a coarse family immediately before the append — the only moment that can happen in an append-only table — and drops an address that does not parse rather than writing it through, since a value that cannot be parsed cannot be shown to have been minimised. The structured metadata producers write for accountability — the client and disposition on a refresh-token replay, the names of released claims, a federated subject — is never touched, because dropping it would weaken the controls that depend on it. The switch is deployment-wide and deliberately not per tenant: audit is the evidence a deployment relies on including against a tenant administrator. Both states are logged at startup.",
          "**The trail is read only by those it is meant for, and carries no secret by accident.** The system partition — requests no tenant owns, with their source addresses — is readable only by an organization principal since `1.4.0`, and each new row records its organization (T-497). A one-time export handle carried in a URL path is written to the trail and the request span as `[redacted]`, never as the handle; and `/health/jobs` reports a failed job's error category rather than its text, which could carry an internal address (T-528).",
        ],
      },
    ],
  },

  {
    id: "messaging",
    navLabel: "Webhooks, email & messaging",
    group: "How AXIAM defends each layer",
    title: "Webhooks, email & messaging",
    blocks: [
      {
        type: "list",
        items: [
          "**Webhook deliveries are signed with a Stripe-style signed-timestamp HMAC** — HMAC-SHA256 over `<timestamp>.<body>`, so a stale or body-only forgery cannot be produced — and use the same resolve-and-pin SSRF guard as federation, so a webhook URL cannot be used to scan internal services.",
          "**AMQP messages** (async authz, audit ingestion, mail) carry an **HMAC-SHA256 signature over the canonical body with a per-tenant HKDF-derived subkey**, verified in constant time before processing; a bad signature is rejected without requeue. The v2 message format binds a **per-message nonce and timestamp** so a captured, validly-signed message cannot be replayed. Signing is mandatory in production builds — and the **broker connection is TLS-only**: `amqps://` is the only accepted scheme, refused before a socket is opened in every build profile, with no plaintext escape hatch left in the configuration surface. Since `1.4.0` the queues the server writes for itself — outbound mail, webhooks, SSF push, SCIM push and CIBA ping — are sealed in an envelope under a server-only key derived per queue family, which no tenant subkey can produce; a consumer refuses an unsigned, stale or replayed message, dead-letters it and audits the refusal (`amqp.internal_queues.require_signature`, on by default). Before, anyone able to publish to the broker could have AXIAM send tenant-branded mail to an address of their choosing, or deliver signed webhooks and SETs (T-511).",
          "**Email** is built through a typed API that rejects header injection, renders templates with user values as escaped data (never as template source), and encrypts provider credentials at rest.",
        ],
      },
    ],
  },

  {
    id: "transport",
    navLabel: "Transport, secrets & SDKs",
    group: "How AXIAM defends each layer",
    title: "Transport, secrets & the SDKs",
    blocks: [
      {
        type: "list",
        items: [
          "**TLS 1.3 is the minimum** for all external communication; HSTS is emitted; the optional in-process TLS listener is TLS 1.3-only and fails fast rather than falling back to plaintext.",
          "**Post-quantum key exchange on every TLS hop AXIAM controls, and stated precisely.** Since `1.5.0`, AXIAM's own REST and gRPC listeners (device mTLS included) and its outbound clients — Vault, identity providers, the broker, LDAP, SMTP — use rustls with the `aws-lc-rs` provider and support the hybrid `X25519MLKEM768` group on TLS 1.3 next to X25519, P-256 and P-384; the documented production edge (Caddy ≥ 2.10, or nginx on OpenSSL ≥ 3.5) does the same. The client's group preference decides, so AXIAM's outbound clients offer the hybrid group first, and a client that lacks it falls back to X25519 — nothing requires it. Browsers that offer it (current Chrome, Edge and Firefox) get it at the edge. The eleven client SDKs offer it first by contract §6.2 (1.70), from their first release that implements that section; an older SDK release negotiates X25519. Rust, Go and Swift offer it on every supported runtime; the others wherever their TLS library has it (OpenSSL 3.5, Node 22.20+, JDK 25.0.5+), and fall back to X25519 elsewhere — each SDK's `post_quantum_kex_available()` reports which, per transport, and `sdks/CONTRACT.md` §6.2 records each SDK's floor. That protects recorded traffic against a future quantum adversary (harvest now, decrypt later); signatures — the TLS certificates and `CertificateVerify`, the Ed25519 JWTs and the X.509 PKI — stay classical. Two production profiles ship with `just`: `prod-up-performance` (shipped 5 s caches, cross-replica invalidation broadcast) and `prod-up-security` (every cache off, strict gRPC revocation, 5-minute access tokens, TLS 1.3 on the server's own REST and gRPC listeners behind the edge); both start Vault over TLS 1.3. See `docs/deployment/README.md`.",
          "**The backend can sit on the public origin, terminating its own TLS.** The documented topology routes by path at the edge — the SPA at `/`, and `/api`, `/oauth2` and `/.well-known` to the server over TLS 1.3 the server terminates — which removed a proxy hop and the cleartext container-network leg that every password and token used to cross. The leaf certificate is hot-reloaded on `SIGHUP` and by an hourly poll, validated before it is swapped, so an ACME renewal needs no restart; the health endpoints are deliberately not routed at the edge; the rate-limit key follows a stated rule — `TRUSTED_HOPS` is proxies *minus one*, with a per-topology table and tests — rather than the off-by-one advice the documentation used to give; and a forwarded `X-Client-Certificate` header is trusted **only** when an operator asserts that a proxy they run performs the mTLS handshake — off by default, and stripped by the shipped edge configurations either way, because a certificate is public data and a header cannot prove possession of the key. gRPC may be published through the same edge, as an allowlist of services, and never by a bare port-forward: without a proxy appending the real peer, a client keys its own rate-limit bucket. The gRPC listener terminates its own TLS rather than delegating to tonic, which is what lets it share the REST listener's reloadable certificate — one `SIGHUP` renews both — and pin TLS 1.3 exclusively, as REST has always done.",
          "**The gRPC listener can verify client certificates.** Its TLS was built with no client authentication and no setting could change it — a deliberate deferral when the listener took over its own TLS — which was defensible while it answered `CheckAccess` and stopped being so as the surface grew: reactor administration sits on the same listener, and gRPC skips session revocation by default, so a bearer token was all any caller needed, and a certificate-bound device token was refused on every gRPC call for want of a certificate to match. In `1.0.0-beta17`, `AXIAM__GRPC_TLS_CLIENT_AUTH` — `off` by default, `optional` or `required` — with `AXIAM__GRPC_TLS_CLIENT_CA_PATH` installs the REST listener's reloadable verifier on gRPC as a second instance fed by the same reload, so flagging a CA reaches both listeners without a restart; `required` is enforced in the handshake, ahead of every RPC; and seven misconfigurations refuse to boot rather than warn, client authentication on a plaintext listener among them. `off` is proved to be the old handshake by comparing handshakes, not structs. The certificate is proof of possession and a network gate, never an identity: every call still needs a token, and a deployment that sets nothing keeps a bearer-only listener. Every gRPC service sets an explicit 4 MiB limit on the messages it decodes (`1.4.0`).",
          "**The health probe verifies what it probes, and the console finds its backend when it needs it.** The container healthcheck probes a TLS listener over TLS in `1.0.0-beta17` — the scheme and port follow the listener, and the trust anchors come from a named CA file or the server's own certificate chain — and has no switch that skips verification, because a probe that accepted any certificate would report healthy for anything listening on the port. The console's nginx resolves its backend per request, with a 30-second cache, rather than once at startup, so a console started before the server, or one whose backend moved, recovers without a restart; an `https` backend is still verified against its configured name.",
          "**Vault is run as the production secret store it is.** Both shipped Vault deployments use Raft storage; the server holds a scoped, periodic token whose policy is one checked file — read on the startup secrets, writes confined to the CA-key prefix — rather than the root token, and `just vault-status` reports the capabilities the token lacks as well as the ones it should not have, and names the **seal type**: `OK` for any auto-unseal, and for Shamir a plain \"no auto-unseal; every restart needs *t* of *n* key shares, not production\". AXIAM cannot configure auto-unseal — every Vault OSS seal needs a cloud KMS or a second Vault elsewhere — so what this buys is that a deployment cannot drift into believing it has one. The seeder waits for an *active* node, treats only `200` and `404` as statements about what the Vault holds, pins every write to the version it read, and refuses any payload that would replace a stored secret — closing a path by which a restart could silently rotate the OPAQUE setup key and reset every password in every tenant. Auto-unseal remains the one production step AXIAM cannot take for you.",
          "**Secrets at rest** — MFA seeds, CA keys, OPAQUE OPRF seeds, federation and webhook and email secrets — are AES-256-GCM encrypted; passwords are Argon2id-hashed and client secrets are hashed under a **server-held key**, so a database disclosure alone does not yield an offline-crackable corpus. Secret-bearing types carry redacting `Debug`/`toString` implementations so a credential never reaches a log line — including the three types the beta13 wave added, the datastore and broker configuration (whose derived `Debug` would have printed a password in every log line that renders a configuration), and the test assertions static analysis caught formatting a credential into a panic message, because a CI log outlives the run. A **missing encryption key or pepper fails startup**; no code path substitutes an all-zero, constant or unkeyed fallback, and a Vault CA bundle that parses to no certificates fails startup naming the file rather than silently falling back to the public trust store. The one-time bootstrap setup token is stored only as a hash, so a lost token cannot be read back, and since `1.4.0` it is required on every path — `AXIAM_BOOTSTRAP_ADMIN_EMAIL` can only narrow who may redeem it, where setting it had replaced the token with a guessable address (T-496); `axiam-server setup-token --remint` mints a fresh one, printed to stdout only, and refuses with exit code 2, writing nothing, on any deployment that has a user or a redeemed token — before bootstrap there is no administrator to take over, and after it there is an authenticated way to create accounts, so re-minting is never the answer.",
          "**Long-lived secrets come from a pluggable secret provider — HashiCorp Vault by default in production.** All ten of them — the JWT signing key, the OPAQUE setup and session keys, the PKI, MFA, federation and email encryption keys, the password and pseudonym peppers, and the AMQP signing key — are fetched from Vault rather than the container spec, so none needs to exist as an environment variable or Kubernetes manifest at all. The seeder mints what is missing from a CSPRNG and **never regenerates a secret that already exists** (regenerating the OPAQUE setup key would mean a password reset for every user; regenerating the pepper would invalidate every stored hash), and the status tooling reports presence only, never values. Since 1.0.0-beta14 the datastore username and password and the broker URL come through the same provider, in the same round trip, so the Vault token — or the `file` provider's mount — is the only credential a container spec has to carry. The environment variables stay as a permanent, supported fallback (`env` is a provider kind, not a legacy path), and a deployment that configured a different provider and still supplies one of the three through the environment is told so at boot. The seeder carries them forward and never invents them: an invented datastore password gives a Vault that looks configured and a server that cannot connect. Under the default `env` provider every secret is read from `AXIAM__AUTH__<NAME>`, and four names the documentation, a dozen error messages and the repository's own development, benchmark and conformance recipes gave until `1.0.0-beta17` were read by nothing: `AXIAM__PKI__ENCRYPTION_KEY`, `AXIAM__EMAIL_ENCRYPTION_KEY`, `AXIAM__GDPR_PSEUDONYM_PEPPER` and `AXIAM__FEDERATION_ENCRYPTION_KEY`. An operator who set one left the feature that needed it off, and the fault looked like the feature. Every message and document now names the variable that is read; the old spellings are deliberately not accepted as aliases, since two names for one secret is the same trap seen from the other side, and a deployment that still sets one while the real variable is absent gets a startup warning naming both.",
          "**The eleven client SDKs conform to one cross-language contract.** Strict TLS verification is unconditional and TLS-bypass APIs are prohibited (CI greps for them); a plaintext `http://` base URL is refused at construction, with a loopback-only development exception matched on literal hostnames rather than resolved DNS; secrets are wrapped in redacting types; the browser flow keeps tokens in cookies with single-flight refresh; JWKS relying-party helpers pin the key set to the configured issuer's origin. The server is the single source of truth: a CI drift gate fails the build if an SDK's vendored OpenAPI/protobuf copy diverges. An SDK calling over mTLS prefers the discovery document's RFC 8705 §5 alias for that endpoint, reads an absent alias as \"no separate host\" rather than \"unsupported\", never synthesises one for the front channel, preserves the alias's query component rather than appending to it, and refuses a malformed alias outright rather than falling back to the front-channel host — since 1.0.0-beta14 in all eleven SDKs, against three test vectors the contract itself publishes so that eleven repositories pin the same bytes; and no SDK sends a client secret in the `Authorization` header, whatever the client is registered for, because that is the channel intermediaries log. The SDK surface follows the server within the day: contract 1.45 — the CSR-signed certificate and the two setup-token WebAuthn operations — landed in all eleven repositories on 2026-09-13, and contract 1.46, documentation only, recording both forms a spent-`request_uri` refusal can take and why a conformant SDK reaches only the direct one, is vendored by all eleven. Contracts 1.47 to 1.52 followed the two releases since. 1.47 records `none` in the discovery document as a capability an SDK observes and never acts on; 1.48 adds the helpers an MCP resource server needs to publish its RFC 9728 document and its `WWW-Authenticate` challenge, ported to all eleven SDKs and reviewed across them in 1.49; and 1.50 makes the dynamic-registration initial access token a redacting type in every SDK. 1.51 carries the `1.0.0-beta17` server wave into all eleven — `authenticate_device()` with its certificate-bound token, the acting-tenant helper promoted to a SHOULD, and gRPC token-service wrappers that read `cnf`. 1.52 is the cross-SDK review of those eleven ports, and it is the honest half: every SDK had at least one defect against the rules it then wrote, and four recurred across unrelated codebases — a device credential that outlived a later login, a refresh guard that reached the device token on gRPC or on re-authentication, tenant identifiers compared as strings rather than as UUIDs, and a malformed `200` on the device login adopted as an empty credential. Each SDK fixed its own in one pull request before re-vendoring the contract. Contracts 1.53 to 1.58 carried Phase 23 to the SDKs: 1.53 adds RFC 7592's three client-configuration operations, with the registration access token a redacting type; 1.54, 1.55, 1.56 and 1.57 add four management namespaces — the directory, SAML service providers, SSF streams and outbound SCIM targets, which bring the registry to 190 operations across 28 namespaces (202 across 29 since 1.62's `network` namespace) — every write-only credential among them a redacting type from the first version; 1.56 also adds the SSF receiver helper, which verifies a SET and refuses one it has already seen within a replay window that cannot be set below seven days; and 1.58 adds the CIBA client helper, with the signed request form. All eleven repositories merged the six on 2026-10-09, the four REST-only SDKs taking the receiver and CIBA helpers as well, each with the replay test the contract requires; they are merged on each default branch, not yet in a tagged SDK release. The drift check reports every repository at 1.58. The cross-SDK review of those ports, contract 1.59 — the third such review after 1.49 and 1.52 — found every section implemented in all eleven and defects in every port that the required tests had let through: in all eleven, a `poll` interrupted mid-batch could lose security events; in five, the CIBA loop ended on the server's own `500`; and in TypeScript, a failed management write printed its write-only secret from the error. It writes twelve clarifications into the contract and names one follow-up per SDK, and each SDK re-vendors 1.59 with its fixes.",
          "**Contracts 1.68 and 1.69 carry the 2026-11-14 audit into the SDKs.** A route guard refuses a token that carries a `purpose` claim or a `typ` other than `at+jwt`, and requires a `kid`, with no single-key fallback (T-523); `require_role` reads the `roles` claim the server now issues under the `roles` scope, never OAuth scopes, so a scope that happens to be named `admin` no longer grants the role (T-516); the login glue redirects only to a same-origin relative `return_to`, validated when stored and again before use (T-520), and binds each login to the browser that started it with a `__Host-axiam_oidc_bind` cookie, closing login CSRF on the application side as T-495 closed it on the server (T-521); an unknown `kid` causes at most one key-set fetch per 60 seconds (T-519), and a key held past a failed refresh is refused 300 seconds after its TTL (1.69). Individual SDK defects were fixed where they were found: the Go and Java AMQP consumers verify and deliver the same bytes (T-517), the C++ non-throwing guard no longer throws on a malformed header (T-518), and the Kotlin Ktor guard runs the double-submit CSRF check on cookie credentials (T-522). 1.69 also signs back-channel logout tokens with the JWKS `kid` and keys the `oidc_refresh` single-flight per refresh token.",
          "**The admin UI redacts what a gateway echoes.** An error body is not always written by AXIAM — a proxy or gateway can answer instead, and those echo the request — so the UI redacts credential-shaped keys before rendering, including prefixed ones such as `smtp_password`, and every error path on the one panel that handles mail credentials goes through that redaction.",
          "**Local token verification in the SDK route guards is strict by default, and the standard is written down.** A guard that only checked a signature would accept an expired token, and — because the JWKS is organization-wide — one minted for a different tenant. The SDK contract therefore defines a **normative minimum verification set** that every guard must enforce: algorithm pinned before key lookup, expiry required (not merely checked when present), not-before honoured, tenant asserted against the configured tenant and failing closed when there is nothing to compare against, issuer and audience checked when configured, and a named, bounded clock skew. Stating it once rather than leaving each language to infer it is deliberate — auditing eleven implementations against the written set found real gaps that per-SDK review had missed. Where a raw signature-only primitive still exists it is named to make accidental use hard.",
          "**A guard decides on the caller's credential and no other.** The rules above ask *\"is this token good?\"*; one more asks *\"is this the token the decision is about?\"* — because a guard can satisfy every claim rule and still be a bypass if a failed verification quietly routes into a second, successful one. So a guard must reject when the presented credential fails: never retry, never refresh, and never fall back to the application's own session, which would admit the caller under a service account's identity. Where an SDK offers a refresh-on-failure helper for its own outbound calls, that helper is a separate method that guards do not use.",
          "**Every SDK route guard can poll the revocation feed** (contract §10.4). Attached to the JWKS verifier and off unless the caller attaches it, the poller never runs on the request path — a verification reads a cached set — and never fails closed: an unreachable feed, a non-`200`, an unparseable body or an unknown `alg` verifies exactly as with no feed at all, and specifically not as an empty list, which would be a guard silently honouring no revocations while appearing to honour them. It only ever rejects, every local rule still runs first, and a token that names no session is never matched. All eleven SDKs implement it, each with tests pinning those cases; the contract records the attachment point per SDK, and an unrecorded row is not a supported answer.",
          "**Every SDK ships a webhook-signature verifier** (contract §13). Receivers no longer hand-roll the check: `verify_webhook(...)` implements one canonical spec across all eleven languages — HMAC-SHA256 over `<timestamp>.<raw_body>`, constant-time comparison on decoded signature bytes, a signature header with no `v1` value always failing rather than silently passing, multiple `v1` values accepted so secrets can be rotated without downtime, and a two-sided freshness window (default 300 seconds) that rejects future-dated timestamps as firmly as stale ones.",
          "**WebAuthn ceremonies pass through the SDKs unchanged.** Contract §24 gives every SDK the relying-party half of a passkey ceremony — four JSON round trips — while the server keeps all of the crypto and all of the policy. The rules are written for the failure that would be invisible: an SDK must not default, fill in, reorder or re-encode any field of the server's ceremony options, and must not refuse options it parsed — every field is a security parameter, and an assertion produced under locally \"improved\" options is one the server cannot tell from a correct one. The authenticator's response goes back verbatim, and the required tests pin byte-identical pass-through.",
          "**Account-lifecycle helpers keep the server's enumeration safety, and their new secrets are redacted.** Contract §25 brings MFA enrolment, email verification and password reset into every SDK. The credential-bearing fields it introduces — the TOTP secret, the `otpauth://` URI that *contains* it, the forced-enrolment setup token, the single-use reset and verification tokens — are all wrapped in redacting types, with tests that scan serialized output for the secret value rather than the field name. And the deliberately uniform server responses stay uniform in the SDK: no \"no such user\" state on a reset request, no distinguishing an unknown reset token from an expired one, no displaying the account a token belongs to.",
          "**Pushed authorization requests (RFC 9126) take the authorization request out of the browser.** Contract §26 has the SDKs POST the scope, redirect URI, `state` and PKCE challenge over an authenticated back channel and put only an opaque, single-use `request_uri` in the redirect — what travels through the user agent is a random string that cannot be edited into meaning something else. It is required for any SDK claiming the FAPI 2.0 client profile.",
          "**The reactor signing protocol is library code in all eleven SDKs.** The eight managed-runtime SDKs already shipped it; contract §22.11 brings the protocol core — v2 HMAC over the canonical serialization, freshness in both directions, nonce and correlation binding, the mutable-field allow-lists — to Swift, C and C++ over a transport the caller supplies, so no integrator re-implements the sharp half from prose. Because that runtime never sees a broker URL, each of the three exposes the §8b transport guard — `amqps://` only, no loopback exception, no plaintext fallback, no verification-skip switch — as a public, tested function and calls it in its own example transport.",
          "**A release ships the surface it derives from the spec it vendors.** Tagging an SDK re-vendors the contract, the OpenAPI document and the management registry and then regenerates that SDK's §27 management surface from them, staging exactly what the generator wrote; a missing generator stops the release rather than tagging a tree the SDK's own drift-check would reject.",
        ],
      },
    ],
  },

  /* ---- Posture & practice ------------------------------------------------ */
  {
    id: "compliance",
    navLabel: "Compliance posture",
    group: "Posture & practice",
    title: "Compliance posture",
    blocks: [
      {
        type: "p",
        text: "AXIAM keeps an internal compliance self-assessment mapping its controls to recognised frameworks. This is a control-family self-assessment appropriate to a first stable release that has had no independent audit — **not** a certified ISO 27001 ISMS audit or a formal Cyber Resilience Act conformity assessment, and it says so plainly.",
      },
      {
        type: "table",
        proseFirstCol: true,
        headers: ["Framework", "Scope", "Status", "Evidence"],
        rows: [
          [
            "OWASP ASVS v4.0.3 Level 2",
            "106 controls across authentication, session, access control, cryptography, error handling, data protection, communications, malicious code, configuration",
            "101 Pass, 5 N/A, 0 Deferred — **no control is Deferred**",
            `[ASVS L2 checklist](${COMPLIANCE}/asvs-l2-checklist.md)`,
          ],
          [
            "ISO/IEC 27001:2022 Annex A",
            "Access control, secure authentication, cryptography, logging, network security, secure development",
            "Interpretive control-family mapping; code-level themes Pass",
            `[Annex A mapping](${AUDIT}#3-iso-27001-annex-a--control-family-mapping)`,
          ],
          [
            "EU Cyber Resilience Act (Annex I)",
            "Secure-by-design, no known exploitable vulnerabilities, confidentiality, data minimisation, access control, vulnerability handling, security updates",
            "Themes Pass; SBOM deferred",
            `[Essential-requirement mapping](${AUDIT}#4-cybersecurity-act--essential-requirement-theme-mapping)`,
          ],
          [
            "GDPR",
            "Data-subject export (Art. 15), erasure (Art. 17), consent (Art. 7), pseudonymisation, data minimisation",
            "Export excludes secrets; erasure is durable and re-selectable on failure; audit actor identities are pseudonymised; OIDC scope-release consent is per client, withdrawable in one call and re-checked on every release; every personal-data column of the user record is classified in one declared inventory that both erasure statements and the export render from, and a test introspects the live schema after migrations and fails on any column the inventory does not classify",
            `[GDPR compliance](${COMPLIANCE}/gdpr-compliance.md)`,
          ],
          [
            "OAuth2 / OIDC",
            "RFC 6749 / 7636 / 7009 / 7662 + OIDC Core/Discovery MUST matrices; the OpenID Foundation conformance suite (OIDC Core Basic OP; FAPI 2.0 Security Profile Final — mTLS, self-signed, `private_key_jwt`)",
            "All tracked MUSTs pass; 165 suite modules, zero `FAILED` in the full sweep of all four plans on 2026-09-18 — 150 `PASSED`, 10 `REVIEW` with each module's screenshot evidence published, 3 `WARNING`, 2 `SKIPPED` — a self-run against a working-tree build, not a certification; `REVIEW` and `WARNING` verdicts are published, not counted as passes",
            `[OAuth2 RFC matrix](${COMPLIANCE}/oauth2-rfc-compliance.md) · [OIDC conformance](${COMPLIANCE}/oidc-conformance.md) · [conformance receipts](${CONFORMANCE}/README.md) · [latest run](${CONFORMANCE}/index.md)`,
          ],
        ],
      },
      {
        type: "p",
        text: "Each matrix is checked in per control, with the test or source location that satisfies it, so a status here can be read back to the line that earns it rather than taken on trust.",
      },
      {
        type: "p",
        text: "Dependency and supply-chain security is gated in CI — `cargo audit`, `cargo deny`, Trivy filesystem/config scans and `npm audit` at a high threshold, with Dependabot across the workspace's ecosystems and each SDK repository, SHA-pinned GitHub Actions, and signed release provenance — and the gate tells a registry outage apart from a clean audit and fails on a suppression that no longer matches anything, so it cannot quietly be told what to ignore. The gate has been exercised for real: on 2026-09-14 RUSTSEC-2026-0285 — rustls 0.23.43 accepting TLS 1.3 handshake messages across encryption-level boundaries, CVSS 5.3 — was published, the scan went red the same day, and the fix was pinned to 0.23.45 and verified by re-running the FAPI 2.0 mTLS conformance plan against the rebuilt binary. The `1.0.0-beta14` release artefacts predate it and carry the vulnerable version; the fix ships in `1.0.0-beta15`. The same sentence has a limit the gate itself taught: on 2026-09-18 a lockfile update removed `rkyv` altogether and left an audit-only suppression matching nothing — the one kind the stale-suppression check does not see, because it polices `cargo deny`'s own list and `cargo audit` tolerates an extra ID — so it was found by reading and removed (`d30c1df`) before it could silently re-suppress the advisory if a dependency ever pulled `rkyv` back in. The suppressions are worked down as fixes appear: on 2026-12-05 AXIAM's own `rsa` dependency moved to 0.10, the first release fixed for the Marvin timing side channel (GHSA-c38w-74pg-36hr), and actix-web to its `cookie` 0.18 integration (GHSA-8wcq-xq25-7fhm, private-jar nonces repeating after `fork`), which took `cookie` 0.16 out of the graph and its suppression with it (#903). RUSTSEC-2023-0071 stays suppressed with its reason restated: `rsa` 0.9 is still pulled by `pgp` and `jsonwebtoken`, which have no release on 0.10; the reason recorded in `deny.toml` is that AXIAM uses RSA on those paths for OpenPGP encryption, not as the decryption oracle the side channel needs, and signs its tokens with Ed25519.",
      },
    ],
  },

  {
    id: "responsibility",
    navLabel: "Shared responsibility",
    group: "Posture & practice",
    title: "Shared responsibility",
    blocks: [
      {
        type: "p",
        text: "Some risks cannot be closed from inside the application. AXIAM records them openly and tells you what to do about them. Treat the following as a deployment hardening checklist — most of the threat model's open items live here.",
      },
      { type: "h", id: "open-risks", text: "The open risk register" },
      {
        type: "p",
        text: `Every threat the model records as open, most severe first — ${open} of ${total}. The ${notApplicable} entries recorded *not applicable*, for the native RADIUS front end that is not built, are not risks anyone carries and are not listed. The table is generated from the same Threat Dragon model as the diagrams above, so it cannot fall behind them; the last column is the model's own words on why the item is open and where responsibility for it lands. Each identifier links to that threat in the explorer.`,
      },
      {
        type: "table",
        proseFirstCol: true,
        headers: ["Threat", "Severity", "Where it sits", "Why it is open"],
        rows: openRisks.map((r) => [
          `[T-${r.number}](${threatHash(r.diagramId, r.number)}) · ${r.title}`,
          r.severity,
          `${r.element} — *${r.area}*`,
          r.residualRisk,
        ]),
      },
      {
        type: "p",
        text: `None of these is an unhandled defect in AXIAM's own request path, save one Low residual of the network write gate that \`1.1.0\` entered and its W6 review kept open for \`1.1.x\` (T-481): they are accepted design trade-offs, responsibilities that land on whoever deploys AXIAM, and gaps on the SDK and distribution side. That holds for the eleven open at High or Critical severity — T-148 and T-306 (Critical), T-18, T-94, T-124, T-133, T-135, T-146, T-180, T-216 and T-450 (High) — with no exception: T-102 and T-108, the two High entries open when the 1.0.0 work began, are mitigated, and T-450 is the operator-run RADIUS recipe's, on plain UDP. The rest of this section is the same list read as a checklist — what to do about each, grouped by who does it. The [STRIDE model](${GH_BLOB}/claude_dev/threat-model-stride.md) groups them the same way, with the review history behind each.`,
      },
      { type: "h", id: "platform-ops", text: "Platform & operations" },
      {
        type: "list",
        items: [
          "Apply the shipped NetworkPolicies (`k8s/network-policy/` — a namespace-wide default-deny on ingress and egress, plus the minimum allows a working deployment needs) and replace their two deliberate placeholders: the cluster pod/service CIDRs in the HTTPS egress exception, and the SMTP relay range, which ships as an unroutable value so mail egress is denied until you configure it. Keep the data tier off any public route, and check with `kubectl kustomize k8s/` that every policy is actually applied — the SurrealDB and RabbitMQ ingress policies once existed as files but were missing from the kustomization, which enforces nothing. Since `1.4.0` no shipped pod automounts a Kubernetes ServiceAccount token, the server's ingress policy admits only the ingress controller's pods rather than its whole namespace, SurrealDB takes its root credential from the environment rather than the command line, and the development Compose files bind the datastore, broker and Vault to `127.0.0.1` (T-529, T-515); a customised manifest or StatefulSet needs the same changes.",
          "Give RabbitMQ **per-service credentials** — the manifests now ship a dedicated `axiam` vhost as AXIAM's own authorization boundary and carry the AMQP URL in a Secret rather than the ConfigMap, where it previously sat without credentials at all; AXIAM verifies message signatures and refuses any non-TLS broker URL, but splitting one credential per service is still yours.",
          "**Run Vault in production mode, and treat its posture as your secret posture.** The production stacks default to Vault for every long-lived secret, which concentrates all of them behind one KV path: give AXIAM a token carrying the shipped policy and nothing more (`docker/vault/axiam-policy.hcl` — read on the startup path, writes confined to the CA-key prefix — applied with `just vault-policy` and checked with `just vault-status`), keep unseal keys and the root token offline, enable Vault's audit device, and never run a dev-mode (in-memory, unsealed) Vault in production. For deployments without Vault, the manifests' `file` provider mounts every cryptographic secret as a file — prefer it over `AXIAM_*` environment variables, since a signing key in a ConfigMap or plain env var is effectively public within the namespace. Since 1.0.0-beta14 the datastore and broker credentials come through the same provider, so the Vault token — or the `file` mount — is the only credential the manifest has to carry: on such a deployment leave `AXIAM__DB__USERNAME`, `AXIAM__DB__PASSWORD` and `AXIAM__AMQP__URL` blank (the server warns at boot when a non-`env` provider is configured and a value still arrives from the environment), and enable etcd encryption at rest either way.",
          "**Encrypt backups and volume snapshots** with a key separate from the cluster, restrict snapshot IAM, and include backup media in the same access review as the live data tier — a snapshot carries the same data under weaker controls.",
          "Restrict `kubectl exec` and Secret-read RBAC and enable Kubernetes audit logging; **cluster-admin is equivalent to full AXIAM compromise** and is outside the application's audit trail.",
          "Add edge protection (WAF, connection limits, autoscaling) for volumetric floods, and wire monitoring to `GET /health/jobs`, which reports every background sweep's last success, last failure and a computed `stalled` flag — alert on `status == \"degraded\"` so a silently stopped GDPR-erasure or certificate-expiry sweep is noticed, not only one that errors.",
          "**Configure auto-unseal on Vault before you go live.** Without it every restart leaves Vault sealed and the server crash-looping until a human with enough shares arrives. A cloud KMS seal is the cheap answer; a transit seal against a Vault you already run elsewhere is the other. A script that unseals from shares kept on the same machine is not auto-unseal — it removes the seal rather than automating it.",
          "**Derive `AXIAM__RATE_LIMIT__TRUSTED_HOPS` for your own topology** — the number of proxies in front of the server *minus one*. Too high and too low both collapse every client into one rate-limit bucket, including on `/auth/login`, which is keyed per IP precisely so an attacker cannot lock a victim out. The shipped values are right for the shipped topologies and stop being right the moment you add a load balancer or a CDN.",
          "**Strip `X-Forwarded-For` and `X-Client-Certificate` at the edge**, and at the firewall on any route that reaches the server without a proxy. Leave `AXIAM__AUTH__TRUST_FORWARDED_CLIENT_CERT` off unless a proxy you run performs the mTLS handshake and overwrites that header on every request; devices that need real mTLS get a route the edge does not terminate.",
          "**Publish gRPC only through the edge, as an allowlist, or not at all.** A port forwarded straight at the listener lets a client mint its own rate-limit bucket per call, and no setting repairs that. If you enable the gRPC listener's TLS, point it at the *same* certificate and key the REST listener uses — there is no second certificate and there must not be — and your existing `SIGHUP` deploy hook renews both. A hook carrying the container restart earlier releases needed is now redundant; deleting it saves the downtime.",
          "**If you run the FreeRADIUS recipe, use RadSec where the NAS supports it, and plan for its revocation lag.** On plain UDP the EAP-TLS keys travel under an MD5 obfuscation keyed with the shared secret, so anyone who captures the traffic and learns or guesses the secret recovers the Wi-Fi session key (T-450): set a long random secret per client yourself, since FreeRADIUS enforces no minimum, and use the RadSec block the guide documents. A revoked device is admitted until your fetch job has brought the list to FreeRADIUS and FreeRADIUS has read it (`ca_path_reload_interval`, 300 s at the smallest), and a connected device keeps its port until `Session-Timeout`; nothing in AXIAM or the recipe ends a session (T-462). The fetch interval, `Session-Timeout` and a shorter `validity_days` are the levers, and a fetch that stops refuses every device of the tenant. In the recipe's Live profile (`1.1.0`) a revoked device is refused at its next authentication, and AXIAM's availability is the network's: every authentication asks it and fails closed (T-486). Its mutual TLS must end at AXIAM's own listener, which serves every route; expose that listener to the FreeRADIUS servers alone, since a caller reaching it without the appending proxy chooses its own rate-limit bucket unless `AXIAM__RATE_LIMIT__TRUSTED_PROXIES` (since 1.1.1) names the proxies whose header is honoured (T-212, [#711](https://github.com/ilpanich/axiam/issues/711)).",
          "**Run SurrealDB on a persistent storage engine** — `surrealkv:` or `rocksdb:`, never `memory:`. This is a correctness control, not a durability preference. AXIAM's three single-use credentials — UMA permission tickets, RFC 8628 device grants and RFC 9126 PAR `request_uri`s — are redeemed by a guarded `UPDATE` inside an explicit transaction, so a second concurrent redemption is a write-write conflict the engine must abort. Measured (`tools/surreal-race-probe`), `surrealkv` and `rocksdb` abort every one; the in-memory engine arbitrates at the same rate and then silently misses, admitting two winners in roughly 1% of contended rounds. A double redemption there yields two RPTs from one authorization decision, two token sets from one user approval, or a replayable authorization request ([ilpanich/axiam#302](https://github.com/ilpanich/axiam/issues/302)). The shipped compose files and k8s StatefulSet already pin `surrealkv:`; **the server cannot verify this for you** — SurrealDB exposes no datastore identity over the wire, so `axiam-server` logs a startup WARN that the engine could not be attested and the requirement lands here. A per-attempt redemption nonce, read back after the transaction commits, is the second layer that catches a missed conflict, so this is a defence-in-depth requirement rather than a single point of failure — but do not spend the second layer to save the first.",
        ],
      },
      { type: "h", id: "integration", text: "Integration & SDKs" },
      {
        type: "list",
        items: [
          "**Call the webhook verifier.** Every SDK now ships `verify_webhook(...)`, so the hard part is done — but a helper you never invoke protects nothing, and an unverified receiver acts on any POST that reaches its URL. Verify before you act on a delivery, and deduplicate on the delivery id. The same applies to AMQP: the contract requires HMAC verification on every consumed message.",
          "**Configure the tenant on any SDK route guard.** The guards bind each token to your configured tenant, which means they need to know it — a guard given no tenant to compare against fails closed and rejects every token, by design.",
          "**Attach the revocation-feed poller where sign-out has to take effect faster than a token lifetime**, and turn the feed on server-side (`AXIAM__AUTH__REVOCATION_FEED_ENABLED`): both halves are opt-in, and a feed nobody polls narrows nothing. Attaching it cannot admit anything local verification would have refused — it only ever rejects — and a guard that cannot reach it behaves exactly as one without it.",
          "**Point every relying party that validates AXIAM-issued certificates at the revocation list.** A FreeRADIUS server, a VPN gateway or a peer service learns of a revocation only by fetching its issuer's CRL — the URL is in every certificate AXIAM signs once `AXIAM__PKI__CRL_BASE_URL` or the issuer URL is set — and only as often as it fetches, at most `nextUpdate` apart (T-102). Leaves of a CA whose key Vault's PKI engine holds are on Vault's list, not AXIAM's, and so is a revoked tenant signing CA its root signed (T-470): point their relying parties at Vault's per-issuer CRL, configure the distribution point on the mount (`config/urls`), and watch the `vault_revocation` job in `GET /health/jobs`, which fails while a revocation has not yet reached Vault, and the `vault_revocation_failing` job, which is unhealthy while one has been refused for about a day.",
          "Prefer **mTLS or short-lived workload identity** over static client secrets; rotate secrets through the rotation endpoint and enable secret scanning on your own repositories.",
          "Install SDKs under their **canonical package names**, commit lockfiles, and keep dependency scanning on — eleven public registries are eleven chances for a typosquat or a hijacked release.",
          "**Audit what your ingress logs** before registering a client for `client_secret_basic`. AXIAM keeps the `Authorization` header out of every log it writes and its SDKs never send one, but a proxy in front of it may log headers by default, and a client secret in an access log is the same exposure as one in a repository. Prefer `client_secret_post` for a shared secret, and a strong method for anything that matters.",
        ],
      },
      { type: "h", id: "tradeoffs", text: "Accepted, documented trade-offs" },
      {
        type: "list",
        items: [
          "**Access tokens survive revocation for up to 15 minutes — or one poll interval.** The price of stateless verification. The revocation feed and the SDK pollers narrow the window to one poll interval for one cacheable fetch per interval; they do not remove it, and both sides are opt-in. Where immediate revocation matters, verify through the gRPC introspection path instead of locally.",
          "**On more than one replica, a revocation reaches the others within five seconds.** The caches that are on by default since `1.4.0` are process-local: the replica that handles a revocation, a suspension or a deactivation applies it on the next request, and the others when their entries expire. The decision-cache broadcast closes that window for authorization decisions; setting the TTLs to zero closes it everywhere, at the cost of the database round trips the caches save.",
          "**Audit records cannot be erased on demand, only aged out** — append-only by design, which is in tension with GDPR Art. 17; erasure anonymises the subject instead. Retention defaults to a 730-day pruning window applied by the background sweep, and collection can be minimised deployment-wide with `AXIAM__AUDIT__MINIMISE` (off by default — a client address truncated to its network prefix, a user-agent reduced to its family, before the append). Tune both to match your lawful basis; a deployment that leaves minimisation off collects what it collected before.",
          "**A rotated refresh token stays redeemable for 60 seconds — but only for a FAPI 2.0 client.** FAPI 2.0 §5.3.2.1-9 requires it: it is the only recovery for a client whose rotation response was lost in transit. The profile that requires it also sender-constrains every token, so a replay inside the window needs the client's private key as well. Between 1.0.0-beta13 and the T-254 decision of 2026-09-12 AXIAM applied the same grace on the standard profile, where a bearer refresh token has no such second factor; it no longer does. Every client that is not registered `profile: fapi2` has its previous refresh token revoked at rotation, and a second presentation is refused. Either way, a refresh token presented after it was rotated is recorded on its session and written to the audit log as `oauth2.refresh_token_replayed`, saying whether it was served under the grace or refused — and a password or MFA reset still revokes the whole family.",
        ],
      },
      {
        type: "warn",
        text: "**Caution — no independent third-party audit has been performed.** AXIAM has been stable since 1.0.0: REST, gRPC, AMQP and the SDK contract are under semantic versioning, and security fixes ship in patch releases. It has not undergone an independent third-party penetration test or security certification; the 2026-11-14 audit whose fixes `1.4.0` ships was the project's own source review, and a partial pass by its own account. The shared-responsibility checklist applies. The controls described here are real and verified in the codebase, but a self-assessment is a starting point for your own evaluation, not a guarantee — weigh it against what the deployment protects.",
      },
    ],
  },

  {
    id: "maintained",
    navLabel: "How security is maintained",
    group: "Posture & practice",
    title: "How security is maintained",
    blocks: [
      {
        type: "list",
        items: [
          "**Continuous review.** AXIAM has been through repeated full security-review rounds — an initial audit, targeted remediation waves, and independent re-verification passes — each re-checking every prior finding against current code with file-and-line evidence, not trusting a checklist. Findings carry stable IDs so a fix can be traced back to the review that raised it. The latest round, a source audit of the server and the eleven SDKs on 2026-11-14, reported seven confirmed findings and twenty-one leads; every lead had to be reproduced by a failing test before it was fixed, and the fixes, with the hardening notes the plan folded in, shipped in `1.4.0` (T-496 … T-529). The report states that it is a partial pass, and names the areas it did not cover.",
          "**A fix is not trusted until someone else checks it.** Remediation and verification are deliberately separated: after a round of fixes lands, an independent pass re-derives every claim from source. That discipline earns its keep — one such pass confirmed the fixes but also caught one that was only half complete, and found that a *performance* change had quietly raised a brute-force ceiling. Both are recorded as new findings rather than absorbed silently.",
          "**The threat model is living.** It is revisited when a new API surface, protocol or integration lands, when a trust boundary moves, when a review raises something with no corresponding threat, or when a deferred item ships. The Threat Dragon JSON is the source of truth and this section is generated from it.",
          "**Gates, not vibes.** Every commit runs formatting, lints (`-D warnings`), the test suite against real SurrealDB and RabbitMQ, dependency and container scans, and cross-language SDK contract-drift checks. Security-relevant fixes land with a regression or negative test. A release does not publish a server image in which its image scan finds a fixable High or Critical vulnerability — from `1.1.3` to `1.2.2` that held back three tags, until `1.2.3` replaced the base image's `libssl3` — and every ignored dependency advisory carries its reason and a review date in `deny.toml`, and says so when it is reachable.",
          "**External suites are run, and their receipts kept.** The OpenID Foundation's conformance suite is run against a live server and every report is committed alongside the earlier ones, green and red alike; its first runs found a hole no internal review had, and the model records it as the Critical it was rather than as a conformance detail.",
        ],
      },
      {
        type: "p",
        text: `This page was last brought up to date against source at **${SECURITY_VERIFIED_RELEASE}** on ${SECURITY_VERIFIED_DATE}. The [handoff record](${GH_BLOB}/claude_dev/threat-modeling-and-security.md) says what that pass covered, what it changed, and which claims it did not re-derive. This page carries its own stamp, from a single constant in the site source, recording the release *its* Security section was last re-derived against; it moves when that section does.`,
      },
    ],
  },

  {
    id: "report",
    navLabel: "Report a vulnerability",
    group: "Posture & practice",
    title: "Reporting a vulnerability",
    blocks: [
      {
        type: "p",
        text: "If you find a security issue, please report it privately to the maintainers rather than opening a public issue, and give us a reasonable window to remediate before disclosure.",
      },
      {
        type: "links",
        links: [
          {
            label: "Report a vulnerability privately",
            href: SECURITY_ADVISORY_URL,
            note: "GitHub private security advisory — visible only to you and the maintainers",
          },
          {
            label: "Security policy (SECURITY.md)",
            href: SECURITY_POLICY_URL,
            note: "what to include, what to expect, and the disclosure window",
          },
        ],
      },
      { type: "h", id: "references", text: "References" },
      {
        type: "links",
        links: [
          {
            label: "Threat Dragon model (JSON)",
            href: `${GH_BLOB}/ThreatDragonModels/Axiam/Axiam.json`,
            note: "the source of truth for this section",
          },
          {
            label: "STRIDE threat model",
            href: `${GH_BLOB}/claude_dev/threat-model-stride.md`,
          },
          {
            label: "Security analysis",
            href: `${GH_BLOB}/claude_dev/security-analysis-2026-08-02.md`,
            note: "code-level evidence, cited by file and line",
          },
          {
            label: "Compliance audit",
            href: `${GH_BLOB}/claude_dev/security-audit.md`,
          },
          { label: "SDK contract", href: `${GH_BLOB}/sdks/CONTRACT.md` },
          {
            label: "Compliance checklists",
            href: `${GH}/tree/main/docs/compliance`,
            note: "ASVS L2, GDPR, OAuth2 RFC and OIDC conformance matrices, each control carrying its evidence",
          },
          {
            label: "Test-coverage citation table",
            href: `${COMPLIANCE}/sc4-coverage.md`,
            note: "which suite covers each security-sensitive crate area",
          },
          { label: "OWASP Threat Dragon", href: "https://www.threatdragon.com" },
        ],
      },
    ],
  },
];

export const SEC_GROUPS: { label: string; ids: string[] }[] = SEC_SECTIONS.reduce(
  (groups: { label: string; ids: string[] }[], section) => {
    const existing = groups.find((g) => g.label === section.group);
    if (existing) existing.ids.push(section.id);
    else groups.push({ label: section.group, ids: [section.id] });
    return groups;
  },
  [],
);
