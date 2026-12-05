# AXIAM vs Zitadel — competitor comparison

> Baseline written 2026-10-02 against **Zitadel v4.19.4** (released
> 2026-10-01) and AXIAM `1.0.0-beta17`. Part of the competitor series with
> [`competitor-comparison-keycloak.md`](competitor-comparison-keycloak.md) and
> [`competitor-comparison-authentik.md`](competitor-comparison-authentik.md).
> It consolidates the Zitadel rationale from Track B of
> [`improvement-after-run5-benchmark.md`](improvement-after-run5-benchmark.md)
> and [`extra-B-track-features.md`](extra-B-track-features.md).
>
> **Sourcing note.** Claims about Zitadel cite `github.com/zitadel/zitadel`:
> release pages, protobuf definitions, `cmd/defaults.yaml` and the
> documentation sources under `apps/docs/content/`, which zitadel.com/docs is
> built from. **Performance figures come from the eighth benchmark draft**
> (`benchmarks/PUBLIC_BENCH_ANALYSIS.md`, run 7, 2026-12-03/05), which measured
> **Zitadel v4.19.5** (the feature claims in this document stay at v4.19.4, the
> baseline's release) against AXIAM **1.4.0** on **SurrealDB 4.0.1**, every
> target with its shipped read caches (Zitadel's object caches ship off; a
> labelled pass turns them on), on a 16-vCPU AMD EPYC Genoa cloud VM with the
> competitor images pinned to run 6's digests. Every figure names its pass.
> Two AXIAM figures (token issuance, introspection) come from **run 8**
> (2026-12-05, same VM, the harness's rate limit raised), because run 7 could
> only bound them from below. Run 7 is a faster VM instance than
> run 6, so the previous revision's run-6 figures are replaced, not kept. Rows
> of the draft that failed its validity gate, which for Zitadel are password
> login, the fallback refresh and the refresh grant, support no claim here.

## 1. Overview

Zitadel is the closest competitor to AXIAM in spirit. It is a modern,
API-first IAM written in Go, multi-tenant by design (instances contain
organizations, and projects are granted across organizations for B2B
delegation) and event-sourced, so every mutation is an immutable event and the
audit trail is a by-product of storage [Z1][Z2][Z3]. Since v3 it runs on
PostgreSQL only and is licensed under AGPL-3.0 [Z4]. A cloud offering is
advertised in its README [Z1].

The two products overlap on tenancy, API-first design and a strong audit
story. They diverge on **authorization depth and protocol assurance**.
Zitadel's role model is grant-only: it has no explicit deny and no
permission-check API, so roles reach applications as token claims and each
application decides for itself [Z5]. Zitadel also lacks PAR, DPoP and mTLS
client authentication, all of which are still open issues [Z6]. Those are the
exact areas where AXIAM invests. Zitadel, in turn, was ahead on SAML IdP
support and LDAP as an external IdP until Phase 23 (G-2, G-3), and remains
ahead on the polish of a mature hosted product.

## 2. Feature comparison

| Capability | AXIAM | Zitadel v4.19 | Source (Zitadel) |
|---|---|---|---|
| Multi-tenancy | Organizations → tenants, full data isolation | Instances → organizations; project grants for B2B self-service | [Z2] |
| RBAC | Hierarchical resources, roles, groups, scopes, **deny-override** | Project roles and role assignments (grants); **no explicit deny** | [Z5] |
| Authorization decision API | **REST, gRPC, AMQP; single and batch** | **None**: roles are delivered as token claims | [Z5] |
| Audit trail | Append-only audit; OpenPGP keys for audit signing (`crates/axiam-pki/src/pgp.rs`) | Event-sourced store; audit retention can be unlimited | [Z3] |
| Device grant | Yes | Yes | [Z7] |
| Token exchange (RFC 8693) | Delegation (`act`), opt-in impersonation, external-IdP exchange | Supported and on by default; impersonation via `actor_token` | [Z7][Z8] |
| Dynamic client registration | RFC 7591 + RFC 7592 (Phase 23 W1, T23.4.1) | RFC 7591 + RFC 7592 (since v4.17.0) | [Z9] |
| Client ID Metadata Document | **Yes** | Not released (pull request open) | [Z10] |
| PAR | **Yes** | No (issue #10239 open) | [Z6] |
| DPoP | **Yes** | No (issue #5402 open since 2023) | [Z6] |
| mTLS client auth (RFC 8705), X.509 users/devices | **Yes**, with an integrated per-org CA | No (issue #8597 open) | [Z6] |
| private_key_jwt / JWT profile | Yes | Yes | [Z11] |
| FAPI 2.0 | Conformance runs published | Not possible without PAR, DPoP or mTLS | [Z6] |
| Passkeys / WebAuthn, TOTP, OTP SMS/email | Passkeys, security keys, TOTP; FIDO MDS attestation policy | Passkeys, U2F, TOTP, OTP SMS and email | [Z12] |
| OPAQUE (RFC 9807) | **Yes** (opt-in) | No | — |
| RP-initiated / back-channel logout | Yes | Yes | [Z7][Z13] |
| SAML 2.0 | **IdP** (G-2, Phase 23) and SP | **IdP** (and SAML external IdPs) | [Z14][Z15] |
| External IdPs | OIDC, OAuth2, SAML, **LDAP / Active Directory** (G-3), Google, GitHub, Microsoft, Apple | OIDC, OAuth2, JWT, SAML, **LDAP**, Azure AD, GitHub, GitLab, Google, Apple, Zitadel | [Z15] |
| SCIM 2.0 server | Yes (users and groups); and, since G-6 (Phase 23, W5), an outbound SCIM client for downstream applications (*one delivery attempt at a time per replica; since #550 a per-target breaker stops calling a downstream after five consecutive failures until its backoff has passed, and more than one delivery in flight is deferred to 1.0.x*) | **Preview**; users documented | [Z16] |
| Extension model | Reactors (external AMQP actors, any SDK language), HMAC-signed webhooks | Actions v2: signed webhook/call targets on request, response, function and event | [Z17] |
| APIs | REST, gRPC, AMQP | gRPC, connectRPC and REST for every resource (management-oriented) | [Z1] |
| Rate limiting | **On by default**, posture presets | No built-in limiter; lockout off by default (`MaxPasswordAttempts: 0`) | [Z18] |
| Server RSS (run 7, AXIAM 1.4.0, Zitadel v4.19.5, 2 CPUs, SurrealDB 4.0.1) | 49–66 MiB | 127–136 MiB | `benchmarks/PUBLIC_BENCH_ANALYSIS.md` §7 |
| Whole-stack RSS at rest, freshly started (run 7, container method, median), **two views that disagree** | **332** MiB resident set; cgroup working set 208 MiB | 581 MiB resident set; cgroup working set **172** MiB | idem §7 |
| Whole-stack memory under load (run 7, p0, 2 CPUs, MiB) | userinfo 420, JWKS 425 (token issuance and introspection harness-limited, not tabled) | userinfo 459, JWKS 279, client credentials 386, introspection 458 | idem §7, §10.1 |
| Resting footprint, minimal profile (**not re-measured in runs 6–7**) | *Measured 2026-10-05 (G-8, T23.8.3, native server binary, SurrealDB 3.2.5): **207.3 MiB** minimal (server + SurrealDB, no broker), 330.9 MiB full; a different method, not comparable cell for cell with the container figures above (§5 of the draft, Appendix A)* | — | idem Appendix A |
| Licence | Apache-2.0 | AGPL-3.0 (since v3) | [Z4] |

## 3. AXIAM gaps, by priority

**P1 — close soon**

1. **SAML 2.0 identity provider.** Zitadel serves `/saml/v2/SSO` and its
   metadata [Z14]. Keycloak and Authentik also act as SAML IdPs. AXIAM is
   the only one of the four that cannot. *Closed by G-2 (Phase 23, W4): AXIAM
   is a per-tenant SAML 2.0 IdP with SSO, SLO and a signing credential from
   the tenant's own CA.*
2. **LDAP as an identity source.** Zitadel offers LDAP among its external
   IdP types [Z15]. *Closed by G-3 (Phase 23, 2026-10-04,
   [remediation plan](competitor-gap-remediation-plan-2026-10-02.md)): AXIAM
   now sits in front of an existing LDAP or Active Directory directory.*

**P2 — valuable, not blocking**

3. **Resting footprint of the whole stack.** AXIAM's server is lighter, but
   by cgroup working set its whole stack (SurrealDB and RabbitMQ) idles above
   Zitadel's server plus PostgreSQL (`benchmarks/PUBLIC_BENCH_ANALYSIS.md` §5, §10). A documented
   "AMQP-less" profile, or a smaller broker footprint, would remove the one
   efficiency cell Zitadel wins. *Partly closed by G-8 (Phase 23, W5,
   2026-10-05): the minimal profile runs without RabbitMQ and its resting
   footprint is measured and published (207 MiB at rest against 331 MiB for the
   full stack). Run 6 (2026-11-20/21) then measured both stacks at rest with one
   container method, and the answer depends on the measure: **by resident set
   AXIAM's full stack is smaller (373 MiB against Zitadel's 593 MiB), by cgroup
   working set Zitadel's is (172 MiB against 216 MiB)**, because PostgreSQL's
   shared buffers count in its resident set. Run 7 repeated it (332 against
   581 MiB resident, 208 against 172 MiB working set, draft §7). The minimal
   profile was not re-measured in runs 6–7, so the cell is not claimed either
   way for it.*
4. **RFC 7592 client management** — **closed (2026-10-03, G-4).** Zitadel
   added it next to RFC 7591 in v4.17.0 [Z9]. AXIAM now serves `GET`/`PUT`/`DELETE
   /oauth2/register/{client_id}` behind a per-client registration access
   token ([`docs/admin/dynamic-client-registration.md`](../docs/admin/dynamic-client-registration.md),
   contract §28.12). The row in §2 is now parity.
5. **Hosted offering and operational maturity.** Zitadel sells a managed
   cloud [Z1]. This is a go-to-market gap rather than an engineering one,
   but buyers weigh it.

**P3 — watch**

6. **`zitadel/nextgen`.** This is a public AGPL repository that rebuilds the
   storage core and API surface "for developers and AI agents alike". It
   ships an agent-friendly CLI and `/mcp` documentation endpoints, and is
   intended to become the next major version [Z19]. It is not released yet.
   Watch it for an agent-identity story that could compete with AXIAM's MCP
   positioning. AXIAM's own story is now written down: [*Identity for
   agents*](../docs/guides/identity-for-agents.md) (G-15, 2026-10-02).

## 4. AXIAM advantages

1. **Authorization depth.** AXIAM has hierarchical resources, scopes, UMA 2.0
   and an explicit deny that overrides every allow. Decisions are served
   over REST, gRPC and AMQP, with batch semantics. Zitadel issues role
   claims and stops there: it has no deny and no check API [Z5]. For
   microservices and IoT this is the decisive difference, because every
   service would otherwise re-implement policy evaluation.
2. **High-assurance OAuth.** AXIAM supports PAR, DPoP, mTLS client
   authentication and certificate-bound tokens, with FAPI 2.0 conformance
   runs published in `docs/conformance/`. None of the three building blocks
   is available in Zitadel [Z6].
3. **Certificates and IoT.** AXIAM includes a per-organization CA,
   per-tenant issuance and in-process mTLS for devices (`crates/axiam-pki/`).
   Zitadel has no certificate-based client or user authentication [Z6].
4. **Data-plane performance.** Run 7 (AXIAM 1.4.0, Zitadel v4.19.5, SurrealDB
   4.0.1, 2 CPUs per server and database, shipped caches,
   `benchmarks/PUBLIC_BENCH_ANALYSIS.md` §1): machine-to-machine token issuance
   **44×** Zitadel's (25,308 against 577 req/s; AXIAM from run 8, the
   harness's limit raised), introspection **16×** (17,594 against 1,118), JWKS
   **20×** (55,220 against 2,696), REST userinfo **7×** (8,365 against 1,192);
   at 4 CPUs userinfo 14,863 against 2,235. AXIAM's gRPC userinfo served 7,704
   req/s — **31×** Zitadel's gRPC userinfo, which held 247 req/s at the same
   flat 200 ms p50 as in run 6, with neither of its containers busy and
   unchanged at 4 CPUs or with its caches on: a fixed floor the draft does not
   explain and does not quote as a product ceiling. Zitadel's gRPC is a
   management API; AXIAM's is a data plane. With its object caches on
   (labelled pass), Zitadel's JWKS rises to 8,517 and its userinfo to 1,812
   req/s — still below AXIAM's shipped figures. Zitadel's password login and
   refresh cells failed the draft's validity gate and make no claim here.
5. **Safe defaults.** AXIAM enables rate limiting by default. Zitadel ships
   no limiter and leaves lockout disabled (`MaxPasswordAttempts: 0`) [Z18].
   Zitadel's 4.16–4.19 line also fixed several critical account-takeover
   advisories, including passkey enrollment, IdP linking and SAML IdP
   confusion [Z20].
6. **MCP readiness.** AXIAM implements CIMD and RFC 8707 resource indicators
   today (`claude_dev/mcp-authorization-server-plan.md`). Zitadel's CIMD
   pull request is still under SSRF review [Z10].
7. **Permissive licence.** AXIAM's Apache-2.0 lets vendors embed or modify
   it without AGPL network-copyleft obligations [Z4]. That matters to device
   makers and to anyone offering AXIAM as part of a hosted product.

## 5. Change log

| Date | Change | Sources |
|---|---|---|
| 2026-12-05 | Run 8 (same VM) folded in: AXIAM's token issuance and introspection are measurements with the harness's rate limit raised (25,308 and 17,594 req/s, 44× and 16× Zitadel), no longer lower bounds. Header and §4 item 4 changed. | — |
| 2026-12-05 | Performance statements rewritten from the eighth benchmark draft (run 7, AXIAM 1.4.0 against Zitadel v4.19.5, SurrealDB 4.0.1, shipped caches, 2026-12-03/05): the header, the *Server RSS*, at-rest and under-load rows, §3 item 3 and §4 item 4. New: the labelled pass with Zitadel's object caches on. | — |
| 2026-11-26 | G-10 (benchmark currency, #561) closed for this comparison: the performance statements are rewritten from the seventh benchmark draft (`benchmarks/PUBLIC_BENCH_ANALYSIS.md`), which measured **Zitadel v4.19.5** against AXIAM **1.3.0** (run 6, 2 CPUs, 2026-11-20/21) and **1.3.1** (run 6b pass B, 4 CPUs, 2026-11-21/22) on **SurrealDB 4.0.1**, on one 16-vCPU AMD EPYC Genoa cloud VM; run 6c (2026-11-23/24, SurrealDB 3.3.5, unsupported, benchmark-only) is cited only as the size of the SurrealDB 4.0.1 regression. The run-5 figures (about 6.5× client credentials, 4.8× introspection, a 12 307/s gRPC userinfo path against 191–201/s, server RSS 88–119 against 138–154 MiB, whole-stack RSS 375–533 against 281–457 MiB) are **replaced, not kept**: run 6 is not comparable with run 5. The resting footprint is stated both ways (resident set: AXIAM smaller; cgroup working set: Zitadel smaller); the 207 MiB minimal-profile figure stays labelled as the 2026-10-05 measurement because it was not re-measured. Zitadel's login and fallback refresh cells failed the draft's validity gate and are not used. The header, the three RSS rows and §4 item 4 changed; the feature claims did not. | — |
| 2026-10-09 | Outbound SCIM limit restated (1.0.0, #550, documentation only): the per-target breaker shipped — a target with five consecutive failures is not called again until its backoff has passed — so an unresponsive downstream no longer holds a replica's other targets back for every queued reference; more than one delivery in flight per replica is deferred to 1.0.x. | — |
| 2026-10-06 | W6 comparison refresh (G-10, G-11). **G-10 (benchmark currency)**: the run-5 figures stay as they are, because they are still run 5's against Zitadel v4.16.2; the header, the RSS row and §4 item 4 now say that run 6 re-measures Zitadel v4.19.4, Keycloak 26.8.0 and authentik 2026.8.3 against AXIAM `1.0.0-beta18` on the same G-box with the run-5 caps, and that numbers follow. **G-11 (RADIUS)**: decided (D-77) to decline a native RADIUS front end for now; the G-11 spike's search found no Zitadel RADIUS feature, so no row here changes, and AXIAM publishes no CRL today (T-102 reopened), see [the record](radius-eap-tls-spike-2026-10-06.md). **Not-do statement:** outbound SCIM delivers one attempt at a time per replica, so a slow downstream can stall that replica's provisioning until #550 (P23W5-07) is decided. This comparison has no CIBA row. | [Z16] |
| 2026-10-05 | G-8 (AMQP-less minimal profile and whole-stack footprint) complete on the Phase 23 W5 branch: `AXIAM__AMQP__ENABLED=false` runs AXIAM on SurrealDB alone (`docker-compose.minimal.yml`, single instance by definition), and the resting footprint is measured with one method for both stacks — **207.3 MiB** minimal (server + SurrealDB) against **330.9 MiB** full (+ RabbitMQ), at rest, server as a native release binary (`benchmarks/PUBLIC_BENCH_ANALYSIS.md` §5). The whole-stack cell above gains a dated note rather than a changed Zitadel figure: that figure was taken under load and no Zitadel stack was measured at rest, so P2 item 3 is partly closed, not flipped. | — |
| 2026-10-05 | G-6 (outbound SCIM provisioning) complete on the Phase 23 W5 branch: AXIAM can push a tenant's users and groups to downstream SCIM 2.0 service providers (contract §31). The compared Zitadel surface is the SCIM *server*, so the row's Zitadel cell is unchanged; AXIAM's cell now also names the outbound client. | — |
| 2026-10-04 | G-2 (SAML 2.0 identity provider) complete on the Phase 23 W4 branch: per-tenant IdP with SP- and IdP-initiated Web Browser SSO over HTTP-Redirect and HTTP-POST, always-signed assertions under a tenant credential issued by the tenant's own CA (issue / promote / retire), a pairwise persistent `NameID` by default, per-SP `SessionIndex` and single logout tied to session revocation and the revocation feed, IdP metadata, SP metadata import as a reviewed draft, the SP registry API (contract §29) and console page; round-tripped with samael as a reference SP and with a real Keycloak 26.7.0 brokering to AXIAM. Assertion encryption and the artifact binding stay out (D-2). | — |
| 2026-10-04 | G-3 (LDAP / Active Directory identity source) complete on the Phase 23 W3 branch: bind-as-user over mandatory TLS, JIT provisioning, explicit group mapping with nesting, incremental and nightly sync with soft-delete, the address guard, the management API (contract §30) and the console page; tested against a real OpenLDAP and a real Samba AD DC. The external-IdP row now lists LDAP / Active Directory and P1 item 2 is closed. | — |
| 2026-10-02 | Baseline written. Since the run-5 baseline (v4.16.2): v4.17.0 added RFC 7591/7592 dynamic client registration, "Sign in with Zitadel" and native app links for passkeys. v4.17.2 fixed token-exchange downscoping. v4.18.0 was withdrawn ("skip this release"). v4.19.2 made session-cookie signing mandatory (breaking change). Several critical and high advisories were fixed. The CIMD pull request is still open. `zitadel/nextgen` appeared as the preview of the next major version. | [Z9][Z10][Z19][Z20] |
| 2026-10-03 | G-4 (RFC 7592) shipped on the Phase 23 W1 branch: the dynamic-registration row is parity and P2 item 4 is closed. G-15: AXIAM's agent-identity story is documented, so the `zitadel/nextgen` watch item now has a named counterpart. | — |
| 2026-10-02 | G-12 (front-channel logout) declined and recorded in the design document (D-6). This comparison has no front-channel row or gap-list entry, so none changed. Revisit only on an adopter request. | — |

## Sources

All links point at `github.com/zitadel/zitadel` on `main` unless stated.
`apps/docs/content/X` is the source of `zitadel.com/docs/X`.

- [Z1] README — <https://github.com/zitadel/zitadel>
- [Z2] Instances and granted projects — <https://github.com/zitadel/zitadel/blob/main/apps/docs/content/concepts/structure/instance.mdx>, <https://github.com/zitadel/zitadel/blob/main/apps/docs/content/concepts/structure/granted_projects.mdx>
- [Z3] Audit trail — <https://github.com/zitadel/zitadel/blob/main/apps/docs/content/concepts/features/audit-trail.mdx>
- [Z4] Licence and v3.0.0 notes (AGPL switch, CockroachDB removed) — <https://github.com/zitadel/zitadel/blob/main/LICENSE>, <https://github.com/zitadel/zitadel/releases/tag/v3.0.0>
- [Z5] Authorization and permission services — <https://github.com/zitadel/zitadel/blob/main/proto/zitadel/authorization/v2/authorization_service.proto>, <https://github.com/zitadel/zitadel/blob/main/proto/zitadel/internal_permission/v2/internal_permission_service.proto>
- [Z6] Open issues: PAR #10239, DPoP #5402, mTLS #8597 — <https://github.com/zitadel/zitadel/issues/10239>, <https://github.com/zitadel/zitadel/issues/5402>, <https://github.com/zitadel/zitadel/issues/8597>
- [Z7] Grant types and endpoints — <https://github.com/zitadel/zitadel/blob/main/apps/docs/content/apis/openidoauth/grant-types.mdx>, <https://github.com/zitadel/zitadel/blob/main/apps/docs/content/apis/openidoauth/endpoints.mdx>
- [Z8] Token exchange request — <https://github.com/zitadel/zitadel/blob/main/apps/docs/content/apis/openidoauth/_token_exchange_request.mdx>
- [Z9] v4.17.0 release — <https://github.com/zitadel/zitadel/releases/tag/v4.17.0>
- [Z10] CIMD pull requests — <https://github.com/zitadel/zitadel/pull/12316>, <https://github.com/zitadel/zitadel/pull/12860>
- [Z11] Client authentication methods — <https://github.com/zitadel/zitadel/blob/main/apps/docs/content/apis/openidoauth/authn-methods.mdx>
- [Z12] User service (passkeys, U2F, OTP) — <https://github.com/zitadel/zitadel/blob/main/proto/zitadel/user/v2/user_service.proto>
- [Z13] Feature flags (back-channel logout always on) — <https://github.com/zitadel/zitadel/blob/main/proto/zitadel/feature/v2/instance.proto>
- [Z14] SAML endpoints — <https://github.com/zitadel/zitadel/blob/main/apps/docs/content/apis/saml/endpoints.mdx>
- [Z15] Identity provider types — <https://github.com/zitadel/zitadel/blob/main/proto/zitadel/idp/v2/idp.proto>
- [Z16] SCIM 2.0 (preview) — <https://github.com/zitadel/zitadel/blob/main/apps/docs/content/apis/scim2.mdx>
- [Z17] Actions v2 — <https://github.com/zitadel/zitadel/blob/main/apps/docs/content/concepts/features/actions_v2.mdx>, <https://github.com/zitadel/zitadel/blob/main/proto/zitadel/action/v2/target.proto>
- [Z18] Runtime defaults — <https://github.com/zitadel/zitadel/blob/main/cmd/defaults.yaml>
- [Z19] Next-generation preview — <https://github.com/zitadel/nextgen>
- [Z20] Releases and security advisories — <https://github.com/zitadel/zitadel/releases>, <https://github.com/zitadel/zitadel/security/advisories>
