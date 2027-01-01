<p align="center">
  <img src="axiam_logo.png" alt="AXIAM" width="600" />
</p>

# AXIAM

[![CI](https://github.com/ilpanich/axiam/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/ilpanich/axiam/actions/workflows/ci.yml)
[![Coverage Status](https://coveralls.io/repos/github/ilpanich/axiam/badge.svg?branch=main)](https://coveralls.io/github/ilpanich/axiam?branch=main)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**Access eXtended Identity and Authorization Management**

---

## What is AXIAM?

AXIAM is a full **vibe-coding experiment** — an enterprise-grade, open-source Identity and Access Management (IAM) platform designed from scratch by a human software architect and built entirely through AI-assisted development with [Claude Code](https://claude.ai/code) (Opus 4.6).

The goal: prove that a single architect, collaborating with an AI coding agent, can produce a production-quality IAM system that competes with Keycloak, Okta, and Auth0 — built in Rust for maximum performance, safety, and security.

Every line of code, every test, every commit in this repository has been produced through human-AI pair programming — the architect provides vision, constraints, and review; the AI provides implementation at scale.

While the aim is to build a fully functional IAM system, the deeper goal is to explore the future of software development itself — where human creativity and AI's generative capabilities combine to create software that neither could produce alone. AXIAM is a case study in this new paradigm, pushing the boundaries of what's possible with AI-assisted software engineering.

**Status: 1.0.0 — the first stable release.** REST, gRPC, AMQP and the SDK contract are under [semantic versioning](https://semver.org/) from here, and security fixes ship in `1.0.x`. **No independent third-party audit has been performed; the shared-responsibility checklist applies.** Read [`SECURITY.md`](SECURITY.md) and the Security section of the [website](https://ilpanich.github.io/axiam/) before you put AXIAM in front of anything that matters.

## Key Features

- **Multi-tenant architecture** — Organizations contain tenants; tenants provide full data isolation
- **RBAC with deny-override** — Roles, permissions, groups and scoped access cascading through resource trees, with explicit `deny` grants that beat every allow at any depth
- **Multiple auth protocols** — REST, gRPC and AMQP for sync and async authorization
- **OAuth2 & OpenID Connect** — Authorization code + PKCE, client credentials, refresh rotation, device grant (RFC 8628), token exchange (RFC 8693), PAR (RFC 9126), introspection and revocation, dynamic registration with client configuration (RFC 7591 / 7592), and CIBA (poll and ping) for sign-in approved on the user's own device
- **OPAQUE (RFC 9807)** — Optional augmented PAKE: the password never reaches the server, and a stolen credential database is not offline-crackable on its own
- **Passkeys & WebAuthn** — Phishing-resistant sign-in, with an MDS3-backed per-tenant attestation policy
- **Federation & provisioning** — SAML and OIDC for cross-domain SSO, with AXIAM as a SAML 2.0 identity provider as well as a service provider; LDAP / Active Directory as a read-only identity source; SCIM 2.0 inbound for IdP-driven user and group lifecycle, and outbound to the downstream applications a tenant registers
- **Shared Signals Framework** — AXIAM as an SSF transmitter: signed security events (session revoked, credential changed, account disabled …) pushed or polled by the relying parties a tenant registers
- **Logout that means something** — OIDC RP-initiated *and* back-channel logout, scoped to a session rather than a user
- **FAPI 2.0 profile** — An opt-in constraint bundle a client cannot half-apply, with mTLS client auth and certificate-bound access tokens
- **UMA 2.0** — Permission tickets and the ticket grant, so a resource server can describe what a request needs without becoming the authority
- **PKI & certificate management** — Hierarchical X.509, mTLS terminated in-process for IoT devices and services
- **GnuPG integration** — OpenPGP signatures over chosen audit entries, and encryption of a payload for a recipient, both on request
- **Webhooks & Reactors** — HMAC-signed event delivery, plus external hook actors that can allow, deny or narrowly mutate an operation *without running third-party code inside the authorization server*
- **Comprehensive audit trail** — Append-only logging with GDPR-compatible actor pseudonymisation; with a signing key configured, entries are signed in chained batches and a verification names what was changed
- **Pluggable secret providers** — Environment, mounted files, or HashiCorp Vault
- **A broker-less minimal profile** — `AXIAM__AMQP__ENABLED=false` runs a single instance without RabbitMQ, the broker's work done in-process

## Tech Stack

| Layer | Technology |
|-------|-----------|
| **Language** | Rust (edition 2024) |
| **Database** | SurrealDB (document/graph hybrid) |
| **REST API** | Actix-Web |
| **gRPC** | Tonic + Protocol Buffers |
| **Message Broker** | RabbitMQ (via Lapin) |
| **Frontend** | React + TypeScript (Vite) |
| **Auth Crypto** | Argon2id, EdDSA (Ed25519), AES-256-GCM |
| **Deployment** | Docker, Kubernetes |

## Architecture

```
Clients (Browser, Mobile, IoT, Services, SDKs)
    |           |           |
    REST/HTTPS  gRPC/TLS    AMQP
    |           |           |
    v           v           v
+--------------------------------------+
|          API Gateway Layer           |
|  Actix-Web  |  Tonic  |  Lapin       |
+--------------------------------------+
                |
+--------------------------------------+
|          Service Layer               |
|  AuthN | AuthZ | Users | Federation  |
|  Roles | PKI   | Audit | OAuth2      |
+--------------------------------------+
                |
+--------------------------------------+
|        Repository Abstractions       |
+--------------------------------------+
                |
+--------------------------------------+
|          SurrealDB Cluster           |
+--------------------------------------+
```

## Security & Compliance

AXIAM targets compliance with:

- **OWASP ASVS** — Password requirements, session management, access control
- **GDPR** — Data export/deletion, consent tracking, audit logs
- **ISO 27001** — Access control, cryptography, audit logging
- **CyberSecurity Act** — Secure by design, vulnerability management

### OPAQUE (optional)

AXIAM can authenticate with **OPAQUE** ([RFC 9807](https://datatracker.ietf.org/doc/rfc9807/)),
the CFRG's augmented PAKE, in which the password never reaches the server —
only a registration record whose envelope is sealed under a key the client
derives through the server's oblivious PRF. This closes the exposure TLS does
not: a TLS-terminating proxy, an accidentally verbose request log, or a heap
dump can no longer capture a plaintext password, because the server never has
one.

It also means a **stolen record database is not offline-crackable on its own**.
Recovering a password additionally requires the tenant's OPRF seed, which is
encrypted at rest separately — so unlike a stolen password-hash database, there
is no dictionary attack to mount at any cost.

It does **not** defend against a compromised AXIAM server, and for browser
clients it does not defend against AXIAM serving malicious JavaScript. The
strong case is native SDK clients, IoT devices, and deployments sitting behind
infrastructure the tenant does not control.

It is **off by default** and enabled per organization or tenant
(`opaque_mode: disabled | optional | required`). `required` cannot be turned on
safely until every user has enrolled, because a record needs the plaintext
password and a stored Argon2id hash is not invertible — so nobody can be
enrolled retroactively. See
[`claude_dev/opaque-design.md`](claude_dev/opaque-design.md) for the migration
runbook, and `sdks/CONTRACT.md` §23 for the cross-language protocol.

Every AXIAM client — the eleven SDKs and the admin UI — binds one audited
implementation (`crates/axiam-opaque`), compiled directly, through WebAssembly,
or through its C ABI. OPAQUE is not a protocol it is reasonable to hand-write
once per language.

```bash
# Both required whenever any org or tenant has opaque_mode != disabled.
# Seals in-flight exchange state; cheap to rotate.
export AXIAM__AUTH__OPAQUE_SESSION_KEY="$(openssl rand -hex 32)"
# Encrypts per-tenant OPRF seeds at rest. Back this up: losing it means every
# user in every tenant needs a password reset.
export AXIAM__AUTH__OPAQUE_SETUP_KEY="$(openssl rand -hex 32)"
```

The per-tenant OPRF seeds are stored in the database as AES-256-GCM ciphertext;
the key is not, which is what keeps a stolen credential database
non-crackable. Where that key comes from is pluggable — environment (default),
a mounted `file` for Docker/Kubernetes secret volumes, or HashiCorp `vault`:

```bash
export AXIAM__AUTH__SECRET_PROVIDER=vault
export AXIAM__AUTH__VAULT_ADDR=https://vault.internal:8200
export AXIAM__AUTH__VAULT_TOKEN=...
```

See [`claude_dev/opaque-design.md`](claude_dev/opaque-design.md) for the threat
model behind each, including why moving the *seeds* to a file on the server
volume would weaken rather than strengthen the separation.

## Development Progress

The project follows a structured roadmap of **179 tasks across 24 phases** ([`claude_dev/roadmap.md`](claude_dev/roadmap.md) carries the per-task record):

| Phase | Focus | Status |
|-------|-------|--------|
| Phase 0 | Project foundation, CI, dev environment | Done |
| Phase 1 | Core domain types & DB repositories | Done |
| Phase 2 | Authentication (password, JWT, MFA) | Done |
| Phase 3 | Authorization engine | Done |
| Phase 4 | REST API | Done |
| Phase 5 | gRPC API | Done |
| Phase 6 | AMQP integration | Done |
| Phase 7 | Audit logging | Done |
| Phase 8 | PKI & certificates | Done |
| Phase 9 | Webhook system | Done |
| Phase 10 | OAuth2 & OIDC | Done |
| Phase 11 | Federation (SAML + OIDC) | Done |
| Phase 12 | Hierarchical Settings & Password Policy | Done |
| Phase 13 | Email Service & Account Flows | Done |
| Phase 14 | Advanced MFA | Done |
| Phase 15 | Admin frontend | Done |
| Phase 16 | Docker & Kubernetes | Done |
| Phase 17 | SDKs (Rust, TS, Python, Java, Kotlin, C#, PHP, Go, Swift, C, C++) | Done |
| Phase 18 | Security audit, compliance, docs | Done |
| Phase 19 | Deferred improvements & optimizations from PR reviews | Done |
| Phase 20 | Public website and documentation site | Done |
| Phase 21 | MCP authorization-server support (RFC 8414 path, public clients, RFC 8707, RFC 7591, CIMD, per-tenant issuers, SDK fan-out) | Done |
| Phase 22 | Dogfooding remediation from `axiam-domo-demo` | Done |
| Phase 23 | Competitor gap closure (Basic OP and FAPI 2.0 certification, SAML IdP, LDAP/AD, RFC 7592, SSF, outbound SCIM, CIBA, AMQP-less profile, benchmarks) | Done — the eighth benchmark draft (run 7, AXIAM 1.4.0; runs 6–6c in its appendix, `benchmarks/PUBLIC_BENCH_ANALYSIS.md`) is written ([#561](https://github.com/ilpanich/axiam/issues/561)) |

## Documentation

The full documentation site — getting started, the bootstrap procedure, every
authentication and authorization mechanism, the OAuth2/OIDC surface, the API
references, and the operations and hardening guides — is published at
**<https://ilpanich.github.io/axiam/>**.

In-repository references, which the site links out to for the normative detail:

| Topic | Where |
|---|---|
| REST / gRPC / AMQP contracts | [`docs/api/`](docs/api/README.md) |
| Deployment, rate-limit sizing, Vault | [`docs/deployment/`](docs/deployment/README.md) |
| Admin bootstrap and day-to-day operations | [`docs/admin/`](docs/admin/README.md) |
| Certificate lifecycle | [`docs/pki/`](docs/pki/README.md) |
| Compliance matrices (ASVS, OIDC, OAuth2, GDPR) | [`docs/compliance/`](docs/compliance/) |
| Cross-language SDK contract | [`sdks/CONTRACT.md`](sdks/CONTRACT.md) |

## Quick Start

```bash
# Prerequisites: Rust 1.95+, Docker

# Start dev infrastructure (SurrealDB + RabbitMQ)
just dev-up

# Build the project
just build

# Run all tests
just test

# Format + lint + test
just check
```

## Project Structure

```
axiam/
├── crates/
│   ├── axiam-core/         # Domain types, traits, error types
│   ├── axiam-db/           # SurrealDB repository implementations
│   ├── axiam-auth/         # Authentication (password, MFA, JWT)
│   ├── axiam-authz/        # Authorization engine (RBAC, hierarchy)
│   ├── axiam-api-rest/     # REST API (Actix-Web)
│   ├── axiam-api-grpc/     # gRPC services (Tonic)
│   ├── axiam-amqp/         # AMQP consumer/producer (Lapin)
│   ├── axiam-oauth2/       # OAuth2 + OIDC provider
│   ├── axiam-federation/   # SAML + OIDC federation
│   ├── axiam-audit/        # Audit logging service
│   ├── axiam-pki/          # Certificate management & GnuPG
│   ├── axiam-email/        # Transactional mail (verification, reset, alerts)
│   ├── axiam-scim/         # SCIM 2.0 provisioning endpoint
│   ├── axiam-opaque/       # OPAQUE (RFC 9807) — the single client implementation
│   ├── axiam-opaque-ffi/   # C ABI over axiam-opaque, for eight SDKs
│   ├── axiam-opaque-wasm/  # WebAssembly build, for the TS SDK and admin UI
│   └── axiam-server/       # Binary — composes all crates
├── proto/                  # Protocol Buffer definitions
├── frontend/               # React admin UI
├── benchmarks/             # Performance/efficiency/security benchmark framework
├── claude_dev/             # Design document & roadmap
├── docker/                 # Docker Compose configs
├── k8s/                    # Kubernetes manifests
└── sdks/                   # SDK contract + OpenAPI spec (the SDKs themselves
                        #   live in ilpanich/axiam-<lang>-sdk repositories)
```

## Client SDKs

The eleven client SDKs live in their own repositories. Each one vendors a copy of
[`sdks/CONTRACT.md`](sdks/CONTRACT.md) (the binding cross-language behavioral contract),
[`sdks/openapi.json`](sdks/openapi.json) and [`proto/`](proto/), which are maintained here:

| Language | Repository | Package |
|----------|------------|---------|
| Rust | [axiam-rust-sdk](https://github.com/ilpanich/axiam-rust-sdk) | [crates.io](https://crates.io/crates/axiam-sdk) |
| TypeScript | [axiam-typescript-sdk](https://github.com/ilpanich/axiam-typescript-sdk) | [npm](https://www.npmjs.com/package/axiam-sdk) |
| Python | [axiam-python-sdk](https://github.com/ilpanich/axiam-python-sdk) | [PyPI](https://pypi.org/project/axiam-sdk/) |
| Java | [axiam-java-sdk](https://github.com/ilpanich/axiam-java-sdk) | Maven Central (`io.github.ilpanich:axiam-sdk`) |
| Kotlin | [axiam-kotlin-sdk](https://github.com/ilpanich/axiam-kotlin-sdk) | Maven Central (`io.github.ilpanich:axiam-sdk-kotlin`) |
| C# | [axiam-csharp-sdk](https://github.com/ilpanich/axiam-csharp-sdk) | [NuGet](https://www.nuget.org/packages/Axiam.Sdk) |
| PHP | [axiam-php-sdk](https://github.com/ilpanich/axiam-php-sdk) | [Packagist](https://packagist.org/packages/axiam/axiam-sdk) |
| Go | [axiam-go-sdk](https://github.com/ilpanich/axiam-go-sdk) | [pkg.go.dev](https://pkg.go.dev/github.com/ilpanich/axiam-go-sdk) |
| Swift | [axiam-swift-sdk](https://github.com/ilpanich/axiam-swift-sdk) | Swift Package Manager (`github.com/ilpanich/axiam-swift-sdk`) |
| C | [axiam-c-sdk](https://github.com/ilpanich/axiam-c-sdk) | CMake (FetchContent / `find_package`) |
| C++ | [axiam-cplusplus-sdk](https://github.com/ilpanich/axiam-cplusplus-sdk) | CMake (FetchContent / vcpkg) |

## Benchmarking

AXIAM ships a vendor-neutral benchmark framework in [`benchmarks/`](benchmarks/README.md)
for comparing it against other open-source IAM systems (Keycloak, Zitadel, …)
across three axes: **performance** (throughput / latency), **resource efficiency**
(throughput per CPU core and per GiB — *competitor-level performance at a smaller
footprint?*), and **security posture** (the same workload replayed from plaintext
HTTP up to mTLS with client-certificate auth, quantifying what each tier costs).

It drives standard OAuth2/OIDC flows through a per-target adapter so every system
is measured on equal footing, and includes scaffolded per-SDK client-overhead
benchmarks that consume each SDK from its published package. See
[`benchmarks/README.md`](benchmarks/README.md) and
[`benchmarks/docs/methodology.md`](benchmarks/docs/methodology.md).

## License
AXIAM is licensed under the [Apache License 2.0](LICENSE). The server and the container
images also contain software under other licences, among them the SurrealDB client crates
(BUSL-1.1): see [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).


## Support the project
Since I work as developer and manager during the day, I will develop this project during the night and weekends, once I have time.
If you want to support the project bringing me a coffee to keep me awake and coding, you can do it by clicking the link below:

[![ko-fi](https://ko-fi.com/img/githubbutton_sm.svg)](https://ko-fi.com/ilpanich)

Thank you for your support!
