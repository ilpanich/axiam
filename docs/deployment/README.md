# AXIAM Deployment Guide

**Milestone:** `1.0.0` — first stable release
**Last verified:** 2026-07-28

This guide gets an operator from zero to a running AXIAM stack, for both a
local Docker Compose setup and a Kubernetes deployment. It documents the
manifests and compose files that already ship in this repo — it does not
introduce new infrastructure. See also: [Admin Guide](../admin/README.md),
[PKI Guide](../pki/README.md), [API docs](../api/README.md).

## Docker (Compose)

[`docker/docker-compose.prod.yml`](../../docker/docker-compose.prod.yml) runs
the full stack (`axiam-server`, `axiam-frontend`, `surrealdb`, `rabbitmq`)
locally with a single command. It is documented in the file itself as
**not** intended for real production use (use the Kubernetes manifests in
[`k8s/`](../../k8s/) for that) — it exists to validate the stack end-to-end
on a workstation.

```bash
just prod-up
```

First-admin bootstrap needs the one-time setup token the server logs once at
first boot: `docker compose -f docker/docker-compose.prod.yml logs axiam-server`
(or `scripts/first-boot-token.sh <container>`). It is always required, even
if `AXIAM_BOOTSTRAP_ADMIN_EMAIL` is set (that only restricts the email), and the
first-boot log is secret until bootstrap completes.

For a single node that does not need a message broker there is a smaller
stack, [`docker/docker-compose.minimal.yml`](../../docker/docker-compose.minimal.yml)
(`just minimal-up`): SurrealDB and `axiam-server` only, with
`AXIAM__AMQP__ENABLED=false`. It has real limits — read
[Minimal profile (no broker)](#minimal-profile-no-broker) before choosing it.

`just prod-up` (see [`justfile`](../../justfile)):

1. Mints the SurrealDB and RabbitMQ credentials on first run into
   `docker/.secrets/stack-credentials.env` (gitignored, mode 600) and sources
   them. They are persisted rather than regenerated per run because both
   services only honour these on the first boot of an empty data volume — a
   fresh password on the second run locks the server out of its own datastore.
2. Generates a local-only Ed25519 JWT signing keypair under `docker/.secrets/`
   on first run (`openssl genpkey -algorithm ed25519` / `openssl pkey
   -pubout`), gitignored, and exports it into the shell as
   `AXIAM__AUTH__JWT_PRIVATE_KEY_PEM` / `AXIAM__AUTH__JWT_PUBLIC_KEY_PEM`.
3. Sets `AXIAM_IMAGE_TAG` to the workspace version in `Cargo.toml` unless it is
   already exported.
4. Brings Vault up, initialises, unseals and seeds it, then exports the root
   token as `AXIAM__AUTH__VAULT_TOKEN`.
5. Starts `docker compose -f docker/docker-compose.prod.yml up -d`, plus
   `-f "$AXIAM_COMPOSE_OVERRIDE"` when that variable is set (below).

**A deployment override file.** `prod-up` passes `-f` explicitly, which turns
off Compose's own override mechanisms (`COMPOSE_FILE`, `compose.override.yml`).
To layer settings that belong to one deployment and not to the repository (a
published port, the issuer URL, an extra `AXIAM__…` key), keep them in a file
**outside** the checkout and name it:

```bash
AXIAM_COMPOSE_OVERRIDE="$HOME/axiam-deploy/compose.override.yml" just prod-up
```

`just prod-down` and `just prod-clean` honour the same variable, so they act on
what `prod-up` started. A path that does not exist stops the recipe rather than
being skipped. Compose merges the file over the base one: `environment:` keys
win, and `ports:` entries are added. The
[`axiam.tech` runbook](../../claude_dev/axiam-tech-vm-runbook.md) §9.2 is a
worked example.

`axiam-server` and `axiam-frontend` are **pulled** from the project's public
GitHub registry (`ghcr.io/ilpanich/axiam/server`, `.../frontend`) — the same
multi-arch, Trivy-scanned, cosign-signed images `release.yml` publishes — rather
than built from the working tree. Pin a different release with
`AXIAM_IMAGE_TAG=<tag> just prod-up`; to build from local source instead,
uncomment the `build:` blocks on those two services in
`docker-compose.prod.yml` and restore `--build` in the `prod-up` recipe.

The same two images are mirrored to **Docker Hub** as
`docker.io/<namespace>/axiam-server` and `docker.io/<namespace>/axiam-frontend`
when the repository is configured for it: `DOCKERHUB_USERNAME` (a repository
variable or secret), the write-scope `DOCKERHUB_TOKEN` secret (stored in the `production`
environment, not as a repository secret), and optionally `DOCKERHUB_NAMESPACE` (variable or
secret). CI jobs use a separate read-only `DOCKERHUB_PULL_TOKEN` repository secret for
rate-limit login on pulls; it is optional and never falls back to the write token.
`release.yml`'s `publish-dockerhub` job copies the signed GHCR manifest list by
digest with `oras copy -r` (the image together with its signature referrer) rather than rebuilding, and moves
`major.minor` and `latest` only after `cosign verify` succeeds (GHCR does the same), so the Docker Hub tag has the
same digest and the same cosign signature as the GHCR one — verify either with
the same `cosign verify` command, with the exact identity
`--certificate-identity https://github.com/ilpanich/axiam/.github/workflows/release.yml@refs/tags/v<version>`
and `--certificate-oidc-issuer https://token.actions.githubusercontent.com` (do not accept
`release.yml@.*`: that also matches branch and pull-request runs; see
`claude_dev/publishing-and-secrets.md` §4.1). Without that configuration the job reports a
notice and the release proceeds on GHCR alone.

A stable release is published under three tags — `1.0.0`, `1.0` and `latest` —
and a pre-release only under its exact version. The moving `1.0` and `latest`
tags go to stable releases alone, and only forward
(`scripts/release-moving-tags.sh`): a patch release of an older line moves its
`major.minor` and leaves `latest` where it is. **Pin the exact version in
production**: `latest` and `1.0` move with every release, and an upgrade should
be a change you made on purpose and read the CHANGELOG for. `AXIAM_IMAGE_TAG` is
**required** all the same — the compose file refuses to start without it — and
`just prod-up` supplies it from the workspace version so there is only one place
a release number lives.

`docker-compose.prod.yml` refuses to start without `AXIAM_IMAGE_TAG`,
`AXIAM__DB__USERNAME`, `AXIAM__DB__PASSWORD`, `RABBITMQ_DEFAULT_USER`,
`RABBITMQ_DEFAULT_PASS`, `AXIAM__AUTH__VAULT_TOKEN` and the two JWT PEM vars
being set in the shell environment (Compose's `${VAR:?message}` syntax fails
fast with a clear error instead of silently using a default). This is the
`docker/.secrets/` sourcing convention: secret material lives in a gitignored
local directory or is exported by `just prod-up`, never hardcoded into the
compose file. Compose interpolates the *whole* file on every invocation, even
one that targets a single service, so raw `docker compose` against this file is
not a supported path — `just prod-up` is.

Once up:
- Frontend: `http://localhost:8081`
- REST API: `http://localhost:8090`
- gRPC: `localhost:50051`

Stop with `just prod-down` (keeps volumes) or `just prod-clean` (also removes
volumes).

### Production profiles: high performance and high security

Two recipes start the same stack with a coherent set of settings for one goal
each. Both keep everything `just prod-up` already guarantees — **Vault** as the
secret provider with a narrowly scoped server token, **TLS 1.3 minimum** on
every listener (the broker, Vault, and the server's own listeners whenever they
terminate TLS), Argon2id at OWASP's parameters, EdDSA access tokens and
single-use rotating refresh tokens — and differ in what they trade:

```bash
just prod-up-performance
```

```bash
just prod-up-security
```

The settings live in [`docker/profiles/`](../../docker/profiles/)
(`prod-performance.env`, `prod-security.env`), which the compose file loads as
the server's `env_file` (`AXIAM_PROD_PROFILE`); plain `just prod-up` loads
`prod-default.env`, which sets nothing. The same keys go into a Kubernetes
ConfigMap unchanged.

| Setting | High performance | High security | Why |
|---|---|---|---|
| Decision, session-validation and record caches | on, 5 s (`…_CACHE_ENABLED=true`, `…_TTL_SECS=5`) | **off** (`AXIAM__AUTHZ__DECISION_CACHE_ENABLED=false`, `AXIAM__AUTH__SESSION_VALIDATION_CACHE_TTL_SECS=0`, `AXIAM__DB__RECORD_CACHE_TTL_SECS=0`) | The caches carry the read-path throughput. Off, a revoked session, a disabled user or a narrowed grant is refused on the very next request on **every** replica; on, the other replicas see it within 5 s. |
| Cross-replica cache invalidation | on (`AXIAM__AUTHZ__DECISION_CACHE_BROADCAST_ENABLED=true`) | — (no cache to invalidate) | Brings the cross-replica window for authorization changes down to the broker's delivery time. |
| gRPC session check | per token lifetime (default) | **per request** (`AXIAM__GRPC__STRICT_REVOCATION=true`) | Off, a revoked session keeps passing gRPC until its access token expires. |
| Access-token lifetime | 15 min (default) | **5 min** (`AXIAM__AUTH__ACCESS_TOKEN_LIFETIME_SECS=300`) | Bounds a leaked bearer token; clients refresh three times as often. |
| Server listeners (REST `:8090`, gRPC `:50051`) | plaintext on the loopback, behind the edge | **TLS 1.3 in the server process** (`AXIAM_TLS_ENABLED=true`, `AXIAM__GRPC_TLS_CERT_PATH`/`_KEY_PATH`); the frontend's nginx verifies it | No credential, token or cookie crosses the Docker network in clear. The recipe creates an Ed25519 private CA and leaf with [`scripts/gen-server-tls.sh`](../../scripts/gen-server-tls.sh) unless you bring your own into `docker/.secrets/server-tls/`. |
| Datastore engine | `http` (`ws` is a commented opt-in) | `http` | The WebSocket engine measured +20–40% on reads (benchmark run 7) but lacks the HTTP engine's reconnect record. |
| Rate-limit profile | `internet` | `internet` | `gateway`/`mesh` re-key machine endpoints by `client_id`, safe only behind an edge that authenticates callers (see [Rate limiting](#rate-limiting)). |

**What each costs, measured** (benchmark runs 7 and 8, 2 server + 2 database
cores, `benchmarks/PUBLIC_BENCH_ANALYSIS.md`): with the caches on, token
issuance runs at about 25,000/s, authorization checks at 7,000–8,300/s and REST
userinfo at 7,300–8,400/s; with them off, about 2,300–2,500/s, 1,200–1,350/s and
3,500–4,000/s. Password login is the same in both (about 52–57/s at 2 cores; the
Argon2id hash dominates). Size a high-security deployment for the second set of
figures.

**What the recipes cannot set for you**, because they are per-tenant policy
rather than server configuration: in the high-security posture also require MFA
(TOTP or WebAuthn) for every user, set a WebAuthn attestation policy, enable
OPAQUE for the tenants whose clients support it, and, where devices connect,
issue them certificates and require mTLS (`AXIAM_TLS_CLIENT_AUTH=required` on
the native listener).

With native TLS on, the server reads `X-Forwarded-For` only from the proxies
listed in `AXIAM__RATE_LIMIT__TRUSTED_PROXIES` and logs a `WARN` at boot when that
list is empty. The compose network has a pinned subnet (`AXIAM_NETWORK_SUBNET`,
default `172.28.80.0/24`), and `just prod-up-security` trusts two addresses in it:
the frontend container's (`AXIAM_FRONTEND_IP`, `172.28.80.10`) and the network
gateway's (`AXIAM_NETWORK_GATEWAY`, `172.28.80.1`), which is where the edge on
this host arrives from through the published loopback port. Every other peer,
the datastore, the broker and Vault included, is keyed on its own address.
Override with `AXIAM_TRUSTED_PROXIES` (for example `none` with no proxy in
front). If the range collides with one on your host, change
`AXIAM_NETWORK_SUBNET`, `AXIAM_NETWORK_IP_RANGE`, `AXIAM_NETWORK_GATEWAY` and
`AXIAM_FRONTEND_IP` together. See [Deriving `TRUSTED_HOPS`](#deriving-trusted_hops).

#### The edge: TLS 1.3 and post-quantum key exchange

Both profiles expect a TLS edge in front of the stack (the listeners are bound to
the loopback). Require **TLS 1.3**, and offer the hybrid post-quantum key
exchange **X25519MLKEM768** (ML-KEM-768, FIPS 203, combined with X25519), which
protects today's traffic against later decryption by a quantum computer
("harvest now, decrypt later"). Clients that do not support it fall back to
X25519.

Caddy 2.10 or later (built with Go 1.24+) offers X25519MLKEM768 by default; pin
both the version floor and the groups so a configuration change cannot regress
them:

```caddy
tls {
    protocols tls1.3
    curves x25519mlkem768 x25519
}
```

nginx linked against OpenSSL 3.5 or later:

```nginx
ssl_protocols TLSv1.3;
ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
```

Two points, stated plainly:

- **AXIAM's own TLS endpoints support post-quantum groups too — if the client
  offers one.** The native REST listener and the gRPC listener (device mTLS
  included) use rustls with the `aws-lc-rs` provider and accept X25519MLKEM768,
  SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519, P-256 and P-384, TLS 1.3 only.
  The two groups on NIST curves are for a client that is limited to those curves
  and cannot take X25519MLKEM768. rustls prefers **any** post-quantum group the
  client lists to every classical one, wherever the client lists it; among the
  post-quantum groups the **client's** order decides. If the client sent no key
  share for the chosen group, the listener asks for one, which costs one more
  round trip. A client that lists none of them gets X25519 (or P-256/P-384)
  exactly as before, and nothing can be made to require them. In the high-security profile (`just prod-up-security`) the hop from the
  frontend's nginx to the server **is post-quantum**: the shipped frontend
  image runs nginx on OpenSSL 3.5 (Alpine 3.24), and `docker/nginx.conf.template`
  pins `proxy_ssl_conf_command Groups X25519MLKEM768:X25519:prime256v1;` in each
  `location` that proxies to the server, so a base-image change cannot silently
  drop it. If you build the frontend on another base, it needs OpenSSL ≥ 3.5:
  an unknown group makes nginx refuse to start, in every profile, because the
  variable `proxy_pass` makes nginx build that TLS context even for an
  `http://` origin. Devices connecting directly with mTLS get
  a hybrid group if their TLS stack offers one. The AXIAM SDKs are required to
  offer it first where their runtime can (`sdks/CONTRACT.md` §6.2, contract
  1.70), from each SDK's first release that implements that section; older SDK
  releases negotiate X25519. The per-SDK floor (runtime or TLS-library version,
  per transport) is the §6.2 posture table, and each SDK's
  `post_quantum_kex_available()` reports it at run time. AXIAM's outbound clients — Vault and
  identity providers over HTTPS, the broker over AMQPS, LDAP directories, SMTP —
  offer the same six groups in the order X25519MLKEM768, SecP256r1MLKEM768,
  X25519, SecP384r1MLKEM1024, P-256, P-384, and fall back to whatever the peer
  supports; an LDAP directory that negotiates TLS 1.2 is classical, because the
  hybrid groups exist only in TLS 1.3. The first `ClientHello` of these clients
  carries key shares for X25519MLKEM768 and X25519 and is about 1.5 KB, so a
  server with X25519MLKEM768, or with X25519 and no post-quantum group, answers
  it without another round trip.
  A server whose **only** post-quantum group is SecP384r1MLKEM1024 has no key
  share to use. A rustls or Go server asks for one, which costs one more round
  trip, and the connection is post-quantum. An OpenSSL 3.5 server that also has
  X25519 takes X25519 instead, and the connection is **classical**; to avoid it,
  put a `/` between the two in that server's group list
  (`SecP384r1MLKEM1024/X25519`), or let AXIAM offer the larger group first
  ([Outgoing connections](#outgoing-connections-prefer-the-strongest-key-exchange)).
- **Post-quantum applies to key exchange only.** Certificates and their
  signatures (including the handshake's `CertificateVerify`), AXIAM's EdDSA
  (Ed25519) access tokens and its X.509 PKI remain classical: no post-quantum
  signature scheme is deployable across the browser PKI today. The listeners
  accept RSA, Ed25519 and ECDSA P-256/P-384/P-521 signatures from device
  certificates (P-521 is new with the PKI's `EcdsaP521`); ML-DSA is neither
  issued nor accepted. It protects the
  confidentiality of recorded sessions, not authentication.


The stack has one volume the server writes to besides the datastore's:
`gdpr-audit-dlq`, the audit dead-letter file (`AXIAM__GDPR_AUDIT_DLQ_FILE`). It
holds audit rows the datastore refused, so `just prod-clean` deletes the only
copy of any not yet replayed — see [the audit dead-letter
file](#the-audit-dead-letter-file) before cleaning a stack that has had a
datastore outage.

For local development (not production-like), use `just dev-up` /
`just dev-down` ([`docker/docker-compose.dev.yml`](../../docker/docker-compose.dev.yml))
to run only SurrealDB + RabbitMQ while running `axiam-server` natively.

## Kubernetes

The Kubernetes manifests live under [`k8s/`](../../k8s/) and are assembled by
[`k8s/kustomization.yml`](../../k8s/kustomization.yml):

```bash
kubectl apply -k k8s/
```

First-admin bootstrap needs the one-time setup token the server logs once at
first boot: `kubectl -n axiam logs deploy/axiam-server | scripts/first-boot-token.sh -`
(add `--previous` after a pod restart; mint a new one before bootstrap with
`axiam-server setup-token --remint`). It is always required, even if
`AXIAM_BOOTSTRAP_ADMIN_EMAIL` is set (that only restricts the email), and the
first-boot log is secret until bootstrap completes.

Key manifests:

- [`k8s/namespace.yml`](../../k8s/namespace.yml) — creates the `axiam`
  namespace with Pod Security Admission set to `restricted` (enforce + warn +
  audit) at the namespace level.
- [`k8s/server/deployment.yml`](../../k8s/server/deployment.yml),
  [`server/service.yml`](../../k8s/server/service.yml),
  [`server/hpa.yml`](../../k8s/server/hpa.yml),
  [`server/configmap.yml`](../../k8s/server/configmap.yml) — the AXIAM
  backend (REST + gRPC).
- [`k8s/frontend/deployment.yml`](../../k8s/frontend/deployment.yml),
  [`frontend/service.yml`](../../k8s/frontend/service.yml) — the React admin
  UI.
- [`k8s/surrealdb/statefulset.yml`](../../k8s/surrealdb/statefulset.yml),
  [`k8s/rabbitmq/statefulset.yml`](../../k8s/rabbitmq/statefulset.yml) — the
  stateful backing services.
- [`k8s/ingress.yml`](../../k8s/ingress.yml) — **two** Ingress objects sharing
  one host. `axiam-ingress-api` routes `/api`, `/oauth2` and `/.well-known` to
  `axiam-server:8090` **over HTTPS, verified against the in-cluster CA**;
  `axiam-ingress-app` routes `/` to `axiam-frontend:80` over HTTP. The split is
  forced: `backend-protocol` and the `proxy-ssl-*` annotations are per-Ingress,
  and the two upstreams do not speak the same protocol. Update the `host:`
  (`axiam.example.com`, four occurrences) and the TLS `secretName` before
  applying. gRPC (port 50051) is intentionally **not** exposed through Ingress —
  it is reachable only in-cluster via the `axiam-server` ClusterIP service.
  **Access logs:** mailed links and some API routes carry a token in the query
  string, and `ingress-nginx`'s default log format records the request line and
  the `Referer`. In the controller's ConfigMap set `log-format-upstream` with
  `$request_method $uri $server_protocol` in place of `$request`, without
  `$http_referer`, and do the same on any other proxy or load balancer in front.
  The data export link carries its token in the path
  (`/api/v1/account/export/…`), so restrict who reads those logs.

- [`k8s/certs/`](../../k8s/certs/) — **cert-manager `Certificate` and `Issuer`
  examples, and a hard requirement rather than an extra.** Three Secrets are
  consumed by the manifests above and produced by nothing in `k8s/`:
  `vault-tls` (Vault's listener), `rabbitmq-broker-tls` (the broker's leaf, plus
  the `ca.crt` the server projects to verify it) and `axiam-server-tls` (the
  backend's own TLS 1.3 listener). Without them the Vault and RabbitMQ pods stay
  `ContainerCreating` and the server cannot terminate TLS. This directory is
  deliberately **not** in `kustomization.yml`, because applying a cert-manager
  custom resource to a cluster without its CRDs fails; apply it as a second
  step. See [`k8s/certs/README.md`](../../k8s/certs/README.md) — it also covers
  bringing your own CA instead, and the renewal semantics, which are not the
  same for all four consumers.
- **On a single Raspberry Pi 5 with k3s**, all of this is scripted:
  [`docs/deployment/rpi5-k3s.md`](rpi5-k3s.md) and `infra/rpi5-k3s/`.

The server pod mounts one volume it writes to: an `emptyDir` for the audit
dead-letter file (`AXIAM__GDPR_AUDIT_DLQ_FILE`, set in the ConfigMap). It is lost
with the pod, so replay it before a rollout while it holds rows — see [the audit
dead-letter file](#the-audit-dead-letter-file) for why it is not a claim and what
to do if it must be. Its `sizeLimit` is enforced by evicting the pod, which
deletes the file, so the server's budget for it
(`AXIAM__GDPR_AUDIT_DLQ_MAX_BYTES`, 192 MiB in the ConfigMap) stays below the
limit.

Before applying, an operator must:
0. Install cert-manager and apply [`k8s/certs/`](../../k8s/certs/) (or create
   the three TLS Secrets some other way). Nothing below works without them.
1. Populate [`k8s/server/secret.yml`](../../k8s/server/secret.yml) with real
   secret values (see **Required secrets & environment** below) — via a
   CI/CD secret store, `sealed-secrets`, or the `external-secrets` operator.
   Never commit real values into this file.
2. Adjust the `ingress-nginx` namespace selector placeholders in
   `k8s/network-policy/allow-ingress-to-frontend.yml` and
   `allow-ingress-to-server.yml` to match your actual ingress controller's
   namespace (see **Network policies** below).
3. Replace the placeholder CIDRs in
   [`k8s/network-policy/server-egress.yml`](../../k8s/network-policy/server-egress.yml)
   with your cluster's real pod/service CIDRs and your SMTP relay's CIDR.

## ⚠ Storage engine: a deployment MUST run a persistent SurrealDB datastore

**Requirement (MUST).** Every AXIAM deployment MUST start SurrealDB on a
persistent storage engine — `surrealkv:` or `rocksdb:`. A deployment MUST NOT
run the in-memory `memory` datastore, and MUST NOT set
`AXIAM__DB__ALLOW_MEMORY_ENGINE`.

This is a correctness requirement, not a durability preference. AXIAM has three
single-use credentials — UMA permission tickets, RFC 8628 device grants and
RFC 9126 PAR `request_uri`s — and each is redeemed by a guarded `UPDATE` inside
an explicit transaction, with a per-attempt nonce read back after the commit as
a second layer. The first layer only holds if the engine actually arbitrates the
write-write conflict between two concurrent redemptions. Measured with
[`tools/surreal-race-probe`](../../tools/surreal-race-probe/) — see
[`RESULTS.md`](../../tools/surreal-race-probe/RESULTS.md) for the version-pinned
numbers:

| Engine | Contended attempts | Rounds admitting two winners |
|---|---|---|
| `surrealkv` | 40 000 | 0 |
| `rocksdb` | 9 600 | 0 |
| `memory` | 9 600 | 23 |

`memory` is not failing to arbitrate — it aborts contended attempts at the same
54% rate the persistent engines do, then occasionally misses, silently, with
both callers receiving the pre-transition row. On that engine a double
redemption yields two RPTs from one authorization decision, two token sets from
one user approval, or a replayable authorization request
([ilpanich/axiam#302](https://github.com/ilpanich/axiam/issues/302)).

The shipped deployments already satisfy this — `docker-compose.dev.yml`,
`docker-compose.e2e.yml` and `docker-compose.prod.yml` all pass
`surrealkv:/data/axiam.db`, and
[`k8s/surrealdb/statefulset.yml`](../../k8s/surrealdb/statefulset.yml) passes
`surrealkv:/data/surreal.db`. If you author your own manifest, carry that
argument over.

**The version is pinned too.** From 1.1.0 the shipped Compose files, the
Kubernetes StatefulSet and CI run `surrealdb/surrealdb:v4.1.5`, not the floating
`v4` tag. 1.1.0's race fixes go further than the three redemptions above: every
write that is decided on an earlier read also writes one row that a conflicting
write must write too, and relies on SurrealDB's write-write conflict detection
to let only one of them commit. That property is measured, not documented, so it
is re-measured for every engine version (`tools/surreal-race-probe/RESULTS.md`;
4.1.5 is the current row). If you override the image, stay on 4.1.x, and re-run
the race tests before you move to another line.

**Upgrading a SurrealDB 3 datastore.** AXIAM now needs SurrealDB 4.0, and a 3.x
client refuses a 4.0 server, so the database and AXIAM move together. A fresh
datastore needs nothing. For an existing one, SurrealDB's in-place upgrade is
experimental and one-way: take and verify a `surreal export` first, upgrade the
3.x server to the latest 3.3 release, then start 4.0.0 once with
`SURREAL_EXPERIMENTAL_UPGRADE_FROM_3X=true`. After that the data cannot be opened
by 3.x. Then move from 4.0.0 to the pinned 4.1.5. See SurrealDB's
[3.x to 4.0 guide](https://surrealdb.com/docs/build/migrating/from-old-surrealdb-versions/3x-to-4x).

**The server cannot verify this for you.** SurrealDB exposes no datastore
identity over the wire: neither `/version`, nor `INFO FOR ROOT` (including its
`system`, `nodes` and `config` sections), nor any `session::*` function names
the engine, as of SurrealDB 3.2.4. `axiam-server` therefore logs a WARN at
startup saying the engine could not be attested, and enforcement rests here,
with the operator. The check itself is already written
(`axiam_db::engine_attestation`): the day a SurrealDB release publishes the
engine name, the server will refuse to start against `memory` unless
`AXIAM__DB__ALLOW_MEMORY_ENGINE=true` is set, and a unit test fails on the next
dependency bump that makes the name available.

| Variable | Meaning |
|---|---|
| `AXIAM__DB__ALLOW_MEMORY_ENGINE` | **Development only.** `true` lets the server start against a positively-identified `memory` datastore instead of refusing. Never set it in a deployment; single-use redemption is not guaranteed when it is honoured. Unset (the default) fails closed. |

## Browser applications on another origin (CORS)

The admin UI and the supported topologies serve pages and API from one origin, and
`AXIAM__SERVER__CORS_ALLOWED_ORIGINS` stays empty (the default): no preflight succeeds and no page on
another origin can read an answer. This is not a filter on requests. A request that needs no
preflight, such as a plain `GET` or a form post, is still processed; what protects those are the
`SameSite=Strict` cookies and the CSRF token.

Set it for an application of your own on another origin, `https://app.example.com` calling
`https://iam.example.com`.

> **A listed `https` origin is trusted with its users' sessions.** Its pages send requests with the
> session cookies, read the answers and read the CSRF token, so they can do whatever the signed-in
> user can. List only origins you control as tightly as AXIAM itself.

Only `https` origins, and `http` origins on the loopback (`localhost`, `*.localhost`, `127.0.0.0/8`,
`[::1]`), get the session. Any other `http` origin can be served by whoever is on the network path:
it stays listed, its pages can read answers to requests they authenticate themselves (a bearer
token), and it gets no credentials, no tenant headers and no `X-CSRF-Token`.

For an origin that gets the session, and only for it, the server sends `Access-Control-Allow-Credentials: true`,
allows the request headers `Authorization`, `Content-Type`, `Accept`, `X-CSRF-Token`, `X-Tenant-ID`
and `X-Axiam-Tenant`, and exposes `X-CSRF-Token` and `Retry-After`. `*` stops the server from
starting, and `null` is ignored with a warning. Entries are compared as written: scheme, host and
port, in lower case, without a default port or a trailing slash. The server checks this list and
`AXIAM__AUTH__SSO_SPA_ORIGINS` when it starts, and warns about every entry that cannot work.

**To take an origin's access away**, remove it from the list, restart every replica and end the
sessions of the users who used it (revoke their sessions; a password reset does it too). A browser
keeps a preflight answer for up to five minutes, and whatever the origin read before, a CSRF token
included, it still has.

A session with cookies needs more than the list:

- **Both origins on one site**, the same scheme and registrable domain. The cookies are
  `SameSite=Strict`, so a browser sends none from another site, listed or not. Two names under a
  public suffix (two `*.github.io` pages) are two sites.
- **HTTPS**, because the cookies are `Secure`.
- **`credentials: 'include'`** on every request, sign-in included.
- **The CSRF token from the header.** The `axiam_csrf` cookie belongs to the API's host and the page
  cannot read it. Sign-in and refresh answer with `X-CSRF-Token`, and after a reload
  `GET /api/v1/auth/me` does (for cookie sessions, with `Cache-Control: no-store`). Send it on every
  request that changes something.

A session whose access token has expired cannot be renewed after a reload: `/auth/me` answers `401`,
and the refresh needs the token the page no longer has. The user only **looks** signed out: the
session is still alive and the refresh cookie is still in the browser, and this page cannot end it.
Where the application shows its sign-in form, link to the sign-out on AXIAM's own origin too. A
federated sign-in
that returns to the application also needs `AXIAM__AUTH__SSO_SPA_ORIGINS`.

## Schema migrations at startup

Every replica runs the schema migrations when it starts, before it serves a
request. Replicas started together do not migrate at the same time: the first
takes a **lease** on the datastore (the row `_migration_lock:startup`, five
minutes on the datastore's clock, refreshed every minute while it migrates)
and the others wait, logging `Another instance holds the migration lease;
waiting for it`, then find the migrations recorded and start. A rolling update
or a scale-out from zero needs no special ordering (#755), **provided the
orchestrator gives a starting replica time to wait**: the HTTP listener, and
with it `/health`, is bound only after the migrations, so a replica that is
waiting for the lease, or migrating, answers no probe. In the logs such a
replica shows the `waiting for it` line above and nothing more, up to five
minutes behind a dead holder and longer behind a long migration. The shipped
`k8s/server/deployment.yml` therefore carries a `startupProbe` on `/health`
(10 s period, 60 failures, ten minutes) that holds the liveness probe back until
the server is up; without it, the liveness probe (30 s delay, three failures)
kills the waiting replica after about 90 s and it restarts into
`CrashLoopBackOff` until the row expires. Another orchestrator needs the same
allowance, and a datastore whose migrations run longer than ten minutes needs
the shipped `failureThreshold` raised.

- A replica that dies while migrating leaves its lease behind; the next
  replica takes it over once it has expired, at most five minutes later. Each
  migration is one transaction, so nothing is half applied. The same holds for
  a `SIGTERM` (or a kill) that reaches a replica while it holds the lease: no
  signal handler runs before the HTTP server exists, so the row is left behind
  and expires like a dead holder's.
- "The datastore's clock" is one clock for the shipped single-node SurrealDB.
  A clustered SurrealDB evaluates `time::now()` on whichever node runs each
  statement, so the lease excludes only while the skew between nodes stays under
  about four minutes (its lifetime less one refresh); past that, the tolerance
  below still keeps the outcome correct.
- A replica that stalls past the lease's lifetime without dying can overlap
  with its successor. The runner tolerates that case too: a migration the
  other replica recorded first is logged as applied by another instance, and
  the boot continues.
- The lease row left by a 1.1.1 or older binary (no holder, no expiry) is read
  as stale and replaced. A 1.1.1
  replica still running during a rolling update ignores the lease and removes the
  row when it finishes, even a 1.1.2 holder's. That costs nothing from 1.1.1 to
  1.1.2, which adds no migration; a 1.1.2 holder whose lease disappears logs it
  and carries on.
- A migration missing **below** the newest one recorded — a datastore that
  ran a branch build — is applied late, with a `WARN`, only if it is
  additive (every statement a `DEFINE … IF NOT EXISTS`). Otherwise the replica
  refuses to start with an error naming the version, because a backfill, a
  `REMOVE` or an older `OVERWRITE` run after its successors would undo them;
  resolve that gap by hand (#729; the procedure is
  [below](#recovering-from-a-refused-migration-gap)). A released build never
  leaves such a gap.

### Recovering from a refused migration gap

The boot error reads `Migration vN 'name' is not recorded but vM is, and vN is
not additive …`. The replica has changed nothing and released its lease; no
other migration was applied. Work through these in order:

1. **Inspect.** `SELECT version, name, applied_at FROM _migration ORDER BY
   version;` shows what the datastore recorded; compare it with the binary's
   list (the `SCHEMA_V*` constants and `MIGRATIONS` in
   `crates/axiam-db/src/schema.rs`). vN is the version the error names; the
   datastore ran a branch build that skipped it. Read vN's statements.
2. **If vN's effect is already in place** (a later migration redefined or
   overwrote the same objects, or its backfill's target rows have since been
   changed by the application or by a later migration), do not run it. Record
   it, so the runner stops asking, and decide separately whether any data needs
   repairing:
   `CREATE _migration SET version = N, name = '<name from the error>';`
   (`applied_at` defaults to now; the table's only other fields are `version`
   and `name`, as `MIGRATION_TABLE_DDL` defines them).
3. **If vN's effect is missing** and its statements are safe to run now (they
   define an object nothing else defines, or backfill rows nothing has touched
   since), run vN's statements by hand in one transaction together with the
   `CREATE _migration` above, so that a failure records nothing.
4. **Otherwise, restore** the backup taken before the branch build, and start
   the release binary against it. Never run a backfill or a `REMOVE` over data
   written after its successors: that is what the refusal protects.

Start the replicas again afterwards; the runner finds every version recorded and
boots. If you cannot tell which case applies, take step 4 and ask.

**Migration v109 on a development datastore.** A development datastore that applied migration v109 before commit `7a9b002c` has v109 recorded without the `dpop_jkt` field and fails closed on DPoP-bound refresh; re-run the migration by deleting the v109 record (`DELETE _migration WHERE version = 109;`) and restarting the server.

## Required secrets & environment

All AXIAM configuration keys use a **double underscore** after the `AXIAM`
prefix (e.g. `AXIAM__DB__USERNAME`) — this is how `config-rs` distinguishes
the env-var prefix from nested key separators. A single underscore is
silently ignored and the in-code default wins.

**Secrets follow one further rule.** Every cryptographic secret is fetched
through the pluggable secret provider, which addresses secrets by a *logical*
name (`pki_encryption_key`); under the default `env` provider that name
resolves to `AXIAM__AUTH__<KEY>`, uppercased — so the CA encryption key is
`AXIAM__AUTH__PKI_ENCRYPTION_KEY` and **not** `AXIAM__PKI__ENCRYPTION_KEY`.
There are exactly three exceptions, the credentials that already shipped under
another spelling and keep it: `db_username` → `AXIAM__DB__USERNAME`,
`db_password` → `AXIAM__DB__PASSWORD`, `amqp_url` → `AXIAM__AMQP__URL`.
Nothing else has a second accepted name. A variable outside this rule is read
by nothing: the value is set, the feature stays off, and the fault looks like
the feature — so the server now logs a `WARN` naming both spellings if it finds
one of the four that this documentation previously got wrong
(`AXIAM__PKI__ENCRYPTION_KEY`, `AXIAM__EMAIL_ENCRYPTION_KEY`,
`AXIAM__GDPR_PSEUDONYM_PEPPER`, `AXIAM__FEDERATION_ENCRYPTION_KEY`).

[`k8s/server/secret.yml`](../../k8s/server/secret.yml) is the canonical list
of required secret keys for a Kubernetes deployment (the `data:` values are
intentionally left blank in the committed file — fill them at deploy time,
never in git):

| Key | Purpose |
|---|---|
| `AXIAM__DB__USERNAME` | SurrealDB username |
| `AXIAM__DB__PASSWORD` | SurrealDB password |
| `AXIAM__AUTH__JWT_PRIVATE_KEY_PEM` | JWT signing private key (PEM): Ed25519, or P-384 to [sign with ES384](#signing-with-es384). Generate with `openssl genpkey -algorithm ed25519` (see `just prod-up` for the exact commands). |
| `AXIAM__AUTH__JWT_PUBLIC_KEY_PEM` | JWT verification public key (PEM), paired with the private key above. |
| `AXIAM__AUTH__JWT_SECOND_PRIVATE_KEY_PEM` | **Optional.** A second signing key (PEM) of the other algorithm, for the clients that registered it. See [Signing with ES384](#signing-with-es384). |
| `AXIAM__AUTH__JWT_SECOND_PUBLIC_KEY_PEM` | **Optional**, its public key (PEM). Both or neither. |
| `AXIAM__AUTH__JWT_NEXT_PUBLIC_KEYS_PEM` | **Optional**, only during a rollover of the pair above: public keys (PEM) that are published and accepted and do not sign yet. See [Rotating the JWT signing key](#rotating-the-jwt-signing-key). |
| `AXIAM__AUTH__JWT_PREVIOUS_PUBLIC_KEYS_PEM` | **Optional**, only during a rollover: public keys (PEM) that no longer sign and still verify. |
| `AXIAM__AUTH__JWT_PREVIOUS_KEYS_UNTIL` | **Optional.** RFC 3339 time after which the previous keys are neither accepted nor published. Not a secret. |
| `AXIAM__AUTH__AUDIT_SIGNING_KEY_PEM` | **Optional.** P-384 private key (PKCS#8 PEM) that signs the audit log; without it the log is not signed. In Vault, `just vault-seed` makes it. See [Signed audit log](#signed-audit-log). |
| `AXIAM__AUTH__AUDIT_PREVIOUS_PUBLIC_KEYS_PEM` | **Optional**, after that key was replaced: the public keys (PEM) that verify what it signed. |
| `AXIAM__AUTH__MFA_ENCRYPTION_KEY` | AES-256-GCM key (32 bytes, hex) encrypting TOTP MFA secrets at rest. Generate with `openssl rand -hex 32`. |
| `AXIAM__AUTH__PKI_ENCRYPTION_KEY` | AES-256-GCM key (32 bytes, hex) encrypting CA signing private keys at rest. Generate with `openssl rand -hex 32`. |
| `AXIAM__AUTH__FEDERATION_ENCRYPTION_KEY` | AES-256-GCM key (32 bytes, hex) encrypting SAML/OIDC federation client secrets at rest (SECHRD-09). Generate with `openssl rand -hex 32`. |
| `AXIAM__AUTH__EMAIL_ENCRYPTION_KEY` | AES-256-GCM key (32 bytes, hex) encrypting email/SMTP provider secrets at rest. Generate with `openssl rand -hex 32`. |
| `AXIAM__AUTH__DIRECTORY_ENCRYPTION_KEY` | **Optional.** AES-256-GCM key (32 bytes, hex) encrypting each tenant's LDAP / Active Directory bind secret at rest. Without it the directory feature is unavailable: a directory write that carries a bind secret (every create, every move of the connection) is refused with `503`, the log line — not the response — names this key, reads, `DELETE` and the sync status still answer, and the server still starts. Generate with `openssl rand -hex 32`. |
| `AXIAM__AUTH__SAML_PAIRWISE_KEY` | **Optional, and must never change once set.** HMAC-SHA256 key (32 bytes, hex) deriving the persistent, pairwise SAML `NameID` the SAML identity provider gives each user at each service provider (D-22). Without it a sign-on to a service provider whose `NameID` policy is the persistent default is refused (`Responder`); an `emailAddress` service provider still works, and the server still starts. **Rotating or losing it gives every user a new, unknown account at every such service provider** — treat it like a database you cannot rebuild, and back it up with the secret store. Independent of the SAML signing credential, so rotating the credential changes no identifier. Generate with `openssl rand -hex 32`. |
| `AXIAM__AUTH__MFA_ENCRYPTION_KEY_PREVIOUS`, `…__FEDERATION_ENCRYPTION_KEY_PREVIOUS`, `…__EMAIL_ENCRYPTION_KEY_PREVIOUS`, `…__DIRECTORY_ENCRYPTION_KEY_PREVIOUS`, `…__PKI_ENCRYPTION_KEY_PREVIOUS`, `…__OPAQUE_SETUP_KEY_PREVIOUS`, `…__OPAQUE_SESSION_KEY_PREVIOUS` | **Optional**, only while that key is being changed: the other key of the two, 32 bytes hex. Empty means unset. The server refuses to start on a malformed one, or on one without its current key. See [Changing an encryption key](#changing-an-encryption-key). |
| `AXIAM__AUTH__GDPR_PSEUDONYM_PEPPER` | HMAC-SHA256 pepper (32 bytes, hex) used to pseudonymize audit-log actor identities on GDPR erasure. Generate with `openssl rand -hex 32`. |
| `AXIAM__AUTH__PEPPER` | Server pepper (plain string). The secret input of Argon2id password hashing, **and** the key of client-secret hashing (OBS-1). **Mandatory in a release build** — the server refuses to start without it. **Replacing it without `AXIAM__AUTH__PEPPER_PREVIOUS` invalidates every stored password hash and client secret** — read [Rotating `AXIAM__AUTH__PEPPER`](#-rotating-axiam__auth__pepper) first. Generate a long random string, e.g. `openssl rand -base64 32`. |
| `AXIAM__AUTH__PEPPER_PREVIOUS` | Second pepper, **verify-only**, for passwords and for client and service-account secrets, set for the duration of a pepper rotation. Doubles the cost of every password check. Unset outside a rotation. See below. |
| `AXIAM__AUTH__PASSWORD_HASH_1_7_COMPAT` | `true` keeps storing password hashes in the form that 1.7 and earlier read. Default `false`. Set it **before** the first 1.8 replica starts if you may have to go back, and unset it afterwards: read [Going back to 1.7](#going-back-to-17-password-hashes). |

Two more settings are no secrets: set them in the ConfigMap or the Compose
file. `AXIAM__AUTH__AT_REST_FORMAT` (`compat_1_8`, `envelope` or
`envelope_only`; unset, the server decides by the age of the installation)
decides the form new encrypted values are written in, see
[Encryption at rest](#encryption-at-rest-the-new-format-and-its-keys). The other
decides who may do something:

| Key | Purpose |
|---|---|
| `AXIAM__DEPLOYMENT_OPERATORS` | The **deployment operators**: the user IDs that may create an organization, separated by commas. They come on top of the account created at bootstrap, which the server remembers if the bootstrap ran on 1.8 or later. Unset by default. See [Deployment operators](#deployment-operators). |

Set every value to a placeholder such as `<set-in-secret-manager>` in any
example or template you author — never commit real key material, and never
reuse the same value across environments.

### Deployment operators

Creating an organization (`POST /api/v1/organizations`) concerns the whole
deployment, not one organization. Only a **deployment operator** can do it:

- the account created at [bootstrap](../admin/README.md), or
- an account whose user ID is listed in `AXIAM__DEPLOYMENT_OPERATORS`.

No API, role or permission makes anyone an operator. Being one is not enough
either: the account must also belong to an organization's own scope, hold
`organizations:create` there (its `super-admin` role does) and not be disabled,
locked by an administrator or deleted. Besides creating one, an operator may
**list** every organization (`GET /api/v1/organizations`, with `search` by name,
slug or ID), under the same conditions: everyone else is listed their own only.
That is a list and nothing more: an operator cannot open, change or delete
another organization, and gets no other right.

It also takes the operator's **own sign-in to AXIAM**: the admin console, or a
script that signs in through `/api/v1/auth/login`. A token that an application
received for the operator, through an OAuth2 or OIDC sign-in, native sign-in, a
refresh, CIBA, the device flow or token exchange, is refused `403`, so an
application the operator signs in to cannot create organizations in their name.

```yaml
AXIAM__DEPLOYMENT_OPERATORS: "0190b7a2-6f4e-7c1d-9a3b-5e8f2d4c6b7a,0190b7a2-7a10-7f00-8c2d-1b2c3d4e5f60"
```

- **Where the ID comes from.** `GET /api/v1/auth/me` returns the caller's as
  `user.id`, and the refusal of `POST /api/v1/organizations` names it.
- **Who reads the list.** The server, once at start. Change it on every replica
  and restart them; until then replicas can answer differently.
- **A wrong entry.** The server **refuses to start** on an entry that is not a
  UUID, on an empty one (`a,,b`, or a comma at the end) and on the nil UUID. An
  empty value counts as unset. An ID that no usable account has does not stop
  the start, because deleting an account must not stop the server: it is logged
  as a warning at each start and has no effect.
- **A service account** cannot be an operator.

**The bootstrap account.** The bootstrap writes the new account's ID into the
record that allows it to run only once, in the same transaction. No API writes
that record. **A deployment that was set up before 1.8 has no such ID**, and the
server does not guess one: set `AXIAM__DEPLOYMENT_OPERATORS` if you need to
create organizations. While there is no operator the server says so at start.

**The only operator is lost** (left, deleted, or cannot sign in). List another
account and restart. It needs `organizations:create` in the scope of its own
organization. To take the right away from the bootstrap account, disable or
delete it: leaving it out of the list changes nothing.

### What a tenant's directory needs (LDAP / Active Directory)

Three things an operator must know before pointing AXIAM at a directory, then
[how a tenant administrator manages it](#managing-a-tenants-directory) (routes,
console, and what each action does), then what the address guard and the sync job
do:

- **A read-only bind account.** AXIAM binds as `bind_dn` only to search for the
  user signing in, then binds as that user to check the password. It never adds,
  modifies, deletes or changes a password in the directory. Give the account
  read rights on the user subtree (and, for group mapping later, the group
  subtree) and nothing else — on Active Directory an ordinary domain user with no
  extra privileges is enough. Its secret is encrypted at rest under
  `AXIAM__AUTH__DIRECTORY_ENCRYPTION_KEY` and never returned by any API.
- **Trust anchors.** The directory's server certificate is verified against the
  tenant's own `trust_anchors_pem` — the CA that issued it (your corporate CA,
  or the organization's AXIAM CA) — and it must name the host in the URL. Only an
  empty list means the public Mozilla roots; the two are never combined, and
  verification cannot be switched off. Use a hostname, not an IPv6 literal, in the
  URL: a bracketed address cannot be verified and fails closed. TLS 1.2 is the
  minimum.
- **Why plaintext is refused.** A directory bind carries the user's corporate
  password, which unlocks everything else the directory gates. `ldap://` is
  accepted only with StartTLS, and AXIAM sends nothing but the StartTLS request
  before the handshake completes; a server that refuses the upgrade receives no
  bind at all. Plain `ldap://` without StartTLS is refused when the configuration
  is saved, and again at every sign-in.

AXIAM's lockout applies in front of the directory, so set the tenant's
`max_failed_login_attempts` **below** the directory's own lockout threshold:
AXIAM then stops binding before the directory would lock the account.

**Checked against real servers.** The connector, the group mapper and the sync job
are exercised against a containerised OpenLDAP and a Samba Active Directory domain
controller by `crates/axiam-server/tests/directory_e2e.rs` (CI workflow
`directory-e2e.yml`); to run it yourself, or to see exactly what directory shape
it assumes, read [`docker/directory/README.md`](../../docker/directory/README.md).

#### Managing a tenant's directory

A tenant administrator configures the directory under
`/api/v1/tenants/{tenant_id}/directory` (OpenAPI tag `directory`, contract
[§30](../../sdks/CONTRACT.md)) or on the console's **Directory** page, which
sits with the tenant's other configuration pages. The caller's own tenant only:
another tenant's id is `403`. Three permissions, seeded like every other and held
by the `admin` and `super-admin` roles: `directory:read` (read the configuration
and the sync status), `directory:write` (create, replace, edit, delete) and
`directory:link` (link an account — kept apart because it acts on a person, not on
the configuration). A service-account token is refused on all of them: the bind
secret is a human administrator's to enter.

| Action | Route | Notes |
|---|---|---|
| read | `GET …/directory` | `404` until one is saved. The bind secret is never returned, and nothing says whether one is set. |
| create / replace | `PUT …/directory` | `201` or `200`. A replacement resets every member it omits to its default. |
| edit | `PATCH …/directory` | Sparse: only the members sent change; `null` clears `group_base_dn` or `group_filter`. |
| delete | `DELETE …/directory` | Removes the configuration and its sync state. See below. |
| link | `POST …/directory/links` | `{"user_id": …}`; see below. |
| sync status | `GET …/directory/sync-status` | Last result and times; the counts of what a run did are in its audit rows. |

**Every write is checked before anything is stored**: by the same validation the
sign-in path trusts (plaintext URL, userinfo, a filter without exactly one
`{username}`, an over-long secret, a trust anchor that is not a CA certificate, a
malformed or foreign-tenant group mapping, out-of-range depth or interval) and by
the address guard above, **on the URL as written** — so a name that was re-pointed
since the last save is caught by the next write that leaves the directory
**enabled**, even if the URL did not change. A write whose resulting configuration
is *disabled* skips the guard (a disabled directory opens no connection), so you
can always switch a directory off without deleting it; validation and the
secret-again rule still apply, and re-enabling runs the guard.
Each refusal is a `400` that names the rule and never echoes the secret. An
IPv6-literal URL is one of them: it can never be certificate-checked, so name the
directory by host name. One exception keeps the route from mapping your internal
DNS: for a host **name**, every refusal that depends on what the name resolved to —
it does not resolve, or resolves to loopback, link-local, the metadata service,
AXIAM's own listener or a private address outside
`AXIAM__DIRECTORY__ALLOWED_PRIVATE_NETWORKS` — is the same message ("does not
resolve to an address this deployment permits") and the same audit rule,
`address_guard.not_permitted`. The specific reason is in AXIAM's log, as `a
directory write was refused by the address guard` with its `rule`. An IP literal's
refusal names its class. `DELETE` resolves nothing and always works.

**Moving the connection needs the secret again.** A write that changes `url`,
`start_tls`, `bind_dn` or `trust_anchors_pem` without a `bind_secret` is a `400`
(P23W2-01): a kept secret sent to a new host, through a trust anchor the editor
chose, is the secret handed to whoever runs that host. The console asks for the
secret again as soon as any of those four fields is edited, and the audit row
records that the connection moved. A write that leaves them alone — a filter, the
sync interval, enabling or disabling — needs no secret.

**A directory and `opaque_mode = required` never coexist.** Under `required` the
tenant refuses `/auth/login` before reading a password, so directory accounts could
not sign in. Saving an *enabled* directory under an effective `required` is `409`,
and so is a settings write (tenant, tenant override, or the organization baseline
for the tenants that inherit it) that would make `required` true for a tenant with
an enabled directory. A disabled configuration may coexist; enabling it is then
the refused write.

**A credential change ends the artefacts of the old credential (SA-06).** Every write of a
user's password hash, and every write or deletion of the user's OPAQUE record, stamps
`user.credential_changed_at` in the same transaction (schema v117: one optional column, no
backfill). An MFA challenge token, an MFA setup token or an in-flight OPAQUE login
(`login/start` already answered, `login/finish` not yet sent) issued before that instant is
refused (by its credential version, below; the timestamp comparison described here applies only to
artefacts minted without one) with the response an invalid or expired one gets, so a reset also stops a login the
holder of the old password had in flight. A user whose credential has not changed since the
upgrade has no stamp and is refused nothing. For a current token only a version mismatch can cause
the refusal, so clock skew is never the cause. For an artefact minted without a version (by the
previous release, during a rolling upgrade), the two MFA tokens (and the WebAuthn
second-factor state token, which carries the challenge's issue time and is checked again when the
ceremony finishes) carry a sub-second issue time, `iat_ns`, and are compared with the stamp at full
precision, as the OPAQUE exchange is: a token minted after the change, even in the same second, is
accepted. A token minted without the claim is compared by its
whole-second `iat`, and one minted in the same second as a later change is refused.

**The credential version (schema v118).** Next to the stamp, every user carries a counter,
`credential_version`, bumped in the same transaction as every password-hash write and every
OPAQUE record write or delete (a delete that removes no row bumps nothing). It is embedded in the
MFA challenge and setup tokens (`cv`), the WebAuthn second-factor state token and the in-flight
OPAQUE login (`SealedLogin`), and each is refused when its version differs from the user's
current one. This compares no clock, so it holds whatever the replicas' skew; the stamp check
below is the fallback only for artefacts that carry no version, which the previous release
minted during a rolling upgrade.

*The session write.* A sign-in that verified a credential (password with or without a second
factor, OPAQUE finish, a WebAuthn or MFA second factor, MFA setup completion) carries the version
it read together with that credential into the session write. The write compares it with the
user's current version inside its own transaction and, when a reset or change committed in
between, refuses as a wrong password is refused (invalid credentials), creating no session and
no refresh token. A federated sign-in has no AXIAM credential behind it and carries no version.
SurrealDB transactions are snapshot-isolated, so that in-transaction comparison alone does not
abort against a concurrent credential write. The sign-in therefore also re-reads the user's
credential version after its session row has committed and before it builds any token: if the
version moved, it deletes that session row (which is also the refresh token) and answers invalid
credentials. A password reset, a password change and a SCIM password write each write the
credential first and revoke the user's sessions and refresh tokens afterwards, so a session that
committed before the revocation is removed by it, and one that commits after it is caught by the
re-read. If deleting the refused row fails, the sign-in still answers invalid credentials and no
token is returned; the row is left to expire. The refused row is removed through the logout path
(`session_repo.invalidate`), so its id appears on the revocation feed and, with an SSF sink
configured, on the `session-revoked` stream, for a session that no client ever held.
*Refresh rotation.* A refresh is a session mint and has the same protection. Sessions written by
a sign-in that carried a credential version store it (`session.credential_version`, schema v119,
optional, no backfill). The rotation consumes the presented session, then writes its successor
under the version the consumed row carries: the write is refused when the user's version has
moved, and the successor takes the same stored version. After the successor commits, the rotation
re-reads the user's version exactly as a sign-in does; if it moved, the successor is deleted
through the logout path and the rotation is refused with the answer an unknown or already-used
refresh token gets. A reset, a password change or a SCIM password write that revokes sessions
between the rotation's consume and its create therefore cannot leave a session behind. The session
a password change deliberately keeps (including a change that carries a new OPAQUE record, which is
written in the credential's own transaction) is stamped with the user's new version inside
`invalidate_user_sessions_except`, in the same transaction that deletes the user's other sessions,
so it can still rotate; this stamp is not part of the credential write itself. A session row written
before schema v119 has no stored version: it rotates only if the user's `credential_changed_at`
is strictly earlier than the row's `created_at` (a change at or after the row's creation, a tie
included, refuses, as everywhere; so an upgrade logs nobody out, and a legacy row that predates a
reset is refused), and its successor stores the user's current version. A
credential write that does not revoke sessions would make the user's existing sessions unable to
rotate (they must sign in again); today no route writes an OPAQUE record or removes one for an
existing user other than a password change or reset, so none does. An OAuth2
`refresh_token` grant has no stored version; after writing the successor it re-reads the user and
refuses, revoking the successor, when the user's `credential_changed_at` is at or after the
presented refresh token's `created_at`. The same rule covers every other OAuth2 route that turns a
short-lived grant into a refresh token: an authorization code, a device-flow approval and a CIBA
approval issued before a credential change are refused with `invalid_grant` when redeemed after it
(compared with the code's `created_at`, the device grant's `created_at` and the CIBA request's
`decided_at`, so a device approval is also refused when the change falls between the device's
request and the user's approval; the grant is already redeemed, so the device must start a new
device authorization, with a new device code and user code, and the user approves that one). A
credential change at the very instant of the grant's time refuses too (a tie fails closed, here and
for session rotation: one rule, `User::credential_changed_since`). After the refresh token is
written the user is re-read once more; a change that landed in between revokes the token just
minted and answers `invalid_grant`, and a failed read revokes it and answers a server error.

**One clock.** `credential_changed_at` is written with the datastore's clock (`time::now()` inside
the write), as the `created_at` of sessions, refresh tokens, codes and approvals is, so every
comparison of the stamp with a stored row uses one clock whatever the replicas' skew. The one
comparison that still sets the stamp against an application-replica time is the one for artefacts
that are minted by a replica and carry their own issue time (MFA challenge and setup tokens,
the WebAuthn state token, an in-flight OPAQUE login); those are covered by the credential version
above, and the stamp is their fallback only.
*Clock assumption (artefacts without a version).* The stamp is the datastore's clock, as above; it is
not written from an application replica's clock. The residual skew is between that datastore stamp and
the `iat` / `issued_at` that the minting replica put on an MFA, WebAuthn or OPAQUE artefact that carries
no credential version. Run the replicas (and, for a remote cluster, the datastore) NTP-synchronised, as
JWT `exp` handling already requires. A skew of delta shifts the refusal window by delta: if the minting
replica runs delta ahead of the datastore, an artefact without a version minted up to delta before the
change is still accepted (every artefact of this release carries one and is refused regardless); if it
runs delta behind, one minted up to delta after the change is refused and the person signs in again.
Normal NTP keeps delta in the milliseconds.

If revoking the sessions fails after a password reset or a self-service password change has
written the new password, it still emits the SSF `credential-change` event (the password has
changed, so receivers must be told) and then answers the error (500); both revocations are
attempted either way, for a reset and a change alike. The request's own audit row records that 500 as a `Failure`, so the
server also records, beside it and in the tenant's own audit log, a row with action
`auth.password_changed_revocation_failed`, outcome `Success` and metadata
`{"credential_written": true, "revocation": "failed"}`; the `password_changed` notification rule
matches that row, as it matches a successful reset's request row and a successful change's
request row (`POST /api/v1/auth/password/change`). A successful reset or change writes no such
row.

**Accounts whose entry has no usable e-mail address cannot be provisioned.** A
local account must have an e-mail address, and AXIAM does not invent one: a
placeholder would be released as the user's e-mail `NameID` and as the OIDC
`email` claim. With `jit_provisioning` on, a first sign-in for an entry whose
mapped e-mail attribute is missing, empty or unusable is the ordinary
invalid-credentials failure (the user sees nothing different from a wrong
password) and the audit log gets a `directory.jit_refused` row with the reason
`unusable_attributes`. Active Directory entries without `mail` are the usual
case: fill the attribute in the directory, or map `user_attribute_map.email` to
an attribute every entry has. The same applies to a username that is missing, too
long, or holds control or bidirectional-override characters.

**Guessing at names that have no account yet is locked out too.** With
`jit_provisioning` on, a sign-in for a name that matches no AXIAM account is
answered by the directory, so AXIAM counts the failures the directory decides (a
wrong password, or no such entry) per tenant and login name, ignoring case, with
the tenant's own lockout policy — the same threshold, duration and backoff an
account gets. Past the threshold the name is answered as an unknown user without
asking the directory, even with the right password, until the lockout expires; a
successful sign-in clears it. The count is kept in each server process's memory,
so with several replicas a name gets at most that many times the attempts per
window, and a restart forgets it. Set the tenant threshold below the directory's
own, as for accounts, so AXIAM's lockout engages first.

**Linking an existing local account** (`directory:link`). Just-in-time
provisioning only ever creates accounts, for login names that match no local
account — it never turns an existing account into a directory account, so a
directory administrator cannot take over a local `admin` by creating a matching
entry. Linking is the explicit act that does: the directory finds the entry from
the account's *own* username (you name only the account), the account is marked,
its password hash is replaced by one nobody holds, and everything it held that
authenticates without the directory deciding is retired — its passkeys and
security keys are deleted, its federation links (a social or upstream-IdP
identity bound to it) deleted, its `User`-type certificates revoked (those
issued for it with `user_id`, and those without that binding which the 1.0.0
name convention ties to it — see
[PKI](../pki/README.md#a-user-certificate-names-its-account-user_id-101)), and all its
sessions and OAuth2 refresh tokens revoked. TOTP is kept. If a passkey or security
key was the only second factor, MFA is switched off with it, and the directory
password alone signs the account in until its owner enrols a new factor; a tenant
that requires MFA asks for one at the next sign-in. **The owner is signed
out everywhere.** Linking an account that is already linked to that entry is `200`
with `was_already_linked: true` and repeats the revocations (the way an
interrupted link is completed); an entry linked to another account, an account
linked to a different entry, or a tenant with no enabled directory is `409`; no
single entry is `404`; the directory not answering is `503`. There is no unlink.

**Disabling or deleting a directory stops the directory, and only that.** Directory
accounts can no longer sign in with a password (there is no fallback to a local
hash) and the sync job stops for the tenant, so a later disable in the directory
no longer reaches AXIAM. Sessions, refresh tokens and passkeys those accounts
already hold keep working until they expire or an administrator deactivates the
accounts. The audit row (`directory.config_updated` with `enabled` false, or
`directory.config_deleted`) records how many live directory accounts the tenant
had, so you can see what was left behind.

**Audit.** `directory.config_created`, `directory.config_updated` and
`directory.config_deleted` carry the actor, the **names** of the fields that
changed, `connection_moved`, `secret_replaced` and, on a delete or disable, the
count of live directory accounts. A refused write that names an address-guard or
P23W2-01 rule is audited too, with the `rule`. No row ever carries the secret or
the content of a trust anchor.

**Without `AXIAM__AUTH__DIRECTORY_ENCRYPTION_KEY`** the feature is unavailable: a
write that carries a bind secret is `503`; reading, deleting and the sync status
still work, and so does a write that carries no secret (for example switching a
directory off).

#### Where a directory may be: the address guard and the frame cap

A tenant administrator chooses the directory URL, so the connector holds every
directory host to a rule **you** set, before it opens a socket (T23.3.7, closes
T-300). The host is resolved and **every** address it resolves to must pass:

| Address | Answer |
|---|---|
| globally routable | admitted |
| loopback (`127.0.0.0/8`, `::1`), unspecified (`0.0.0.0/8`, `::`), link-local (`169.254.0.0/16` — the cloud metadata service — and `fe80::/10`), multicast, documentation / benchmarking / reserved and the other special-purpose blocks | **always refused** |
| private — RFC 1918, CGNAT `100.64.0.0/10`, IPv6 unique-local `fc00::/7` | refused **unless** inside a network in `AXIAM__DIRECTORY__ALLOWED_PRIVATE_NETWORKS` |
| a metadata endpoint inside a private range (`fd00:ec2::/32`, `fd20:ce::254`, `100.100.100.200`) | refused whatever the list says |
| an address of this host on AXIAM's REST or gRPC port | refused |

IPv4-mapped IPv6 answers are judged as the IPv4 address they carry. An
IPv6-literal URL is refused (no certificate can be checked against it); name
the directory by a host name. The connection is then **pinned**: the TCP socket
goes to the address that was checked, nothing resolves the name a second time,
and the certificate is still verified against the URL's host name. The check
runs again at every connection — sign-in, group lookup, the sync job — so a
name re-pointed after the configuration was saved is caught at the next one.

- **`AXIAM__DIRECTORY__ALLOWED_PRIVATE_NETWORKS`** — comma-separated CIDR blocks
  (or single addresses). Unset, no private address is admitted and only a
  directory on a public address works. Corporate directories live on private
  networks, so a deployment offering the feature normally sets this to the
  networks its domain controllers or LDAP servers are in. **Do not list the
  network AXIAM's own pods, services or load balancers are in**: the listener
  rule recognises this host's own addresses only, not another replica's pod IP
  or a Service address that forwards back to AXIAM. Inside a listed network any
  tenant administrator can aim the connector at any host and port; what that
  buys is a TLS handshake (or one StartTLS request) toward a host that must then
  present a certificate chaining to that tenant's anchors before anything else
  is sent, answered to the user as the generic sign-in failure. An entry that
  does not parse is ignored and logged at `error` — a typo admits nothing.
- **`AXIAM__DIRECTORY__MAX_MESSAGE_BYTES`** — the frame cap: the largest LDAP
  message accepted from a directory, default 2 MiB, clamped to 64 KiB … 16 MiB.
  Every message a directory sends is measured and its structure checked before
  the LDAP library sees it; a longer declared length, an indefinite length,
  nesting deeper than 16 levels or a message without an id and an operation ends
  the connection on the spot, with a `warn` line naming the reason. Without it a
  hostile directory could make the connector — which every tenant shares —
  buffer whatever it sent, or crash its parser. Raise the cap only if an
  ordinary answer is refused.

A refused address shows up as the generic sign-in failure for the user and a
`warn` line for you (`directory authentication could not be performed`, with
the rule in `reason`); saving such a URL is refused with a `400` naming the rule,
and the refusal is written to the audit log with the rule (never the secret).

#### Sync: what the job disables, and what it never does

A background job on the server's cleanup scheduler (job name `directory_sync` in
`GET /health/jobs`) keeps AXIAM's directory accounts in step with the directory,
one tenant at a time, for tenants whose directory is **enabled**. It is
read-only against the directory and **cannot grant anything**.

- **What it disables.** An account whose entry has **vanished** from the
  directory (not found by its immutable identifier under `base_dn`, or moved out
  of `base_dn`) or that the directory has **disabled** is set `Inactive`: its
  sessions and OAuth2 refresh tokens are revoked, the group memberships the
  directory mapping gave it are removed (memberships an administrator added by
  hand are kept), and from then on nothing authenticates it — passkeys and the
  browser single sign-on cookie included. *Disabled* means `userAccountControl`
  bit `0x2` on Active Directory and, on OpenLDAP, `pwdAccountLockedTime` equal to
  the `ppolicy` overlay's **permanent-lock value** `000001010000Z`. Any other
  value — a past or future time, which is what a temporary lockout after failed
  attempts writes — is **not** a disable: someone guessing passwords against the
  directory could otherwise deactivate accounts permanently, because nothing
  re-enables them. The row, its directory marker and its
  audit trail stay: sync never hard-deletes and never marks an account
  `Deleted`. Erasure under GDPR remains an explicit administrator action.
- **A lock stays a lock.** An account that is `Locked` loses its sessions,
  tokens and directory memberships in the same way but keeps the status, which
  only an administrator lifts (`"status": "Locked"` in the
  `directory.account_deactivated` row). While its entry is disabled or gone, the
  unlock leaves the account `Inactive` rather than `Active`. If the entry is
  back and enabled by the next run, the unlock makes it `Active` as usual.
- **What happens to linked identities.** An `Inactive` account cannot sign in
  through a linked provider either, but a **disabled** account keeps its links,
  so re-enabling it restores them. When a full run finds that the entry of an
  account that was **already `Inactive`** is gone **and has been missing for
  `link_deletion_grace_days`** (7 by default, 0 to 365), it deletes the account's
  links (`directory.account_links_deleted`), whoever deactivated the account. The
  period starts at the first full run that does not find the entry (for an account
  an earlier release deactivated: the first run of this one) and is forgotten when
  any run sees the entry again, so the next disappearance gets the whole period.
  With `0` the links go at the next full run after the deactivation. A run that
  fails, finds no entry at all or trips the safety valve neither starts nor uses a
  period. Reactivating an account needs no link. The period also runs while the
  sync is paused: an entry that came back and vanished again in that time was never
  seen, and its account's links are deleted at the first full run after the pause if
  the period is over by then.
  They are kept when the run found no entry for any account (a wrong `base_dn`)
  and when, together with the run's deactivations, they exceed the safety
  valve's thresholds below; `link_deletions_withheld` in the
  `directory.sync_run` row counts them.
- **Nothing re-enables.** If the directory enables an account again, or an entry
  reappears, the account **stays `Inactive`**; the audit log gets one
  `directory.account_reappeared` row ("administrator action required") and an
  administrator re-enables the account if that is right. Sync also never creates
  an account and never links one by name; it acts only on accounts that already
  carry a directory marker. It keeps a present, enabled account's username, email
  and display name in step with its entry (a change that would collide with
  another account is skipped and audited, never applied) and applies the group
  mapping. While the account is `Locked` or has an open account-lock report, its
  username and email are left alone and the skip is audited
  (`directory.sync_attribute_skipped`, `reason: "account_locked"`); they follow
  the entry again at the next full run after the unlock.
- **A changed address.** The new address is written unverified and gets a
  verification mail; until its link is followed, relying parties are told
  `email_verified: false`. Signing in is not affected. The previous address, if
  it was verified, gets [the notice](../admin/account-lock-reports.md) with the
  link that locks the account. A new mail domain in the directory therefore
  sends two mails per person. The mails are sent beside the run, which neither
  waits for them nor fails with them.
- **Two kinds of run.** An *incremental* run every `sync_interval_secs` (5
  minutes to 24 hours; the scheduler ticks every `cleanup_interval_secs`, 5
  minutes by default) asks for entries changed since a stored watermark —
  `modifyTimestamp` on OpenLDAP, `uSNChanged` on Active Directory, where the
  watermark is `highestCommittedUSN` read from the rootDSE of the same domain
  controller. A *full* run every 24 hours (and first, and after any run that
  skipped an account, hit a bound, or could not trust its watermark) looks up
  **every** directory account by `entryUUID` / `objectGUID`. Only a full run
  concludes that an entry has vanished. If the Active Directory server your URL
  reaches changes (a different `dsServiceName`, as behind a load balancer) or the
  rootDSE gives no watermark, the run is a full one; on such a setup point the
  URL at one domain controller to keep runs incremental.
- **The safety valve.** A full run that would deactivate **more than 10 %** of
  the tenant's directory accounts **and at least 5** of them applies nothing at
  all, writes `directory.sync_safety_valve` once, and shows as a failure of
  `directory_sync` in `GET /health/jobs`. An empty search after a
  misconfiguration, a wrong `base_dn` or an outage must not disable a company.
  The run is retried at each interval and stays blocked until the directory is
  fixed or the accounts that are really gone are deactivated by hand.
- **Failure changes nothing.** A directory that cannot be reached, a refused
  search or a deadline ends that tenant's run before anything is written, and
  records the failure; the other tenants still run. An unreadable question — an
  identifier that is not a GUID, two entries with one identifier — skips that
  account and is never read as "vanished".
- **Rights the bind account needs, beyond reading the users.** It must be able
  to read, on the user subtree, the identifier (`entryUUID` / `objectGUID`), the
  attributes you mapped, the change attribute (`modifyTimestamp` / `uSNChanged`)
  and the disabled attribute (`pwdAccountLockedTime` / `userAccountControl`),
  and on Active Directory the rootDSE (`highestCommittedUSN`, `dsServiceName`).
  OpenLDAP's `modifyTimestamp` and `pwdAccountLockedTime` are operational
  attributes: grant `read` on them explicitly if your ACLs hide them. An
  attribute the account cannot read is treated as absent: it never disables an
  account, and without a readable change attribute every run is a full one.
- **No multi-replica guard.** Every replica runs the job. Each write is
  idempotent or a compare-and-set, so the outcome is the same; the cost is
  duplicate directory reads and, for attribute and group changes, duplicate
  audit rows. Run it on one replica (or accept the duplication) if the directory
  is small or slow.

### Going back to 1.7: password hashes

1.8 stores the hash of a password in a new form when a pepper is configured, as
it is in every release build. It writes the new form when a password is set, and
when its owner signs in or confirms it. **1.7 and earlier cannot read that
form.** On 1.7 such an account gets an internal error at a password sign-in, and
a password reset fails too and uses up its link. During a rolling upgrade the
same happens on the replicas that still run 1.7.

`AXIAM__AUTH__PASSWORD_HASH_1_7_COMPAT=true` keeps the old form, so that the
passwords of all accounts work on both versions. The old form is no weaker than
it was on 1.7. The setting covers password hashes and nothing else of the
upgrade: still take a backup first.

1. **Set it before the first 1.8 replica starts**, together with the new image.
   1.7 ignores it. The server writes a warning at each start while it is on.
2. **Upgrade every replica**, and run 1.8 until you no longer expect to go back.
3. **Unset it** and roll the fleet. From here on there is no way back: each hash
   takes the new form when its owner next enters the password.
4. Only then [rotate the pepper](#-rotating-axiam__auth__pepper), if you mean
   to. The server **refuses to start** with this setting and
   `AXIAM__AUTH__PEPPER_PREVIOUS` together: the old form does not name its
   pepper, so nothing would show how far a rotation has come, and 1.7 checks
   passwords under the current pepper only.

**Set too late?** Turn it on now. Hashes that already have the new form keep
working on 1.8, and each goes back to the old form when its owner next enters
the password. The query of the
[rotation procedure](#-rotating-axiam__auth__pepper) counts those that are left:
every version that is not empty.

**Already back on 1.7 without it?** The accounts that are locked out get in
again when you go forward to 1.8. If that is not possible, set the password of
each with a SCIM `PATCH` (it does not read the old hash), or restore the backup.
The `PATCH` needs a SCIM client, and 1.7 refuses it, as 1.8 does, where the
tenant requires OPAQUE. 1.7 also skips the entries of the password history that
have the new form, so those passwords can be used again there.

### Rotating the JWT signing key

AXIAM signs its tokens with one key pair, Ed25519 unless you chose P-384
([below](#signing-with-es384)). Writing a new pair over the old one still works, but every access and ID token signed by the old key stops
verifying, and while the replicas restart one after the other they reject each
other's tokens. The **rollover** below avoids both. It uses three optional
settings. Empty means unset.

| Setting | Name in Vault or as a file | What it holds |
|---|---|---|
| `AXIAM__AUTH__JWT_NEXT_PUBLIC_KEYS_PEM` | `jwt_next_public_keys_pem` | Public keys that are published and accepted, and do not sign yet. One or more PEM blocks. |
| `AXIAM__AUTH__JWT_PREVIOUS_PUBLIC_KEYS_PEM` | `jwt_previous_public_keys_pem` | Public keys that no longer sign, still published and accepted. One or more PEM blocks. |
| `AXIAM__AUTH__JWT_PREVIOUS_KEYS_UNTIL` | plain setting, not a secret | RFC 3339 time, such as `2030-01-31T12:00:00Z`. After it, the previous keys are neither accepted nor published. Unset: until you remove them, with a warning at each start. Set while no previous key is configured: also a warning at each start, because a date left in place applies to the next change. |

Only **public** keys go into the first two: the server refuses to start with a
private key there. It also refuses to start when the two halves of the active
pair do not match. A key listed both as next and as previous counts as next:
it has no end date, and the server logs a warning at start.

**Before you start**, every replica runs a release that reads these settings
(1.9 or later). A 1.8 replica ignores them and would reject the new key.

The server reads all of this once, at start. "Roll" below means: replace every
replica and wait until the last old one is gone (`kubectl rollout restart
deploy/axiam-server -n axiam && kubectl rollout status deploy/axiam-server -n
axiam`, or recreate the Compose service).

#### Step 1: publish the new key

Generate the new pair on a machine you trust:

```bash
umask 077
openssl genpkey -algorithm ed25519 -out jwt_new.pem
openssl pkey -in jwt_new.pem -pubout -out jwt_new.pub.pem
# The key ID (kid) under which AXIAM publishes this key (for a P-384 key, write
# tail -c 97)
openssl pkey -pubin -in jwt_new.pub.pem -outform DER | tail -c 32 \
    | openssl dgst -sha256 -r | cut -c1-16
```

Set `jwt_next_public_keys_pem` to `jwt_new.pub.pem`, change nothing else, and
roll (the commands for each way of storing secrets are
[below](#where-to-write-the-values)). Then check the published key set. It must
list two keys, one of them with the `kid` printed above:

```bash
curl -fsS https://id.example.com/oauth2/jwks | jq -r '.keys[].kid'
```

**Wait before step 2**, counted from the end of the roll: at least **15
minutes**, and **24 hours** if third parties verify your tokens themselves.
Whoever verifies a token locally works from a cached copy of the key set, and
must have the new key before the first token signed with it arrives. AXIAM
allows a cache for 300 s (`AXIAM__OAUTH2__JWKS_CACHE_MAX_AGE_SECS`; add the
difference if you raised it), and the AXIAM SDKs may hold a set for up to 600 s.
You do not control how long other software holds it.

#### Step 2: switch the signing key

First save the outgoing **public** key, which the new configuration needs:

```bash
openssl pkey -in jwt_old.pem -pubout -out jwt_old.pub.pem   # or copy jwt_public_key_pem
```

**Check `AXIAM__AUTH__JWT_PREVIOUS_KEYS_UNTIL` first.** A date left over from
an earlier change makes every replica refuse the old key as soon as it becomes
"previous", so every token that key signed stops verifying at once. Unset it, or
set it as [step 3](#step-3-retire-the-old-key) says.

Then change all of this **in one write**, and roll:

- `jwt_private_key_pem` and `jwt_public_key_pem`: the new pair;
- `jwt_previous_public_keys_pem`: the old public key;
- `jwt_next_public_keys_pem`: empty.

One write matters: a replica that restarts between two writes starts with a
mixture. During the roll, old replicas sign with the old key and accept the new
one (as "next"), and new replicas sign with the new key and accept the old one
(as "previous"), so every token works everywhere. This is why step 1 cannot be
skipped.

Check that the new key signs: the `kid` in the header of a freshly issued access
token (`$TOKEN`) is the new one, and the key set still lists both.

```bash
printf '%s' "$TOKEN" | cut -d. -f1 | tr '_-' '/+' | jq -rR '@base64d | fromjson | .kid'
```

**Keep the old private key for now**, as protected as the new one. It is what
the way back needs, until [step 3](#step-3-retire-the-old-key) is done.

To go back to the old key inside 1.9 (the new one does not sign, or does not
match its public half), write this in one write and roll: the old pair as
`jwt_private_key_pem` and `jwt_public_key_pem`, the new **public** key as
`jwt_next_public_keys_pem` (tokens it already signed keep working), and
`jwt_previous_public_keys_pem` empty. On the Compose stack of `just prod-up`,
put the old pair back in `docker/.secrets/` too.

#### Step 3: retire the old key

**Wait** after the end of the roll for at least the access-token lifetime
(`AXIAM__AUTH__ACCESS_TOKEN_LIFETIME_SECS`, 900 s by default) plus 60 s of
clock leeway, plus a margin: with the default, **20 minutes** or more. By then
every access token and ID token the old key signed has expired. The other
tokens it signs live 300 s at most by default; the sign-in ones (MFA and passkey
steps) follow `AXIAM__AUTH__MFA_CHALLENGE_LIFETIME_SECS`, so if you raised that
above the access-token lifetime, wait that long instead.

Then empty `jwt_previous_public_keys_pem`, clear
`AXIAM__AUTH__JWT_PREVIOUS_KEYS_UNTIL` (or renew it at the next rollover, before
step 2), and roll. Alternatively, set `AXIAM__AUTH__JWT_PREVIOUS_KEYS_UNTIL` to a
time already in step 2; every replica drops the key at that moment, without a
restart. Count that time from the expected **end** of the roll: end of the roll,
plus the token lifetime above, plus 60 s, plus a margin. If the roll stalls past
it, the new replicas refuse the tokens the old ones still sign, so move the time
before it passes. The `max-age` of the published key set gets shorter as that
moment approaches. The answer to a leaked key is not a time but emptying
`jwt_previous_public_keys_pem`: it holds at once and depends on no clock. A
token of a previous key that says it was issued after the time is refused as
well; that stops a late honest signer, not a holder of the private key, who
writes whatever issue time they like.

Two things outlive the access-token lifetime:

- **Security event tokens** (Shared Signals) have no expiry. AXIAM signs each
  one when it is delivered or polled, not when the event happens, so events
  still waiting are signed with the new key. A receiver that stores what it
  received and verifies it later needs the old key until it has done so: cover
  that delay in the margin.
- **ID token hints** (`id_token_hint` at logout, authorization and CIBA) are
  read after the token expired. A hint signed by the old key is read as long as
  the key is accepted: not after the `UNTIL` time (since 1.10). Set that time,
  or leave it unset, for as long as your clients send old hints.

**Then destroy the old private key**, once the new one has signed and verified
everywhere and you will not go back. Delete the file copies. In Vault, writing a
new value does not remove the old one: KV v2 keeps older versions (10 by
default), and the server's token can read them. Those versions are also how a
lost field is recovered, so first check that the current version is complete
([`vault.md`](vault.md#getting-back-a-field-an-earlier-seeder-removed)). **They
may also hold the only copy of a retired encryption key that old backups need**
([below](#backups-and-old-keys)): store it elsewhere first. Then destroy every
version that holds the old pair:

```bash
vault kv metadata get -mount=secret axiam        # current_version
old=$(openssl pkey -pubin -in jwt_old.pub.pem -outform DER | sha256sum)
for v in $(seq 1 12); do                         # 12: current_version
    k=$(vault kv get -mount=secret -version="$v" -field=jwt_public_key_pem axiam 2>/dev/null \
        | openssl pkey -pubin -outform DER 2>/dev/null | sha256sum)
    [ "$k" = "$old" ] && echo "$v"
done
vault kv destroy -mount=secret -versions=1,2,3 axiam    # the versions printed above
```

Backups of Vault, and the git history of a sealed or encrypted Secret, still
hold the old key. Treat them as holding a key, or delete them.

#### Where to write the values

**Vault** ([`vault.md`](vault.md#6-rotation)). `vault kv patch` changes the
named fields in one new version and keeps the others:

```bash
# Step 1
vault kv patch -mount=secret axiam jwt_next_public_keys_pem=@jwt_new.pub.pem
# Step 2
vault kv patch -mount=secret axiam \
    jwt_private_key_pem=@jwt_new.pem \
    jwt_public_key_pem=@jwt_new.pub.pem \
    jwt_previous_public_keys_pem=@jwt_old.pub.pem \
    jwt_next_public_keys_pem=
# Step 3
vault kv patch -mount=secret axiam jwt_previous_public_keys_pem=
```

`AXIAM__AUTH__JWT_PREVIOUS_KEYS_UNTIL` is not read from Vault: set it in the
ConfigMap or the Compose environment. On the Compose stack of `just prod-up`,
also move the new pair to `docker/.secrets/jwt_ed25519.pem` and
`jwt_ed25519.pub.pem` in step 2: each run writes the pair on disk into Vault, so
a stale file would bring the old key back. The seeder writes nothing when that
file holds a key listed as previous, and prints both key ids when it replaces
the stored pair; after step 3, or after a leak, only that message shows it. Keep
a copy of the old public key.

**Kubernetes Secret, mounted as files** (`axiam-key-material`, the `file`
provider). Each command writes once:

The patch goes through a pipe, so that no key appears in a command line, which
other processes on the machine can read:

```bash
# Step 1
jq -n --rawfile next jwt_new.pub.pem '{stringData: {jwt_next_public_keys_pem: $next}}' \
    | kubectl patch secret axiam-key-material -n axiam --type=merge --patch-file /dev/stdin
# Step 2
jq -n --rawfile priv jwt_new.pem --rawfile pub jwt_new.pub.pem --rawfile old jwt_old.pub.pem \
    '{stringData: {jwt_private_key_pem: $priv, jwt_public_key_pem: $pub,
                   jwt_previous_public_keys_pem: $old, jwt_next_public_keys_pem: ""}}' \
    | kubectl patch secret axiam-key-material -n axiam --type=merge --patch-file /dev/stdin
# Step 3
kubectl patch secret axiam-key-material -n axiam --type=merge \
    -p '{"stringData": {"jwt_previous_public_keys_pem": ""}}'
```

With sealed-secrets or an external-secrets operator, make the same changes at
the source, or the operator puts the old values back.

**Environment variables** (the `env` provider). Set the variables of the table
above where you set the current pair, change them in one edit of that file or
object, and roll. Each takes the PEM text itself:

```bash
export AXIAM__AUTH__JWT_NEXT_PUBLIC_KEYS_PEM="$(cat jwt_new.pub.pem)"   # step 1
```

The Compose files pass the three settings through from the shell that runs
`docker compose` (or `just prod-up`, `just minimal-up`) and do not remember
them: export them again for every later run while the rollover lasts. In step 2
on those stacks, also replace the pair in `docker/.secrets/`.

#### Signing with ES384

An Ed25519 key signs with EdDSA, which is the default. From 1.10 on, a key pair
on the curve P-384 signs with ES384 instead. The key decides the algorithm, and
nothing in a token changes that. Nothing has to be changed now. NIST's calendar
ends new signatures with Ed25519 after 2027-12-31 and keeps verifying old ones
allowed; a deployment bound by it has to sign with ES384 by then.

```bash
umask 077
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:secp384r1 -out jwt_new.pem
openssl pkey -in jwt_new.pem -pubout -out jwt_new.pub.pem
```

Two pairs of different algorithms can sign at the same time:

| Pair | Signs |
|---|---|
| active (`jwt_private_key_pem`, `jwt_public_key_pem`) | every token, except the ones of the next row |
| second (`jwt_second_private_key_pem`, `jwt_second_public_key_pem`), optional | the ID tokens and logout tokens of the clients that registered its algorithm as `id_token_signed_response_alg` |

Both are published in the key set and both are accepted. Discovery lists both
algorithms in `id_token_signing_alg_values_supported`, the active one first. A
client that registered no algorithm gets the one of the active pair. Access
tokens, security event tokens and AXIAM's internal tokens always use the active
pair. The server refuses to start when the second pair has the algorithm of the
active one or lacks a half.

**To change from EdDSA to ES384 without a refused token.** Each step is one
write and one roll; the replicas may restart one after the other. Write the
values as [above](#where-to-write-the-values).

1. **Every replica runs 1.10.** 1.9 does not start with a P-384 key. Every
   service and SDK that verifies AXIAM's tokens itself must accept ES384; one
   that reads only Ed25519 keys refuses every token from step 4 on.
2. **Publish**: `jwt_next_public_keys_pem` = the new public key. Roll, then wait
   as in [step 1](#step-1-publish-the-new-key) of the rollover.
3. **Make it the second pair** (optional, for an application that is to get
   ES384 before the others, or EdDSA after them): `jwt_second_private_key_pem`
   and `jwt_second_public_key_pem` = the new pair, `jwt_next_public_keys_pem`
   empty. Roll. Only when the last old replica is gone, register
   `id_token_signed_response_alg` on the clients that need a fixed algorithm. A
   replica that does not have the key refuses such a client.
4. **Switch**: the new pair becomes the active one. If a client registered
   `EdDSA`, the old pair becomes the second one. Otherwise empty both `second`
   fields and put the old public key into `jwt_previous_public_keys_pem`; check
   `AXIAM__AUTH__JWT_PREVIOUS_KEYS_UNTIL` as in
   [step 2](#step-2-switch-the-signing-key). `jwt_next_public_keys_pem` is
   empty either way. Roll.
5. **Retire the old pair.** First change or clear `id_token_signed_response_alg`
   on every client that names `EdDSA`. Then move the old public key from the
   second pair to `jwt_previous_public_keys_pem`, roll, and finish with
   [step 3](#step-3-retire-the-old-key) of the rollover.

Do not skip step 2: a replica still running the old configuration refuses the
tokens of a key it does not know. The way back from ES384 to EdDSA is the same
list with the two pairs exchanged.

**A client whose algorithm no configured key signs is refused.** If the pair is
removed while a client still names its algorithm, the token endpoint answers
that client with `unauthorized_client` and says which algorithm is missing,
before a code or refresh token is spent, and the server logs a warning. It is
never given a token of another algorithm. Register another algorithm for the
client, or configure the key again. To find such clients, list
`GET /api/v1/oauth2-clients` and look at `id_token_signed_response_alg`. A client that registered
itself also loses the value, and gets the default, when it next updates its
registration or AXIAM fetches its metadata document again.

If the private key of the second pair leaks, everything in the next section
applies to it too: every replica accepts what it signs.

#### If the private key leaked

**The key alone is enough to take over accounts**, not only to make tokens that
expire in minutes. Whoever held it may have signed in as users or acted as
service accounts, and what they obtained that way (sessions, refresh tokens,
second factors, credentials) does not depend on the key and survives its change.
So do not roll over, and do not stop at changing the key: replace it with no
grace, end **every** session and refresh token, and review what was done.
Expect an outage of a few minutes, and everybody signs in again.

1. **Generate a new pair**, as in step 1.
2. **Stop every replica.** A rolling update is not enough: an old replica accepts
   the leaked key until it is gone.

   ```bash
   # Kubernetes
   kubectl -n axiam scale deployment/axiam-server --replicas=0
   kubectl -n axiam wait --for=delete pod -l app=axiam,component=server --timeout=5m
   # Compose
   docker stop axiam-server
   ```

3. **End every session, refresh token and sign-in in progress**, in all
   organizations and tenants, in the datastore. No API call does this for the
   whole deployment. Suspending a tenant ends that tenant's sessions and refresh
   tokens, but the organization tenant cannot be suspended, and codes and grants
   already issued stay.

   ```bash
   tr '\n' ' ' <<'SQL' | docker exec -i axiam-surrealdb /surreal sql \
       --endpoint ws://127.0.0.1:8000 --ns axiam --db axiam --hide-welcome
   BEGIN TRANSACTION;
   DELETE session;
   DELETE oauth2_refresh_token;
   DELETE oauth2_auth_code;
   DELETE device_grant;
   DELETE ciba_request;
   DELETE sso_handoff_code;
   DELETE pushed_auth_request;
   DELETE permission_ticket;
   DELETE oauth2_login_hop;
   DELETE saml_authn_request;
   DELETE federation_login_state;
   DELETE federation_link_invitation;
   DELETE federation_link_offer;
   DELETE federation_link_step_up;
   DELETE password_reset_token;
   DELETE email_verification_token;
   COMMIT TRANSACTION;
   SELECT count() FROM session GROUP ALL;
   SELECT count() FROM oauth2_refresh_token GROUP ALL;
   SQL
   ```

   The answer is one list that ends with two counts of 0. If it reports an
   error or another number, do not start the server. The command takes the
   datastore's user and password from the container's own environment. On the
   minimal stack the containers are `axiam-minimal-server` and
   `axiam-minimal-surrealdb`; on Kubernetes use
   `kubectl -n axiam exec -i surrealdb-0 -- /surreal sql` with the same options.
   Use your `AXIAM__DB__NAMESPACE` and `AXIAM__DB__DATABASE` if you changed them.
   Invitations and reset or verification mails still unused are void afterwards.

4. **Write the new key** ([where](#where-to-write-the-values)): the new pair,
   `jwt_previous_public_keys_pem` **and** `jwt_next_public_keys_pem` empty (a
   second pair that did not leak may stay), and
   no `AXIAM__AUTH__JWT_PREVIOUS_KEYS_UNTIL`. In Vault that is step 2's command
   with `jwt_previous_public_keys_pem=`. **On the Compose stack of
   `just prod-up`, replace the files in `docker/.secrets/` before you run it
   again:** each run writes the pair on disk into Vault, so the old files would
   make the leaked key the signing key again. Then start the server
   (`kubectl -n axiam scale deployment/axiam-server --replicas=2`, or your
   number).
5. **Make verifiers drop the old key.** Services that verify tokens locally
   accept it until their cached key set expires (see step 1); restart them or
   flush the cache. Applications that keep their own session after signing a user
   in through AXIAM: end those sessions too.
6. **Review everything since the earliest moment the key could have leaked**, in
   the audit log of every tenant and the system log, and undo what you cannot
   account for:
   - second factors and passkeys enrolled: remove them
     (`/api/v1/users/{user_id}/mfa-methods`, `reset-mfa`);
   - passwords and e-mail addresses changed, and federation links added;
   - users, service accounts and OAuth2 clients created, and every client
     secret, service-account secret, SCIM token and registration token created
     or rotated: replace them;
   - roles, permissions, group memberships and role assignments;
   - certificates issued or bound: revoke them;
   - webhooks, reactors, notification rules, SCIM targets, event streams,
     identity providers, SAML service providers, directory and other settings.

   Whoever held the key may also have read personal data; check whether you have
   a breach to report. If they could also write to the datastore, compare
   the audit log with its [signatures](#signed-audit-log) before you rely on it.

If only the **next** private key leaked (between steps 1 and 2), it is as
dangerous as the active one: every replica accepts what it signs, and
`AXIAM__AUTH__JWT_PREVIOUS_KEYS_UNTIL` does not end it. Empty
`jwt_next_public_keys_pem`, start over with another pair, and do everything else
in this section. For this reason, keep the new private key off shared machines
while you wait after step 1.

If more than the key leaked (the rest of the Vault secret, the datastore), this
section is not enough: see [Encryption at rest](#encryption-at-rest-the-new-format-and-its-keys)
and [Rotating `AXIAM__AUTH__PEPPER`](#-rotating-axiam__auth__pepper).

#### Going back to 1.9

1.9 reads Ed25519 keys only and does not start with a P-384 key in
`jwt_private_key_pem`, `jwt_next_public_keys_pem` or
`jwt_previous_public_keys_pem`. Make the Ed25519 pair active again and empty the
other two first. 1.9 ignores the second pair and `id_token_signed_response_alg`.

#### Going back to 1.8

No stored data changes. 1.8 uses the active pair as before and ignores the
three settings. After step 2 it therefore rejects the tokens the old key signed:
clients renew their access tokens or sign in again, once.

### Encryption at rest: the new format and its keys

AXIAM encrypts some database values itself: MFA secrets and passkeys, OPAQUE
server setups, webhook, federation, mail, directory, SCIM and SSF credentials,
and CA, SAML and OpenPGP private keys. Each is sealed with AES-256-GCM under one
of the `*_encryption_key` secrets or `opaque_setup_key`.

1.9 adds a second form for these values. It names the key it was sealed with, so
a key can be changed, and it is bound to the row and column it belongs to, so a
value copied elsewhere does not open. **1.9 and later read both forms. An
installation set up before 1.10 writes the old one until you say otherwise**,
with `AXIAM__AUTH__AT_REST_FORMAT`:

| Value | Writes | Reads |
|---|---|---|
| `compat_1_8` | the 1.8 form | both |
| `envelope` | the new form | both |
| `envelope_only` | the new form | the new form only; an old value is refused, and so is a federation client secret that was never encrypted |

**Unset or blank**, the server decides (1.10 and later). A database that had no
schema at the first start of a 1.10 or later server is a new installation and runs
`envelope_only`; one that an earlier release set up runs `compat_1_8`. The record
is in the database (`_installation`), so restarts, other replicas and backups of it
agree, and an upgrade never changes it. A configured value always wins. The start
logs the form in use.

- A new installation cannot go back to a release before 1.9: everything it stored
  is in the new form. To go back to 1.9, set `envelope_only` on the 1.9 servers
  first; without it 1.9 writes the old form, which 1.10 then refuses.
- Restoring the database of an older installation into a deployment that 1.10
  already started on keeps that deployment's record. Restore before the first
  start, or set the value the restored installation had.

Any other value stops the start. The setting is read once, at start, on every
replica. Data that only travels with a request (the passkey ceremony state and
the OPAQUE exchange state) keeps its format whatever the setting.

"Roll" below means what it means for the
[JWT signing key](#rotating-the-jwt-signing-key): replace every replica and wait
until the last old one is gone.

#### Running rekey

`axiam-server rekey` re-encrypts stored values. It reads the same configuration
and secrets as the server, works beside a running server, and keeps no state of
its own: stopped or run twice, it can simply be run again.

| Command | What it does |
|---|---|
| `rekey --status` | Opens every value and counts, per table: `current`, the new form under the current key; `legacy`, the 1.8 form under the current key; `other`, either form under another key, and values that no key opens. Changes nothing. |
| `rekey --dry-run` | Says what a run would do. Writes nothing. |
| `rekey` | Rewrites every value that is not already in the new form under the current key. |
| `rekey --to-legacy` | Rewrites every value into the 1.8 form, under the current key. |
| `--table <name>` | Added to any of the above: that table only, by its database name (`user`, `webauthn_credential`, `webhook`, …). |

| Exit code | Meaning |
|---|---|
| `0` | Done. `--status` ends with it when every value opens, whatever its form: read its counts. |
| `1` | An error, or values that could not be done: no configured key opens them, their key is not configured (both also for `--status`), they have the old form under `envelope_only` (not for `--status`), or the database refuses the update of their row. |
| `2` | Refused, or a command line it does not know. Nothing changed. |
| `3` | Some rows changed each of the three times `rekey` came to them. Run it again. |

With `1`, each value is listed by table, row ID and column, never with its
content. It is not changed; the other values of its row and all other rows are
done, unless the database refused the row or the connection was lost, which stops
the run. The counts go to standard output, everything else to standard error.

- **Only with 1.9 or later.** An older server ignores the arguments and starts
  serving.
- Which format it must run in depends on the command. `rekey` needs
  `AT_REST_FORMAT` to be `envelope` or `envelope_only`. `rekey --to-legacy` needs
  `compat_1_8`. `--status` and `--dry-run` run in any format.
- It needs the datastore and the secret provider, not the broker, and it applies
  no migration: run it once the new release has started. That start matters: a
  1.9 migration fills columns that rows from early releases lack, and without it
  the database refuses to update such a row.
- It leaves GDPR export files (`export_job`) and CIBA ping data (`ciba_request`)
  alone: they expire, after 24 hours and after minutes.
- A value that changes while it runs keeps the change, and the same run comes back
  to the row. Saving mail settings, changing a webhook secret and confirming an
  MFA enrolment work beside it. Under constant changes to the same row, one of
  these can fail once. Retry it.

**Docker Compose.** Run it inside the server container, which already has the
configuration, the secrets and the network
(`axiam-minimal-server` on the minimal profile):

```bash
docker exec axiam-server /usr/local/bin/axiam-server rekey --status
```

After you change a key or a setting, recreate the container first, or the
command still sees the old values.

**Kubernetes.** [`k8s/server/rekey-job.yml`](../../k8s/server/rekey-job.yml) is a
Job with the Deployment's configuration and secrets. Its network policies come
with the kustomization (`network-policy/allow-rekey.yml`); apply that first.
Give the Job the Deployment's image; as shipped it runs `--status`:

```bash
IMAGE=$(kubectl get deploy axiam-server -n axiam \
    -o jsonpath='{.spec.template.spec.containers[0].image}')
kubectl delete job axiam-rekey -n axiam --ignore-not-found
sed "s#image: .*#image: $IMAGE#" k8s/server/rekey-job.yml | kubectl apply -f -
kubectl logs -n axiam -f job/axiam-rekey      # once the pod has started
kubectl get job axiam-rekey -n axiam          # complete or failed
```

For another run, change the arguments in the same `sed`: add
`-e 's#"--status"#"--dry-run"#'`, or `-e 's#, "--status"##'` for the real run.

**A plain host.** Run the same binary with the same environment and from the same
working directory as the service (`config/default.*` is read from there), for
example from the environment file of your service unit:

```bash
(set -a; . /etc/axiam/axiam.env; set +a; axiam-server rekey --status)
```

That path is an example. The file must be one your shell can read as written.

#### Switching to the new format

Switch only when **every replica runs 1.9** and you do not expect to go back.
1.8 cannot read the new form: a TOTP or OPAQUE sign-in fails, and so does every
webhook, SCIM, SSF, federation, mail, directory or signing operation on a value
written that way. **Passkeys are the worst case.** Every passkey sign-in rewrites
its row, so within minutes of a 1.9 replica writing the new form, a 1.8 replica
silently stops showing those users' passkeys. That is why the switch is not part
of the upgrade itself.

1. **Upgrade every replica to 1.9** and let it run until you are satisfied. (On
   the axiam.tech VM, `./run.sh upgrade --encrypt-new-format <version>` switches
   right after its health checks: upgrade without the option to wait.)
2. **Take a backup** of the database, and check that the keys are backed up.
3. **Set `AXIAM__AUTH__AT_REST_FORMAT=envelope` and roll.** While the roll lasts,
   some replicas still write the old form; all of them read both.
4. **Run `rekey --dry-run`, then `rekey`**, only after the roll has finished, or a
   replica still on `compat_1_8` writes old values behind it.
5. **Check `rekey --status`**: no value in the old form and none under another
   key. `export_job` and `ciba_request` may still show some until they expire.
6. **Wait 24 hours from the end of the roll in step 3**, so that the last export
   file written in the old form has expired. Check `--status` again.
7. **Set `envelope_only` and roll.** Do not set it while `--status` still counts
   old values: each of them would stop working. A federation client secret that
   was never encrypted would be refused too. A start with `envelope` encrypts it;
   under `envelope_only` the start only warns about it.

**Old values under `envelope_only`**, for example after restoring a backup from
before the switch, are refused, by `rekey` too. If you know where they come from,
set `envelope`, roll, run `rekey`, check `--status`, and set `envelope_only`
again. If you do not, find out first: in `envelope`, `rekey` accepts every
old-form value that is stored at that moment, also one that somebody moved
there.

**Only `envelope_only` gives the full protection against moved values.** Until
then, somebody who can write to the database can still put an old-form value of
one row into another, and it opens. Even then, the binding has limits: it does
not stop an earlier value of the *same* row and column from being put back (the
current and pending MFA secret of a user count as one column, as do a webhook's
current and previous secret), it protects only the encrypted columns, and it
does not help against somebody who has the key.

Where to set it: the ConfigMap `axiam-config`; on the `just prod-up` stack export
it for every run; on the `just minimal-up` stack add the `export` line to
`docker/.secrets/minimal-credentials.env`.

#### Changing an encryption key

This needs the new format (`envelope` or `envelope_only`): `rekey` is what moves
the stored values, and in `compat_1_8` it refuses to. Change one key at a time.
The steps use the MFA key; the others are the same with their names. Do not
write a new value over a key without them: what was sealed with the old one
becomes unreadable.

```bash
umask 077
openssl rand -hex 32 > mfa_new.hex
vault kv get -mount=secret -field=mfa_encryption_key axiam > mfa_old.hex
```

1. **Add the new key as `_previous` and roll.** Nothing is written with it yet.
   Every replica learns to read it *before* any replica writes with it.

   ```bash
   vault kv patch -mount=secret axiam mfa_encryption_key_previous=@mfa_new.hex
   ```

2. **Swap the two in one write and roll.** One write, so that no replica can
   start with the same key twice or without the old one. During the roll each
   replica reads what the others write, because of step 1.

   ```bash
   vault kv patch -mount=secret axiam \
       mfa_encryption_key=@mfa_new.hex mfa_encryption_key_previous=@mfa_old.hex
   ```

3. **Run `rekey`**, after the roll has finished: a replica still on the old
   current key would write values under it behind the command.
4. **Run `rekey --status`** until no value is under another key or in the old
   form. Run `rekey` again if some are left. Two tables are exceptions, because
   `rekey` leaves them alone: `export_job` (email key) still counts values under
   the old key for up to 24 hours, `ciba_request` (PKI key) for minutes.
5. **Wait before you remove the old key.** At least the record cache's lifetime
   (`AXIAM__DB__RECORD_CACHE_TTL_SECS`, 5 seconds by default), because `rekey`
   does not clear the replicas' caches and a replica can still hold the old
   value. For the email key, **24 hours**: export files are not re-encrypted.
   For the PKI key, until the CIBA requests under way have expired. A few minutes
   cover a passkey ceremony (MFA key) and an OPAQUE exchange (session key) that
   began before step 2.
6. **Empty `_previous` and roll.**

   ```bash
   vault kv patch -mount=secret axiam mfa_encryption_key_previous=
   ```

7. **Store the old key** where you keep keys for [old
   backups](#backups-and-old-keys), if a backup needs it. Do this first: step 8
   may destroy its last copy.
8. **Remove the old key from where the server reads it.** In Vault, step 6 did
   not do that: KV v2 keeps older versions (10 by default), and the server's
   token can read them. Check that the current version is complete
   ([`vault.md`](vault.md#getting-back-a-field-an-earlier-seeder-removed)) and
   that no older version holds the only copy of another key you still need. Then
   destroy those that hold the old key:

   ```bash
   vault kv metadata get -mount=secret axiam        # current_version
   old=$(tr -d '[:space:]' < mfa_old.hex | sha256sum)
   for v in $(seq 1 12); do                         # 12: current_version
       for f in mfa_encryption_key mfa_encryption_key_previous; do
           k=$(vault kv get -mount=secret -version="$v" -field="$f" axiam 2>/dev/null \
               | tr -d '[:space:]' | sha256sum)
           [ "$k" = "$old" ] && echo "$v"
       done
   done | sort -nu
   vault kv destroy -mount=secret -versions=1,2,3 axiam    # the versions printed above
   ```

   If the current version is among them, step 6 is not done: do not destroy it.
   Elsewhere: delete old copies of the environment file, and treat backups of
   Vault or etcd and the git history of a sealed or encrypted Secret as holding
   the key.
9. **Delete `mfa_new.hex` and `mfa_old.hex`.**

`opaque_session_key` seals only exchanges in flight, so it needs no `rekey`: do
steps 1 and 2, wait two minutes, do steps 6, 8 and 9.

**Where to write the values** otherwise:

- **Kubernetes Secret mounted as files** (`axiam-key-material`): the same fields,
  with `kubectl patch secret … --type=merge` and `stringData`, as for the
  [JWT keys](#where-to-write-the-values).
- **Environment variables**: the upper-case names with `AXIAM__AUTH__` in front,
  where you set the current key. On the `just minimal-up` stack that is
  `docker/.secrets/minimal-credentials.env`, which overrides your shell.
- **`just prod-up`**: Vault, as above. `scripts/vault-seed.sh` keeps the
  `_previous` fields and never creates one.

#### Rows that rekey cannot rewrite

`rekey` ends with exit code 1 and lists each such value by table, row ID and
column. The listed values are the cause; the other values of the same rows and all
other rows are done. A line that says `the database refused the update` names the
field the database does not accept, and nothing in that row was changed: start the
new release once, so that its migrations run, then run `rekey` again. After any
other database error, run it again.
For a value that no key opens, running it again changes nothing. AXIAM cannot
use that value either, so go through this in order:

1. **Is its key lost or retired?** Look where you keep old keys. If you find it,
   set it as `<name>_previous`, roll and run `rekey` again. Nothing is lost.
   Many rows of the same kind point to this.
2. **Otherwise replace the value** through AXIAM. The ID in the paths is the
   listed row ID, unless the table says otherwise.

   | Table | What to do | What it costs |
   |---|---|---|
   | `user` | `POST /api/v1/users/{user_id}/reset-mfa` | The user's second factors, **all** passkeys and all sessions. They enrol again |
   | `webauthn_credential` | `DELETE /api/v1/users/{user_id}/mfa-methods/{id}`. If AXIAM refuses because it is the last method: `reset-mfa` | That passkey |
   | `webhook` | `PUT /api/v1/webhooks/{id}` with a new `secret` **and** `"secret_grace_secs": 0`. Without the `0`, the damaged value is kept as the previous secret | The receiver needs the new secret |
   | `federation_config` | `PUT /api/v1/federation-configs/{id}` with `client_secret` | Nothing, if you enter the same secret again |
   | `email_config` | `PUT /api/v1/organizations/{org_id}/email-config` or `/api/v1/tenants/{tenant_id}/email-config`, with the password or API key. Left empty, the damaged one stays | Nothing, as above |
   | `directory_config` | `PATCH /api/v1/tenants/{tenant_id}/directory` with `bind_secret` | Nothing, as above |
   | `scim_target` | `PUT /api/v1/scim-targets/{id}` with the whole object from `GET`, plus `credential` (the `PUT` replaces the object) | Nothing, as above |
   | `ssf_stream` | `PUT /api/v1/tenants/{tenant_id}/ssf/streams/{id}` with the whole object from `GET`, plus `authorization_header` (the `PUT` replaces the object) | Nothing, as above |
   | `saml_idp_credential` | If the row is `active`: create a credential in the `next` slot, then `POST /api/v1/tenants/{tenant_id}/saml/idp-credentials/{new id}/promote`, which retires the damaged one. If it is `next`: `POST .../{id}/retire` | Service providers need the new certificate |

3. **Three kinds have no such way**: the key of a CA, of an OpenPGP key and the
   OPAQUE setup of a tenant. Nor has a `saml_idp_credential` whose tenant no
   longer exists. **Take a backup of the database first and check that it
   restores.** Then:

   | Table | First | Statement | What is lost for good |
   |---|---|---|---|
   | `ca_certificate` | Create a new CA and revoke this one | `UPDATE type::record('ca_certificate', '<id>') SET encrypted_private_key = NONE;` | The CA can never sign again. Certificates it issued must be replaced |
   | `pgp_key` | Create a new key and revoke this one | `UPDATE type::record('pgp_key', '<id>') SET encrypted_private_key = NONE;` | Nothing more can be signed or decrypted with it |
   | `opaque_server_setup` | Tell the tenant's users | `DELETE type::record('opaque_server_setup', '<id>');` | **Every OPAQUE registration of that tenant.** AXIAM makes a new setup; users who sign in with OPAQUE need a password reset |
   | `saml_idp_credential` without a tenant | Check that the tenant is gone | `DELETE type::record('saml_idp_credential', '<id>');` | Nothing that is still in use |

   ```bash
   echo "<statement>" | docker exec -i axiam-surrealdb /surreal sql \
       --endpoint ws://127.0.0.1:8000 --ns axiam --db axiam --hide-welcome
   ```

   Names on the minimal stack and on Kubernetes: as
   [for a leaked signing key](#if-the-private-key-leaked), step 3.
4. **Run `rekey` again** (or `rekey --to-legacy`, if that listed the row), then
   `--status`.

#### Going back to the 1.8 format

With the format never changed from `compat_1_8`, there is nothing to do here:
start 1.8 with the same keys. A new installation of 1.10 or later
([above](#encryption-at-rest-the-new-format-and-its-keys)) cannot go back to 1.8.
Otherwise:

1. **Finish any key change first.** 1.8 knows only the current key.
2. **Set `AXIAM__AUTH__AT_REST_FORMAT=compat_1_8` on every replica and roll**, so
   that no replica writes the new form any more.
3. **Run `rekey --to-legacy`**, after the roll has finished, in that same
   configuration: it needs `compat_1_8`, so do not override the format. Recreate
   the Compose container first if you have not, or the command still sees the old
   value:

   ```bash
   # Compose
   docker exec axiam-server /usr/local/bin/axiam-server rekey --to-legacy
   # Kubernetes (IMAGE as above)
   kubectl delete job axiam-rekey -n axiam --ignore-not-found
   sed -e "s#image: .*#image: $IMAGE#" -e 's#"--status"#"--to-legacy"#' \
       k8s/server/rekey-job.yml \
     | kubectl apply -f -
   # A plain host: as for `--status` above, with `--to-legacy`.
   ```

4. **Run `rekey --status`** the same way: every count of new-form values must be
   zero. If not, run step 3 again.
5. **Export files** written in the new form are not converted. Wait 24 hours, or
   those users ask for their export again.
6. **Start 1.8** with the same current keys. It ignores the format setting and
   the `_previous` keys.

A database **backup** taken while the new form was being written cannot be read
by 1.8, and `--to-legacy` helps only the live database. Restore it under 1.9 and
do the steps above.

#### If an encryption key leaked

Change it as above without delay. Leaving out `_previous` does not speed this up:
it makes the stored values unreadable. `opaque_session_key` is the exception:
write the new key over it and set no `_previous`, because whoever holds it can
make exchange state the server accepts. The cost is the exchanges of the last two
minutes.

**Re-encrypting does not take back what was read.** Somebody with the old key and
a copy of the database, or of a backup, still has every secret in it. Replace the
secrets themselves: MFA key, have users enrol TOTP again; PKI key, revoke the CAs
and SAML and OpenPGP keys and change webhook, SCIM and SSF credentials; email,
federation and directory keys, change those passwords, client secrets and API
keys at the other end; OPAQUE setup key, treat the tenants' OPAQUE setups as
exposed and have users set new passwords. Until `_previous` is empty, the old key
is still accepted, and until step 8 the server's Vault token can read it. Do not
skip that step.

#### Backups and old keys

A backup holds values under the keys of its day, and `rekey` never touches it.
**Keep every retired key for as long as you keep a backup that needs it**, noted
with the dates it was in use. To restore such a backup, set the old key as
`_previous` (the current key stays), start, and run `rekey`. A backup from before
the switch holds old-form values: restore it with `envelope`, not
`envelope_only`, and run `rekey`. Destroying a leaked key makes the backups that
need it useless too.

### Signed audit log

With a P-384 key in `audit_signing_key_pem` (Vault, a mounted Secret, or
`AXIAM__AUTH__AUDIT_SIGNING_KEY_PEM`), one replica at a time signs the audit rows
in batches every five minutes at most, once a row is five minutes old. Each
tenant, each organization's system log and the system rows without an
organization have a chain of their own. Writing an audit row does not wait for it.

**The key.** `just vault-seed` makes it, also in a Vault that an earlier release
seeded. Without Vault, make one yourself:

```bash
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out audit.pem
openssl pkey -in audit.pem -pubout -out audit.pub.pem
```

The server logs a warning then, because whoever can read the host's configuration
can sign a changed log. It is a key of its own, not the JWT key: that one is
replaced often, and its old public keys are then forgotten on purpose, while an
audit batch has to verify for as long as you keep the log. Keep a copy of the
public key outside AXIAM.

**Verifying.**

- `GET /api/v1/audit-logs/verify` checks the tenant's log, for whoever may read it
  (`audit_logs:list`). `GET /api/v1/audit-logs/system/verify` checks the
  organization's system log (`audit_logs:list_system`, organization principals
  only). Both take `from` and `to`. One call checks at most 2 000 rows or 200
  batches; repeat it with `cursor` set to the answer's `next_cursor` until there is none.
- `axiam-server verify-audit` checks every chain of the datastore, with the
  server's own configuration and beside a running server. Exit code: `0` intact,
  `1` something could not be read, `3` something differs.

| `findings[].kind` | Meaning |
|---|---|
| `row_changed`, `row_deleted`, `row_inserted` | The row in `row_id` was changed, removed or added after its time was signed. |
| `batch_invalid`, `batch_chain_broken`, `batch_missing` | A batch in `audit_signature` was changed, exchanged or removed. |
| `batch_unknown_key` | A batch was signed by a key this server does not have. |

**Not tampering.** An erasure (Art. 17) changes who a row names, and the signature
leaves those fields out. Rows older than the retention window are counted in
`rows_aged_out`; each batch signs how far retention had got, so a younger row
that is missing is reported as deleted.

**What it does not prove.**

- Rows that are not signed yet, counted in `rows_pending`: the last minutes, and
  everything written before you set the key, which is signed as it is found.
- That the newest batches are still there. If somebody removes them, the rest still
  verifies and the rows are signed again as they then are. The server logs the number and digest
  of every batch (`audit batch signed`), and the answer's `head` names the newest:
  keep the log lines, or the heads, outside the datastore and compare.
- Anything against somebody who holds the signing key as well as the datastore.
- Who acted, from which address, on which id: a change to those alone is not seen.

For these, keep shipping the audit log to a write-once store.

**When signing fails.** The job `audit_signing` in `GET /health/jobs` shows it and
the server logs an error. After 30 minutes without a successful pass, every
tenant with a notification rule (`/api/v1/notification-rules`) for
`audit_signing_failed` gets the audit row `tenants.audit_signing_failed`, once a
day. Two causes need you, because the server does not sign on top of a batch it
cannot verify: the public key of a replaced signing key is missing (add it), or
the newest batch of a chain was changed (restore that row from a backup, then
investigate).

**Replacing the key.** Put the old key's public half into
`audit_previous_public_keys_pem`, after those already there, and the new private key into
`audit_signing_key_pem`, in one change, and restart all replicas. Until all have restarted, the old ones report
`batch_unknown_key` and do not sign. Keep each old public key as long as
batches signed by it exist: for the retention window, and for ever where
retention is off. If the old key leaked, its batches prove nothing about changes made after the
leak: compare the heads you kept outside.

### ⚠ Rotating `AXIAM__AUTH__PEPPER`

**Never replace the pepper without setting `AXIAM__AUTH__PEPPER_PREVIOUS`.**
Without it, every password and every client secret stops verifying at once.
With it, both keep working, and each is rewritten under the new pepper when its
owner next uses it. (Up to 1.7 this covered client secrets only: a rotation
there locks out every password account. Upgrade the whole fleet first, and unset
[`AXIAM__AUTH__PASSWORD_HASH_1_7_COMPAT`](#going-back-to-17-password-hashes).)

| Credential | While `PEPPER_PREVIOUS` holds the old value | Rewritten |
|---|---|---|
| Passwords (Argon2id) | Verify, everywhere a password is asked for | At a password sign-in, at a successful gRPC `ValidateCredentials`, and when the user confirms the current password for another change |
| Password history | Reuse of an earlier password is still refused | Never |
| OAuth2 client and service-account secrets | Verify | When the client authenticates |

Directory (LDAP / Active Directory) passwords, federated sign-in and passkeys do
not depend on the pepper. **OPAQUE** sign-in does not either, but the same
account also has a peppered password hash, which is what a password change, an
e-mail change and MFA or passkey changes check. Those follow the table.

#### Procedure

1. **Announce the new pepper.** Skip this step only if the old process has
   stopped before the new one starts: a rolling update runs both for a moment
   even with one replica. Leave
   `AXIAM__AUTH__PEPPER` as it is, set `AXIAM__AUTH__PEPPER_PREVIOUS` to the
   **new** value and roll the fleet. Every replica can now read what the next
   step writes. Without this step, a replica that has not restarted yet refuses
   the right password of a user another replica has already rewritten, and
   counts it towards the account lockout.
2. **Switch.** Set `AXIAM__AUTH__PEPPER` to the new value and
   `AXIAM__AUTH__PEPPER_PREVIOUS` to the old one, **both in one write** (one
   `vault kv patch` with both fields, one edit of the Secret). A replica that
   starts between two writes does not know the old value: it refuses right
   passwords and counts them towards the lockout. Roll the fleet.
3. **Wait** until enough accounts have entered their password. Every stored
   password hash begins with the version of its pepper, so SurrealDB can count
   them:

   ```sql
   SELECT string::split(password_hash, '$')[0] AS version, count() AS accounts
   FROM user WHERE password_hash != '' AND directory_external_id = NONE
     AND (federation_provisioned_at = NONE OR credential_changed_at != NONE)
   GROUP BY version;
   ```

   The version of an account that has just signed in with its password is the
   new one. An empty version is a hash written by 1.7 or earlier, or without a
   pepper. Accounts of a directory, and those an identity provider created and
   that never set a password, are left out: their hash is of a random value and
   needs no rewriting.

   Go by the count, not by the time that has passed. A server that is busy
   hashing leaves a rewrite for the next sign-in. And **signing in with OPAQUE,
   a passkey or an identity provider rewrites nothing**, because the server does
   not see the password: an account that also has a password stays under the old
   version until its owner enters it, for a sign-in or to confirm another
   change. Where OPAQUE is required that is nearly every account. The query
   counts these accounts but cannot tell them from idle ones.
4. **Unset** `AXIAM__AUTH__PEPPER_PREVIOUS`. The password of an account that
   did not enter it since step 2 is refused from then on, and such a client
   needs a new secret ([below](#when-hashes-no-longer-verify)). An owner who
   uses OPAQUE, a passkey or a provider still signs in, but can no longer
   confirm a change of password, e-mail, MFA or passkeys, and each attempt
   counts towards the lockout, which stops OPAQUE sign-in as well. While the
   count is high, leave the value set, or have those users set a new password
   first. Password-history entries under the old pepper stop matching, so those
   passwords can be used again.

Both values can come from the secret provider instead: `auth_pepper` and
`auth_pepper_previous` in Vault or as files (the `env` provider reads the latter
from `AXIAM__AUTH__AUTH_PEPPER_PREVIOUS`). A value in the provider wins over the
environment variable; an empty `auth_pepper_previous` counts as absent.

**Cost.** While `PEPPER_PREVIOUS` is set, every password check runs Argon2id
twice, for known and unknown accounts alike, so that the response time does not
tell them apart. Peak memory does not change, sign-in throughput roughly halves.
Do not leave it set for longer than the rotation needs.

**A leaked pepper.** Rotating protects the hashes written from then on. Whoever
also has a copy of the database can still attack the copied hashes with the old
pepper: if that is possible, make users set new passwords too.

**Adding or removing a pepper.** A release build always has one. A deployment
that starts using one (a debug build) invalidates the hashes made without it;
there is no previous value for "none". In the other direction, unset
`AXIAM__AUTH__PEPPER` and keep the old value in `AXIAM__AUTH__PEPPER_PREVIOUS`
until the hashes are rewritten.

#### When hashes no longer verify

After a pepper was replaced without `PEPPER_PREVIOUS`, or `PEPPER_PREVIOUS` was
unset too early, first **put the old value back** as
`AXIAM__AUTH__PEPPER_PREVIOUS`: the hashes verify again. Do it quickly. Users who
retry a correct password meanwhile count towards the **account lockout**, and a
locked account cannot use OPAQUE sign-in either.

If the old value is lost, each password has to be set again:

- The user completes a password reset by e-mail. This also clears the lockout.
  It does not work for an account whose status is `Locked` or `Inactive`;
  reactivate that account first.
  It needs working e-mail delivery and a **verified** address. An unverified
  account, such as the bootstrap administrator's until it is verified, must
  first request `POST /auth/resend-verification`.
- An account linked to an OpenID Connect or SAML provider cannot use password
  reset; one whose providers are all plain OAuth2 can, once its address is
  verified. A SCIM-managed account can get a new password from a SCIM `PATCH` (refused where OPAQUE is
  required). The `PATCH` does **not** clear a lockout: a locked user is still
  refused until the lock expires, or until an administrator holding
  `users:admin` calls `POST /api/v1/users/{user_id}/unlock`.
- A client secret has to be rotated: only its digest was ever stored.

The AMQP connection string is not itself a `secret.yml` key; it is assembled
from `RABBITMQ_DEFAULT_USER` / `RABBITMQ_DEFAULT_PASS` (see
[`k8s/rabbitmq/secret.yml`](../../k8s/rabbitmq/secret.yml)) into
`AXIAM__AMQP__URL` at the deployment layer (see how
`docker-compose.prod.yml` does this for the Compose path).

## Upgrading from 1.9.0 to 1.10.0

- **Erasure and the audit log.** An Art. 17 erasure now also takes the person's account id, provider subject,
  provider address, directory entry id and sign-in address out of audit rows that name them, and the first
  start of 1.10.0 does so once for accounts erased before (no row is deleted; on a large log with many
  erasures that start takes longer). **Act** if you export or forward audit logs: copies made before keep the
  identifiers. **Act** if you upgrade replica by replica: an erasure that a 1.9.0 replica runs after the
  clean-up leaves them, so stop those replicas first.
- **Account-lock reports and SCIM.** A reported account is pushed to outbound SCIM targets as soon as it is
  locked, and deactivated there. **Act** if a downstream application relied on the account staying active
  until a reviewer had decided.
- **Provisioned attributes.** `PUT /api/v1/users/{id}` now merges `metadata` instead of replacing it: an
  absent key stays, `null` removes it. On their own account a person can no longer write `scim`, `oidc`,
  `federation_config_id`, `external_subject` or `provisioned_by` (ignored), nor change the `username` once the
  tenant has SCIM or a directory (`400`). SCIM compares `userName` without letter case (schema v158) and
  answers `409` for a name another account holds, as username or address. **Act** if a client removes keys by
  leaving them out (send `null`), or lets people rename themselves in such a tenant; and look for accounts
  whose `metadata.scim` or `username` the holder may have set before the upgrade, which are kept as they are.
- **Compressed request bodies are refused.** A REST request whose `Content-Encoding` is not `identity` gets
  `415`. **Act** if a client, a SCIM provider or a gateway in front of AXIAM compresses request bodies:
  turn that off. Responses were not compressed before and are not now.
- **Mail delivery.** The server declares one more queue at its start, `axiam.mail.outbound.deferred`. The
  broker rights of [Securing the broker](#securing-the-broker-amqp-over-tls) (`^axiam\..*`) cover it. **Act**
  if your account is narrower: it needs configure, write and read on the queue, or the server does not start.
  The mail consumer now holds up to 256 unacknowledged messages, whatever `AXIAM__AMQP__PREFETCH_COUNT`
  says, and one SMTP exchange is cut after 60 seconds
  ([Delivery and time limits](../admin/email-delivery.md#delivery-and-time-limits)). Mail order was never
  guaranteed and is less so now.
- **SAML identity providers.** The signed-in link (`POST /api/v1/federation/saml/authn-request` and
  `…/saml/acs`) now takes only the server's own ACS URL or one listed for the provider; another one gets
  `400`. **Act** if an application of yours calls it with its own ACS URL: add that URL, spelled exactly as
  the application sends it, to the provider's `extra_acs_urls` before or right after the upgrade. A response
  whose `Issuer` is not the IdP's entity ID is refused for providers created from now on; existing ones
  accept it and write `federation.saml_issuer_mismatch` (at most one row an hour per provider and kind), and
  this is meant to last one release. **Act:** check `idp_entity_id` of each SAML provider (filled from the
  metadata at its next sign-in), look for that row, then turn `enforce_idp_issuer` on. An assertion with
  several audience restrictions is refused unless each names AXIAM
  ([SAML identity providers](../admin/federation-providers.md#the-saml-identity-providers-entity-id)).
- **Callback URLs of identity providers.** Every OIDC and OAuth2 provider now has a callback URL of its own,
  which ends in the provider's id. Existing providers keep the shared URL and keep working; new ones cannot use
  it. **Act:** move each existing provider
  ([steps](../admin/federation-providers.md#moving-a-provider-from-before-1100-to-its-own-url)): until then a
  provider you federate with can obtain a sign-in code of one that does not send `iss`. **Act** if you have a sign-in page
  or a provisioning script of your own: a provider created since needs its own URL registered after the
  creation, and the callback page has to pass `callback_config_id` and `iss` on. From now on an answer whose
  `iss` is not the provider's issuer, one without `iss` from a provider that announces it, and an ID token for
  several audiences without this client as `azp` are refused. Update every replica before you create or move a
  provider. Schema v156, additive.
- **Back-channel logout.** A relying party with a `backchannel_logout_uri` now gets a logout token wherever a
  session ends, and no longer only after `/oauth2/end_session` and SAML logout:
  [the list](../api/logout.md#when-it-is-sent). **Act** if such an application treats a logout token as the
  user's own click, or if it cannot take one call per session when a large tenant is suspended. SSF
  `session-revoked` events and the revocation feed name each `sid` an application holds besides the
  session's current id, so a session can give several events, and a suspension now sends them too. Schema v161,
  additive.
- **Four-eyes reactor.** `grant.pre_assign` is now also asked before a permission is granted to a role, before
  somebody joins a group that holds a role (REST, SCIM, directory sign-in and sync), before a role's `is_global`
  changes and before a deny is removed. **Act** if a reactor is registered on it: make it read the new values of
  `grantee_kind` and refuse those it does not know
  ([payloads](../admin/reactors.md#what-grantpre_assign-asks-about)), and expect more questions, one per user
  and group where the directory maps groups. Without such a reactor nothing changes.
- **Limits on authorization checks.** An `action` or `scope` is at most 256 bytes and a batch check holds at most
  100 items (REST `400`, gRPC `INVALID_ARGUMENT`, AMQP a signed refusal). Permissions and scopes can no longer be
  given a longer name. A message above 64 KiB on `axiam.authz.request` or `axiam.audit.events` is dead-lettered
  unread. **Act** if a caller batches more than 100 checks (split the list), if the log says at start that a stored
  name `is longer than the limit` (rename it, and update the callers that send it), or if you publish audit events
  with very large `metadata` (watch `axiam.audit.events.dlq`).
- **Replayed refresh tokens of devices.** A refresh token of a device grant that is used a second time now ends
  that device's grant, as it ends the session of a browser sign-in, and the audit row says `revoked_family`. Two
  overlapping uses of any refresh token count as well. For tokens from before the upgrade a replay ends all grants
  that the same user gave the same client's devices before it
  ([details](#refresh-token-replay-revokes-the-session-g-c-818)). Adds schema v157. **Act** if a device
  application refreshes from several places at once, or if an alert matches the values of `response`. While both
  versions run side by side, a token that a 1.9.0 replica rotated counts as one from before the upgrade.
- **Withdrawn consent ends an application's access.** An application that registered itself (DCR, CIMD) needs the
  user's consent on record at every code and refresh grant. One whose consent was withdrawn before the upgrade is
  refused at its next refresh (`invalid_grant`); one whose consent is on record goes on. An access token already
  issued works until it expires. Adds schema v162. Clients an administrator created are not affected. **Act** if you
  gave the CIBA grant to an application that registered itself: a refresh token it got from CIBA before the upgrade,
  or that a 1.9.0 replica rotated meanwhile, cannot be told from one of a sign-in and is refused once, unless the
  user also has a consent on record; the user approves a new request.
- **Notification rules fire for more acts.** `login_failure` now covers OPAQUE, MFA, passkey, certificate,
  federated and native sign-ins; `role_assigned` and `role_unassigned` cover grants to groups and service
  accounts and group membership, over REST and SCIM. **Act** if a `role_assigned` rule goes to people who
  expect direct user grants only, or if your SCIM provider writes many memberships: each rule's window bounds
  the mail. The audit rows of those sign-ins and of SCIM group writes with a provisioning token move from the
  system log to the tenant's log ([which acts raise what](../admin/README.md#which-acts-raise-a-notification)).
- **Directory accounts and the first factor — act** if you use the LDAP /
  Active Directory source. Registering a passkey or confirming a TOTP
  authenticator now needs `current_password`, the directory password, also for
  the account's first factor: missing is `400`, wrong is `401` and counts
  toward the lockout. While the directory is unreachable the enrolment answers
  `401`. A client or SDK integration that enrolled directory users without it
  must ask for the password. Forced enrolment through the setup token is
  unchanged. Factors enrolled before the upgrade stay: **check** the passkeys of
  directory accounts if you suspect a session was stolen.
- **Cache invalidations between replicas.** Only with `AXIAM__AUTHZ__DECISION_CACHE_BROADCAST_ENABLED=true`. They are
  signed with a server-only key, and one from a replica whose clock differs is applied instead of dropped. During a
  rolling upgrade a 1.9.0 replica understands those of 1.10.0. A 1.10.0 replica cannot tell those of 1.9.0 from a
  tenant's own producer, so each empties its cache, the heartbeats every 10 seconds included: nothing stale is served,
  its authorization checks read the database more often, and it logs `AuthZ cache invalidation NOT VERIFIED` with
  `reason=TenantKey` until the last 1.9.0 replica is gone. **Act** if that line goes on afterwards: a producer with
  publish rights on `axiam.authz.cache.invalidate` sends them, or the replicas have different
  `AXIAM__AMQP__SIGNING_KEY` values.
- **CIBA hints that are addresses.** A `login_hint` with an `@` is looked up as an email address only, and finds an
  account only if the address is verified or an administrator, SCIM or the directory assigned it
  ([who vouches](#who-vouches-for-an-email-address)); otherwise the request expires like one for an unknown person.
  **Act** if a CIBA client sends usernames that look like an address but are not the account's own one (a user
  principal name, for example), or names people who signed up or came through an identity provider and never
  verified their address: let it send the confirmed address, a username without an `@`, or an `id_token_hint`.
  gRPC `GetUserInfo` and `GetUser` return the new field `email_verified`. **Act** if a service recognises people by
  the address it gets there: accept it only when that field is true.
- **SAML documents.** A metadata document or message with more than 256 attributes on one XML element is refused,
  and so is identity-provider metadata that is not well-formed (an unquoted attribute value, a `<` inside a tag,
  a control character), which was read until now when no metadata signing certificate was set. **Act** if a
  SAML sign-in fails because "metadata is not well-formed UTF-8 XML": have the provider correct its document.
- **Token signatures: ES384 beside EdDSA.** AXIAM keeps signing with your Ed25519 key, with the same key id, and
  discovery keeps saying `["EdDSA"]` for ID tokens. `ES384` is added to the algorithms accepted for client
  assertions, DPoP proofs and signed CIBA requests. Adds schema v163. **Act** if you register a client's `jwks`
  with a `use` other than `sig`, or `key_ops` without `verify`: such a key no longer verifies an assertion or a
  CIBA request, and the client cannot authenticate until you register a signing key. **Act** if applications
  register themselves with `id_token_signed_response_alg` (DCR, CIMD) and expect it to be ignored: a value a
  configured key signs now takes effect, and any other, such as `RS256`, is still ignored. Before you use a P-384
  key, read
  [Signing with ES384](#signing-with-es384): all replicas must run 1.10.0, and your verifiers must accept ES384.
- **Stored settings take effect.** The token, MFA challenge, email verification and certificate settings of
  organizations and tenants now apply. A setting only shortens the deployment's `AXIAM__AUTH__*` value. An
  organization that has saved no settings gets the deployment's own lifetimes and grace period, and for
  certificates 365 days by default and 730 at most. The two switches (`email_verification_required`,
  `admin_notifications_enabled`) are set to `true` once (schema v164). The first-run bootstrap stored the
  built-in 900 s, 30 days, 300 s and 24 h whatever your server was configured with. So once, at this upgrade
  (schema v168), an organization whose settings were never saved again and still hold exactly those four takes
  your `AXIAM__AUTH__*` values where they are higher. **Act** if you raised
  `AXIAM__AUTH__ACCESS_TOKEN_LIFETIME_SECS`, `..._REFRESH_TOKEN_LIFETIME_SECS`,
  `..._MFA_CHALLENGE_LIFETIME_SECS` or `..._EMAIL_VERIFICATION_GRACE_PERIOD_HOURS` above 900, 2592000, 300 or
  24 and an organization's settings were saved more than once, for any reason, or hold another value in one of
  the four: what is stored now applies, and unverified accounts older than the stored grace period can no longer
  sign in with a password. Enter your values in the organization settings, before or right after the upgrade.
  If you chose exactly those four built-in values in the only save, and your server values are higher, save them
  again after the upgrade. **Act** too if a tenant's
  `max_certificate_validity_days` metadata is above 730, or if organization or tenant settings hold short
  values that you never expected to apply: check them first.

- **Replayed codes.** A replayed authorization code now also ends a console session that was refreshed since the
  code was issued, with the refresh tokens of every application signed in through it, and their back-channel
  logouts are sent. A redeemed device code that comes again writes one audit row, `oauth2.device_code_replayed`
  ([what it means](../api/device-flow.md#a-device-code-used-twice)). Adds schema v165. **Act** if an application
  of yours sends a code twice, for example after a timeout: its users are now signed out every time. **Act** if
  an alert matches every `oauth2.*_replayed` action: a device that lost the answer to its last poll causes this
  row too.
- **Expired CAs of client certificates.** A client certificate is refused, by the REST and the gRPC listener, once
  an intermediate on its path or the CA in the client trust bundle has expired. Until now an expired CA in a
  bundle of your own stayed trusted until you took it out; a CA flagged in AXIAM already left the set by itself.
  **Act** if you set `AXIAM__SERVER__TLS__CLIENT_CA_PATH` or `AXIAM__GRPC_TLS_CLIENT_CA_PATH` to a bundle of your
  own: check the `notAfter` of each CA in it, and add a renewed certificate before the old one expires. A
  connection opened under the old one has to be opened again when that expires.
- **Rate limits.** An IPv6 client is now counted by its /64, on REST and gRPC (an IPv4-mapped address as its IPv4 one); audit rows and logs keep the full address. `verify-email`, `resend-verification` and `reset/confirm` are limited at `PASSWORD_RESET_PER_MIN`, `/api/v1/admin/bootstrap` at `REGISTER_PER_MIN`, `/oauth2/userinfo` at `INTROSPECT_PER_MIN`, each per address, and the per-address limit of `/oauth2/par` now holds across replicas. With `AXIAM__RATE_LIMIT__KEY` set to `client_id` or `ip_client_id` (also by the `gateway` and `mesh` profiles), one address gets at most ten times the limit of `/oauth2/token`, `revoke`, `introspect` and `bc-authorize`. `/ready` and `/oauth2/revocations` answer from a value at most one second old. **Act** if many users or clients reach one of these routes from a single address (a proxy that is not counted by `AXIAM__RATE_LIMIT__TRUSTED_HOPS`, an application polling UserInfo, a gateway): raise the limit named above.
- **Hash permits and hung-up clients.** A permit now stays taken until its password or key work has ended, also when
  the client has gone, so a flood of aborted requests is answered `503` instead of running beyond the bound. **Act**
  if you see more `503`s: review `AXIAM__AUTH__MAX_CONCURRENT_HASHES` and the memory limit.
- **Broker connection.** The reactors' reply queue is named `axiam.reactor.replies.<uuid>` instead of `amq.gen-…`.
  The server now ends with exit code 1 when its AMQP client library has locked up after a silent network cut; until now
  it kept running with all AMQP work stopped. **Act** if the broker account has narrower rights than the
  [documented ones](#the-rights-of-the-broker-account): it needs `configure`, `write` and `read` on
  `^axiam\.reactor\.replies\..*`. **Act** if nothing restarts the process when it ends.
- **More acts raise notifications.** A password refused over gRPC `ValidateCredentials` is a `login_failure`,
  SCIM user writes raise `user_created`, `user_updated` and `user_deleted`, and registering or removing a
  factor (an MFA reset included) raises `mfa_enrollment_changed`. The audit rows of SCIM user writes with a
  provisioning token move from the system log to the tenant's log. **Act** if such a rule goes to people who do
  not expect provisioning or self-service changes: a SCIM sync raises `user_updated` for each write, bounded by
  the rule's window.
- **Four-eyes approval of renames and moves.** Where a reactor intercepts `grant.pre_assign`, it is now also asked
  before the `action` of a permission, the parent of a resource or the name of a scope changes (`grantee_kind`
  `permission_action`, `resource_parent`, `scope_name`). **Act** if you have such a reactor: a strict one refuses
  these changes until it knows the values ([What `grant.pre_assign` asks about](../admin/reactors.md#what-grantpre_assign-asks-about)).
- **The audit log is signed.** With a P-384 key in `audit_signing_key_pem`, the server signs the audit log every
  five minutes and can say which row was changed, deleted or inserted since. Adds schema v166 and the optional
  notification event `audit_signing_failed`. Without the key nothing changes. **Act** to use it: with Vault, run
  `just vault-seed` again, which adds the missing key and changes no other, and restart; without Vault, set
  `AXIAM__AUTH__AUDIT_SIGNING_KEY_PEM`. The first pass signs the rows you already have. Read
  [Signed audit log](#signed-audit-log) for what the signatures do not prove.
- **CIBA hint limit.** An email address in `login_hint` is counted without regard to letter case, so `a@x` and `A@x`
  share one `AXIAM__RATE_LIMIT__BC_AUTHORIZE_PER_HINT` allowance. **Act** if a client or a test suite relied on the
  spellings being counted apart.
- **Erased ids in audit actions.** An erasure now also replaces the person's id in the path that a request row's
  `action` holds by the nil UUID, and the first start of 1.10.0 does so once for accounts erased before (schema
  v167; signatures stay valid). That start reads the whole audit log once, if anyone was ever erased: measured
  about 3 s per 100,000 rows (15 s for 500,000) against SurrealDB 4.1.5 on RocksDB, so some five minutes for ten
  million. A start that is cut goes on where it stopped. Each later erasure reads the log once as well.
  **Act** on a log of several million rows: allow for it in your startup probe (the shipped one allows ten
  minutes), and stop 1.9.0 replicas first. Copies exported or forwarded earlier keep the ids.
- **Namespace declarations in SAML documents.** A metadata document or message with more than 128 `xmlns`
  declarations in scope at one point is refused, with the same message as one with too many attributes on an
  element. Real ones have about ten. **Act** if a provider's or application's document is refused with "too many
  attributes" though no element has 256: have it declare each namespace once, near the root.
- **Request deadline, directory identifiers, dangling resource ids.** A REST request still running after 300 s is
  answered `503` with the HTTP database engine too (`AXIAM__DB__HTTP_REQUEST_DEADLINE_SECS`; `0` restores no bound).
  A free-text directory identifier that differs from the stored one only in case is now another entry. Assigning a
  role or creating a scope on a resource id the tenant does not have is `404`; a role at `/network` or one of its two
  branches can be assigned before the first segment exists. **Act** if a request of yours
  legitimately runs longer than five minutes, if your directory's identifier attribute is free text and changed its
  case (link those accounts again), or if automation sends resource ids that do not exist. Set `host:port` entries
  in `AXIAM__PKI__SSRF_ALLOWED_HOSTS` only once every replica runs 1.10.0: an older one refuses the host.
- **One account per person in token exchange.** The exchange of a partner's token now reads the subject through the
  provider's `external_subject` mapping, as sign-in does, and no longer uses the accounts it had made under the raw
  `sub`. It also refuses a token addressed to a login client of the provider that does not say it is an access token,
  even where that client is in `accepted_audiences`. Providers without such a mapping and with an audience of their
  own see no change. **Act** if a provider has both that mapping and token exchange: see
  [below](#accounts-that-token-exchange-made-beside-a-mapping). **Act** if `accepted_audiences` names a login
  client: [have the access tokens marked or issued for an API](../api/federated-token-exchange.md#why-there-is-no-accept-any-audience).
- **Usernames that read as addresses.** A write that makes a username another account's e-mail address, or an
  address another account's username, is answered `409` (update, creation, SCIM).
  Existing collisions stay. A username with `@` is now left out of `preferred_username` (ID token, UserInfo,
  gRPC) and the SAML `username` attribute, and outbound SCIM stops sending it as `userName`, unless it is the
  account's own verified or assigned address or the directory or SCIM manages the account. This also covers such
  names an administrator set, and unverified ones from social or SAML sign-in, because nothing records who chose a
  username. **Act** if a relying party or SAML service provider reads such a username: let the person verify the
  address, or map another attribute (`sub`, `email`). **Act** if a downstream application matches SCIM accounts on
  `userName`: new ones for such a person carry the AXIAM user id.
- **Sessions and OAuth2.** Deleting an organization needs a console sign-in (`403` otherwise). gRPC `GetUser` and
  `ReactorAdminService` refuse a user token narrowed to `axiam:m2m`. A self-registered application asks for
  consent once more when it names a `resource`; consents on record keep covering requests without one. Synced
  passkeys report `amr` `swk`. The bootstrap password must meet the default policy (15 characters, upper case,
  lower case, digit). **Act** if a script deletes organizations or calls those gRPC methods with such a token
  (use a console sign-in or a service account), if a relying party requires `amr` `hwk` for a passkey, if a
  provider's `allowed_algorithms` holds a misspelt name (the next update of that field must correct it), if
  your bootstrap automation uses a weaker password, or if you record consent from a page of your own (send
  the request's `resource` with it, or the authorization is refused). Optional, off by default:
  `AXIAM__AUTH__PRIVATE_KEY_JWT_ISSUER_AUDIENCE_ONLY` (client assertions name the issuer only, RFC 7523bis) and
  `AXIAM__AUTH__REQUIRE_NATIVE_LINK_STATE` (the native federation link requires `state`).
- **Four-eyes approval before a denied scope goes.** Where a reactor intercepts `grant.pre_assign`, it is now also
  asked before a scope is deleted that a role denies something for, also together with its resource
  (`grantee_kind` `deny_removal`, `removed` `scope`). **Act** if you have such a reactor and UMA resource servers: a
  server that drops such a scope from its resource set, or deletes the set, can now get a `403` or a `409`, and the
  question names it in `client_id`, with no `actor_id`.
- **Factors removed with something else.** `mfa_enrollment_changed` is also raised when the "this wasn't me" link
  after an address change, or linking an account to the directory, takes a factor from an account. The audit row of
  a link that was accepted moves from the system log to the tenant's log. **Act** if you look for
  `POST /api/v1/auth/email-change/report` in the system log.
- **Single use and simultaneous requests.** The server writes the row of an audit event from `axiam.audit.events`
  and the event's nonce together. So a dead-lettered event whose row could not be written can be moved back to
  the queue within `AXIAM__AMQP__REPLAY_SKEW_SECS`, and a redelivered event is recorded once. An update of a reactor
  that loses five times in a row to other updates of it answers `503`; send it again. At `/oauth2/token` a wrong client
  credential is now answered before a replayed DPoP proof. Adds schema v169. **Act** if something of yours removes
  second factors in parallel: the last one is always refused, and MFA is switched off only by `reset-mfa`.
- **Mail templates, webhook URLs and `5f00::/16`.** A save of a mail template that carries a link refuses event handler attributes, links other than `https`, `http` and `mailto`, and `{{action_url}}` in text with only a comment or an inline tag between it and other text. Templates stored before the upgrade are still sent and are refused only at their next save. A webhook URL that is an address literal is now checked by the delivery guard's rule, so more special-purpose addresses are refused, and `5f00::/16` counts as not global for every outbound connection. **Act** if you keep templates in automation (re-save them to see that they pass), or if a receiver is reached at a `5f00::/16` address (list its host in `AXIAM__PKI__SSRF_ALLOWED_HOSTS`).
- **Container files in Compose.** The Compose files mount the single TLS files a container reads, no longer
  `docker/.secrets/broker-tls` and `vault-tls` as directories, which also held the CA keys. **Act** if you keep
  other files there that a container reads (a client certificate for the broker, say): mount them in your own
  override. Every mounted file must exist before `up`, or Docker creates a directory in its place.
- **Compose network and trusted proxies.** The frontend and the network gateway have fixed addresses
  (`172.28.80.10`, `172.28.80.1`), and `just prod-up-security` trusts `X-Forwarded-For` from those two, not
  from the whole `/24`. **Act** if you set `AXIAM_NETWORK_SUBNET`: set `AXIAM_NETWORK_IP_RANGE`,
  `AXIAM_NETWORK_GATEWAY` and `AXIAM_FRONTEND_IP` with it. **Act** if another container of yours is a proxy in
  front of the server: name it in `AXIAM_TRUSTED_PROXIES`. Compose recreates the network for the new settings;
  if yours does not, run `just prod-down` first (volumes stay).
- **Kubernetes broker.** The RabbitMQ StatefulSet takes its TLS listener from the new `rabbitmq-tls` ConfigMap.
  The former `RABBITMQ_SERVER_ADDITIONAL_ERL_ARGS` stopped the broker at boot. The server's egress policy now
  also excludes `127.0.0.0/8` and `169.254.0.0/16` from its HTTPS rule. **Act** if you patched either in an
  overlay of your own.
- **Raspberry Pi overlay.** It no longer pins `1.0.0-beta15` and SurrealDB 3.3.4: it deploys the versions of the
  checkout. **Act** if your Pi runs from this overlay: its datastore is SurrealDB 3, so first follow "Upgrading a
  SurrealDB 3 datastore" under the production deployment's SurrealDB notes, above. That upgrade of the data is
  one-way.
- **axiam.tech VM.** `install.sh` deploys only images whose cosign signature names `release.yml` at the
  release's tag, by digest, and checks that the signed tag object carries the tag's name. It fetches cosign from
  GitHub and Sigstore's trust root. `restore` and `rollback-stack` now keep only the two newest `replaced-*`
  copies. **Act** if `install.env` names an `AXIAM_IMAGE_TAG` other than `AXIAM_TAG` without its `v`, which is
  now refused, or if the VM's outbound traffic is filtered.
- **OpenTofu state encryption (Raspberry Pi).** The block that was documented could not be enabled. **Act** if
  you want the state encrypted: follow `docs/deployment/rpi5-k3s.md` §6.3 (`TF_VAR_state_passphrase`;
  `TOFU_ENCRYPTION_PASSPHRASE` is not read).
- **Audit rows under load.** Anonymous `401` and `404` rows that record no decision now have a small queue of
  their own; under load they are dropped first, counted in `GET /health/jobs`
  `request_audit.anonymous_dropped` and not written to the dead-letter file. With `AXIAM__AUDIT__MINIMISE`, a
  dead-letter line now holds the shortened address. **Act** if an alert or report counts every `401`/`404` row,
  or if you replay [dead-letter lines](#the-audit-dead-letter-file) written before the upgrade with
  minimisation on: they hold full addresses.
- **CAs, leaves and trust anchors.** Revoking an organization CA, or its expiry, now also stops its tenants' signing
  CAs: they issue nothing, and their certificates no longer authenticate at the token endpoint. A leaf that differs
  from what was asked for is not stored. This stops an imported CA whose name repeats a part, such as the
  `DC=corp, DC=example` of many Microsoft CAs, or has several values in one part: the signing library cannot write
  that name, so what AXIAM signed under it named another issuer, which TLS clients refuse. Issue from a CA with a
  plain name, or keep that CA's key in Vault. An organization may have 32 CAs flagged as mTLS trust anchors; those above the bound stay trusted, but
  no other can be flagged. New organization roots carry a path length of one; existing ones are unchanged and nothing
  is reissued. With `CLIENT_AUTH=off` and `CLIENT_CA_PATH` set, flagging a CA makes the listener trust that bundle,
  not the flagged CA. **Act** if tenants still use certificates below a revoked or expired organization CA, if a
  request is signed with RSA and SHA-1 (sign it with SHA-256), or if a device's CA signs with SHA-1 (issue a new
  chain).
- **Licence notices.** The images carry their notices in `/usr/share/licenses/axiam-server/` and
  `/usr/share/licenses/axiam-frontend/`, and `axiam-server-<arch>-linux.tar.gz` now holds them beside the binary.
  The label `org.opencontainers.image.licenses` is an SPDX expression of everything in the image, no longer only
  `Apache-2.0`. **Act** if a script expects one file in the tarball or compares the label.
- **A second factor for changes of sign-in factors.** An account that has an authenticator app, a passkey or a
  security key proves it as well, beside the password, to add, replace or remove a factor and to link or unlink a
  provider. A client that does not send `factor_proof` yet gets `403` `step_up_required` with `reason_code`
  `second_factor` and a message it can show. A person who lost the only factor asks an administrator for a reset.
  Each such change is mailed (new template kind `sign_in_factor_changed`, schema v170) and ends the account's other
  sessions and refresh tokens; removing a provider link ends them too. **Act** if you have your own client for
  these requests ([what to send](../api/federation-account-linking.md#a-second-factor-as-well)), and tell your help
  desk who may reset MFA. A mail consumer of an earlier release does not know the new kind: upgrade every replica.
- **Rate limits in memory hold for the whole server.** Each HTTP worker thread counted for itself, so that where only
  this layer counts a caller could reach the configured limit once per thread. All threads now share one count.
  **Act** if you run with `AXIAM__RATE_LIMIT__SHARED=off` and callers came near the old, higher ceiling: raise the limits of
  the routes concerned.
- **Tenant settings saved in the console.** Saving the **Settings** page or a tenant's security overrides no
  longer drops stored overrides the form does not show. **Act** if you set overrides over the API and have since
  saved them in the console: compare `GET /api/v1/tenants/{tenant_id}/settings` with what you meant to set, above
  all `webauthn_user_verification`, `sensitive_scopes_enabled`, `refresh_reuse_response` and the lockout backoff.
- **Mailed links carry their token in the fragment.** Password reset and email verification links are now
  `…?tenant_id=…#token=…`; links mailed before still work, and custom mail templates need no change. The console's
  access log records no query string or `Referer`. **Act** if a page of your own serves `/auth/reset-password` or
  `/auth/verify-email` and reads `?token=`, and give your ingress the log format described under the Kubernetes files.
- **Approval pages name the service.** The device and CIBA approval pages show the `resource` a request asks for.
  The API answers behind them gain an optional `resource` field; **Act** if your own approval client should show it.
- **Encrypted values of new installations.** A database that 1.10.0 creates runs
  `AXIAM__AUTH__AT_REST_FORMAT=envelope_only` unless the setting says otherwise; an upgraded one keeps
  `compat_1_8`. The shipped Compose files now pass the variable empty instead of `compat_1_8`. **Act** if your
  own automation restores an older database into a freshly started deployment, or installs 1.10.0 and expects
  to go back to 1.9: set the variable ([Encryption at rest](#encryption-at-rest-the-new-format-and-its-keys)).
- **Retired JWT keys and ID token hints.** After `AXIAM__AUTH__JWT_PREVIOUS_KEYS_UNTIL` an `id_token_hint`
  signed with a previous key is no longer read (end session then asks the browser's cookie; CIBA refuses the
  hint). **Act** if relying parties keep ID tokens for a long time: choose a later date, or none.
- **Vault seeder.** `just vault-seed` writes nothing when nothing is missing, and stops where the latest
  version of the secret was deleted instead of minting new keys. **Act** if a script relied on `vault kv
  delete` followed by a re-seed to reset a test deployment: use `vault kv metadata delete`.
- **Password rules.** A new password needs at least 15 characters wherever the tenant does not enforce MFA
  (`mfa_enforced`); a stored `min_length` below that counts as 15 there, a higher one stays, and nothing is
  rewritten. Passwords already set keep signing in. Administrator creates, SCIM writes and bootstrap now follow
  the tenant's whole policy. 100 failed password attempts in a row disable the password: passkeys, provider
  sign-in and the password reset keep working, `/unlock` re-enables the password, the audit log gets
  `login.password_disabled` and `account_locked` rules fire. Setting `Locked` accounts to another status needs
  `users:admin`. **Act** if a script, provisioning system or bootstrap sets passwords shorter than 15, and make
  sure administrators have a passkey, or working mail and a verified address (the reset needs both). For a sole
  administrator with neither, see [the administrator guide](../admin/README.md#password-disabled-after-100-failed-attempts).
- **SDKs (contract 1.77).** 1.10.0 implements contract 1.77; an SDK built against 1.76 keeps working, except that it
  refuses tokens signed with `ES384`, which a deployment gets only by configuring it. **Act** when you upgrade an SDK
  to the release that implements 1.77: it refuses a base URL with `http` unless the host is a loopback address, with
  no setting to change that, and a guard declared on a type also covers the types derived from it
  ([§34.21](../../sdks/CONTRACT.md)).

### Who vouches for an email address

1.10.0 records who wrote the address of each account (schema v153 and v154). It
passes an address on in the SAML `NameID` and `email` attribute, in security
events (SSF) and in outbound SCIM, and sends the CIBA approval mail to it, only
if the address is verified or an administrator, SCIM or the directory wrote it.
An address that the account's holder entered waits for its verification, for
administrators too.

The first start reads the audit log to sort the existing accounts:

- An account whose holder demonstrably changed the address, and has not verified
  it since, must verify it. The server logs each one as a warning with its tenant
  and user id. **Check** that list: these people cannot sign on to a SAML service
  provider that identifies them by email until they open the verification mail.
  They can request it from their profile page. If an administrator has set the
  address since, or the directory maintains it, the log does not show that: write
  another address and then the right one, or let the holder verify it.
- Every other account counts as vouched for and works as before.

The log shows less than one might expect, so **check** suspicious accounts yourself:

- **A change older than your audit retention is not detected.** The rows that
  would show it are gone. If you prune the audit log, treat the result as covering
  the retention period only.
- The row that proves a change is the notice to the previous address
  (`account.email_change_notice_sent`). It exists since 1.7.0 and only for a
  previous address that was verified. A change without one is not detected.
- The ordinary row of a `PUT /api/v1/users/{id}` does not say which fields
  changed. The server logs how many active accounts updated their own record
  without a notice, so that you know how much is open.

An address is now unique in a tenant whatever its letter case. Accounts that
already share one do not stop the upgrade: the server logs them, each keeps its
address and is found by its exact spelling only, and nobody else can take it.
**Act** on them by changing the address of all but one.

A client that writes addresses over REST or SCIM can now get `400` for a
malformed one or one with spaces around it, and `409` for one that is taken in
another letter case.

While both versions run side by side, an address that a 1.9.0 replica writes
carries no record. It is held back until it is verified or written again.

### Accounts that token exchange made beside a mapping

This concerns only providers with token exchange whose `attribute_map` takes `external_subject` from a claim other
than `sub`. Up to 1.9.0 a browser sign-in linked a person under that claim and the exchange under the raw `sub`, so
with `jit_provision` one person could have two accounts. From 1.10.0 both use the mapped subject. There is no data
migration, and AXIAM neither merges nor links anything.

What a person meets in a token exchange after the upgrade:

| Their accounts | Result |
|---|---|
| One that sign-in uses | The exchange uses it. Before, it was refused or made a second account |
| Both | The exchange uses the one that sign-in uses, **with the rights of that account**. What was assigned to the other one no longer counts |
| Only one that an earlier exchange made | Refused (`invalid_grant`), and no further account is made, until the old account is deleted or the person has signed in once |
| One made by an earlier exchange and since disabled or locked | Refused, as before, until it is deleted |
| Any, but the access token lacks the mapped claim | Refused |

Before the upgrade, check that the partner's **access** tokens carry the mapped claim. Afterwards, look for the audit
rows `federation.duplicate_account` (and the same warning in the server log): one appears when a person with an old
account exchanges a token. It names the old account (`user_id`), its link (`federation_link_id`) and the account in
use (`existing_user_id`). Give the account in use the roles it should have, then delete the old one. The old accounts
are named `federated-<provider id>-<sub>`. To list them all at once, search the users for `federated-<provider id>-`;
an account that carries `metadata.external_subject_claim` was made by 1.10.0 and is in order.

Links that sign-in made keep working. Two cases are refused, because the stored data cannot tell whose account it is:

- Somebody signs in whose mapped subject equals the raw `sub` under which an old account is linked. The sign-in is
  answered with `409` and a warning in the log. Delete the old account.
- A person whose provider sends neither a name nor an address has an account that looks like one of the exchange's.
  They go on signing in, but a token exchange is refused (`reason` `subject_conflict` in the log). When you have
  checked that the account is theirs, set its `metadata.external_subject_claim` to the name of the mapped claim. If
  the provider starts to send a name or an address, their sign-in needs this too.

In a rolling upgrade a replica of 1.9.0 still uses the raw `sub` and can make another such account. It is reported
like the others.

AXIAM recognises an old account by its name, and only while the provider has `accepted_audiences`. Deal with these
accounts before you rename them or empty that list. One that somebody has renamed, or that a `user.pre_create` reactor
named, is neither reported nor refused: find it by `metadata.provisioned_by` `oidc_federation` and a
`metadata.external_subject` that is a raw `sub`.

### Expired client certificates

Where a listener asks for client certificates, an expired one no longer gets in
by resuming a TLS session or by keeping a connection open. The REST listener
answers `401` and closes the connection; the gRPC listener closes a new
connection and answers `UNAUTHENTICATED` on an open one. A client that renews
its certificate has to open a new connection with the new one, which also means
building a new gRPC channel.

### Audit rows are in the log of the tenant acted on

Two kinds of request used to be recorded in the wrong tenant's audit log:

- What an organization administrator or service account does in a tenant with
  `X-Axiam-Tenant` is now in **that tenant's** log, no longer in the
  organization tenant's. `metadata.actor_tenant_id` names the organization
  tenant.
- A sign-in or a password reset for one tenant is in that tenant's log, also when
  the browser still sends the token of another one. Such a row has no actor and
  `authenticated: false`, and `metadata.unrelated_token` says that a token came
  along, with its subject if that is in the same organization.

**Act** if you export or watch only the organization tenant's audit log: read
the logs of the tenants too. **Check** the notification rules: a rule in a
tenant now fires for what organization administrators do there, and the
organization tenant's rules no longer do. Create the rule in each tenant where
you need it. Rows written before the upgrade stay where they are. While both
versions run side by side, each replica writes by its own rule.

### Grants whose session has ended

An authorization code or a CIBA approval is redeemed only while the session it
was given in is live. 1.10.0 records that session's lineage with the grant;
grants that 1.9.0 wrote are looked up instead, so none has to be repeated. An
MFA reset, or any other revocation of all of a user's sessions, also voids the
user's approved device grants, and suspending a tenant voids its device grants
and sign-in handoff codes.

**Check** that an application which signs the user out during its own sign-in
handles `invalid_grant`: it has to start a new authorization.

While both versions run side by side, a 1.9.0 replica still redeems without this
check.

## Upgrading from 1.8.0 to 1.9.0

1.9.0 migrates the schema (v146 to v152) at its first start, adds optional
settings and implements contract 1.76. Take the usual backup, then read the
[upgrade notes](../../claude_dev/release-1.9.0-upgrade-notes.md): they say for each
change who is affected and what to do. From an older release, read
[Upgrading from 1.7.1 to 1.8.0](#upgrading-from-171-to-180) first.

The shipped Compose files and the Kubernetes StatefulSet now run SurrealDB
4.1.5 instead of 4.0.0. It opens a 4.0.0 `surrealkv` datastore as it is, with no
flag and no export. **Take the backup before** the database restarts: the first
start marks the datastore as 4.1.5, and SurrealDB does not support going back to
an older release on the same files. If you pin the image yourself, move it to 4.1.5.

Two answers of the OAuth2 endpoints changed:

- **Sign-out can ask the person to confirm.** `/oauth2/end_session` used to end
  the browser's session without a question. It now asks "Do you want to sign
  out?" when the request has no valid `id_token_hint` for that session and the
  session is still live. **Act** if an application must sign people out without
  a question: send the `id_token_hint`. The SDKs' `logout_url` does. The
  endpoint now always answers an accepted request with a `302` to
  `/oauth2/authorize/logout`, and the person's answer is a `POST` to that path: a
  proxy that lists the allowed methods has to let it through. See
  [logout.md](../api/logout.md#when-the-person-is-asked).
- **A request that skipped PAR comes back to the client.** An authorization
  request that a `require_par` client did not push is refused at the client's
  registered `redirect_uri` with `error=invalid_request`, no longer on AXIAM's
  own error page. **Check** that the application's callback handles an error
  response.

While both versions run side by side, a confirmed sign-out can fail once: a 1.8.0
replica does not accept the `POST`. The person can sign out again.

## Upgrading from 1.7.1 to 1.8.0

1.8.0 closes the hardening list left by the 2026-12-16 security audit
([plan and execution record](../../claude_dev/security-next-round-plan.md)). Read
the four steps below first. The [list by area](#what-changes-by-area) explains
each change once; the entries marked **act** need something from you, and those
marked **check** may, depending on your setup. From a release older than 1.7.1,
read the [section on 1.7.0](#upgrading-to-the-release-with-the-2026-12-security-audit-fixes)
first.

### Before the upgrade

1. **Take a backup** of the datastore and of the secret store.
2. **Keep the way back open.** Set `AXIAM__AUTH__PASSWORD_HASH_1_7_COMPAT=true`
   for the first 1.8 replica. Without it, whoever signs in with a password or
   sets one on 1.8 is locked out on 1.7, password reset included, and gets an
   error from every replica that still runs 1.7 during the rollout. See
   [Going back to 1.7](#going-back-to-17-password-hashes).
3. **Set `AXIAM__AMQP__AUTHZ_REPLY_QUEUES`** if anything but an AXIAM SDK asks for
   decisions over AMQP with a fixed reply queue (H-034). 1.7 ignores it.
4. **Set `AXIAM__DEPLOYMENT_OPERATORS`** if you will create organizations: a
   deployment set up before 1.8 does not know its bootstrap account (H-105).
5. **Look at your reactors** (H-152, PC-1): they are asked on more occasions, and a
   `fail_closed` one that is down stops more than before.
6. **Look at your scripts** for the answers that changed: role removal (S2-R6),
   user status (S1-status), certificate requests and CA import (PKI below),
   `private_key_jwt` audiences (H-014).
7. **Look at your webhook receivers**: a hand-written one that compares the whole
   `X-Axiam-Signature` header breaks (H-131).
8. **Set the other new variables you need**, from the [table](#new-settings). Carry
   over what the shipped manifests changed: a writable place for the client-CA
   bundle (S4-AB2).
9. **Finish what is under way**: a pepper rotation, a move of a CA's key to
   another custodian, open account-lock reports.
10. **Run NTP on every node.** Sign-ins are now compared across replicas.

### During the upgrade

Replicas of both versions may run side by side for the length of the rollout.
Until the last one is on 1.8.0:

- do not flag, un-flag or revoke a CA used for mTLS (H-140);
- do not move a CA's key to another custodian (S2-custody);
- do not change a webhook secret (H-131);
- do not resolve an account-lock report (S5-F2);
- do not set `manages_accounts` on a provider yet (LINK-MANAGED);
- do not change the pepper.

What people can notice, once: a sign-in that was under way when its replica was
replaced can end in `login_required` or has to be started again, and so can a
provider link or a step-up at a provider. Failed OPAQUE attempts that were open at that moment are not
taken back. A 1.7 replica refuses the new password-changed mail (PWD-NOTICE).

The first replica of 1.8.0 runs the [migrations](#schema-migrations-v129-to-v145)
before it answers. On large `user` and `group` tables two new indexes make that
first start longer; see
[Schema migrations at startup](#schema-migrations-at-startup) for the probe.

### After the upgrade

1. **Read the log of the first start.** Warnings name a CA that holds more than one
   PEM block (S4-AB1), a client-CA bundle that looks like yours (S4-AB3), a gRPC
   listener left on the old bundle path (S4-AB2), and the compatibility setting for
   as long as it is on. That nobody can create an organization (H-105) is logged at
   level INFO: look for `No deployment operator`.
2. **Set `manages_accounts`** on your company's own provider, if you have one
   (LINK-MANAGED).
3. **Push large SCIM groups once more** if they have more than 1,000 members:
   earlier releases could leave members behind that should have gone (SCIM-1000).
4. **Upgrade the SDKs**, then switch `require_v2` on in webhook receivers (H-131).
5. **Expect the cleanup to work through a backlog**: expired sessions, mailed
   links and export jobs that were never deleted go in portions, at most 10,000
   rows of the session tables per run. `GET /health/jobs` lists eleven new jobs,
   among them `session_sweep`, `gdpr_export_retention`, `password_reset_token` and
   `organization_delete_mark`; add them to your monitoring.
6. **When you no longer expect to go back**, unset
   `AXIAM__AUTH__PASSWORD_HASH_1_7_COMPAT` and roll the fleet. Only after that may the
   pepper be rotated.

### The way back

**With the compatibility setting on since the first 1.8 replica**, stop every 1.8
replica and start 1.7.1 on the same datastore. The migrations stay; 1.7.1 does not
need them undone. It ignores what only 1.8.0 knows:

- `manages_accounts`, `allowed_client_ids` and `single_use` protect nothing;
- any organization's `super-admin` can create organizations again;
- webhooks are signed with the current secret alone, and any `reply_to` is served;
- an account that the directory withdrew while it was locked becomes active when
  you unlock it;
- an account that holds one role on several scopes keeps them all.

**Without that setting**, or if the data itself is wrong, restore the backup;
everything written since is lost, and what took access away (disabled accounts,
removed roles, erased people) has to be done again.
[Going back to 1.7](#going-back-to-17-password-hashes) says what is left to do for
passwords if neither fits.

Tested: 1.7.1 and this version in turn on one datastore, with the setting on, off,
and switched on late. Not tested: both serving at the same time under load.

### New settings

All are read once at start, on every replica, and none is needed for a plain
upgrade.

| Variable | Default | What it does |
|---|---|---|
| `AXIAM__AUTH__PASSWORD_HASH_1_7_COMPAT` | `false` | Keeps password hashes readable for 1.7. Not together with a previous pepper: the server refuses to start. |
| `AXIAM__AUTH__PEPPER_PREVIOUS` | unset | Not new, but it now covers passwords as well as client secrets, and doubles the cost of each password check while set. Vault and file providers read it as `auth_pepper_previous`. |
| `AXIAM__DEPLOYMENT_OPERATORS` | unset | User IDs that may create organizations, besides the bootstrap account. A malformed entry stops the start. |
| `AXIAM__AMQP__AUTHZ_REPLY_QUEUES` | unset | Reply queues, exact or a prefix with `*`, that authorization requests may name. A forbidden entry stops the start. |
| `AXIAM__SERVER__TLS__TRUST_ANCHOR_RELOAD_INTERVAL_SECS` | `60` | How often each replica reads the flagged CAs from the database, 5 to 3600. |
| `AXIAM__OAUTH2__CIMD_ALLOW_HTTP` | `false` | Lets a tenant's `cimd.allow_http` take effect. Development only. |
| `AXIAM__PKI__ALLOW_SYSTEM_COMMON_NAMES` | `false` | Allows certificates whose common name starts with `system:`. |
| `AXIAM__OUTBOUND_TLS__PREFER_STRONGEST_KEX` | `false` | Offers SecP384r1MLKEM1024 first on outgoing connections. A value that is not a boolean stops the start. |

`AXIAM__AUTH__SSO_SPA_ORIGINS` and `AXIAM__SERVER__CORS_ALLOWED_ORIGINS` can now be set: origins separated by commas. Before, either variable stopped the start.

New members of the API, all optional: `manages_accounts` (default `false`) and
`token_exchange.allowed_client_ids` (`[]`) and `single_use` (`false`) on a
federation configuration; `secret_grace_secs` (86400, at most 604800) when a
webhook's secret changes.

### Schema migrations v129 to v145

They run at the first start. No row is deleted, and all but v131 and v132 only
define fields, tables and indexes.

| Version | What it adds |
|---|---|
| v129 | `allowed_client_ids` and `single_use` of a provider's token exchange, and the store of spent tokens |
| v130, v131 | One role on several scopes: a key for each assignment, filled in for the existing ones, and the unique index over it in place of the old one |
| v132 | Marks once the accounts that a provider sign-in created before 1.7.0 and that have no password of their own |
| v133 | Records of a demanded sign-in, the browser binding of a pushed request, the lease on a move of a CA's key |
| v134 | The time a directory withdrew a locked account |
| v135 | Indexes for the SCIM `externalId` search |
| v136 | An index on the erasure record |
| v137 | The ID of the account the bootstrap created |
| v138, v139 | Proofs of a new sign-in at a linked provider; offers to link a provider |
| v140, v141 | A webhook's replaced secret; the revocation of an initial access token |
| v142, v143 | `manages_accounts`; the account of a provider step-up under way |
| v144, v145 | The status before an account-lock report; that an account still has no password of its own after a lock |

### What changes, by area

#### Organizations and roles

- **H-105 — act** if you create organizations after the first one. `POST
  /api/v1/organizations` is now for a deployment operator only: the account
  created at bootstrap, or one listed in `AXIAM__DEPLOYMENT_OPERATORS`. Before,
  the `super-admin` of any organization could do it, a customer's included. **A
  deployment that was set up before 1.8 does not know its bootstrap account**,
  so nobody can create an organization until you set the list; everything else
  works as before. The `403` names the caller's user ID, which is what goes into
  the list. During a rolling upgrade the replicas on 1.7 still apply the old
  rule. It also takes the operator's own sign-in to AXIAM: a script that creates
  organizations with a token issued to an OAuth2 client, or obtained by token
  exchange, now gets `403` and has to sign in through `/api/v1/auth/login`. See
  [Deployment operators](#deployment-operators).
- **RS-1.** A user, group or service account can hold one role on several
  resources. The role listings return one row for each assignment, so an account
  can appear more than once. A manifest `apply` of a 1.75 SDK relies on it.
- **S2-R6 — act** for scripts that remove roles. Removing a role takes away the
  assignment on the resource the request names, or the tenant-wide one when it
  names none. If there is none, the answer is now `404`; it was `204`, so a script
  that forgot `resource_id` took access for removed that was still there.
- **H-102.** The signing-CA routes answer `404` for a tenant that is not in the
  organization of the path.
- **Cached decisions.** Deleting a service account, a network segment or a UMA
  resource set, changing the latter, and a SCIM group `PUT` can answer `503` while
  the broadcast to the other replicas is not confirmed. A repeated request then
  broadcasts again; its `404` or `409` means that the change is in force
  everywhere. Since 1.9.0 a group `PUT` is different: AXIAM repeats its broadcast
  itself, and a repeated `PUT` that answers `200` does not mean that every other
  replica has it yet.
- **ORG-1.** `GET /api/v1/organizations` honours `offset`: the second page is
  empty.

#### Accounts, sign-in and recovery

- **H-025.** Disabling or locking an account over REST ends its sessions and refresh
  tokens. If that fails after the change was stored, `PUT /users/{id}` and SCIM
  answer with an error: send the request again.
- **S1-status — act** for scripts that delete accounts through `PUT`. `PUT` on a
  user or a service account answers `400` for the statuses `Deleted` and
  `Anonymized`. Use `DELETE`.
- **H-026.** Disabling or deleting a service account, or deleting an OAuth2
  client, ends its access tokens: at once on the replica that served the request,
  within `AXIAM__DB__RECORD_CACHE_TTL_SECS` (5 s) on the others. A resource server that only
  verifies signatures accepts them until they expire.
- **H-104.** `max_failed_login_attempts: 0` is a `400`. A stored `0` counts as 1; you
  need not save it again.
- **H-003.** A wrong current password on *Change password* counts towards the
  lockout, and while an account is locked even the right one is refused with
  `401`.
- **H-147.** A locked or inactive account gets no reset mail, and links it got
  before no longer work.
- **S2-R1.** Wrong passwords are not counted for an account without a password of
  its own. Locks that 1.7 counted for such an account are disregarded.
- **CA-02.** The pepper can now be rotated for passwords too. Finish the upgrade
  first: [Rotating the pepper](#-rotating-axiam__auth__pepper).
- **S5-F2.** Unlocking an account after a lock report now returns it to the status
  it had before the report. An account that was already deactivated or locked by
  an administrator used to become active; it now stays as it was, and gets no
  reset mail until you activate or unlock it. The report shows the earlier
  status (`previous_status`); reports from before the upgrade have none and are
  resolved as before. Schema migration v144 (additive). Resolve no lock report
  until every replica is upgraded: one of 1.7.1 still activates the account, and
  a report it files does not record the status. If the erasure of the account is
  pending, the unlock leaves it `Inactive` until the erasure is cancelled; the
  SSF event `account-enabled` is sent then.
- **S5g-M2.** The lock and the unlock of a lock report write a random password. An
  account that a provider sign-in or SCIM created without a password was treated
  as one with a password afterwards: wrong passwords counted and could lock it,
  and it could no longer confirm a change to its providers with a sign-in there.
  It is now still an account without a password. Schema migration v145
  (additive). An account that an earlier release locked this way cannot be told
  from one whose owner set a password, and stays as it is; with
  `manages_accounts` its owner can still get a reset mail. Look at the resolved
  reports if that matters to you.

#### Federation and account linking

- **FED-LOCK.** An account under a running failed-login lockout is not signed in
  through a provider, a native sign-in or a token exchange either.
- **PC-1 — act** if you have a reactor on `user.pre_create`. It is now also asked
  before a first sign-in creates an account (SAML, OpenID Connect, OAuth2, native,
  token exchange, directory) and before SCIM creates one. With `fail_closed`, a
  reactor that is down stops first sign-ins and SCIM creations. On a first
  exchange `login.post_auth` sees a `user_id` that does not exist yet, and a
  refused one comes back under another.
- **H-155 — act** for automation that edits providers. Setting or clearing Apple's
  team ID and key ID needs `client_secret` in the same request, as moving an
  endpoint does.
- **H-089.** An `nbf` more than 60 seconds ahead, and a time claim outside the years
  1970 to 9999, are refused in every token of a provider.
- **H-065.** A tenant ID that belongs to another organization than the one named is
  an unknown workspace.
- **A-O4.** A first SAML sign-in answers `409` when the address has an account, and
  gives the new account a variant of a user name that is taken.
- **H-134.** People who signed up through an OpenID Connect or SAML provider can
  add or remove a provider after signing in there again, if the provider says when they
  signed in. For GitHub, Facebook and other plain OAuth2 providers this is not
  possible: those people set a password first, with *Forgot password*, after
  verifying their address. Clients of the linking operations get
  `step_up_required` or `step_up_unavailable` instead of `authorization_denied`
  as the `error` of that `403`.
  *Forgot password* now also works for accounts whose providers are
  all plain OAuth2 (GitHub, Facebook or another provider set up as `OAuth2`),
  with or without a password of their own, once AXIAM's own mail has verified
  the address; until now it silently sent nothing. Accounts with an OpenID
  Connect or SAML provider, and directory accounts, get no reset mail, as
  before. **Act** if your organization relies on a plain OAuth2 provider as its
  only way in: its people can now also set an AXIAM password, so removing somebody at
  the provider is not enough; disable the AXIAM account. See
  [an account without a password of its own](../admin/federation-account-linking.md#an-account-without-a-password-of-its-own).
- **LINK-MANAGED — act** if your people sign in through your company's own
  provider. With the changes of this release (H-134 above) such a person can
  link a private provider beside it, and remove the company's; up to 1.7.1 an
  account without a password of its own could not change its links. Somebody you
  remove at the provider can then still sign in to AXIAM. Once every replica is
  upgraded, set `manages_accounts` on that provider
  (`PUT /api/v1/federation-configs/{id}`): the people linked to it then change
  no provider themselves, and get no first password by mail. The setting is off
  by default and removes no way in that exists already, so still disable the
  AXIAM account of everybody who leaves. An older replica does not know the
  setting. Schema migration v142 (additive). See
  [accounts managed by the company's provider](../admin/federation-account-linking.md#accounts-managed-by-the-companys-provider).
- **H-134, H-136 during a rolling upgrade.** A replica of 1.7.1 refuses the
  state of a new sign-in that confirms a change, and of a link an app started
  on the server: the person or the app starts again. Schema migration v143
  (additive).
- **H-136.** An app can start a native link on the server
  (`POST /api/v1/users/me/federation-links/native/start`) and send the `state`
  back with the ID token. AXIAM then accepts only an ID token issued after that
  start with its nonce. Apps that send no `state` are served as before; update
  them to get the check. See
  [Native ID-token link](../api/federation-account-linking.md#3-native-id-token-link).
- **LINK-AT-SIGN-IN.** If somebody signs in with a provider and the address
  already has an account, AXIAM now asks them to sign in to that account and
  then links the provider. Accounts are still never joined by address alone.
  Applications with their own callback page keep the `409`; they can offer the
  same with its new member `link_offer`. For SAML and Apple the browser now
  returns to the callback page with `error=account_exists` instead of showing a
  JSON error; an application with its own callback page should show a message for
  it. See
  [linking during a sign-in](../api/federation-account-linking.md#4-during-a-sign-in).
- **PWD-NOTICE.** People now get a mail when their password changes, whoever
  changed it, if their address is verified. A SCIM sync that writes passwords
  in bulk causes one mail each. During a rolling upgrade, a replica of the
  earlier release does not know this mail: it refuses it and writes an
  `amqp.internal_message_rejected` audit row. See
  [the password-changed mail](../admin/federation-account-linking.md#the-password-changed-mail).
- **SCIM-NOTICE.** When a connected system changes a person's address through
  SCIM or in the LDAP or Active Directory directory, the previous address, if it
  was verified, now gets the same notice as after a change in AXIAM, with the
  link that locks the account. **Moving a company to a new mail domain, by SCIM
  or in the directory, sends one such mail per person**, besides the
  verification mail to the new address: tell people beforehand. An address the
  directory sync changes is now unverified, as after a change by SCIM: relying
  parties are told `email_verified: false` until the person follows the link.
  Signing in is not affected, and addresses the sync wrote earlier stay as they
  are. **Act when you move to a new mail domain:** for seven days after the move,
  whoever receives mail at the old domain can lock each moved account with the
  link in that mail, those of your administrators included. Keep the old domain
  and its mailboxes under your control for at least that long, and keep one
  administrator with `users:review_lock_reports` whose address does not move.
  The link also goes to addresses that an earlier release's directory sync marked
  as verified although nobody proved to receive mail there; AXIAM cannot tell
  these from others, so make sure before the first change that the addresses your
  directory holds today are the right ones. While an account
  is locked by a report, SCIM gets `409` for its address, status and password
  and the sync leaves its address alone,
  until an administrator unlocks it; if the change was genuine, unlock with
  `reject_report`. A custom `email_change_notice` template needs the placeholder
  `{{password_note}}` to say that the password was changed too. See
  [account-lock reports](../admin/account-lock-reports.md).

#### Directories

- **H-083 — act** if you create or replace a directory configuration by script. An
  `external_id` mapped to an attribute that people can write themselves is a `400`.
  Configurations already stored keep working.
- **H-144.** The sync leaves the user name and address of a locked, inactive or
  reported account alone, and writes them at the next full run after the unlock.
- **N4.** The sync no longer turns an administrator's lock into a deactivation. An
  account that was locked while its entry was disabled or gone becomes `Inactive`
  when you lift the lock.
- **H-135.** The provider links of an account whose entry has vanished are deleted
  at the next full run after its deactivation. The first full run after the upgrade
  can therefore remove links of accounts that have long been inactive.

#### OAuth2, UMA and token exchange

- **RPT — act** for UMA clients and gRPC callers. A permission token is refused as
  the credential of a gRPC call (`UNAUTHENTICATED`), as `claim_token` and in a token
  exchange (`invalid_grant`). Send the user's own access token. `ValidateToken` still
  says `valid: true` for one; use `IntrospectToken`.
- **H-014 — act** if clients use `private_key_jwt`.
  `AXIAM__AUTH__OAUTH2_ISSUER_URL` must be an absolute `http(s)` URL, otherwise every
  assertion is refused and a warning is logged at start. The `aud` must be exactly
  the issuer that discovery publishes, without a slash added, or, outside FAPI, the
  token endpoint.
- **H-010.** An organization-level user who authorizes with `X-Axiam-Tenant` does so
  for the clients of their own tenant; another client is `invalid_client`.
- **H-121.** `PUT /oauth2-clients/{id}` answers `400` if a public client would end up
  with a grant that only a confidential one may hold.
- **H-099 — act** if a tenant uses `cimd.allow_http`. It has no effect until the
  server sets `AXIAM__OAUTH2__CIMD_ALLOW_HTTP`; clients registered over `http` are
  refused until then, and their records stay. See
  [Plaintext client ID metadata documents](#plaintext-client-id-metadata-documents).
- **S1-DN — act** if a client's `tls_client_auth_subject_dn` holds a separator
  followed by something that reads as an attribute. Write the separator with a
  backslash. See [the FAPI 2.0 profile](../admin/fapi2-profile.md).
- **H-009.** A request with `prompt=login`, `consent` or `select_account`, or with
  `max_age=0`, is answered `login_required` if the sign-in page stayed open for more than ten minutes, or
  if the browser refuses the cookie. See
  [the browser sign-in](../admin/browser-login-hop.md#the-marker-is-not-proof-of-a-sign-in).
- **Consent.** Applications that registered themselves now always get the consent
  page, which says that nobody has verified them.
- **S1-F.** With `AXIAM__GRPC__STRICT_REVOCATION`, gRPC now accepts valid machine
  tokens and tokens of the code, refresh, CIBA and exchange grants; it refused
  them.
- **H-152 — act** if you run reactors. `token.pre_issue` now also runs on every
  console sign-in, on `POST /api/v1/auth/refresh` and on the certificate sign-in
  of a device, and `login.post_auth` on the latter. Before the upgrade: a
  reactor that allows only known values of `client_id` must allow
  `axiam:first-party`, and one that answers `require_mfa` for everybody must
  answer `allow` for `sub_kind: "service_account"`. With `fail_closed`, a
  reactor that is down now also stops devices and refreshes; the refresh tokens
  survive. A veto of a refresh binds only with `fail_closed`. Plan its capacity
  for one question per user and access-token lifetime (15 minutes by default).
  **Plan the audit log as well:** a refresh that a reactor enriched, vetoed or
  left unanswered writes one row, about four per hour for each open console; 500
  people with the console open for eight hours make some 16,000 rows a day. A
  reactor that answers `allow` writes none. One account can have four questions
  about sign-ins and four about refreshes open at a time in each server process;
  more are refused, under `fail_open` too. Without a
  registered reactor nothing changes. See [reactors](../admin/reactors.md).
- **H-063.** An initial access token that has not been used can be revoked:
  `DELETE /api/v1/oauth2-clients/registration-tokens/{token_id}`, permission
  `oauth2_clients:delete`. Additive, with schema migration v141; an older server
  answers `404`. During a rolling upgrade an older replica refuses a revoked
  token too. See
  [Initial-access-token mode](../admin/dynamic-client-registration.md#initial-access-token-mode).

#### PKI and mTLS

- **H-056 — act** if you send CSRs with a subject beyond the common name. `O` and `OU`
  are certified only when they equal the organization's and the tenant's name;
  `C` is kept when it is two capital letters. Under `vault_pki` anything else in
  those three, and a `serialNumber`, `UID`, `emailAddress` or `DC`, is a `400`; under
  the other custodians it is dropped. A common name with `=` is refused everywhere.
  See [which attributes are certified](../pki/README.md#which-csr-subject-attributes-are-certified).
- **S2-R4 — act** if AXIAM issues certificates such as `system:node:<name>` for
  Kubernetes: set `AXIAM__PKI__ALLOW_SYSTEM_COMMON_NAMES=true`. An `O` or `OU` that
  starts with `system:` is never certified.
- **H-109.** A CSR for a tenant's signing CA needs an RSA key of at least 4096 bits,
  if it uses RSA.
- **S2-custody.** Moving a CA's key to another custodian answers `409` for a CA that is
  revoked, expired or not yet valid, and while another move of it runs. A move that
  was cut off can be repeated after at most ten minutes. **Check** your Vault policy if you
  move keys into `vault_pki`: with `update` on `pki_int/keys/import` and `read` on
  `pki_int/key/+` a repeated move cleans up after itself. Without them it works, with
  a warning.
- **H-097.** AXIAM no longer connects to 168.63.129.16 (Azure), the IPv6 metadata
  addresses of AWS and Google, or a private IPv4 address written as IPv6.
- **H-140 — act** if CAs are flagged as mTLS trust anchors and more than one replica
  runs. Un-flag and revoke CAs before or after the rolling upgrade, **not during
  it**: a 1.7 replica does not hear of a change made on a 1.8 one and keeps trusting
  the CA until its next restart. If you must do it meanwhile, restart the 1.7
  replicas. See [Every replica follows](../pki/README.md#every-replica-follows).
- **H-140, S4-AB8 — act** if the broker user AXIAM connects as is limited to named
  exchanges and queues. It must also be allowed to declare, bind, write to and read
  from the exchange `axiam.mtls.trust_anchors.reload`, and to declare and read
  the queues `axiam.mtls.trust_anchors.reload.<replica id>`. Without that, nothing
  stops: each replica logs that the reload consumer is not running, tries again at
  growing intervals up to 30 seconds, and follows changes only by its periodic read.
  The consumers of the outbound queues (webhooks and the other outbound kinds) now
  wait the same way when the broker refuses them a queue; before, they tried again
  every second. What they do with a delivery is unchanged.
- **S4-AB1 — act** if you imported a CA together with other certificates.
  `POST .../ca-certificates/import` takes exactly one certificate and answers
  `400` for more than one PEM block. Of a CA stored before, the listeners trust
  only the certificate AXIAM shows for it. Look for `holds more than one PEM
  block` in the log of the first start; import any other CA you relied on by
  itself, and flag it. `GET` of such a CA, and the `chain_pem` of tenant CAs made
  under it, still show the further certificates. See
  [PKI](../pki/README.md#what-is-trusted-of-a-flagged-ca).
- **S4-AB2, S4-AB5 — check** if you flagged a CA on a server whose
  `client-ca-bundle.pem` could not be written, such as one on the Kubernetes
  manifests, where the default place is a read-only mount. Until now such a server
  verified no client certificate, and logged that. It now verifies them against the
  flagged CAs. The manifests and the production compose file set
  `AXIAM__SERVER__TLS__CLIENT_CA_BUNDLE_PATH` to a writable volume; carry the
  setting and the volume over into your own copies. **If
  `AXIAM__GRPC_TLS_CLIENT_CA_PATH` names the old place**, `client-ca-bundle.pem`
  beside `CERT_PATH`, change it to the new one at the same time. Otherwise the gRPC
  listener treats the old file as your own bundle, and un-flagging or revoking a CA
  no longer reaches it. A warning at start says so.
- **S4-AB3, S4-AB4 — check** if the gRPC listener verifies client certificates
  against the bundle AXIAM writes. Un-flagging or revoking the last CA, or its
  expiry, now takes it out of the gRPC listener as well: `required` then refuses
  every client, `optional` asks for no certificate. The server also starts in that
  state, where it refused before; REST still refuses when `CLIENT_AUTH` is set to
  `required`, `optional` or `optional_self_signed` and nothing is flagged. A bundle
  AXIAM wrote is no longer trusted when no CA is flagged. Two things to look at:
  if you **copied the certificate of a CA AXIAM holds into that file by hand** and
  never flagged the CA, it loses its trust on gRPC until you flag it or move your
  file to a path of its own; and a file left by 1.7 that lists the CA of a
  **deleted organization** is kept as if it were yours, with a warning at start
  that names the file: delete it. Keep a bundle you write by hand at a path of its
  own. The first time 1.8 replaces a file that does not say AXIAM wrote it, it keeps
  a copy beside it, `client-ca-bundle.pem.replaced-<hash>`. See
  [When no CA is flagged](../pki/README.md#when-no-ca-is-flagged).

#### TLS key exchange

- **PQ-1.** The REST and gRPC listeners accept two more hybrid groups,
  SecP256r1MLKEM768 and SecP384r1MLKEM1024. X25519MLKEM768 stays the first
  choice of AXIAM's own clients, and clients without ML-KEM connect as before. A
  client that already listed one of the new groups next to a classical one, and
  not X25519MLKEM768, now gets the post-quantum group. AXIAM's outgoing
  connections offer the two groups too, SecP384r1MLKEM1024 behind X25519; their
  first `ClientHello` keeps its key shares (X25519MLKEM768 and X25519) and its
  size of about 1.5 KB. See
  [the edge](#the-edge-tls-13-and-post-quantum-key-exchange). New and off by
  default: `AXIAM__OUTBOUND_TLS__PREFER_STRONGEST_KEX`, see
  [Outgoing connections](#outgoing-connections-prefer-the-strongest-key-exchange).

#### SCIM

- **S2-R2 — act** if your identity provider unlocks accounts or sets passwords over
  SCIM. While an account is locked, `active: true`, a password and a change of name
  or address are a `409`; `active: false` ends its sessions and leaves the lock.
- **H-145 — act** if your client sends more than 1,000 members in one group `POST` or `PUT`:
  that is now a `400 tooMany`, as in a `PATCH`. Send the rest in further `PATCH`
  requests. Bodies may now have 256 KiB, and a `PATCH` 1,000 operations.
- **SCIM-1000.** A `PUT` of a group and "remove all members" now remove every member
  that should go. Answers still list the first 1,000 members only.
- **H-085.** An address changed over SCIM is unverified until its owner follows the
  link in the mail.
- **SCIM-SEARCH.** `externalId eq` searches the whole tenant. An identity provider can
  find entries that it was told did not exist.

#### AMQP

- **H-034 — act** if something other than an AXIAM SDK publishes authorization
  requests over AMQP, or an SDK does so through a transport of your own. Before
  the upgrade, search your AMQP publishers for `reply_to`. A fixed queue name
  must be listed in `AXIAM__AMQP__AUTHZ_REPLY_QUEUES`, or its requests time out:
  the decision is made and goes to the shared `axiam.authz.response` queue, where
  the broker drops it after 60 seconds. A fixed name can also come from the
  library you use: Spring's `AnonymousQueue`, for example, names its queues
  `spring.gen-…` itself. List such a prefix (`spring.gen-*`), or let the broker
  name the queue. That is better anyway: declare an exclusive queue with an empty
  name, as the requesters bundled with the SDKs do. The variable is ignored by older servers, so set it
  first. An entry that may not be listed stops the server at start. See
  [Reply queues of authorization requests](#reply-queues-of-authorization-requests-h-034).
- **H-036.** An event on the audit queue for a suspended, deleted or unknown tenant, or
  one sent while the tenant cannot be read, is refused. To send it again it must be
  signed anew. (Up to 1.8 the broker dropped it; since 1.9 the dead-letter queue
  [keeps it](#messages-the-server-refused).)

#### Webhooks

- **H-131, CA-08 — act** if a receiver parses `X-Axiam-Signature` by hand.
  Webhook deliveries carry a second signature. The AXIAM SDK verifiers of 1.7.1
  accept it. A hand-written receiver that compares the whole header, or takes
  everything after `v1=` to the end, must split at commas first. After a secret
  change the header holds two `v1` values for 24 hours; set `secret_grace_secs`
  to 0 for the old behaviour. Upgrade the server, then the SDK, pass the
  delivery and event headers, then switch `require_v2` on. During a rolling
  upgrade a replica of the older version signs with `v1` and the current secret
  alone: change no webhook secret until every replica is upgraded. To end the 24
  hours early, send the current secret again with `secret_grace_secs: 0`. Schema
  migration v140 (additive). See
  [Changing a webhook's secret](../admin/README.md#changing-a-webhooks-secret).

#### Personal data

- **H-072.** The link of an expired export answers `404` instead of `403`, and a
  finished export no longer blocks a new one.
- **H-073 — act** if you replay the audit dead-letter file. Use the recipe
  [of this release](#the-audit-dead-letter-file), not a copy you saved: the old one
  can bring an erased person's data back.
- **CONSENT-IP, H-074.** The cleanup also clears the address and browser from the
  consents of people who were erased or deleted earlier.

#### SDKs (contract 1.75)

- **Re-sync** `CONTRACT.md`, `openapi.json`, `management-registry.json` and, new,
  `webhook-signature-vectors.json` into the eleven SDK repositories (`proto/` is
  unchanged). See [§34.19](../../sdks/CONTRACT.md).
- **Contract 1.75 — act** when you upgrade an SDK to the release that
  implements it. A route guard with no expected audience refuses to start until
  you name one or set `accept_any_tenant_audience`, and refuses a UMA permission
  token unless `accept_permission_tokens` is set. A manifest `apply` removes an
  assignment of a role it names on a resource it does not list, so run `plan`
  first. An SDK built against 1.74 keeps working against this server; it does not
  know the new operations. The full list is in the contract's change log.
- **OPAQUE C library.** Every `*_finish` consumes its state, also when it fails
  because `ksf` is `NULL`: do not free the state afterwards. The published library
  files can be checked with `gh attestation verify`.
- Each SDK's own changes are in its changelog.

## Upgrading to the release with the 2026-12 security-audit fixes

This is release **1.7.0**; 1.7.1 adds dependency updates only. On your way to
1.8.0 from an older release, read this section first and then
[Upgrading from 1.7.1 to 1.8.0](#upgrading-from-171-to-180), which changes some of
it again.

This release closes the confirmed findings and the reproduced leads of the
2026-12-16 security audit
([`claude_dev/security-audit-2026-12-16.md`](../../claude_dev/security-audit-2026-12-16.md);
fix plan [`claude_dev/security-audit-2026-12-16-fix-plan.md`](../../claude_dev/security-audit-2026-12-16-fix-plan.md),
whose `EXECUTED` blocks record each change and its tests). Every change below
can turn a request that used to succeed into a refusal. The ones marked
**act** need an operator or integrator step; the others only need to be known.
Changes that only add an operation or a field are not listed.

**Rolling the release out.** Schema migrations v123 to v128 are additive and
run at startup ([Schema migrations at startup](#schema-migrations-at-startup)):
v123 (the DCR provenance flag), v124 and v125 (email-change notices and
account-lock reports), v126 (`organization.deleting_at`), v127 (federation
account linking) and v128 (the federated-only marker and invitation
revocation). The SDK contract is **1.74**
([§34.18](../../sdks/CONTRACT.md)): re-sync `CONTRACT.md`, `openapi.json` and
`management-registry.json` into the eleven SDK repositories (`proto/` is
unchanged), and upgrade integrations to the SDK releases that implement it.

### Tenants, organizations and organization operators

- **SB-01 (C1) — act** if organization operators hold grants restricted to
  some tenants. An organization-level handler now asks the permission again
  where the act lands: in the organization scope for organization acts (tenant
  create, organization settings, organization CA and email config), and in the
  path tenant for acts on one tenant (audit export, signing CA). An operator
  whose grant was only ever valid in another tenant, and who reached a tenant
  or the organization through `X-Axiam-Tenant`, now gets `403`. Give such an
  operator a grant in the organization scope, or one whose `tenant_scope`
  names the tenant. See
  [organization scope](../admin/organization-scope.md).
- **SB-02 (C2).** `GET /organizations/{org}/ca-certificates` returns the
  organization's CAs plus the signing CAs of the tenants the caller reaches
  with that permission; a CA outside that set answers `404` on get. A tenant
  principal no longer sees sibling tenants' signing CAs.
- **SB-03 (C3) — act** for automation that keeps using a tenant after
  deleting it. A deleted tenant's credentials stop at the next request on
  every replica: service-account and user tokens get REST `401`, gRPC
  `UNAUTHENTICATED`, and an AMQP authorization request a signed denial; a
  federated sign-in that completes after its tenant was deleted gets `401`.
  Issuance can still mint on another replica for up to `record_cache_ttl_secs`
  (default 5 s) after the delete; such a token is refused at first use.
- **SB-13 (N2) — act** if you delete organizations. `DELETE
  /organizations/{org_id}` answers `409` while any tenant other than the
  organization's own scope tenant is live: delete the tenants first. The
  delete then ends the scope tenant's credentials, revokes every organization
  CA (subordinates first, releasing Vault keys) and removes the CAs from the
  mTLS trust store, with the organization's email config. The scope tenant
  itself can no longer be deleted through `DELETE /tenants/{id}` (`409`).
  Creating a tenant under a missing organization is `404`, and during the
  organization's delete `409`. The trust-store reload reaches only the replica
  that served the request; restart or roll the other replicas if they
  terminate client certificates. (Since 1.8.0 every replica follows by itself.)

### Accounts, sign-in and recovery

- **SB-08 (N1) — act** for user-facing clients and SDK integrations. A user
  changing their own email, confirming a TOTP factor, finishing a WebAuthn
  registration (the first factor included), deleting an MFA method or
  resetting their own MFA must send `current_password`: missing is `400`,
  wrong is `401` and counts toward the lockout. A self email change sends a
  verification mail to the new address. **A password reset is no longer
  mailed to an unverified address**: an active account that never verified its
  email gets no reset mail until it does. Directory and federated-only
  accounts that hold a factor change factors and email through an
  administrator; the administrator paths on another user are unchanged.
  Forced enrolment through the setup token is unchanged.
- **O-7, O-7b, O-7c.** Any email change through `PUT /users/{id}` mails the
  previous verified address a notice with a "this wasn't me" link that locks
  the account, wipes its password and second factors, revokes its sessions and
  files an account-lock report. An **administrator's** email change now clears
  verification and mails a verification link. While a report is open,
  `POST /users/{id}/unlock`, a `PUT` setting `status: Active`, and SCIM
  `PUT`/`PATCH` with `active: true` answer `409`; reviewers holding the new
  `users:review_lock_reports` permission (seeded to admin and super-admin)
  resolve reports through `/api/v1/account-lock-reports`, verifying the report
  out of band. See [account-lock reports](../admin/account-lock-reports.md).
- **SB-09 (N4).** A local sign-in (password, OPAQUE, directory) of a
  federation-linked account is held at enforced MFA like any local account:
  `403 mfa_setup_required`, or `202 mfa_required` when enrolled. Federated
  sign-ins are unchanged.
- **SB-10 (N5).** With OPAQUE `optional` or `required`, each `login/start`
  against a real record counts as a failed attempt until a valid KE3 refunds
  it, and a locked account gets a decoy record. Under `optional`, the
  browser's fallback to password login charges a typo twice; see
  [the admin guide](../admin/README.md#lockout-while-opaque-is-optional).
- **SB-11 (N23).** On the directory just-in-time path, a case or edge-space
  spelling of a locked account's name is refused before any directory bind, and
  a refused variant spelling of an unlocked account counts toward that
  account's lockout.
- **U-5.** A correct credential for a locked, inactive, deleted, anonymized or
  pending-verification account is answered exactly as a wrong one
  (`401 authentication_failed`, "invalid credentials"; MFA verify "invalid MFA
  code"), and so is a refresh of such an account's session. Clients that
  branched on `account is locked`, `account is inactive` or `account is pending
  verification` must stop doing so; the real reason is in the audit trail
  (`login.refused_account_status`). A pending account is quietly re-sent its
  verification mail. `tenant_suspended` is unchanged.
- **SB-14 (N12, N13, N14).** An administrator's `DELETE /users/{id}`, SCIM
  `DELETE /Users/{id}` and the Art. 17 purge end every credential of the
  account before the tombstone (sessions, refresh tokens, links, passkeys,
  OPAQUE record, SCIM tokens, groups, roles; `User` certificates are revoked).
  A credential failure now fails the delete instead of being skipped; retry it.
  Every write to a Deleted or Anonymized account answers `409`.

### Federation and account linking

- **U-2a, U-2b and the U-bundle review — act** for clients of the legacy
  authenticated `POST /api/v1/federation/oidc/authorize` and `/callback` pair.
  It now takes a console sign-in only (a token minted for an OAuth2 client or
  a device gets `403`), requires `current_password` (a directory account: its
  directory password; a federated-only account is refused until it sets a
  password), requires a redirect on the deployment's own origin, ignores the
  caller's `state` and returns the server's, and links the signed-in caller
  only. Links force re-authentication at the provider. Unlinking needs the
  password and mails the owner. The signed-in SAML `authn-request` and `acs`
  link the caller only and never provision. Administrator link invitations
  are limited to 5 per user per day (`429`). A first federated sign-in whose
  verified email belongs to a local account answers `409` (it was `500`). See
  [federation account linking](../admin/federation-account-linking.md).
- **SB-19 (N18) — act** for automation that edits federation configs. `PUT
  /api/v1/federation-configs/{id}` answers `400` when a non-SAML config's
  `metadata_url`, `token_endpoint` or **`userinfo_endpoint`** moves to a new
  value without `client_secret` in the same request. Re-supply the secret with
  the move.

### OAuth2, UMA and token exchange

- **SB-16 (N3) — act** for UMA clients. The `uma-ticket` grant refuses
  (`invalid_grant`, one description for every cause) a `claim_token` that is
  not a user token, names no live session or belongs to an account that cannot
  act. A device-grant user token and a token minted by a token exchange before
  this release name no live session and are refused. The RPT carries the
  session as `sid` and ends with it.
- **Wave-5 F1 — act** if a resource server forwards RPTs. An RPT (any token
  carrying UMA `permissions`) is refused with `401` on `/api/v1` and the
  console-sign-in routes; present it only to the UMA-protected resource.
- **Wave-5 F2.** Same-domain token exchange refuses (`invalid_grant`) a user
  `subject_token` or `actor_token` whose user logged out, whose session was
  revoked or expired, or whose account is locked, inactive or deleted; tokens
  minted by an exchange before this release name no session and are refused as
  subjects. The exchanged token carries the subject's `sid` and ends with that
  session. Service-account and client subjects are unchanged.
- **SB-17 (N16).** A DPoP proof is single-use on the UMA Protection API and
  the SSF receiver routes too; a client that reused a proof there gets `401`.
- **SB-18 (N17) — act** if you run vetoing reactors. `token.pre_issue` now
  runs on token exchange, the device grant and the UMA ticket grant, and
  `login.post_auth` on the external token exchange (a `require_mfa` verdict
  there is a refusal). A reactor that vetoes now refuses those grants with
  `invalid_grant`; review its rules before the upgrade. See
  [reactors](../admin/reactors.md).
- **SB-04 (C6).** An RFC 7592 update cannot add the CIBA grant to a client
  that was not registered with an initial access token. Clients registered
  through an IAT before migration v123 are recorded as not, so they cannot
  newly add CIBA through RFC 7592 either; grant it through the admin API.

### PKI and mTLS

- **SB-21 (N7) — act** if your tooling sends CSRs with extensions.
  `POST /api/v1/certificates/sign-csr` answers `400`, naming the extension, for
  any requested extension other than `basicConstraints` and a
  `subjectKeyIdentifier` equal to the key's own identifier (SHA-1, or SHA-256
  truncated to 160 bits, of the public key — what OpenSSL and Windows
  `certreq` add by default). A different SKI value, Microsoft template
  extensions, CRL distribution points, AIA, policies and private OIDs are
  refused: strip them from the CSR. Every issued leaf is checked against
  AXIAM's leaf profile before it is stored. **Under `vault_pki`, a leaf that
  fails the check is revoked in Vault and the request fails**; the profile list
  was not measured against a real Vault, so one unexpected extension in Vault's
  output stops issuance under that CA. Try one issuance per Vault-held CA after
  the upgrade. See [PKI](../pki/README.md).
- **SB-20 (N19) — act** if you terminate client certificates on the REST
  listener. A `CLIENT_CA_PATH` you set is never written by the server, **including
  one at the default bundle path beside the server certificate**, which earlier
  releases overwrote at boot with the flagged CAs; a CA flag change re-reads that
  file instead of replacing it. If you relied on the overwrite, unset
  `CLIENT_CA_PATH` or curate the file yourself. Under `client_auth = required`
  on the flagged-CA bundle, **un-flagging the last CA refuses every client**
  until a CA is flagged again, and the next boot in that state refuses to start,
  as before. The gRPC listener is reloaded even when the REST reload fails.
  See [the gRPC listener](#the-grpc-listener-tls-and-client-certificates).

### SCIM

- **SB-22 (N25) — act** if your provisioning client sends large requests.
  `/scim/v2` refuses a JSON body over 64 KiB with `413` in the SCIM error
  envelope, **without a `scimType`** (RFC 7644 defines none for 413). A Group
  `PATCH` with more than 100 operations or 1,000 member changes is
  `400 tooMany` and applies nothing: split it. See
  [SCIM provisioning](../api/scim-provisioning.md).
  (Since 1.8.0 the bounds are 256 KiB and 1,000 operations.)
- **O-7c** and **SB-14** above: SCIM `active: true` on an account with an open
  lock report is `409`, and SCIM `DELETE` now ends the account's credentials.

### Release verification

- **SB-24 (N8).** Verify release images with the exact signer identity
  `--certificate-identity https://github.com/ilpanich/axiam/.github/workflows/release.yml@refs/tags/v<version>`
  (see [Docker (Compose)](#docker-compose)), not a pattern matching `release.yml` at any ref. The
  signing and publishing jobs run in the `production` environment.

### SDKs (contract 1.74)

- **SB-06 (C4), Go — act** if you implement `OidcStateStore`. A custom store
  must persist the new `BindingDigest` field, or every login is refused. A
  login in flight across the upgrade is refused once. **SB-07 (C5):** a
  `return_to` that is not a same-origin path is dropped; widen it only through
  `OidcLoginOptions.ReturnToAllowed`.
- **SB-27 (N20), C — act** for C guard users. The original guard entry points
  refuse every cookie-sourced credential with `403`; use the new `_ex` entry
  points, which take the request method and apply the CONTRACT §3a CSRF check
  (SDK 1.6.0).
- **SB-28 (N21), Swift.** A guard context built without the request method
  treats the request as state-changing: a cookie credential then needs
  `X-CSRF-Token`. Pass `method` in `AxiamRequestContext`.
- **SB-29 (N6), PHP.** A DPoP proof whose jwk `alg` contradicts its key type,
  or whose header `alg` differs from the key type's algorithm, is refused.
- **SB-30 (N22), PHP — act.** `Consumer::consume` takes an `amqps://` URL
  (and an optional CA file) instead of host, port, user, password and vhost,
  and the worker's `AMQP_HOST`/`PORT`/`USER`/`PASS`/`VHOST` variables are gone.
  Plain `amqp://` is refused. The next PHP SDK release is a major version.
- **SB-31 (N26, N27), the eight OPAQUE-binding SDKs — act** on macOS and
  Windows. `AXIAM_OPAQUE_LIBRARY` (Java and Kotlin: `-Daxiam.opaque.library`)
  must be an absolute path on every platform; a relative value is refused. On
  macOS and Windows, Python, PHP, Java and Kotlin require it, and C, C++,
  Swift and C# load only from beside the SDK image (C#:
  `AppContext.BaseDirectory`); otherwise OPAQUE reports itself unavailable,
  naming the variable. Linux keeps the loader's own search.
- **Contract 1.74 itself.** The own-account step-up of SB-08, the
  account-lock-report operations and `invite_provider_link` in `users`,
  `users.list_roles` returning `UserRoleAssignment`, and the linking rules of
  §38 are binding; an SDK built against 1.73 does not send `current_password`
  and gets the `400`s above.

## Upgrading to the release with the 2026-11 security-audit fixes

This release closes the findings of the 2026-11-14 security audit
([`claude_dev/security-audit-2026-11-14.md`](../../claude_dev/security-audit-2026-11-14.md);
fix plan [`claude_dev/security-audit-2026-11-14-fix-plan.md`](../../claude_dev/security-audit-2026-11-14-fix-plan.md)).
Several of the fixes change behaviour a live deployment may rely on. Read the
table first, then the sections it links to; the ones marked **act** need an
operator step before or during the rollout, the others only need to be known.

| Task | What changes | Operator action |
|---|---|---|
| SA-01 | Bootstrap always needs the setup token | **act** if you script bootstrap |
| SA-02 | Four permissions withheld from Standard tenants | **act** if a tenant admin relied on them |
| SA-04 | A token minted for an OAuth2 client is refused on a user's own-account routes | **act** for relying parties that call them; see [SA-04 and SA-06](#sa-04-and-sa-06--own-account-routes-and-scim-passwords) |
| SA-03 | Access tokens are typed; `aud` is required | **act**: sessions renew once; see the section below |
| SA-18 | New `roles` scope and claim; SDK `require_role` needs it | **act** for applications using `require_role` |
| SA-12 | gRPC `UserService` is authorized | **act** for gRPC `ValidateCredentials` callers |
| SA-13 | Tenant suspension is enforced | **act** if any tenant is already `Suspended`: list them before the upgrade and re-suspend them after; clients must handle `tenant_suspended` |
| SA-11 | SAML SP requires an `AudienceRestriction` | **act** if an IdP omits it |
| SA-14 | Internal AMQP queues are signed | **act**: drain the queues |
| SA-15 | Authz responses are signed and routed by `reply_to` | none; additive |
| #880 | Back-channel logout tokens carry a `kid` (contract 1.69) | none; see [Back-channel logout tokens name their key](#back-channel-logout-tokens-name-their-key-880-contract-169) |
| SA-10 | Guarded fetches ignore environment proxies | **act** if egress is proxy-only |
| SA-16 | SurrealDB credentials move out of argv; dev image tag | **act** if you customised the SurrealDB command |
| SA-09 | Erasure cancel restores the prior account status | none |
| SA-06 | A SCIM password write is refused under OPAQUE `required` | know it; see [SA-04 and SA-06](#sa-04-and-sa-06--own-account-routes-and-scim-passwords) |
| Wave 4 | Hardening: SA-40 to SA-45 | know them; see the last subsection |

**Rolling the release out.** Schema migrations v116 (SA-02), v117 to v119
(SA-06), v120 (SA-09) and v121 (SA-43) are additive and run at startup, as described under
[Schema migrations at startup](#schema-migrations-at-startup). Roll the AMQP
producers and consumers together (SA-14), keep
`AXIAM__AUTH__REQUIRE_ACCESS_TOKEN_TYP=false` for the length of a mixed-version
rollout only (SA-03), and re-sync the SDKs afterwards: the SDK contract is
1.69 (1.68 plus the logout-token `kid` and the AMQP requester rules of
[§34.13](../../sdks/CONTRACT.md#3413-contract-169--the-logout-token-kid-and-the-authz-requester-rules))
and every SDK ships it as 1.4.0.

### SA-01 — bootstrap needs the setup token on every path

`POST /api/v1/admin/bootstrap` used to treat a matching
`AXIAM_BOOTSTRAP_ADMIN_EMAIL` as a substitute for the one-time setup token. It
is now only an **additional** restriction: a request needs a valid, unconsumed
`setup_token` in every configuration, and a mismatched address is a `403` on
top of that. No environment variable replaces the token.

- A script or pipeline that bootstrapped by email alone must read the token
  from the first-boot log (`scripts/first-boot-token.sh` does it for Compose
  and Kubernetes) and send it as `setup_token`.
- A second bootstrap call is now answered `403`, not `409`: the first call
  consumed the token. `409` is left to two requests racing with one token.
- Treat first-boot logs as secret until bootstrap has run.

See [First-run admin bootstrap](../admin/README.md#first-run-admin-bootstrap)
and [Recovering the bootstrap setup token](#recovering-the-bootstrap-setup-token).

### SA-02 — organization-level permissions are withheld from Standard tenants

`audit_logs:list_system`, `organizations:get_settings`,
`organizations:update_settings` and `tenants:export_audit` are now
organization-level actions. Their handlers
(`GET /api/v1/audit-logs/system`, the organization settings and email-config
reads and writes, and any tenant's `GET` and audit export under
`/organizations/{org_id}/tenants/{tenant_id}`, a tenant administrator's own
tenant included) accept only an organization principal, and the seeder withholds the four permissions from the
`super_admin` and `admin` roles of every Standard tenant.

- **Existing tenants are corrected at the next boot.** The server reconciles
  default-role grants at every start, so the four actions are revoked from the
  super-admin and admin roles of tenants that already hold them. No migration
  is needed.
- A **custom role** an operator granted one of these actions keeps the row, but
  the handler still refuses a tenant principal. Use an organization principal
  (see [Organization scope](../admin/organization-scope.md)) for these calls.
- A tenant administrator who used to edit the organization's security baseline
  or read the system audit partition now gets `403`. The admin console hides
  those tabs for such users.

See [Organization scope](../admin/organization-scope.md).

### SA-03 and SA-18 — typed access tokens, the `roles` claim

SA-03 is the section [Access-token type and upgrading](#access-token-type-typ-atjwt-and-upgrading)
below; its two operator-visible effects are:

- `AXIAM__AUTH__REQUIRE_ACCESS_TOKEN_TYP` defaults to `true`, so tokens minted
  by the previous release (`typ: JWT`) are refused and every session renews
  within one access-token lifetime (15 minutes by default). Set it to `false`
  on the new replicas for the length of a rolling upgrade only.
- `AXIAM__AUTH__ALLOW_MISSING_AUD_AS_USER` defaults to `false`: an access token
  without `aud` is refused on user routes and on gRPC. A deployment that
  depended on `aud`-less user tokens must mint tokens with an audience, or set
  the variable to `true` explicitly and plan to remove it.

SA-18 adds a `roles` scope and claim. A client receives the claim only if
`roles` is in its registered scopes **and** the request asks for it; nothing is
granted to existing clients. A client that already had an application scope
literally named `roles` now gets the claim when it asks for that scope. Service
accounts may send `scope=roles` on the client-credentials grant.

**SDKs.** `require_role` in the SDKs no longer reads OAuth scopes. It reads the
`roles` claim only and answers `403` when the claim is absent, so an application
that uses `require_role` must request the `roles` scope on its sign-in. For a
scope check, use the new `require_scope`. The claim is a snapshot, stale for at
most one access-token lifetime; `require_access` stays authoritative
([The `roles` scope and access-token claim](../api/roles-claim.md)).

### SA-12 — gRPC `UserService` permissions

- `GetUser` of another user now requires `users:get`; a caller can always read
  itself.
- `ValidateCredentials` is restricted to service accounts (`aud = axiam:m2m`)
  holding the new permission `users:validate_credentials`. **No role holds it
  after the upgrade**, so an SDK or service that calls it receives
  `PERMISSION_DENIED` until an operator grants the permission to the service
  account's role. It is seeded to no default role and reconciliation never adds
  it.
- Every answered `ValidateCredentials` call writes an
  `auth.credentials_validated` audit row.

See [gRPC](../api/grpc.md).

### SA-13 — tenant suspension is enforced

Setting a tenant to `Suspended` now ends its sessions and refresh tokens in the
same transaction, and refuses sign-in, token issuance, refresh, REST, gRPC,
and AMQP authorization for its principals with `tenant_suspended` (REST `403`,
OAuth2 `400`, gRPC `PERMISSION_DENIED`); a SCIM provisioning token of a
suspended tenant gets the plain `401` an unknown token gets, with no code. Its
data is kept.

**Before the upgrade, for any tenant that is already `Suspended`.** Until now
the status was stored but not enforced, so a tenant may already hold it. The
release performs no migration for that state: the revocation runs only inside
the status write. Do this:

1. List the tenants whose status is `Suspended`
   (`GET /api/v1/organizations/{org_id}/tenants`).
2. If the **organization's own tenant** is among them, set it back to `Active`
   first. Its principals are the only ones that can lift a suspension, and the
   new checks refuse them with `tenant_suspended` while it is suspended; only a
   direct datastore write recovers that.
3. Once the upgrade is complete (no replica of the previous release is still
   serving), send `{"status":"Suspended"}` again for every tenant that
   should stay suspended
   (`PUT /api/v1/organizations/{org_id}/tenants/{tenant_id}`). Any write with
   that status runs the revocation, but only on a replica of this release: an
   old replica's status write revokes nothing and it still mints sessions for a
   suspended tenant, so a re-suspend sent mid-rollout can leave sessions that
   return when the suspension is lifted. Until you do, such a tenant is refused at
   every door, but still holds its pre-upgrade sessions and refresh tokens, and
   lifting the suspension would bring them back.

- Setting the tenant back to `Active` does **not** restore the sessions revoked
  by a suspension written after the upgrade; users sign in again.
- Suspension revokes sessions and OAuth2 refresh tokens only. SCIM provisioning
  tokens, OAuth2 client and service-account secrets, certificates and passwords
  are untouched, and scheduled directory sync keeps running. After a compromise,
  revoke or rotate those **before** lifting the suspension.
- The organization's own tenant cannot be suspended (`409
  organization_tenant_not_suspendable`).
- Organization principals can still read the tenant and change its status.
- Clients and monitors that treated `Suspended` as cosmetic must handle the new
  error code. Audit ingestion over AMQP is still accepted for a suspended
  tenant.

See [Tenant suspension](../admin/tenant-suspension.md).

### SA-04 and SA-06 — own-account routes and SCIM passwords

**SA-04.** An access token AXIAM minted for an OAuth2 client (one carrying a
`client_id` claim, as a relying party holds for its user) is now refused `403`
(`authorization_denied`) on the user's own-account acts: the consent step
(`/api/v1/account/consents/oidc-scopes`), account deletion and export, the
credential-management routes (passwords, MFA, passkeys), self-updates, the
own-account SCIM `PUT`, `PATCH` and `DELETE`, and `DELETE /api/v1/users/{id}`
for oneself. `/oauth2/authorize` is different: there a client-minted token is
treated as no credential at all, so a browser is sent to sign in, and a client
without `browser_sso` gets `401` rather than `403`. A console sign-in
(the first-party sign-ins) is unaffected. A relying party that called such a
route with its user's access token worked before the upgrade and gets `403`
now: send the user to the AXIAM console for the act instead. See
[`sdks/CONTRACT.md`](../../sdks/CONTRACT.md) (contract 1.67) and
[SCIM provisioning](../api/scim-provisioning.md).

**SA-06.** A SCIM `POST`, `PUT` or `PATCH` that carries a `password` is answered
`400` with `scimType: "mutability"` in a tenant whose effective OPAQUE mode is
`required`; the user sets a password through the self-service change or reset
flow. A SCIM `POST /Users` is refused the same way, so an identity provider that
sends an initial password cannot provision users in such a tenant until it stops
sending one. The credential-version behaviour is described under "A credential change
ends the artefacts of the old credential (SA-06)" earlier in this guide.

### SA-11 — the SAML SP requires an audience

An assertion is accepted only if its `<Conditions>` carry an
`AudienceRestriction` that names the SP entity ID, and its `Recipient` and
`Destination` match the ACS URL the sign-in started with, on the form-POST ACS
as well as the JSON one. There is no per-IdP opt-out. **An IdP that omits the
audience restriction is now refused**: before the upgrade, ask the IdP
administrator to add the AXIAM SP entity ID as an audience, and test one
sign-in per IdP.

### SA-14 and SA-15 — internal AMQP queues

The mail, webhook, SSF-push, SCIM-push and CIBA-ping queues now carry a signed
envelope. **Drain those queues and the `.retry` queues of the four outbound kinds before the upgrade**,
or set `AXIAM__AMQP__INTERNAL_QUEUES__REQUIRE_SIGNATURE=false` for one
deployment on a vhost nobody else can publish to; old replicas cannot read the
envelope, so roll producers and consumers together. Messages already in a
`.dlq` replay only with the flag off. Mail to a user that cannot be read, and
deliveries to a disabled or unsubscribed webhook, are no longer sent. Full
procedure: [Upgrading: drain the queues](#upgrading-drain-the-queues-or-relax-the-check-for-one-deployment);
operator summary: [Internal queue signing](../admin/internal-queue-signing.md).

SA-15 is additive on the wire: an authorization response now carries
`tenant_id`, the request's `nonce` and an `hmac_signature`, and goes to the
request's `reply_to` queue when one is set. Consumers that ignore unknown
fields are unaffected. A requester that sets `reply_to` now receives its answer
on that queue instead of the shared `axiam.authz.response`, except a queue
named `axiam.…`, which is reserved: such a request is answered on the shared
queue. (Since the 2026-12 fixes only broker-named and listed queues are
answered on; see
[Reply queues of authorization requests](#reply-queues-of-authorization-requests-h-034).)

### Back-channel logout tokens name their key (#880, contract 1.69)

A back-channel logout token is now signed with the `kid` that `/oauth2/jwks`
publishes for the signing key, as access and ID tokens already were; its
header is `{"alg":"EdDSA","typ":"logout+jwt","kid":"…"}`. Nothing else in the
token changes, and nothing needs configuring.

- **Relying parties that verify logout tokens need nothing.** A standard OIDC
  library that selects the JWKS key by `kid` now finds it; one that tried every
  key keeps working.
- **An SDK-based relying party could not verify a genuine logout token before
  this release** (except with the C SDK against a one-key JWKS): the AXIAM SDKs
  select the key by `kid`, and the token carried none, so every back-channel
  logout was refused at the RP. It works as soon as the server is upgraded,
  with the SDK release the RP already runs; SDK 1.4.0 (contract 1.69) adds the
  tests that keep it working. A logout token minted by a replica of the
  previous release still carries no `kid` and is refused, as every logout token
  was before.
- The `kid` does not make a logout token usable as an access token: every
  access-token door refuses it by its `typ` and, independently, because it has
  no `tenant_id` (CONTRACT §34.13 (a)).

### SA-10 — no egress proxy for guarded fetches

Webhooks, back-channel logout, SSF push, CIBA ping, CIMD, JWKS and discovery
fetches, token exchange, social and SAML metadata fetches, outbound SCIM, HTTP
mail providers and FIDO MDS now ignore `HTTP_PROXY`, `HTTPS_PROXY` and
`ALL_PROXY`. If the network allows egress only through a proxy, these fetches
fail until a network-layer rule (a firewall rule or a transparent egress
gateway) allows them. See
[Outbound SSRF guard](#outbound-ssrf-guard--same-network-idps-axiam__pki__ssrf_allowed_hosts).

### SA-16 — SurrealDB credentials and the dev image

- The Compose files and the Kubernetes StatefulSet now pass the SurrealDB root
  credentials as `SURREAL_USER` and `SURREAL_PASS` instead of `--user` and
  `--pass` on the command line, so they no longer appear in the process list.
  An operator with a **customised SurrealDB command or StatefulSet** must make
  the same move. That SurrealDB 4 honours these variables was not run-verified
  against a running database (the fix was checked with `docker compose config`
  and a YAML parse only): smoke-test it before you roll out.
- The development Compose stack pulls
  `ghcr.io/ilpanich/axiam/server:${AXIAM_IMAGE_TAG:-1.3.1}`, the namespace the
  release pipeline publishes to, not `…/axiamhq/…:latest`. Override the tag with
  `AXIAM_IMAGE_TAG`; the default is bumped with each release.

### SA-09 — erasure cancel restores the prior status

Cancelling an account-erasure request now restores the account to the status it
had before the request (`Locked`, `Inactive` and `PendingVerification` are no
longer turned into `Active`). A request created before schema v120 has no
recorded status and restores `Active`, as every cancel did.

### Wave 4 hardening — SA-40 to SA-45

- **SA-40, REST edge.** A path segment that percent-decodes (repeatedly) to `.`
  or `..` is no longer treated as public; the CSRF exemption is an exact match;
  a percent-encoded duplicate tenant selector (`tenant%5Fid`) is refused `400
  invalid_request` before authentication.
- **SA-41, OAuth2.** A `code_verifier` presented for a code with no stored
  challenge is `invalid_grant`; another client presenting a PAR `request_uri`
  no longer spends it; introspection (REST and gRPC) reports `active: false`
  when the session a user token names is gone: the `sid` claim, else `jti`,
  which is where a first-party sign-in token carries its session id. A
  service-account, client-credentials, exchanged, RPT or device token names no
  session and is unaffected.
- **SA-42, SSRF guard.** Cloud-metadata and other never-allowed addresses are
  refused even when a deployment allows private addresses; `::1` stays reachable
  there. `::ffff:0:0/96` is classified as special-purpose.
- **SA-43, MFA.** A TOTP secret is now pending until confirmed (schema v121),
  so re-enrolment cannot invalidate a confirmed authenticator. An MFA setup
  token minted by the previous release cannot complete an enrolment (it has no
  `jti`, so TOTP enrol and confirm refuse it; the user signs in again, and it
  expires in five minutes anyway), and setup tokens are single-use. A wrong second-factor code
  now counts toward the per-account lockout; **for accounts with MFA, the
  password step no longer resets `failed_login_attempts`** — only a completed
  second factor does. A WebAuthn second factor refuses a deactivated or locked
  account.
- **SA-44, audit and health.** Audit rows redact the token of
  `/api/v1/account/export/{token}`; `GET /health/jobs` reports `last_error` as a
  category (for example `internal_error`, `directory_unavailable`), not the
  error text; the detail stays in the warn log. Anything that parsed the old
  text must read the category. The OpenAPI spec digest changed, so SDK
  repositories re-sync `sdks/openapi.json`.
- **SA-45, Kubernetes and Compose.** The `k8s/` pods no longer automount a
  ServiceAccount token (`automountServiceAccountToken: false`); a workload that
  needs the Kubernetes API must opt in. `allow-ingress-to-server` admits only
  the ingress controller's pods, selected by the ingress-nginx chart labels:
  **check the labels match your controller** (with a hostNetwork controller the
  CNI may see node IPs and neither selector matches, as before). The dev and e2e
  Compose files publish SurrealDB, RabbitMQ and dev Vault on `127.0.0.1` only.
  `TRUSTED_PROXIES` is documented next to `TRUSTED_HOPS` in the ConfigMap.

## Plaintext client ID metadata documents

`AXIAM__OAUTH2__CIMD_ALLOW_HTTP` — default **`false`**. Client ID metadata
documents are fetched over `https` only unless this is `true` **and** the
tenant's `cimd.allow_http` is on. Development only: with both on, the first hop
may also resolve to a private or loopback address. **Upgrade note:** a tenant
that already stores `cimd.allow_http: true` stops fetching over `http` until the
variable is set, and a client registered from an `http` document can neither
authorize nor obtain or refresh a token until then; its record is kept. See
[client ID metadata documents](../admin/client-id-metadata-documents.md#cimdallow_http-does-more-than-its-name-says).

## Access-token type (`typ: at+jwt`) and upgrading

Every access token AXIAM mints carries the JOSE header `typ: at+jwt`
(RFC 9068 §2.1) and a `kid`. The other JWTs signed with the same key each name
their own kind, and every verifier requires its own:

| Token | `typ` | `kid` |
|---|---|---|
| Access token (every grant, RPT, token exchange) | `at+jwt` | yes |
| OIDC ID token | `JWT` | yes |
| WebAuthn ceremony state | `axiam-webauthn-state+jwt` | no |
| MFA challenge (after the password factor) | `axiam-mfa-challenge+jwt` | no |
| MFA setup (MFA enforced, none enrolled) | `axiam-mfa-setup+jwt` | no |
| Back-channel logout token | `logout+jwt` | no |
| SSF Security Event Token | `secevent+jwt` | yes |

The ceremony tokens (WebAuthn state, MFA challenge and setup) are only ever
read back by AXIAM itself, which verifies them with its own key rather than
by JWKS lookup, so they name no JWKS key: a relying party that selects keys
strictly by `kid` finds none for them.

An access-token verifier (REST, gRPC interceptor and `ValidateToken`,
introspection, RFC 8693 `subject_token`, UMA `claim_token`) also refuses any
token whose claims carry `purpose`, whatever its `typ`. An `id_token_hint`
(end-session, `/oauth2/authorize`, CIBA) is accepted only with `typ: JWT` or
no `typ`, and only if its claims carry none of `jti`, `purpose`, `scope` or
`client_id`, which no ID token has ever carried; an access token or any other
kind above is refused as a hint, including an access token minted by a
release before this one (`typ: JWT`), however old.

| Variable | Purpose |
|---|---|
| `AXIAM__AUTH__REQUIRE_ACCESS_TOKEN_TYP` | Default **`true`**: an access token without `typ: at+jwt` is refused. `false`, `0`, `no` or `off` (any case) relax it; an unrecognised value stops the server at startup with a configuration error. |
| `AXIAM__AUTH__ALLOW_MISSING_AUD_AS_USER` | Default **`false`**: an access token without `aud` is refused on user routes and on gRPC. Enabled only by `true`, `1` or `yes` (any case). `false`, `0`, `no`, `off` and also `on` leave it disabled. Like every `AXIAM__*` boolean, any other value — empty, padded with whitespace, a typo — stops the server at startup with a configuration error. |

**What the default costs on upgrade.** Releases before this change minted
access tokens with the generic `typ: JWT`. With
`AXIAM__AUTH__REQUIRE_ACCESS_TOKEN_TYP=true` those tokens are refused as soon
as a replica runs the new release, so every signed-in user has to sign in
again, or refresh, within one access-token lifetime
(`AXIAM__AUTH__ACCESS_TOKEN_LIFETIME_SECS`, 15 minutes by default). Refresh
tokens are opaque and unaffected: a client that refreshes on a 401 gets a typed
token and carries on. An MFA or WebAuthn ceremony in flight at the moment of
the upgrade (at most `mfa_challenge_lifetime_secs`, 5 minutes) has to be
started again.

**Relaxing it for one rolling upgrade.** While old and new replicas serve
together, set `AXIAM__AUTH__REQUIRE_ACCESS_TOKEN_TYP=false` on the new
replicas. An untyped token is then accepted only if its claims carry no
`purpose`; acceptances are logged at `warn` at most once a minute per process,
each line giving how many were accepted since the last one, and the server
logs a `warn` at startup. The MFA and WebAuthn verifiers likewise accept the previous
release's untyped tokens of their own kind. Set it back to `true` (or unset
it) once every replica runs the new release and one access-token lifetime has
passed. A token of any other `typ` is refused in both modes.

## Recovering the bootstrap setup token

On a deployment that has **not** been bootstrapped yet, an operator who lost
the one-time setup token from the first-boot log can mint a new one:

```
axiam-server setup-token --remint
```

The token is printed to stdout and nowhere else. The command refuses with exit
code `2` once the deployment has any user or any redeemed setup token — see
[the bootstrap section of the administration guide](../admin/README.md#i-lost-the-setup-token)
for the gate and what to do when it refuses.

## Argon2id hash concurrency (memory-DoS protection)

Password hashing/verification uses Argon2id with OWASP-recommended parameters
(`m=19456, t=2, p=1`). Each **in-flight** Argon2id operation allocates a
~19 MiB memory arena. Unbounded concurrency is therefore an unauthenticated
**memory-DoS** vector: a burst of concurrent logins multiplies that arena by
the number of simultaneous hashes. In benchmarking, an unbounded login flood
pegged 2 cores and drove server RSS to ~970 MiB (≈ 50 concurrent × 19 MiB),
approaching the 1024 MiB container cap, while p95 latency ballooned to ~2.1 s.

AXIAM bounds this with a process-wide semaphore shared across all CPU-bound
crypto (login, password change, password reset, and PKI keygen/sign). The
permit count caps peak concurrent arenas (and thus peak crypto RSS); a
configurable acquire timeout sheds load with an HTTP **503** backpressure
response instead of queueing unboundedly once every permit is held. The
Argon2id cost parameters themselves are never weakened to gain throughput.

| Key | Purpose |
|---|---|
| `AXIAM__AUTH__MAX_CONCURRENT_HASHES` | Max concurrent Argon2id hash/verify operations. `0` (default) = auto → `min(CPU cores, 4)`. Raise only if the host has spare memory headroom (peak crypto RSS ≈ this value × 19 MiB); lower to harden a tightly memory-capped container. |
| `AXIAM__AUTH__HASH_ACQUIRE_TIMEOUT_SECS` | Seconds a request waits for a hash permit before returning a `503 service_unavailable` backpressure error. Default `5`. Lower for faster load-shedding under attack; raise to tolerate longer queues before shedding. The same wait bounds the SAML signature verifications that share the permits (the SP's ACS, the IdP's SSO/SLO receiver, IdP metadata): past it the ACS answers as for an invalid signature, the IdP receiver answers `503` with `Retry-After`, and the timeout is logged at `warn`. It also bounds the authenticated acquires: the IdP's assertion signing (a `503` retry page with `Retry-After`) and SLO signing (a partial logout hop), and the CA, certificate and PGP routes' key generation and signing (`503`). The CRL re-sign keeps its own five-second wait.A busy ACS has already consumed the one-time login state, so the user must start the sign-in again; the operator's signal is the gate's `warn` log line with `site` `saml_acs`. |

The 503 path preserves the SEC-026 username-enumeration defence: the login
"user not found" branch and the branch that refuses an account serving a
temporary lockout each run one dummy verify under the same permit acquisition
and timeout as the real password-verify branch, so all three remain timing- and
status-indistinguishable under both normal and saturated load. gRPC
`UserService/ValidateCredentials` does the same on every refusal (an unknown
name, a locked, non-active or directory account), answering `UNAVAILABLE`
where a wrong password would (T-469, #564).

## Memory allocator (jemalloc, H4)

The released server image (`docker/Dockerfile.server`) links **jemalloc**
(via `tikv-jemallocator`) as the process-wide global allocator instead of the
platform default (glibc malloc). This is a build-time choice, not a runtime
setting — there is nothing to configure to get it; it ships this way.

**Why:** the platform default allocator does not return freed memory from a
burst of concurrent Argon2id login hashing (see **Argon2id hash concurrency**
above) back to the OS — retained RSS plateaus well above baseline and stays
there. The G6/D9 memory-retention experiment measured, on identical
workloads (a 50-VU login burst, 10-minute post-burst observation window):

| Variant | Baseline RSS | Peak RSS (during burst) | Retained RSS (post-burst plateau) | Retained above baseline |
|---|---|---|---|---|
| Default allocator (glibc malloc) | 68 MiB | 491 MiB | 376 MiB | +309 MiB |
| jemalloc | 69 MiB | 126 MiB | 86 MiB | +17 MiB |

jemalloc closed **94%** of the 309 MiB retention gap (ship threshold was
≥30%), also cutting the in-burst peak by ~74%, and with **no throughput or
latency regression** recorded against the default-allocator run. Full
numbers and methodology: [`claude_dev/memory-retention-experiment.md`](../../claude_dev/memory-retention-experiment.md) §6.

**`MALLOC_CONF` tuning: not needed.** jemalloc's out-of-the-box decay
settings (dirty pages purged back to the OS on jemalloc's default ~10s decay
timer) were sufficient to produce the numbers above — no
`MALLOC_CONF`/`_RJEM_MALLOC_CONF` environment variable is set in the image or
recommended for a default deployment. If a workload's retention profile ever
warrants tighter decay (e.g. `dirty_decay_ms:1000,muzzy_decay_ms:0` to purge
freed pages within ~1s of a burst subsiding, trading a few more `madvise`
syscalls and next-burst page-fault cost for faster reclaim), it can be set at
container-start time without a rebuild — see
`claude_dev/memory-retention-experiment.md` §5 for the trade-off — but treat
that as a measured opt-in, not a default recommendation.

**Escape hatch (musl/platform edge cases):** the Dockerfile's
`CARGO_FEATURES` build ARG defaults to `jemalloc`; build with
`--build-arg CARGO_FEATURES=` (empty) to fall back to the platform allocator
for a target where `tikv-jemallocator`/`jemalloc-sys` doesn't build or link
cleanly (SAML support is unaffected either way — it comes from the crate's
own `default = ["saml"]` feature, not this ARG):

```bash
docker build --build-arg CARGO_FEATURES= -f docker/Dockerfile.server -t axiam-server .
```

For a native (non-container) build, the crate feature itself stays opt-in
either way:

```bash
cargo build --release -p axiam-server                     # platform default allocator
cargo build --release -p axiam-server --features jemalloc  # jemalloc
```

A running server logs which allocator is active at startup
(`allocator=jemalloc` or `allocator=system` in the structured JSON log line
"Global allocator: ...") — check `docker logs`/`kubectl logs` to confirm
which one a given image was built with.

## Authorization decision cache (optional, D7)

A per-tenant cache of authorization decisions that skips the SurrealDB work of a
repeated check. **On by default since v1.4** (5 s TTL; it was off before);
it changes performance only, never the decision an endpoint returns — except
for the bounded revocation window described below.

| Key | Purpose |
|---|---|
| `AXIAM__AUTHZ__DECISION_CACHE_ENABLED` | Master switch. Default `true`. Set `false` and the authorization path is byte-for-byte identical to a build without the cache. |
| `AXIAM__AUTHZ__DECISION_CACHE_TTL_SECS` | Cached-decision TTL in seconds (default `5`). Also the upper bound on revocation latency if an invalidation event is ever missed — keep it short. |
| `AXIAM__AUTHZ__DECISION_CACHE_MAX_ENTRIES` | Max cached decisions **per tenant** before FIFO eviction (default `10000`). Memory bound. |
| `AXIAM__AUTHZ__DECISION_CACHE_BROADCAST_ENABLED` | Cross-replica invalidation over RabbitMQ. Default `false`. See [below](#cross-replica-invalidation-42). Requires the cache to be enabled. |
| `AXIAM__AUTHZ__DECISION_CACHE_BROADCAST_SKEW_SECS` | How far the clocks of the replicas may differ (default `30`). An invalidation outside it is applied too, with a warning; a heartbeat outside it does not count. Only used when the broadcast channel is on. |

**Security posture (safe under AXIAM's default-deny / deny-override model):**
every access-*narrowing* mutation (role/grant/group/resource change) invalidates
the affected cache entries immediately, wired into the mutation handlers — so on
the replica that handled the mutation **no revocation leaves a stale allow**.
Since deny-override shipped, "narrowing" includes *adding* a grant whose effect
is `deny`; grant mutations flush the tenant regardless of effect, so that case
is covered on the same path. The TTL is the bounded-staleness backstop: a missed invalidation
self-heals within `AXIAM__AUTHZ__DECISION_CACHE_TTL_SECS`. Full rationale and
the per-mutation invalidation table are in the
[Admin Guide](../admin/README.md#authorization-decision-cache-optional-d7).

> **⚠ Multi-replica caveat — applies by default, unless you also enable the
> broadcast channel below.** On its own the cache and its invalidation are
> **process-local**. "Revocation is immediate" is then a **single-process**
> property. Run two or more replicas and a revocation handled by one replica
> leaves the others serving the pre-revocation decision until their entries
> expire, so the **deployment's worst-case revocation latency becomes
> `AXIAM__AUTHZ__DECISION_CACHE_TTL_SECS` (default 5 s)** — on every read path,
> including the `RequirePermission` guard on the admin endpoints, and with no
> audit signal distinguishing a cached allow from a fresh one. In the
> Kubernetes manifests under `k8s/` (multi-replica by default) the default
> accepts a ≤ 5 s revocation window across replicas; set
> `AXIAM__AUTHZ__DECISION_CACHE_BROADCAST_ENABLED=true` to bring it back to
> milliseconds, or `AXIAM__AUTHZ__DECISION_CACHE_ENABLED=false` to remove it.

### Cross-replica invalidation (§4.2)

`AXIAM__AUTHZ__DECISION_CACHE_BROADCAST_ENABLED=true` (default `false`;
requires `AXIAM__AUTHZ__DECISION_CACHE_ENABLED=true`) removes the multi-replica
window above. Every invalidation a mutation triggers is published, HMAC-signed,
to the **fanout** exchange `axiam.authz.cache.invalidate`; each replica binds
its own exclusive auto-delete queue `axiam.authz.cache.invalidate.<replica-uuid>`
and applies what it receives. A revocation then propagates to *all* replicas in
broker-latency time instead of being bounded by the TTL — the TTL stays as the
backstop it always was.

**Requirements.** RabbitMQ must be reachable (it already is: AXIAM will not
start without it) and `AXIAM__AMQP__SIGNING_KEY` must be set — the same
mandatory §8 master key the authz/audit consumers use, from which a server-only
key for these messages is derived (HKDF-SHA256). Every replica must share the
master key.
No new broker credentials, exchange configuration or ports are needed beyond
permission to declare and bind on that exchange. (A second fanout exchange,
`axiam.mtls.trust_anchors.reload`, is always used, whatever this setting says:
it tells the replicas to re-read the mTLS trust anchors, and needs the same
permission.)

**Two behaviour changes you must plan for before flipping this on:**

| When | What happens | Why |
|---|---|---|
| The broker does not confirm an invalidation broadcast | The **mutation returns 503** (`service_unavailable`) | The database write is durable, but the other replicas were not told. Reporting success would be a lie, and would silently hand back the TTL window you enabled this to remove. These mutations are idempotent in the narrowing direction — **retry is safe**; a retry that finds the row already gone broadcasts again before it answers `404`. AXIAM also repeats the broadcast itself until the broker confirms it, so a SCIM group `PUT` sent again can answer `200` without a broadcast of its own. What is still unconfirmed when the process ends is lost; the cache lifetime then bounds it. |
| A replica's invalidation consumer is not connected (startup, broker outage, network partition) | That replica **stops serving from its cache** and evaluates every check against the database — correct, just slower — until it has subscribed again, and then starts from an empty cache. After a broker outage AXIAM does this by itself, up to about a minute after the broker is back | Serving allows it can no longer invalidate is the security hole; hard-failing every authorization check would be a worse availability regression than the slowdown. |

A replica sees a closed broker connection within a second, however short the
interruption was. A connection that only goes silent, or a queue that is no longer
bound to the exchange, is noticed by its heartbeat after about 30 s (three missed
intervals of 10 s); until then it can serve a cached allow, for no longer than the
cache lifetime (`AXIAM__AUTHZ__DECISION_CACHE_TTL_SECS`, 5 s by default). After
such a silence the replica subscribes again and uses its cache once a heartbeat
has come back.

**Both degraded modes are loud, not silent:**

* Losing the consumer logs `AuthZ decision cache UNTRUSTED …` at **ERROR**, and
  regaining it logs the matching INFO.
* The periodic `AuthZ decision cache stats (D7)` line carries `trusted=` and
  `bypassed=`. **`trusted=false`, or a rising `bypassed`, is the alert
  condition**: that replica is running uncached. Expect its authorization
  latency to return to the uncached numbers in
  [the authz read path guide](authz-read-path.md) while it is in that state.
* A 503 from a role/permission/group/resource/scope mutation with
  `"could not be broadcast to other replicas"` in the body means the broker,
  not the database, is the problem.

**Capacity.** One small transient message per access-narrowing mutation,
fanned out to N replicas. Administrative mutation rates are orders of magnitude
below authorization check rates, so this is negligible next to the existing
authz/audit/webhook traffic on the same broker.

**Clock sync.** Replicas should be NTP-synchronised (they already must be for JWT
`exp` handling). An invalidation whose `issued_at` is further than
`AXIAM__AUTHZ__DECISION_CACHE_BROADCAST_SKEW_SECS` (default 30 s) from the
receiving replica's clock is applied all the same, because all it can do is empty
the cache, and a warning says that the clocks differ.

**What an attacker with publish rights to the exchange can do:** empty
caches, and not at will. A message that cannot be verified may have been a
genuine revocation from a replica with another key, so it empties the receiving
replica's cache: at once for the first, then at most once a second. A flood of
them shortens the life of a cached decision to one second and logs one ERROR line
a minute, `AuthZ cache invalidation NOT VERIFIED`. A captured broadcast acts at
most once per freshness window. Nothing that arrives on the wire **ever**
switches a replica's cache off: trust follows the consumer's connection state.
Give publish rights on the exchange to the AXIAM server alone.

## Session-validation cache (optional, I6)

Access tokens are stateless JWTs, so every authenticated request re-reads the
`session` row behind the token's `jti` to confirm the session has not been
revoked (D-15 / REQ-7). That is **one SurrealDB read per authenticated
request** — including on `POST /api/v1/authz/check`, and it is *not* covered by
the authorization decision cache above. It is the reason enabling the decision
cache lifted gRPC authorization checks 13× but REST checks only 5% in benchmark
run 4: the two caches cover different round-trips, and the gRPC surface never
had this one (its interceptor validates the JWT signature and stops).

| Key | Purpose |
|---|---|
| `AXIAM__AUTH__SESSION_VALIDATION_CACHE_TTL_SECS` | TTL in seconds for a *positive* session-validity answer. Default **`5`** since v1.4 (it was `0`), matching the decision cache. `0` disables it — every request then reads. |

What the cache stores and does not store:

* Only **positive** answers. A missing or revoked session is never cached, so a
  freshly-created session works immediately and a revoked one can never be
  resurrected by a stale negative.
* Entries carry the session row's own `expires_at` and are rejected exactly on
  time — **session expiry is never extended by this cache**, whatever the TTL.
* Every session-deleting method on the repository (`invalidate`, `consume`,
  `invalidate_user_sessions`, `invalidate_user_sessions_except`,
  `cleanup_expired`) drops the affected entries in the same call. Code that
  deletes session rows of its own accord, with a user or a tenant, ends the
  sessions through the repository as well.
* A session read that began before a revocation is not cached after it.

> **⚠ Multi-replica caveat — identical to the decision cache.** The cache and
> its invalidation are **process-local**. On a single replica a logout or
> password change takes effect immediately. With two or more replicas, a
> session revoked on replica A stays acceptable on replicas B…N for up to
> `AXIAM__AUTH__SESSION_VALIDATION_CACHE_TTL_SECS` — 5 s by default. Unlike
> the decision cache there is no broadcast channel for this one: set it to `0`
> in a multi-replica deployment that needs a logout to reach every replica on
> the next request, and never set it longer than the decision cache's TTL.

## Record caches (tenant, client, user, service account — v1.4)

The token endpoints, UserInfo and session refresh re-read the same three
records on every request: the client's tenant (is it still live?), the OAuth2
client, and the account behind the token (may it still act?). Since v1.4 those
**read-only** lookups are served from a short-TTL in-process cache.

| Key | Purpose |
|---|---|
| `AXIAM__DB__RECORD_CACHE_TTL_SECS` | TTL of every record cache, in seconds. Default **`5`**, the same bound as the decision and session-validation caches. `0` disables them. |
| `AXIAM__DB__RECORD_CACHE_MAX_ENTRIES` | Bound on each cache's entries (default `10000`). |

What it does and does not do:

* Only reads that decide nothing they write back use it — tenant liveness in
  client authentication, the client lookup of the token endpoints, the account
  checked by UserInfo, introspection, refresh and the OAuth2 grants. The
  general `get_by_id` that read-modify-write code relies on (failed-login
  counters, TOTP replay steps, settings) is **never** cached.
* The service account or OAuth2 client behind a machine token is checked through
  it on every request, on REST and gRPC, so that disabling or deleting one ends
  the tokens it holds. With the caches off that is one datastore read per
  machine request.
* A cached account carries **no credential material**: its password hash and
  MFA secret, or a service account's secret hash, are blanked before it is
  stored.
* Every write through the owning repository — suspending or deleting a tenant,
  updating, deleting or re-keying a client, changing, locking or deleting an
  account, disabling or deleting a service account — drops the entry in the same call, so on a **single replica** it
  normally takes effect on the next request. The bound is the cache lifetime
  (`AXIAM__DB__RECORD_CACHE_TTL_SECS`): a request that read the record just
  before the write may still serve it that long.

> **⚠ Multi-replica caveat — the same 5 s as the other caches.** A change made
> on another replica, or outside the owning repository (a restore, a direct
> database edit), is seen within `AXIAM__DB__RECORD_CACHE_TTL_SECS`. In
> particular a rotated client secret keeps working on the other replicas for up
> to the TTL. Set it to `0` where that window is not acceptable.

## Datastore engine: HTTP or WebSocket (v1.4)

| Key | Purpose |
|---|---|
| `AXIAM__DB__ENGINE` | `http` (default) or `ws`. |
| `AXIAM__DB__WS_REQUEST_DEADLINE_SECS` | With `ws`: the longest a REST request may take before it is answered `503` with `Retry-After` (default `60`; `0` = none). Ignored with `http`. |
| `AXIAM__DB__HTTP_REQUEST_DEADLINE_SECS` | The same bound with `http`, for a datastore that accepts and never answers (default `300`; `0` = none). |

AXIAM moved to the HTTP engine because the WebSocket engine of older
SurrealDB SDKs lost its namespace and database after a reconnect and answered
"not found" for records that existed (SDK issue #5750). The 4.0 SDK replays the
connection's `use` and `signin` on every reconnect, and a restart probe found
no lost namespace (`claude_dev/db-query-optimization.md` §8.4), so WebSocket is
offered again, **opt-in**:

* It saves the per-request authentication and parsing the HTTP engine costs
  the database — about 240–290 µs of SurrealDB CPU per round trip on 4.0.1.
* While the connection is down a query **waits** for it to come back instead of
  failing. The SDK has no per-query timeout on its remote engines, so AXIAM
  bounds the request instead: REST requests by
  `AXIAM__DB__WS_REQUEST_DEADLINE_SECS` (above the 30 s an SSF long poll may
  wait), gRPC requests by the listener's existing 30 s timeout.
* A URL with a scheme (`ws://`, `wss://`, `http://`, `https://`) is used as
  given; a bare `host:port` gets the scheme of the chosen engine.

Soak it in your environment — idle periods, database restarts, a proxy that
drops idle connections — before relying on it.

## TCP_NODELAY on the REST listener (I5)

| Key | Purpose |
|---|---|
| `AXIAM__SERVER__TCP_NODELAY` | Set `TCP_NODELAY` (disable Nagle's algorithm) on accepted REST connections. Default `true`. |

actix-web does not set this socket option unless asked, so before AXIAM set it
explicitly the REST listener ran with Nagle **enabled** while the gRPC listener
(tonic, which defaults it on) did not. Nagle only costs anything when a
response reaches the socket as more than one write and the last write is a
partial segment — the kernel then holds that fragment until the peer
acknowledges the previous one, and Linux's delayed-ACK timer is 40 ms. That is
the leading explanation for the flat ~43 ms per-request floor benchmark run 4
measured on the TLS client-credentials endpoint with nothing saturated.

`false` restores the previous behaviour and exists so the effect can be
A/B-measured. There is no security implication either way.

## Rate limiting

Every authentication/OAuth2 endpoint is rate-limited (see
`crates/axiam-api-rest/src/config/rate_limit.rs`) by two cooperating layers:
a per-replica in-memory limiter, which all worker threads of the server share,
and a process-wide, write-behind shared
counter (`axiam_db::rate_limit_counter::SharedRateLimitCounter`,
`middleware::rate_limit_shared`) that closes the multi-replica gap. Both
layers derive their bucket key the same way. `GET /api/v1/users` is **not**
wrapped by either limiter — it was fixed to stop inheriting the `/users`
registration bucket (see the note at the end of this section) and now sits
unlimited, matching its siblings `GET /roles` and `GET /resources`.

| Key | Purpose |
|---|---|
| `AXIAM__RATE_LIMIT__LOGIN_PER_MIN` | Max `/auth/login` requests per minute per key (default `10`). `/auth/federation/link-offer` and `/auth/federation/link-offer/decline` have the same limit, each in a bucket of its own (`federation_link_offer`, `federation_link_offer_decline`) that takes nothing from the sign-ins'. |
| `AXIAM__RATE_LIMIT__REGISTER_PER_MIN` | Max register requests per minute per key (default `5`). Also `POST /api/v1/admin/bootstrap`, per address. |
| `AXIAM__RATE_LIMIT__TOKEN_PER_MIN` | Max `/oauth2/token` requests per minute per key (default `120`). A token request carrying **no client credential** (a public client) is counted here like any other; a flood from one address meets `429` `rate_limit_exceeded` — see [Public clients](../admin/public-clients.md#rate-limiting). The 1.1.0 second bucket for such requests was removed in 1.1.1 (#685). |
| `AXIAM__RATE_LIMIT__PASSWORD_RESET_PER_MIN` | Max password-reset requests per minute per key (default `3`). Also `verify-email`, `resend-verification` and `reset/confirm`, each in a bucket of its own. |
| `AXIAM__RATE_LIMIT__MFA_PER_MIN` | Max MFA enroll/confirm/verify requests per minute per key (default `5`). |
| `AXIAM__RATE_LIMIT__WEBAUTHN_PER_MIN` | Max WebAuthn ceremony requests per minute per key (default `10`). Applies to each of the six `/auth/webauthn/*` routes independently, so it is the per-minute ceremony allowance — deliberately equal to `LOGIN_PER_MIN`. |
| `AXIAM__RATE_LIMIT__INTROSPECT_PER_MIN` | Max `/oauth2/introspect` requests per minute per key (default `600`). Also `/oauth2/userinfo`, per address, in a bucket of its own. |
| `AXIAM__RATE_LIMIT__REVOKE_PER_MIN` | Max `/oauth2/revoke` requests per minute per key (default `60`). |
| `AXIAM__RATE_LIMIT__AUTHZ_CHECK_PER_MIN` | Max authz-check requests per minute per key (default `1800`). |
| `AXIAM__RATE_LIMIT__DEVICE_LOGIN_PER_MIN` | Max `POST /api/v1/auth/device` (device mTLS login) requests per minute per IP (default `60`). The route carried no limiter at all before 1.0.0-beta17, although a TLS handshake bearing a client certificate is the most expensive thing an unauthenticated caller can ask of the server. Sized from the honest traffic rather than from capacity: a device re-authenticates once per access-token lifetime (900 s by default), so 60/min holds a fleet of nine hundred devices on one address. Part of the machine family, so `AXIAM__RATE_LIMIT__PROFILE` scales it — which is what a fleet behind a single NAT should reach for. |
| `AXIAM__RATE_LIMIT__DEVICE_AUTHORIZATION_PER_MIN` | Max `/oauth2/device_authorization` requests per minute per IP (default `12`). |
| `AXIAM__RATE_LIMIT__BC_AUTHORIZE_PER_MIN` | Max CIBA backchannel authentication requests (`POST /oauth2/bc-authorize`) per minute (default `60`), in a bucket of its own keyed like `/oauth2/token` (`AXIAM__RATE_LIMIT__KEY` applies), plus a per-client bucket of the same size after authentication. Scaled by `AXIAM__RATE_LIMIT__PROFILE` (`gateway` 600, `mesh` 6000). Each user is sent at most three CIBA notifications a minute whatever this is set to. |
| `AXIAM__RATE_LIMIT__BC_AUTHORIZE_PER_HINT` | Max `POST /oauth2/bc-authorize` calls **admitted per client per hint** in any ten-minute stretch (default `3`; #599, #639) — not a per-minute rate. Ten minutes is the longest a CIBA request may live, so this is also the most open requests one client can hold for one hint (an address counts as one hint whatever its letter case). A call past it is answered `429 slow_down` before the hint is looked up, whoever the hint names; a refused call is not counted. Counted in the shared rate-limit table, so it holds across replicas — give every replica the same value. Never moved by a profile. Raise it only for a conformance or SDK integration run ([`../conformance/README.md`](../conformance/README.md#the-ciba-hint-cap-and-a-ciba-run)); must be at least `1`, and `0` stops the server at startup. |
| `AXIAM__RATE_LIMIT__END_SESSION_PER_MIN` | The browser-endpoint preset, per IP except on the five federation flow routes, which are per verified principal (default `30`): `/oauth2/end_session`, the `/oauth2/authorize/logout` hop, `GET /oauth2/authorize` on both the bare and the per-tenant mount (bucket `oauth2_authorize`, #532), the SAML identity provider's browser routes, and the five authenticated federation flow routes (`POST /api/v1/federation/saml/authn-request`, `POST .../saml/acs`, `GET .../saml/metadata`, `POST .../oidc/authorize`, `POST .../oidc/callback`; buckets `federation_saml_authn_request`, `federation_link_saml_acs`, `federation_saml_metadata`, `federation_oidc_authorize`, `federation_link_oidc_callback`, #614; the two `link` names keep them apart from the unauthenticated first-time-SSO routes, which own `federation_saml_acs` and `federation_oidc_callback`, #632), each route in a bucket of its own and keyed on the caller's verified principal `(tenant, sub)` rather than its address (#633; a token that does not verify is keyed on its address; a `DPoP`-scheme token counts as verified from 1.1.1, #670). Never moved by a profile; raise it where many people start sign-ins from one address. A backend relaying many people's federated sign-ins to the five federation routes from one address does not need to: each person has their own bucket there, up to a per-address backstop at ten times this value (R110W2-01; 300 a minute at the default) that each of the five routes also carries outermost. It bounds one address holding many principals, applies with `AXIAM__RATE_LIMIT__SHARED` on or off, counts per replica and has no knob of its own. The provider-linking routes under `/api/v1/users/me/federation-links` that reach a provider or verify its answer (`start`, `complete`, `native`, `native/start`, `step-up/start`, `step-up/complete`, and `offer/complete`, which checks a proof) carry the same per-principal limit and backstop, in the process only. |
| `AXIAM__RATE_LIMIT__DEVICE_VERIFY_PER_MIN` | Max `/api/v1/device/verify` + `/device/decide` requests per minute per IP (default `10`). Bounded by the user-code brute-force assertion in `RateLimitConfig::validate`. |
| `AXIAM__RATE_LIMIT__DCR_PER_MIN` | Max `POST /oauth2/register` (RFC 7591 dynamic client registration) requests per minute per IP (default `5` — the smallest limit in AXIAM). It is the only endpoint that **writes** for a caller holding no credential, and every accepted request allocates a client row that counts against the tenant's `dcr_max_clients`, so the thing being limited is an anonymous party's ability to fill a tenant's client table — not throughput. The honest traffic is one person registering one MCP client once. Never moved by `AXIAM__RATE_LIMIT__PROFILE`. See [`docs/admin/dynamic-client-registration.md`](../admin/dynamic-client-registration.md). |
| `AXIAM__RATE_LIMIT__DIRECTORY_ADMIN_PER_MIN` | Max writes per minute per IP to the tenant directory management API — `PUT`, `PATCH`, `DELETE` on `/api/v1/tenants/{tenant_id}/directory` and `POST …/directory/links` (default `30`). Each write resolves a tenant-chosen host name (the address guard), and linking opens directory connections, so the limit bounds how fast an administrator, or a stolen administrator token, can use the routes as a resolver. One bucket per route: the configuration resource's three methods share one, the link route has its own. Reads are not limited. Never moved by `AXIAM__RATE_LIMIT__PROFILE`. See [Managing a tenant's directory](#managing-a-tenants-directory). |
| `AXIAM__RATE_LIMIT__SAML_ADMIN_PER_MIN` | Max writes per minute per IP to the SAML service-provider registry API — create, update and delete a service provider, `POST …/saml/parse-sp-metadata`, and issue, promote and retire the IdP signing credential under `/api/v1/tenants/{tenant_id}/saml` (default `30`). Issuing generates an RSA-4096 key and parsing metadata makes an outbound request, so the limit bounds how fast an administrator, or a stolen administrator token, can burn CPU, use the server to reach an external host, or rewrite where assertions go. One bucket per route; reads are not limited. Never moved by `AXIAM__RATE_LIMIT__PROFILE`. |
| `AXIAM__RATE_LIMIT__SSF_PER_MIN` | Max requests per minute per IP to each route of the Shared Signals Framework receiver surface — `/ssf/v1/stream`, `/ssf/v1/status`, `/ssf/v1/verify`, `/ssf/v1/poll/{stream_id}` (RFC 8936, whose long poll holds a request for up to 30 s) and both `/.well-known/ssf-configuration` forms (default `60`). One bucket per route, checked before the receiver's token. Each stream also enforces a 60-second `min_verification_interval` of its own (`429`). Never moved by `AXIAM__RATE_LIMIT__PROFILE`. |
| `AXIAM__RATE_LIMIT__SSF_ADMIN_PER_MIN` | Max writes per minute per IP to the SSF stream registry's management API — create, update and delete under `/api/v1/tenants/{tenant_id}/ssf/streams` (default `30`). Each write can repoint where a tenant's security events and the push credential go. One bucket per route; reads are not limited. Never moved by `AXIAM__RATE_LIMIT__PROFILE`. |
| `AXIAM__RATE_LIMIT__SCIM_TARGET_ADMIN_PER_MIN` | Max writes per minute per IP to the outbound SCIM target registry's management API — create, update, delete and reconcile now under `/api/v1/scim-targets` (default `30`). Each write can repoint where a tenant's user directory and the target's credential go. One bucket per route; reads are not limited. Never moved by `AXIAM__RATE_LIMIT__PROFILE`. |
| `AXIAM__RATE_LIMIT__NETWORK_ADMIN_PER_MIN` | Max writes per minute per IP to the network-segment management API — create, replace and delete a segment under `/api/v1/network/segments`, a segment's reply profile under `/api/v1/network/profiles`, and `PUT /api/v1/network/policy`, the tenant's `Session-Timeout` cap (default `30`). A segment write decides which VLAN a device is placed on and a profile write shapes what the placement gives. One bucket per route; reads are not limited. Never moved by `AXIAM__RATE_LIMIT__PROFILE`. |
| `AXIAM__RATE_LIMIT__NETWORK_DECIDE_PER_MIN` | Max `POST /api/v1/network/decide` requests (the RADIUS placement decision FreeRADIUS asks for per EAP-TLS authentication) per minute **per authenticated caller** — the token's `sub`, a service account whose token is bound to its own certificate (default `6000`, a site's power-restore storm). Not keyed on the address: two FreeRADIUS servers behind one NAT each have a bucket. A per-address backstop of ten times this covers tokens that do not authenticate. A machine-preset key, at `6000` under `gateway` and `mesh` too. |
| `AXIAM__RATE_LIMIT__CIBA_APPROVAL_PER_MIN` | Max requests per minute per IP to each CIBA approval route — `GET /api/v1/ciba/requests` (the pending list), `GET /api/v1/ciba/requests/{id}`, `POST …/approve`, `POST …/deny` (default `30`). One bucket per route, so reads cannot starve decisions. Human-driven and behind a session and CSRF token; every request id that is not the caller's own answers `404`. Never moved by `AXIAM__RATE_LIMIT__PROFILE`. |
| `AXIAM__RATE_LIMIT__CRL_PER_MIN` | Max `GET /pki/v1/{org_id}/ca/{ca_id}/crl` (certificate revocation list) requests per minute per IP (default `60`). Unauthenticated, because a relying party fetches the list before it can validate anything; it does so once per `nextUpdate` and revalidates with `If-None-Match` between. The list is signed once and cached, so an admitted request costs a database read, not a signature. Never moved by `AXIAM__RATE_LIMIT__PROFILE`. See [Certificate revocation lists](../pki/README.md#certificate-revocation-lists). |
| `AXIAM__RATE_LIMIT__EMAIL_TEST_PER_MIN` | Max `POST …/email-config/test` requests per minute per IP, on each of the organization and tenant routes (default `10`). The delivery self-test connects to the effective email provider and mails the caller; the limit bounds how fast an administrator, or a stolen administrator token, can use it to resolve names and time connections. One bucket per route. Never moved by `AXIAM__RATE_LIMIT__PROFILE`. See [Email providers: where they may connect](#email-providers-where-they-may-connect). |
| `AXIAM__RATE_LIMIT__SCIM_PER_MIN` | Max `/scim/v2/*` requests per minute per IP (default `600`). One bucket spans the whole SCIM surface — Users, Groups and the discovery endpoints, reads and writes alike. Sized as the REST twin of `AXIAM__GRPC__GRPC_ADMIN_PER_SEC` (also 600/min): a privileged M2M provisioning client whose real cost is Argon2id. Never moved by `AXIAM__RATE_LIMIT__PROFILE`. |
| `AXIAM__RATE_LIMIT__TRUSTED_HOPS` | Number of trusted reverse-proxy **entries** to skip from the right of `X-Forwarded-For` when deriving the client IP (default `0`). It is **the number of proxies in front of the server minus one** — see [Deriving `TRUSTED_HOPS`](#deriving-trusted_hops) before setting it. Both shipped topologies have exactly one proxy, so `0` is correct for them. |
| `AXIAM__RATE_LIMIT__TRUSTED_PROXIES` | The proxies whose `X-Forwarded-For` is read at all: CIDR blocks or addresses, comma-separated (default empty), e.g. `10.42.0.0/16`. A request whose transport peer is inside the list is keyed under `TRUSTED_HOPS` as above; **every other request is keyed on its peer**, whatever it wrote. **`none`** (case-insensitive, the whole value): no proxy sits in front, so no peer's header is read and every request is keyed on its peer on both listeners, audit rows included; it draws no boot `WARN`, and `none` beside other entries stops the boot. Empty: every peer's header is read, as before 1.1.1, and a server with native TLS on (either listener) logs one `WARN` at boot saying so. An entry that does not parse, or a value that is not valid UTF-8, stops the boot (#732; the bytes are not echoed). Both listeners (REST and gRPC) read it. **Audit rows follow the same rule** (#752): the request row's `ip_address`, the `ip_address` of the handlers' own rows (except the deliberately peer-only rows below) and the `http.client_ip` log field are the address the limiters key on — the peer unless it is listed, then the rightmost untrusted hop — and the request row's `metadata.forwarded_for_claimed` keeps the leftmost `X-Forwarded-For` entry as the caller wrote it when that differs. **Every `X-Forwarded-For` field line is read** (#796): repeated lines are one list, joined in the order received (RFC 9110 §5.3), so a proxy that adds its own line rather than appending to the client's (HAProxy's `option forwardfor`) is read through its line; a header with a line that is not visible ASCII is treated as absent, and the peer is used. **Exception (SEC-087):** the rows written by the OAuth2 token, CIBA, SAML IdP and SAML SLO handlers (`handlers/oauth2.rs`, `handlers/ciba.rs`, `handlers/saml_idp.rs`, `handlers/saml_idp_slo.rs`) record the transport peer in `ip_address` whatever `TRUSTED_PROXIES` says, because a caller cannot forge it (amended 2026-10-23, R112-13). See [Deriving `TRUSTED_HOPS`](#deriving-trusted_hops) (#711, T-212). |
| `AXIAM__RATE_LIMIT__KEY` | Bucket-key derivation mode: `ip` (default) \| `client_id` \| `ip_client_id`. See below. In every mode an address is an IPv4 address or an IPv6 /64, and under the two `client_id` modes one address is admitted at most ten times the route's limit (per replica). |
| `AXIAM__RATE_LIMIT__PROFILE` | Deployment posture preset: `internet` (default — the shipped values above, unchanged) \| `gateway` \| `mesh`. Sets the machine-traffic family (key mode, token/introspect/revoke/authz, device login, and the gRPC authz ceiling) coherently in one variable; never changes the human endpoints. See [Sizing your rate limits](rate-limit-sizing.md). |
| `AXIAM__RATE_LIMIT__SHARED` | Enables (`on`, default) or disables (`off`) the cross-replica shared counter. `off` is a **single-replica escape hatch**: it skips the shared layer entirely (no state, no store call, no flusher) and leaves the per-replica in-memory limiter as the sole limiter. Do not set `off` behind an HPA/multiple replicas — it re-opens the N× effective-limit multiplication the shared counter exists to close. |
| `AXIAM__RATE_LIMIT__SHARED_SYNC_MS` | Write-behind flush interval for the shared counter, in milliseconds (default `1000`, clamped `50`–`60000`). Directly scales the cross-replica overshoot bound — see [Shared-store consistency model](#shared-store-consistency-model-write-behind) below. |

The gRPC listener has its own per-second ceilings, one bucket per gRPC
**method family** (reflection and health share a fixed, deliberately
generous 100/s bucket):

| Key | Purpose |
|---|---|
| `AXIAM__GRPC__GRPC_AUTHZ_PER_SEC` | Max `axiam.v1.AuthorizationService` requests per second per IP (default `100`). |
| `AXIAM__GRPC__GRPC_IDENTITY_PER_SEC` | Max `axiam.v1.UserInfoService` + `axiam.v1.TokenService` requests per second per IP. Unset = 5x the authz ceiling (default `500`). |
| `AXIAM__GRPC__GRPC_ADMIN_PER_SEC` | Max `axiam.v1.UserService` + `axiam.v1.ReactorAdminService` requests per second per IP. Unset = a flat `10` (600/min per IP) in **every** posture — `ValidateCredentials` is Argon2id-bound, so this is a CPU guard on online password guessing and is deliberately not derived from the read-sized authz ceiling (SEC-079). `ReactorAdminService` joined this family in beta12: it is administrative traffic and should not be sized from, or raised with, authorization throughput. |
| `AXIAM__GRPC__KEY` | Reserved for D8 parity; currently a no-op (the gRPC limiters are always per-IP — see [Sizing your rate limits § 5](rate-limit-sizing.md)). |

> **Which numbers should you actually run?** See
> **[Sizing your rate limits](rate-limit-sizing.md)** — the measured hardware
> envelope, the `gateway`/`mesh` presets, how to size by hand, and the
> security caveats that come with per-client keying. The shipped defaults are
> tuned for a small internet-facing deployment and are known to be too strict
> for a NAT'd M2M fleet.

### Deriving `TRUSTED_HOPS`

Get this wrong and per-IP limiting silently stops working — in the direction
that hurts, since every client collapses into one bucket and one attacker's
flood exhausts the allowance everybody shares. `/auth/login` is keyed per-IP and
never per-principal precisely so that an attacker cannot lock a victim out;
collapsed, it does exactly that.

The rule follows from one fact about how proxies write the header:

> A proxy appends **the address it received the request from**, not its own.
> nginx's `proxy_add_x_forwarded_for` is `$http_x_forwarded_for, $remote_addr`;
> Caddy's `reverse_proxy` and ingress-nginx behave identically.

So the **nearest** proxy never appears in the header the server reads — it is
the socket peer. Therefore:

> **`TRUSTED_HOPS` = (number of reverse proxies between the client and the
> server) − 1**, i.e. the number of *proxy* addresses that actually appear in
> the `X-Forwarded-For` the server receives.

| Topology | Header the server sees | Value |
|---|---|---|
| Direct, no proxy (or a layer-4 pass-through) | whatever the caller wrote, if anything — nothing appends to it | any; set `TRUSTED_PROXIES=none` (no proxy is trusted; every request is keyed on its peer) — see below |
| `k8s/ingress.yml` — ingress-nginx → server | `<client>` | **`0`** |
| Compose/Pi — Caddy → server | `<client>` | **`0`** |
| Caddy → frontend nginx → server | `<client>, <caddy>` | **`1`** |
| CDN → ingress → server | `<client>, <cdn-edge>` | **`1`** |
| Cloud L7 LB → ingress → mesh sidecar → server | `<client>, <lb>, <ingress>` | **`2`** |

Behind exactly one appending proxy, `0` selects the real client **whether or not
the client sends a forged `X-Forwarded-For`** — the proxy appends the real peer
to the right of the forgery and the extractor reads from the right. That
property is why `0` is the shipped default rather than merely a convenient one.

**With no appending proxy, the header is the caller's.** Nothing appends to
`X-Forwarded-For` on a direct connection, or through a layer-4 pass-through, so
the rightmost entry — the one `0` selects — is whatever the caller wrote, at
the default `TRUSTED_HOPS = 0` as at any other value. Unless the proxies are
named, a caller who rotates it gets a fresh bucket per request on every
per-address limiter (`/auth/login`, `/auth/device`, `/oauth2/token`, the RADIUS
decision route's backstop) and one more entry in each limiter's in-process map.
No value of `TRUSTED_HOPS` repairs that; `AXIAM__RATE_LIMIT__TRUSTED_PROXIES`
does. Set it to the addresses your appending proxies connect from (the ingress
controller's pods, Caddy's container network): their requests are keyed under
`TRUSTED_HOPS` exactly as before, and a request from any other peer is keyed on
that peer, whatever it wrote — so the direct client chooses nothing.

With **no proxy at all** — a direct connection, or a layer-4 pass-through —
there is nothing to list: set `AXIAM__RATE_LIMIT__TRUSTED_PROXIES=none`. No
peer's header is read, every request is keyed on its own address on the REST
and the gRPC listener, and audit rows record that address (the claimed header
still lands in `forwarded_for_claimed`). Unlike the empty default it states the
topology, so the boot `WARN` is not emitted. (Before 1.1.2 the only way to say
this was a placeholder entry no peer matches.)

Left empty (the default), every peer's header is read, which is what the server
did before the setting existed. It stays the default because the server cannot
tell a re-encrypting proxy from a direct client without it: the shipped
Kubernetes topology runs native TLS behind ingress-nginx, and keying every
native-TLS peer on itself would collapse its clients into the ingress's bucket.
A server with native TLS on — the REST listener, the gRPC listener, or both —
and the list empty therefore logs one `WARN` at boot naming the variable and
each listener that terminates TLS. Even with the list set, do not expose the listener to
the internet without the appending proxy: a client that reaches it directly is
limited per address, not per proxy-reported client, and every route is served
there. Where a client must reach it directly — the FreeRADIUS recipe's Live
profile, whose mutual TLS has to end at AXIAM
([`docs/pki/freeradius.md`](../pki/freeradius.md#the-connection-mutual-tls-that-ends-at-axiam))
— admit only that client to it with a firewall or a network policy. *(Corrected 2026-10-16: the row said the header was absent on a direct
connection, R110-05. Amended 2026-10-19: `TRUSTED_PROXIES` added, #711; the row
now says what a direct server sees when the caller writes the header, #715 (b).)*

Setting the value to the proxy *count* instead makes
`trusted_hops >= hops.len()`; the extractor then discards the header entirely
and keys on `peer_addr()` — the proxy's own address. Earlier revisions of this
document advised exactly that, and it produced the failure the extractor exists
to prevent. Both shipped topologies now set the value explicitly
(`docker-compose.prod.yml`, `k8s/server/configmap.yml`) with the derivation in a
comment, because a value that is correct by accident is one nobody re-derives
when they add a load balancer.

**Verify it rather than trusting it.** From two source addresses on different
networks, hammer a per-IP endpoint past its budget. If the second address is
throttled the moment the first is, the value is wrong.

**And since beta12, the server tells you.** Two things changed, because "get
this wrong and per-IP limiting silently stops working" had *silently* doing a
lot of work:

1. **A boot line states the value and the rule together**, next to the
   rate-limit posture it shapes, so the number can be checked against your own
   topology before any traffic arrives:

   ```
   INFO Rate-limit client-IP derivation: X-Forwarded-For is trusted for 0
        appended hop(s), i.e. this server expects 1 proxy/proxies in front of it.
        trusted_hops=0 rule="trusted_hops = proxies - 1" implies_proxies=1
   ```

2. **A discarded header is counted and warned about.** When a header is present
   but `trusted_hops` discards it, the first occurrence logs one `WARN` naming
   the hop count seen, the value in force and the rule, and every occurrence
   increments
   `axiam_rate_limit_xff_discarded_total{protocol="rest"|"grpc"}`.

   A non-zero counter is not automatically a fault — a client sending its own
   `X-Forwarded-For` to a server that correctly ignores it lands here too. It
   **is** a fault when the counter tracks total request volume: that means the
   header is discarded on every request, so every client is keying on the
   proxy's address and the whole deployment shares one bucket. That is the
   failure this section describes, and it is now visible on a dashboard rather
   than only in an incident. The `WARN` is once per process, because the
   condition fires on every request and one line each would be a log flood
   proportional to traffic.

   Both listeners read the same variable and emit the same signal under their
   own `protocol` label, so a discrepancy between the two is a bug in this
   server, not in your topology.

### `AXIAM__RATE_LIMIT__KEY` — NAT'd-fleet key configurability (D8)

By default (`ip`) every rate-limit bucket keys on the caller's source IP —
this is the original, unchanged behavior for every endpoint.

For `/oauth2/token`, `/oauth2/revoke`, and `/oauth2/introspect` **only**,
`AXIAM__RATE_LIMIT__KEY` can instead key on the authenticating OAuth2
`client_id` (parsed from the form-encoded `client_secret_post` body, RFC 6749
§2.3.1):

- **`ip`** (default) — key on source IP alone, exactly as before. Many
  distinct OAuth2 clients egressing through one NAT gateway / corporate
  proxy / load balancer share a single bucket, so one noisy or
  misconfigured client can exhaust the token/introspect/revoke quota for
  every other client behind the same IP.
- **`client_id`** — key on the OAuth2 `client_id` alone. Each client gets an
  independent bucket regardless of source IP, which fixes the NAT collision
  above but means a client rotating IPs is still tracked as one bucket
  (intentional — the identity that matters here is the client, not the
  network path).
- **`ip_client_id`** — key on the `(ip, client_id)` pair. Each client gets an
  independent bucket **per IP it connects from**, so a compromised/leaked
  client credential being hammered from one attacker IP doesn't throttle the
  same client operating legitimately from its normal IP.

**`/auth/login` (and every other rate-limited endpoint) always keys per-IP,
regardless of this setting.** Login authenticates a *user* via
username/password — there is no OAuth2 client identity anywhere in that
request to key on. This is enforced in code (`server.rs` wires `/auth/login`
with the plain, IP-only `build_governor`/`RateLimitShared::new`
constructors, which never read `AXIAM__RATE_LIMIT__KEY`) and is not
configurable — see `RateLimitKeyMode`'s doc comment in
`crates/axiam-api-rest/src/config/rate_limit.rs` for the full rationale.

When a `client_id`/`ip_client_id`-mode request has no parseable `client_id`
(malformed body, wrong content type, etc.), the rate limiter fails **safe**
by falling back to the IP key for that request — it never disables rate
limiting outright.

### Shared-store consistency model (write-behind)

The shared counter used to perform one synchronous SurrealDB `UPSERT` per
request, awaited **before** the handler ran, on every request to the six
wrapped endpoints (`POST /api/v1/authz/check`, `/oauth2/token`,
`/oauth2/introspect`, `/oauth2/revoke`, `/auth/login`, and — until fixed, see
below — `GET /api/v1/users`). That write put the datastore's own write
latency directly on the request path: measured at **16–21 ops/s at any
concurrency from 1 to 40 clients** against a ~40 ms write on the
investigation host, while structurally identical unwrapped endpoints ran at
68–4 248 ops/s (`claude_dev/postseed-transient-investigation.md`, task H2).
That per-request write is gone. `SharedRateLimitCounter`
(`axiam_db::rate_limit_counter`) now decides synchronously from an in-process
sharded count (`shared_count + pending > limit`, no datastore round trip, no
`await`) and a single background flusher coalesces every bucket's
accumulated increments into **one** datastore write per `(bucket, window)`
per `AXIAM__RATE_LIMIT__SHARED_SYNC_MS`.

**Security bound.** Cross-replica enforcement is therefore **eventual**
rather than synchronous. Quoting the module docs verbatim, the worst-case
overshoot beyond the configured limit, before the counts converge, is
bounded by approximately

```text
(replicas - 1) × arrival_rate_per_replica × sync_interval
```

and is **zero on a single replica** (`replicas - 1 = 0`, so local counting is
exact and this layer is as strict as the previous synchronous
implementation). Worked example from the module docs: limit 100/min, 4
replicas, `sync_interval` 1 s, aggregate arrival 40 req/s ⇒ worst case ≈
`3 × 10 × 1 s` = **~30 requests of overshoot** inside a 60 s window (≈30% of
the limit), shrinking linearly as `AXIAM__RATE_LIMIT__SHARED_SYNC_MS` is
lowered. Overshoot is additionally capped by the **per-replica in-memory
limiter on the same endpoint**, which is completely unchanged by this
design: it still runs on every wrapped endpoint and still makes a full,
independent per-replica decision — the shared layer's job is only to stop
the *aggregate* across replicas from reaching `replicas × limit`, and after
one `sync_interval` it does.

**Store-outage semantics changed.** Before this change, a store error on the
per-request write made the middleware fail open for that one request (warn,
forward to the in-memory governor) — so a request during an outage was
allowed regardless of the configured limit. Now the request path never talks
to the store at all; an outage is discovered by the background flusher, and
`check()` keeps deciding from the (still valid) local count against the
*same* configured limit. Concretely: **`limit = 0` plus an unreachable store
now denies**, where the previous design would have allowed — "the store is
unreachable" must not be read as "the limit is disabled." This is the one
behavioral delta in an otherwise unchanged fail-open posture: fail-open on
store errors remains the **one deliberate fail-open exception** in the
codebase (D-01b / T-24-42 accepted risk); every other control still fails
closed, and the in-memory governor still guarantees an outage never
hard-blocks auth traffic or surfaces a 5xx.

**Upgrade note.** The bucket key (`{endpoint}:{key_part}`) and the
`rate_limit_bucket` table are byte-for-byte unchanged, so an in-place upgrade
keeps counting against the same rows — no migration, no reset of in-flight
windows.

**The gRPC listener holds its own counter, not a shared one.** The gRPC
`GrpcSharedRateLimitLayer` (server-wide tower layer) and the REST
`RateLimitShared` middleware each own an independent
`SharedRateLimitCounter` instance in the same process, both reading the same
`AXIAM__RATE_LIMIT__SHARED*` env vars. This is intentional, not two competing
counters: gRPC only ever writes `grpc_authz:<ip>` keys while REST writes
`<rest_endpoint>:<key_part>` keys, so the two keyspaces never overlap and
neither instance can fragment the other's local count.

**Observability.** At startup the server logs one of:

```
shared rate-limit counter ACTIVE (write-behind); one datastore write per
bucket per sync interval instead of one per request
  sync_interval_ms=1000 shards=16
```

or, with `AXIAM__RATE_LIMIT__SHARED=off`:

```
shared rate-limit counter DISABLED (AXIAM__RATE_LIMIT__SHARED=off); the
per-replica in-memory governor is the sole rate limiter
```

Two `warn`-level alarms can fire afterward (each logged **once**, latched,
never per request, and never with the raw bucket key — T-24-43, since the
key embeds a client IP/`client_id`):

- the flusher's datastore write failed during a flush pass ("shared
  rate-limit store unreachable during write-behind flush") — cross-replica
  convergence is paused, decisions keep being served from local counts;
- the flusher has fallen behind its own `sync_interval` ("write-behind
  flusher is falling behind") — a bucket with pending work has gone
  unflushed for 5+ sync intervals, meaning the overshoot bound above no
  longer holds until it clears.

**Sizing implication.** Before this change, the synchronous per-request
write made each wrapped endpoint's throughput ceiling equal to the
datastore's own write latency, not the server's request-handling capacity —
measured on the investigation host at **16–21 ops/s against a ~40 ms
write**, regardless of concurrency, replicas, or connection-pool size. That
ceiling no longer applies: the request path performs no datastore I/O for
the rate-limit decision at all. Post-fix throughput has not yet been
re-measured end-to-end; when it is, the numbers will land in
`claude_dev/rate-limit-fix-verification.md` (not yet present at the time of
writing — produced by a separate, concurrent verification task).

**`GET /api/v1/users` fixed.** This endpoint used to be wrapped by the same
actix resource as `POST /users` and so inherited the `users_create`
registration bucket (`AXIAM__RATE_LIMIT__REGISTER_PER_MIN`, 5/min/IP in the
shipped posture) for a plain list read. It is now registered as a separate,
unlimited resource, matching the posture of its siblings `GET /roles` and
`GET /resources`.

## TLS termination

AXIAM supports two TLS patterns (ASVS V9.1.2/V9.1.3). Both enforce TLS 1.3 as
the minimum negotiated version; TLS 1.3 cipher suites are all ASVS-approved, so
no manual cipher-suite list is required.

**1. Proxy-terminated TLS (the default).** The server binds plaintext
on `:8090` and an ingress controller / load balancer / reverse proxy terminates
TLS in front of it (this is how the Kubernetes manifests and
`docker-compose.prod.yml` are wired out of the box — see the ingress
`TLS secretName` at the top of this document). Configure the proxy to require
TLS 1.3, e.g. for Nginx:

```nginx
ssl_protocols TLSv1.3;
```

or Caddy (`tls` is TLS 1.3-capable by default; pin the minimum explicitly):

```caddy
tls {
    protocols tls1.3
}
```

The server needs no TLS configuration in this mode.

**2. Direct TLS in the server process (opt-in).** For deployments that terminate
TLS in the server itself, set the following and the listener binds with rustls
restricted to **TLS 1.3 only**:

| Key | Purpose |
|---|---|
| `AXIAM__SERVER__TLS__ENABLED` | `true` to enable in-process TLS (default `false`). |
| `AXIAM__SERVER__TLS__CERT_PATH` | Path to the PEM certificate chain (leaf first). |
| `AXIAM__SERVER__TLS__KEY_PATH` | Path to the PEM private key (PKCS#8, PKCS#1, or SEC1). |

| `AXIAM__SERVER__TLS__RELOAD_INTERVAL_SECS` | How often to re-read the pair and pick up a renewal, in seconds (default `3600`, `0` disables). |
| `AXIAM__SERVER__TLS__CLIENT_AUTH` | Native client-certificate policy: `off` (default), `optional`, `required`. |
| `AXIAM__SERVER__TLS__CLIENT_CA_PATH` | PEM bundle used to verify client certificates. Required when `CLIENT_AUTH` is not `off`. |
| `AXIAM__SERVER__TLS__CLIENT_CA_BUNDLE_PATH` | Where the server writes the bundle of the CAs flagged as mTLS trust anchors (default `client-ca-bundle.pem` beside `CERT_PATH`). Must be writable; the listeners do not depend on the file. |
| `AXIAM__SERVER__TLS__TRUST_ANCHOR_RELOAD_INTERVAL_SECS` | How often each replica re-reads from the database which CAs are flagged as mTLS trust anchors, in seconds (default `60`, kept within `5` to `3600`; cannot be turned off). A change made on another replica normally arrives at once over AMQP; this is the bound when that message is lost or there is no broker. See [`docs/pki/README.md`](../pki/README.md#every-replica-follows). |

When `ENABLED` is `true`, both paths are mandatory and must point at readable,
well-formed PEM files — the server **fails fast at startup** (it never falls back
to plaintext) on a missing path, an unreadable/malformed file, an empty
certificate chain, or a certificate/key mismatch. Mount the cert and key as
secret volumes; never commit key material to git.

**Certificate renewal.** rustls resolves the certificate per handshake but reads
nothing from disk, so without help the leaf a server boots with is the leaf it
serves forever — which matters the moment an ACME client is involved, since
Let's Encrypt issues for 90 days and renews at 60. AXIAM re-reads the pair on
**`SIGHUP`** and on the `RELOAD_INTERVAL_SECS` poll, and installs it behind a
slot rustls consults per handshake: the next connection uses the new
certificate, with no restart and no dropped request.

Send `SIGHUP` from your ACME deploy hook; that is immediate. The poll is the
safety net for the case that actually happens — a hook nobody wired up, or a
runtime that does not forward signals — and re-reading two small files an hour
costs nothing. The comparison is on the parsed certificate chain rather than on
file metadata, because an mtime can change without the certificate changing and
can fail to change when it does. A reload that finds an unreadable or mismatched pair (certbot writes
the chain and the key as two separate operations, so a poll will occasionally
catch one mid-write) logs a warning, **leaves the previous certificate
serving**, and retries on the next tick.

**3. Both, on one listener.** Terminating TLS in the server does not mean giving
up an edge proxy. The topology
[`claude_dev/public-backend-tls-design.md`](../../claude_dev/public-backend-tls-design.md)
documents — and that the Raspberry Pi runbook builds — keeps a proxy at the
public port routing by path, and has it speak **TLS to the backend** rather than
cleartext:

```
client ──443/TLS──> edge ──┬── /                            ──> frontend (SPA)
                           └── /api, /oauth2, /.well-known ──TLS──> axiam-server
```

That is the same path split `k8s/ingress.yml` has always used. The gain over
pattern 1 is that no password, bearer token or session cookie crosses the
internal network in cleartext, and the gain over routing everything through the
frontend's nginx is one fewer hop — which is also what makes `TRUSTED_HOPS = 0`
correct (see [Deriving `TRUSTED_HOPS`](#deriving-trusted_hops)).

`docker/nginx.conf.template` renders the frontend's upstream from
`AXIAM_BACKEND_ORIGIN` / `AXIAM_BACKEND_SNI` / `AXIAM_BACKEND_CA`, so the same
image talks to a plaintext backend (dev, E2E) or a TLS one. Certificate
verification is **always on** in every rendering and there is deliberately no
setting that disables it — a backend certificate that does not verify is a
misconfiguration to fix.

#### The console resolves the backend per request

The console's nginx looks up the host in `AXIAM_BACKEND_ORIGIN` when a request
needs it, not once at startup, and reuses an answer for at most 30 seconds. So
the console starts whether or not `axiam-server` exists yet — `/api`, `/oauth2/`
and `/.well-known` answer `502` until it does, then `200`, with no restart — and
a backend recreated on a new address is picked up within the same 30 seconds.
Through 1.0.0-beta16 a console started ahead of its backend exited at once with
`host not found in upstream`, and one whose backend was recreated answered
`502` until it was restarted too.

| Variable | Default | Meaning |
|---|---|---|
| `AXIAM_BACKEND_RESOLVER` | the `nameserver` lines of the container's `/etc/resolv.conf` | DNS server(s) nginx asks, as nginx's [`resolver`](https://nginx.org/en/docs/http/ngx_http_core_module.html#resolver) takes them: `10.96.0.10`, `127.0.0.11:53`, `[fd00::53]`, space-separated for several |

Leave it unset on Docker and on Kubernetes: the container's own `resolv.conf`
already names the right server — Docker's embedded DNS at `127.0.0.11` on a
user-defined network, the cluster DNS Service (the `kube-dns` ClusterIP) on
Kubernetes. Set it when neither is what you want, for example a node-local DNS
cache.

Two rules follow from nginx doing its own lookups:

- **The origin is `scheme://host:port` and nothing else** — no path and no
  trailing slash. With a path, nginx would send every request to that path
  rather than to the one the client asked for.
- **The host must resolve exactly as written.** nginx's resolver does not apply
  `resolv.conf`'s `search` domains. Docker's embedded DNS answers a bare service
  name such as `axiam-server`, so the default origin works under Compose. On
  Kubernetes, write the fully qualified Service name:
  `http://axiam-server.axiam.svc.cluster.local:8090`. A bare name there answers
  `502` for every proxied request. The console still starts, but the error log
  records `could not be resolved`.

An `https` origin is verified exactly as before: the certificate is checked
against `AXIAM_BACKEND_SNI`, never against whatever address the lookup returned,
so a wrong DNS answer fails the handshake rather than reaching a different
server.

### Outgoing connections: prefer the strongest key exchange

`AXIAM__OUTBOUND_TLS__PREFER_STRONGEST_KEX` — default `false`.

With `true`, AXIAM's own **outgoing** TLS connections offer SecP384r1MLKEM1024
(ML-KEM-1024 with P-384) first, then X25519MLKEM768, SecP256r1MLKEM768, X25519,
P-256 and P-384. It is a preference, not a requirement: a peer that lacks the
first group still gets another one.

- **What follows it.** HTTPS (Vault, identity providers, webhooks, SCIM
  targets, mail APIs), the broker over AMQPS, LDAP directories, SMTP, and the
  datastore when its URL is `https://` or `wss://`, `axiam-server setup-token
  --remint` included.
- **What does not.** AXIAM's REST and gRPC listeners: there the client's order
  decides, so a client that lists SecP384r1MLKEM1024 first gets it without any
  setting. `axiam-server healthcheck` ignores the setting too, and offers
  X25519MLKEM768 first; it probes the server on the same host. The frontend's
  nginx and your TLS edge have settings of their own.
- **When it matters.** Without it, a server on OpenSSL 3.5 that has
  SecP384r1MLKEM1024 and X25519, but not X25519MLKEM768, can choose X25519, which
  is classical ([the edge](#the-edge-tls-13-and-post-quantum-key-exchange)).
- **What it costs.** The first `ClientHello` grows from about 1.5 KB to about
  3 KB, because ML-KEM-1024 keys are larger, and carries key shares for the two
  first groups only. A server without ML-KEM needs one more round trip, until
  the client remembers which group that server chose. Check a firewall or an old TLS proxy on the way out that drops large or
  split `ClientHello` messages.
- **Who reads it.** The server, once at start. A value that is not a boolean, an
  empty one included, **stops the start**. A server that has the setting on says
  so in its log.

### The gRPC listener: TLS and client certificates

The gRPC listener (`:50051`) terminates TLS itself when both of its certificate
variables are set, with the same TLS 1.3-only posture and the same reloadable
leaf as the REST listener. Point them at the REST pair and one `SIGHUP` renews
both. It can also verify client certificates, **off by default**:

| Key | Purpose |
|---|---|
| `AXIAM__GRPC_TLS_CERT_PATH` | PEM certificate chain. Both this and the key, or gRPC serves plaintext. |
| `AXIAM__GRPC_TLS_KEY_PATH` | Its private key. |
| `AXIAM__GRPC_TLS_CLIENT_AUTH` | `off` (default), `optional` or `required`. |
| `AXIAM__GRPC_TLS_CLIENT_CA_PATH` | PEM bundle client certificates are verified against. Required unless `CLIENT_AUTH` is `off`. |

The names are **flat** (single underscore after `AXIAM`), like the two
certificate variables. The nested spelling is not read.

- **`off`** is the listener as it has always been: no client certificate is
  requested, and one a client holds is never sent. A certificate-bound token
  (`cnf.x5t#S256`, which every device token issued over native mTLS carries —
  see [`docs/pki/README.md`](../pki/README.md)) is
  therefore **refused** on gRPC under `off`, because there is no certificate to
  match it against.
- **`optional`** asks for a certificate and verifies any that is presented. A
  client that presents none is still served on its token alone.
- **`required`** refuses the TLS handshake unless the client presents a
  certificate that chains to the bundle. No RPC runs before that check, so this
  is a network-level gate on the whole listener, including
  `ReactorAdminService`.

A verified certificate reaches the auth interceptor. There, a token bound to a
certificate is accepted only over a connection presenting **that** certificate.
The certificate is proof of possession and a gate. It is **not** an identity:
every call still needs a bearer token, and the token decides who the caller is.
`optional_self_signed` is refused on this listener. It exists for RFC 8705
self-signed OAuth2 clients, and the token endpoint they use is not served here.

**Boot is refused, not warned about**, when:

- `CLIENT_AUTH` is not one of the three words;
- `CLIENT_AUTH` is `optional` or `required` but `CLIENT_CA_PATH` is unset;
- `CLIENT_CA_PATH` is set but `CLIENT_AUTH` is `off`;
- a bundle of your own is unreadable, unparsable or empty (a listener on the
  bundle AXIAM writes starts without a flagged CA; see
  [When no CA is flagged](../pki/README.md#when-no-ca-is-flagged));
- either client-auth variable is set while the listener is **plaintext**
  (neither certificate variable set, or only one of them).

The last case is a refusal because the operator's intent is unambiguous. A
listener with no handshake cannot ask for a certificate, and serving cleartext
on a port its operator believes is mutually authenticated is the worst outcome
available. An explicit `CLIENT_AUTH=off` is accepted everywhere, and an empty
value counts as unset.

**One anchor set, one reload.** Point `AXIAM__GRPC_TLS_CLIENT_CA_PATH` at the
bundle the REST listener uses: `AXIAM__SERVER__TLS__CLIENT_CA_BUNDLE_PATH`, or
`client-ca-bundle.pem` beside `AXIAM__SERVER__TLS__CERT_PATH`. The two
listeners then trust the same CAs. Flagging or unflagging a CA as an mTLS trust
anchor in the admin console rewrites that file and reloads **both** listeners
without a restart, on every replica (see
[`docs/pki/README.md`](../pki/README.md#every-replica-follows)). The gRPC
listener has its own verifier, because its policy
can differ from REST's (for example REST `optional` for browsers and gRPC
`required` for the mesh). It takes the flagged CAs from memory, as the REST
listener does, so it does not depend on whether the file could be written. If the
gRPC bundle is a separate file you curate yourself, a reload re-reads it and
nothing else changes; a file that is then unreadable or empty is logged as an
error and the listener **keeps the previous anchors**. The gRPC listener is
reloaded even when the REST half of the same reload is refused; the response then
reports both failures.

### Client certificates through a proxy

`AXIAM__AUTH__TRUST_FORWARDED_CLIENT_CERT` (default **`false`**) controls whether
an `X-Client-Certificate` header is accepted as device identity when the
connection carries no TLS-verified client certificate.

Leave it off unless all three of these hold:

1. TLS and the client-certificate handshake terminate at a proxy you operate;
2. that proxy sets `X-Client-Certificate` from the certificate **it** verified,
   on every request, overwriting whatever the client sent;
3. nothing else can reach the server's listener.

The reason it is off by default: a certificate is public data, and the header
path checks the fingerprint, status, expiry and chain — every one of which a
*copy* of an enrolled device's certificate also satisfies. Only a TLS handshake
proves possession of the private key, and on that path there was none. So the
header authenticates whoever can set it. Where the server is reachable by
anything but that proxy, that is an authentication bypass.

**Native mTLS is unaffected and always preferred.** When rustls verified a
client certificate on the connection, that certificate is authoritative and this
setting is never consulted. If you have IoT devices and an edge that terminates
TLS, give the devices a route that is *not* terminated — a TCP-passthrough
Service, or a second hostname — rather than turning this on.

## Container healthcheck (`axiam-server healthcheck`)

The production image is distroless and has no shell, so `docker-compose.prod.yml`
probes it with the binary's own subcommand:

```yaml
healthcheck:
  test: ["CMD", "/usr/local/bin/axiam-server", "healthcheck"]
```

It requests `/health` and exits `0` on a 2xx, `1` otherwise. Over `https` it
accepts TLS 1.3 only. **The scheme
follows the listener**: `https` when the server terminates TLS itself
(`AXIAM__SERVER__TLS__ENABLED=true` *and* a certificate path set), `http`
otherwise, on `AXIAM__SERVER__PORT` (default `8090`). A proxy-terminated
deployment therefore needs no configuration at all, and neither does a
direct-TLS deployment whose certificate covers `127.0.0.1` — see below.

| Variable | Meaning |
|---|---|
| `AXIAM_HEALTHCHECK_URL` | Probe this URL instead of the derived default. Wins outright. |
| `AXIAM_HEALTHCHECK_CA_FILE` | PEM bundle whose certificates are added as trust anchors for the probe. |

**Note the single underscore**: both are read with `std::env::var` rather than
through the configuration layer.

**Where the trust anchors come from, when you set no CA file.** On a direct-TLS
deployment the probe trusts the server's own
`AXIAM__SERVER__TLS__CERT_PATH` chain file. A process verifying the certificate
it is itself serving gains no trust it does not already have, which is what
makes the default zero-configuration. Two cases follow from what that file
contains:

- a **self-signed** server certificate works on its own — an end-entity
  certificate that is its own issuer is a usable trust anchor (verified, not
  assumed: `crates/axiam-server/tests/healthcheck.rs`);
- a **CA-issued leaf** works when the file is a `fullchain.pem` that also holds
  the issuer. A file holding the leaf **alone** does not, because the issuer is
  then anchored nowhere — set `AXIAM_HEALTHCHECK_CA_FILE` to the issuing CA.

**The certificate has to cover the address probed.** The derived default is
`https://127.0.0.1:<port>/health`, so the certificate needs an IP SAN for
`127.0.0.1`. If it carries a DNS name instead, point the probe at that name with
`AXIAM_HEALTHCHECK_URL` and make the name resolve inside the container.

**There is no switch that skips verification, deliberately.** A probe that
accepted any certificate would report "healthy" for anything listening on the
port, which is worse than no probe at all — because a deployment then stops
looking. If the probe cannot verify the listener, it is not healthy, and the
reason goes to stderr, where `docker inspect` and `kubectl describe` surface it.

The Kubernetes manifests do not use this subcommand: `k8s/server/deployment.yml`
uses `httpGet` probes with `scheme: HTTPS`, which the kubelet performs without
verifying the certificate, from outside the container.

## Network policies

[`k8s/network-policy/`](../../k8s/network-policy/) implements a **default-deny**
posture (`policyTypes: [Ingress, Egress]` on an empty `podSelector`, i.e. no
implicit rule = deny everything), then opens narrow, explicit exceptions:

| Policy file | Effect |
|---|---|
| [`default-deny.yml`](../../k8s/network-policy/default-deny.yml) | Denies all ingress and egress for every pod in the `axiam` namespace unless another policy explicitly allows it. |
| [`allow-dns-egress.yml`](../../k8s/network-policy/allow-dns-egress.yml) | Allows every pod to resolve DNS (UDP/TCP 53) against `kube-system` — without this, in-cluster service-name resolution breaks. |
| [`allow-ingress-to-frontend.yml`](../../k8s/network-policy/allow-ingress-to-frontend.yml) | Allows the ingress controller (namespace selector, default `ingress-nginx` — adjust to match your cluster) to reach `axiam-frontend:8080`. |
| [`allow-ingress-to-server.yml`](../../k8s/network-policy/allow-ingress-to-server.yml) | Allows the ingress controller to reach `axiam-server:8090`. |
| [`allow-ingress-to-rabbitmq.yml`](../../k8s/network-policy/allow-ingress-to-rabbitmq.yml) | Restricts RabbitMQ (`5671`) ingress to pods labeled `component: server` only. |
| [`allow-ingress-to-surrealdb.yml`](../../k8s/network-policy/allow-ingress-to-surrealdb.yml) | Restricts SurrealDB (`8000`) ingress to pods labeled `component: server` only. |
| [`allow-ingress-to-vault.yml`](../../k8s/network-policy/allow-ingress-to-vault.yml) | Restricts Vault (`8200`) ingress to pods labeled `component: server` only. Required whenever `AXIAM__AUTH__SECRET_PROVIDER` is `vault` or CA signing keys are held in Vault; `kubectl port-forward` bypasses the pod network and is unaffected. |
| [`server-egress.yml`](../../k8s/network-policy/server-egress.yml) | Allows `axiam-server` to reach SurrealDB (`8000`), RabbitMQ (`5671`), Vault (`8200`), external HTTPS on `443` (OIDC JWKS, SAML IdPs, email APIs — RFC1918/CGN ranges and the cluster's pod/service CIDRs are explicitly excluded to prevent lateral movement), and an operator-configured SMTP relay on `25`/`465`/`587`. The SMTP rule ships pointed at a placeholder RFC 5737 TEST-NET-1 CIDR (`192.0.2.0/24`) — mail will not send until the operator replaces it with their real relay's CIDR; **never widen this to `0.0.0.0/0`**. |

No pod in the `axiam` namespace can reach anything not explicitly listed
above — this is intentional fail-closed network isolation, not an
oversight. When adding a new integration (e.g. a different SMTP relay or an
external IdP on a new IP range), extend `server-egress.yml` narrowly rather
than relaxing the default-deny baseline.

Every client AXIAM aims at Vault is time-bounded (10 s request, 5 s connect for the
startup secret read; 10 s for CA-key custody; 60 s for the Vault PKI engine); see
[Timeouts](vault.md#58-timeouts).

## Securing the broker (AMQP over TLS)

AXIAM's async plane — authorization requests, audit events, outbound mail,
webhook dispatch, cross-replica cache invalidation — all crosses RabbitMQ. Six
SDKs consume AMQP directly, so that traffic crosses service boundaries by
design.

### What HMAC does and does not do

The AMQP layer signs messages with HMAC-SHA256 and rejects replays. That gives
**authenticity and replay protection** — a forged `AuthzRequest` is rejected,
a captured one cannot be re-sent. It gives **no confidentiality**: a signed
message still names its subject, resource and action in cleartext on the wire,
and a signed audit event still carries the audit record.

TLS supplies the confidentiality. It does not supply HMAC's property, because
TLS terminates at the broker and the broker then re-sends — only an end-to-end
signature survives that hop. **Run both.**

### The server-internal queues are signed too (SA-14)

`axiam.mail.outbound` and the outbound kinds' queues (`axiam.webhook`,
`axiam.ssf_push`, `axiam.scim_push`, `axiam.ciba_ping`, and each of those four's
`.retry` queue; the mail queue has none) have no SDK producer: AXIAM writes them and AXIAM reads them. What it
does with a message there is its most trusted output — tenant-branded mail
through the tenant's provider, webhook POSTs signed with the webhook's secret,
Security Event Tokens signed with the deployment key — so a message on them is
now accepted only inside a signed envelope:

```json
{"purpose":"mail","key_version":2,"nonce":"…","issued_at":"…","body":{…},"hmac_signature":"…"}
```

`body` is the message exactly as these queues carried it before. The HMAC key
is derived from `AXIAM__AMQP__SIGNING_KEY` under an HKDF label of its own
(`axiam-amqp-internal-v1`, plus the queue family), **not** from a tenant's
subkey: the subkey a tenant's producers hold for `axiam.authz.request` and
`axiam.audit.events` cannot sign a message here. The nonce goes to the same
durable replay store. The HMAC is checked over the bytes as received (with the
trailing `hmac_signature` member removed), never over a re-serialization, so a
payload carrying a number JSON cannot round-trip still verifies.

**How old a message may be.** These are durable work queues: a message waits in
them for reasons that have nothing to do with tampering — every consumer down
for a deploy or a crash, a burst backing up the queue, a short-TTL retry copy
held behind a long one in a `.retry` queue (the broker releases an expired
message only from the head). So their freshness bound is not the 5-minute
`AXIAM__AMQP__REPLAY_SKEW_SECS` of the SDK-facing queues but
`AXIAM__AMQP__INTERNAL_QUEUES__MAX_AGE_SECS`, **86400 (24 h) by default**: a
message is admitted while `issued_at` is no more than that in the past, and
refused as stale after it. An `issued_at` in the *future* is still refused
beyond `AXIAM__AMQP__REPLAY_SKEW_SECS` (clock skew, not dwell time). Each
nonce is kept in the replay store for the maximum age, so a copy published
again at any time inside it is a replay. A value below
`AXIAM__AMQP__REPLAY_SKEW_SECS` is raised to it.

The default covers, with room to spare:

- **the outbound kinds' retries** — the longest single retry TTL is the
  backoff ceiling (`AXIAM__<KIND>__BACKOFF_CEILING_MS`, 1 h by default), and
  head-of-line blocking in a `.retry` queue can hold a copy for up to another
  ceiling; a retry copy carries the time its TTL expires as `issued_at`, so its
  own backoff never counts against it;
- **the mail consumer's in-process backoff** — it sleeps before republishing a
  failed send (10 s, then 20 s: three attempts, 30 s in all per message), one
  message at a time, and the retry copy is re-sealed with a fresh `issued_at`.
  What ages a queued mail is the sleeps of the failing messages ahead of it, at
  most 20 s each; 24 h is about 4,300 of them back to back, far beyond any
  realistic relay outage;
- **a consumer outage** of most of a day.

Raise it if your mail or outbound consumers can be down longer than that, or
you raise `MAX_ATTEMPTS` or the backoff ceiling a long way; the cost is one
replay-store row per message for that long. An unsigned, tampered, stale or
replayed message is dead-lettered (a mail is dropped) and recorded in the system audit log as
`amqp.internal_message_rejected`, with the queue and the reason.

**A redelivery is not a replay.** RabbitMQ delivers at least once: a consumer
that crashes before it settles a message, or that requeues the original
because its retry copy could not be published, gets the same bytes back. A
message whose nonce is already recorded is therefore admitted when — and only
when — the broker marks the delivery *redelivered*, a flag a publisher cannot
set; its signature, purpose, key version and age are checked as for any other.
A copy *published* again is never marked so, and is refused as a replay. The
delivery is at-least-once as before (a consumer killed after it sent a mail
but before the ack sends it again); a principal that can both publish to and
consume from these queues can replay through a requeue, which is one more
reason the broker must not grant SDK principals consume (read) access on them. (Publish
cannot be denied per queue; see the note below.)

Note what the broker can and cannot deny here. RabbitMQ authorizes
`basic.publish` as *write on the exchange*, not on the destination queue
(write on a queue governs only `queue.bind`), and every AXIAM queue is reached
through the default exchange. A per-queue "deny publish" rule is accepted by
the broker but has no effect on publishing: a principal that may publish to
the default exchange at all — an AMQP SDK producer sending authorization
requests, for one — can publish to `axiam.mail.outbound` and every other queue
whose name it knows. Consuming *can* be denied per queue. Only a separate vhost,
or no publish right on the default exchange, keeps a principal from publishing
to these queues.

Two delivery rules changed with it. Mail of every type except a notification
rule's is sent only to the address of the user record the message names; when
that user cannot be read, nothing is sent (the message's own `to_address` was
used before). And a queued webhook delivery is dropped, not retried, when the
webhook has since been disabled or no longer subscribes to the event.

#### Upgrading: drain the queues, or relax the check for one deployment

A replica of an earlier version writes unsigned messages and cannot read the
envelope. Do one of these when you upgrade; **draining is the default** and the
only one that loses nothing and opens nothing:

1. **Drain (recommended).** Stop the old replicas' producers (or wait for a quiet period),
   let `axiam.mail.outbound`, `axiam.webhook`, `axiam.ssf_push`,
   `axiam.scim_push`, `axiam.ciba_ping` **and the four outbound kinds' `.retry`
   queues** (mail has none) empty,
   then deploy. Nothing is rejected.
2. **Relax for one deployment** — only where no other principal can publish
   to the default exchange. **While the flag is `false`, the N3 hole is open
   again for its duration:** any principal that can publish to the default
   exchange of AXIAM's vhost can inject an unsigned mail, webhook, SSF, SCIM or
   CIBA message and the consumers will act on it, exactly as before SA-14. A
   per-queue ACL does not prevent this (see the note above). Use it only where
   no non-AXIAM principal can publish on AXIAM's vhost at all — no AMQP SDK
   producers there, or SDK producers confined to a separate vhost — otherwise
   drain; and keep the window as short as the rollout. Deploy with
   `AXIAM__AMQP__INTERNAL_QUEUES__REQUIRE_SIGNATURE=false`: the new replicas
   still sign everything they publish and still reject any envelope that fails
   to verify, but also accept a message in the old, unsigned shape (each one is
   logged as a warning). Once no old replica is left and the retry queues have
   turned over — the longest retry TTL, an hour by default — remove the
   variable (the default is `true`) and redeploy.

   The flag cannot help an *old* replica: it does not know the envelope, so
   a signed message it happens to consume is dead-lettered. Keep the overlap
   short, or stop the old replicas' consumers first.

Messages already in a `.dlq` when you upgrade are in the old shape; replaying
one into its primary queue needs option 2. A message dead-lettered after the
upgrade keeps its nonce and its original `issued_at`: a message the consumer
admitted before dead-lettering it (a delivery that exhausted its attempts) is
refused as a replay when it is published back, and any message is refused as
stale once `AXIAM__AMQP__INTERNAL_QUEUES__MAX_AGE_SECS` has passed — the DLQ
keeps it for inspection, and the event is re-sent from its source.

### Compose

`just prod-up` handles it. It calls `just prod-broker-certs`, which generates a
private CA and a broker certificate into `docker/.secrets/broker-tls/` (already
gitignored), and the stack comes up on `amqps://…:5671` with the plaintext
listener disabled and TLS 1.3 pinned.

Bring your own certificate instead by dropping `ca.pem`, `server.pem` and
`server.key` into that directory before the first `prod-up`; the generator
leaves existing material alone. Certificates from `axiam-pki`'s own
organization CA work identically and are good dogfooding — one trust root to
rotate rather than two.

To rotate: delete `docker/.secrets/broker-tls/`, re-run
`just prod-broker-certs`, restart both containers. The generated certificates
are valid for 825 days.

### Kubernetes

The manifests ship the TLS shape already: the broker listens on 5671 only, the
Service publishes only 5671, both NetworkPolicies allow only 5671, and the
server mounts the CA bundle read-only.

What you supply is the `rabbitmq-broker-tls` Secret, with keys `tls.crt`,
`tls.key` and `ca.crt`.

**cert-manager is the recommended issuer.** A `Certificate` resource with
`dnsNames: [rabbitmq, rabbitmq.axiam.svc.cluster.local]` writing into that
Secret gives you automatic renewal — which matters more here than it looks: a
broker certificate that silently expires takes the entire async plane down at
once, and does it at renewal time rather than at deploy time, when nobody is
watching. Bring-your-own works too; just remember that you now own the renewal.

The server pod mounts **only** `ca.crt` from that Secret. It verifies the
broker; it has no business holding the broker's private key.

### There is no way to skip verification

`AmqpTlsConfig` has no `verify_peer: false`, and this is not an omission to be
filled in later. A verification-skip switch appears in a dev compose file,
works, and travels unchanged into production, where it turns TLS into an
expensive no-op against exactly the attacker TLS exists to stop.
`AXIAM__AMQP__TLS__CA_CERT_PATH` covers the legitimate reason people reach for
it — a self-signed or private-CA broker certificate — without covering the
rest.

An `amqps://` connection that fails verification is an error. It does not
retry in the clear.

### You MUST pin TLS 1.3 on the broker (SEC-106)

AXIAM's stated standard is TLS 1.3 minimum for all external communication, and
the broker link is external by design — six SDKs consume it directly. **The
AXIAM client cannot enforce that floor**, and this is a dependency limitation
rather than an oversight: lapin's only TLS-carrying entry point takes an
`OwnedTLSConfig` with exactly two fields (an identity and a certificate chain)
and no seam for a rustls `ClientConfig`, so there is nowhere to set a minimum
version without reimplementing lapin's handshake. rustls's default version set
is TLS 1.2 **and** 1.3, so a broker that offers only 1.2 is accepted today.

Set the floor on RabbitMQ, where it is enforceable and where it also covers
every other client of the same broker:

```ini
# rabbitmq.conf
ssl_options.versions.1 = tlsv1.3
```

Verify it from outside the cluster:

```bash
# must succeed
openssl s_client -connect rabbitmq:5671 -tls1_3 </dev/null
# must fail
openssl s_client -connect rabbitmq:5671 -tls1_2 </dev/null
```

### A supplied CA bundle is ADDED to the platform roots, not substituted

`AXIAM__AMQP__TLS__CA_CERT_PATH` does **not** narrow trust to your CA. The
bundle is added on top of the platform verifier's existing root set
(`tcp-stream`'s rustls backend calls `add_parsable_certificates`), so after
setting it, a certificate for the broker's hostname issued by any publicly
trusted CA is still accepted. The trust set got wider, not narrower.

If you need it genuinely restricted to your CA, do it in the container's
platform trust store and leave the variable unset — or, better, authenticate
the broker with **mutual TLS** (`AXIAM__AMQP__TLS__CLIENT_CERT_PATH` +
`..._KEY_PATH`), which is a stronger statement than root pinning and is what
the `rabbitmq-broker-tls` Secret above is already shaped for.

### Every stack is TLS, including dev, e2e and bench

There is no plaintext AMQP anywhere, and no configuration that produces any.
`amqps://` or the server refuses to start — in a debug build exactly as in a
release one.

This replaced an earlier posture worth recording, because the earlier one is
the shape this failure usually takes. A release binary used to refuse plaintext
*unless* `AXIAM__AMQP__ALLOW_PLAINTEXT=true` was set, and the flag logged a
prominent warning naming what was readable on the wire. Four stacks set it —
dev compose, the e2e stack, the benchmark target and CI — and each had a
genuinely reasonable local argument: throwaway data on a compose network, an
ephemeral broker carrying synthetic fixtures for one job, a hop the benchmark
harness is trying to measure rather than encrypt. None of those arguments was
wrong. The aggregate was: "AMQP is TLS-only" described the production compose
file and the k8s manifests, and nothing else this repository actually runs.

What it costs now, in full:

- `just dev-up` calls `scripts/gen-broker-tls.sh` before starting the broker
  (idempotent — existing material is left alone, so it will not rotate a cert
  out from under a running container);
- CI's test and coverage jobs start RabbitMQ with `docker run` rather than as a
  `services:` container, because a service container starts before any step
  could mint the certificate it needs to mount;
- the E2E and examples-smoke jobs mint a throwaway CA per run;
- `just bench-up` mints stable bench material — and **AMQP-carrying benchmark
  figures are not directly comparable across this change**, since that hop was
  plaintext through run 5. Re-baseline rather than extending a trend line.

The generated broker certificate carries `rabbitmq`, `localhost` and
`127.0.0.1` in its SAN, so one set of material serves both the compose network
and a `cargo test -- --ignored` run on the host.

`scripts/check-amqp-transport.py` enforces this at PR time, and CI runs it in
the Security Scan job. It now requires `amqps://` outright, and also reports a
leftover `AXIAM__AMQP__ALLOW_PLAINTEXT` anywhere it survives — a stale copy of
an old snippet is how the plaintext URL that went with it comes back. Without
this check the sole symptom of a missed stack is a container that refuses to
boot, which is easy to misread as an unrelated infrastructure fault.

### Two things to decide before you put AXIAM in front of RabbitMQ

**Broker-wide `fail_if_no_peer_cert` needs a certificate AXIAM cannot issue
yet.** Requiring a client certificate from every AMQPS connection is the right
posture, and it includes AXIAM's own lapin client. That client connects during
startup — before the REST API is listening, before an organization CA exists,
and certainly before anything has called `POST /api/v1/certificates`. There is
no ordering that lets AXIAM issue the certificate it needs in order to start.

So issue it **offline, from the same root**: generate AXIAM's broker client
certificate with the same CA (or an offline intermediate under it) that signs
the rest of the fleet, mount it, and point
`AXIAM__AMQP__TLS__CLIENT_CERT_PATH` / `..._CLIENT_KEY_PATH` at it. Once AXIAM
is up it can issue the *devices'* certificates from its own CA and they chain to
the same root the broker already trusts, which is the arrangement that makes one
trust store serve both. `scripts/gen-broker-tls.sh` is the shape of this for a
development stack; production wants your own CA and your own key custody. The
alternative — bootstrapping AXIAM against a broker that does not require peer
certificates and tightening it afterwards — leaves a window in which it does not
require them, and an operator who forgets step two.

**AXIAM's access tokens are not consumable by
`rabbitmq_auth_backend_oauth2`.** That plugin reads a JWT's `scope` claim and
turns entries such as `rabbitmq.configure:%2f/*` into broker permissions. AXIAM
does mint `scope`, but it is an OAuth2 authorization-server claim describing
scopes a client *requested and was granted* against AXIAM's own resources — an
application-defined vocabulary, and one the plugin's grammar has no bearing on.
On the path that matters here it is not merely different, it is absent: the
device login (`POST /api/v1/auth/device`) has no way to request a scope and a
service account registers none, so the claim is omitted entirely. A token that
carries no `scope` grants no RabbitMQ permission, and the plugin's answer is to
refuse the connection.

The arrangement that does work, and the one the reference integration uses, is
**certificate login plus an HTTP auth backend**: `rabbitmq_auth_mechanism_ssl`
takes the identity from the client certificate the device already presents,
and `rabbitmq_auth_backend_http` asks a small endpoint of yours — which is free
to call AXIAM's authorization API — for the vhost, resource and topic
decisions. That keeps one identity per device, issued by AXIAM, and puts the
permission model where RabbitMQ can express it. Mapping AXIAM roles onto the
plugin's `scope` grammar in a token is a *possible* third option, and it means
minting a second, RabbitMQ-shaped token; it is not what these variables
configure and it is not covered here.

### The rights of the broker account

On AXIAM's vhost these are enough:

| Right | Pattern |
|---|---|
| configure | `^(axiam\..*\|amq\.gen-.*)$` |
| write | `^(axiam\..*\|amq\.default)$` |
| read | `^(axiam\..*\|amq\.gen-.*)$` |

```sh
rabbitmqctl set_permissions -p axiam <user> '^(axiam\..*|amq\.gen-.*)$' '^(axiam\..*|amq\.default)$' '^(axiam\..*|amq\.gen-.*)$'
```

`axiam` is the vhost of the Kubernetes manifests; name yours. Without write on
`amq.default`, the default exchange through which every queue is reached, the
server does not start. Without configure and read on `axiam.reactor.replies.*`,
the reactor transport fails again and again. Since 1.10.0 the server itself no
longer uses `amq.gen-.*`, the queues the broker names; the pattern is needed by a
1.9.0 replica during a rolling upgrade.

If a right is missing, the log names it: ``the broker account lacks the right
`configure` on queue 'axiam.webhook' in vhost 'axiam'``. At start that line is
followed by the end of the process.

### A queue deleted while the server runs

Every publish to a queue is `mandatory`: a message that no queue takes is an
error, not a success. A delivery whose retry copy cannot be queued stays on its
queue and is tried again, after a wait that grows from 1 s to 30 s.

What is deleted decides what happens next:

| Deleted queue | What happens |
|---|---|
| An outbound queue (`axiam.webhook`, `axiam.ssf_push`, `axiam.scim_push`, `axiam.ciba_ping`, their `.retry` and `.dlq`), `axiam.authz.response`, or a reactor's queue | Declared again when it is next needed: by the consumer within seconds of the deletion, or by the publisher or consumer at the next message. |
| `axiam.mail.outbound.deferred` | Declared again by the mail consumer at the next message it defers. |
| `axiam.mail.outbound` | The mail publisher declares it again. The mail consumer is cancelled, and the server stops as for any lost consumer; the restart brings it back. |
| `axiam.authz.request`, `axiam.audit.events` | The server stops, and declares the queue when it starts again. |
| `axiam.authz.request.dlq`, `axiam.audit.events.dlq`, or the exchange of either name | Declared when the server starts. Until then the broker drops refused messages. |

The messages that were **in** a deleted queue are gone; nothing brings them
back. All of this needs the `configure` right on the queues, which starting the
server needs too. An account that lost it after the start keeps consuming the
queues that exist, and a publish to a missing one fails.

Two cases to know about:

- **A missing primary queue.** The copies in a `.retry` queue go back to the
  primary queue when their delay ends. One whose delay ends while the primary
  queue is missing is dropped by the broker. The consumer first finishes the
  deliveries it already has (up to ten by default, each as long as its receiver
  takes), then declares the queue again within about a second.
- **A missing dead-letter queue that cannot be declared.** A failed delivery is
  not given up: it goes back to its queue and is attempted again, after a wait of
  up to 30 s, until the dead-letter queue is there or the message is older than
  `AXIAM__AMQP__INTERNAL_QUEUES__MAX_AGE_SECS`. The consumer of that kind handles
  one message at a time, so its other deliveries wait too. The log says
  `No dead-letter queue to keep a failed delivery in`. The same wait applies
  while a retry copy cannot be queued.

### Messages the server refused

| Queue | What becomes of a refused or failed message |
|---|---|
| `axiam.audit.events`, `axiam.authz.request` | Kept in `axiam.audit.events.dlq` and `axiam.authz.request.dlq`. |
| `axiam.webhook`, `axiam.ssf_push`, `axiam.scim_push`, `axiam.ciba_ping` | Kept in the `.dlq` of that name; all but the webhook one drop it after seven days. |
| `axiam.mail.outbound` | **Dropped.** A mail holds an address and often a link that still works. A mail given up after its attempts is `email.delivery_failed` in the tenant's audit log, a refused message `amqp.internal_message_rejected` in the system one. A mail that could not be attempted (no usable email configuration, or its user cannot be read) is only in the server log. `axiam.mail.outbound.dlq` is declared and stays empty. |

`axiam.audit.events.dlq` and `axiam.authz.request.dlq` (and `axiam.webhook.dlq`)
have **no limit**: they grow until an operator empties them. Watch their length,
and set a limit with a broker policy, which needs no change of the queue. Limit
the size too: a message is as large as its sender made it. With a limit the
oldest messages are dropped first. `-p` names AXIAM's vhost (`axiam` in the
Kubernetes manifests); without it the policy lands on `/` and does nothing for
another vhost.

```sh
rabbitmqctl set_policy -p axiam axiam-refused '^axiam\.(audit\.events|authz\.request)\.dlq$' \
  '{"message-ttl": 604800000, "max-length": 100000, "max-length-bytes": 268435456}' \
  --apply-to queues
rabbitmqctl purge_queue -p axiam axiam.audit.events.dlq   # empties it at once
```

Set an alert on the length and the size of both queues (`rabbitmqctl list_queues
-p axiam name messages message_bytes`), with or without a policy: a full disk stops every
publish to the broker, and a queue that grows means that something sends messages
the server refuses.

They hold whatever was published, so also unsigned messages, and audit events can
name people and addresses. A message in them cannot be published again after the
replay window (`AXIAM__AMQP__REPLAY_SKEW_SECS`); its producer signs a new one.

The two are reached through exchanges of the same names, which the server
declares at start. The broker account needs `configure`, `write` and `read` on
both names. If the broker refuses, the server starts all the same, logs
`Refused messages will be DROPPED`, and refused messages are dropped as they were
up to 1.8.

### After a lost connection to the broker

The server reconnects by itself. A message a consumer had taken and not yet
settled is delivered again, marked as redelivered by the broker, and is processed
again rather than refused as a replay. So a delivery, a mail or an authorization
decision can exist twice; an audit row cannot (since 1.10.0). A copy that somebody publishes does not
carry the mark and is still refused.

A publish on behalf of a request waits at most 10 seconds for the broker, also
while a memory or disk alarm makes the broker stop answering. After that it counts
as failed, although the message may still arrive: a mail that is then asked for
again can arrive twice. The consumers have no such limit. They wait until the
broker confirms a retry copy or an answer on `axiam.authz.response`, or until the
connection is lost, and handle nothing else meanwhile.

An authorization answer to a requester's own queue (`reply_to`) is the exception,
because one queue that never confirms must not stop authorization for everybody.
The server waits 10 seconds for it, and one second while another such queue has
not confirmed. Then the request counts as answered: it is neither repeated nor
dead-lettered. While an answer to a queue is unconfirmed, further answers to that
queue are not sent; with eight such queues, none to any requester's queue are.
The requesters time out. Answers on `axiam.authz.response` are not affected. The
log says `not confirmed in time` or `Authz answer not sent`, with the queue.

If the broker stays away for longer than the reconnect attempts last (16 waits,
11 minutes together, and the attempts themselves, each bounded by
`AXIAM__AMQP__CONNECT_TIMEOUT_MS`), or closes the channel of the authorization,
audit or mail consumer, the server stops so that it is started again.

It also stops, with `the AMQP client library no longer answers` in the log, when
the client library itself has locked up, which a silent network cut can cause. A
watchdog asks it for an answer every 10 seconds and takes it for dead after two
broker heartbeats and a minute without one, three minutes with the broker's
default heartbeat of 60 s. Time in which the broker has blocked the connection (an
alarm), in which the server reconnects, or in which the process itself was
suspended does not count. The process ends within 40 seconds after that line, with
exit code 1; it needs a restart policy, as in the shipped Compose files and
manifests.

### Configuration reference

| Variable | Default | Meaning |
|---|---|---|
| `AXIAM__AMQP__ENABLED` | `true` | `false` selects the [minimal profile (no broker)](#minimal-profile-no-broker): no connection, no topology, no URL or signing key needed, single instance only. |
| `AXIAM__AMQP__URL` | `amqps://localhost:5671` | **Must** be `amqps://`. Every other scheme is refused before a socket is opened. |
| `AXIAM__AMQP__TLS__CA_CERT_PATH` | *(unset)* | PEM bundle for the broker's issuing CA, **added to** the platform roots (not substituted — see above). Unset = platform roots only. |
| `AXIAM__AMQP__TLS__CLIENT_CERT_PATH` | *(unset)* | PEM client certificate, for mutual TLS. Requires the key. |
| `AXIAM__AMQP__TLS__CLIENT_KEY_PATH` | *(unset)* | PEM client key. Requires the certificate. |
| `AXIAM__AMQP__CONNECT_TIMEOUT_MS` | `30000` | Budget for one connection attempt. lapin has none of its own, so without this a broker whose port is published but whose TLS listener never answers leaves the connect pending forever — no error, no retry, no log line. Raise it for a broker behind a slow link; do not disable it. It bounds the attempts after a lost connection too, unless the URL sets `connection_timeout`. |
| `AXIAM__AMQP__INTERNAL_QUEUES__REQUIRE_SIGNATURE` | `true` | Whether the mail and outbound consumers refuse a message without the signed envelope ([SA-14](#the-server-internal-queues-are-signed-too-sa-14)). Set `false` for **one** rolling deployment only. A failing envelope is refused either way. |
| `AXIAM__AMQP__INTERNAL_QUEUES__MAX_AGE_SECS` | `86400` | How long a signed message may wait in the mail and outbound queues before it is refused as stale, and how long its nonce is kept ([SA-14](#the-server-internal-queues-are-signed-too-sa-14)). Covers the longest retry schedule and a day-long consumer outage; raised to `AXIAM__AMQP__REPLAY_SKEW_SECS` if set lower. A future-dated `issued_at` is still bounded by the replay skew. |
| `AXIAM__AMQP__AUTHZ_REPLY_QUEUES` | *(empty)* | Named queues that an authorization request may ask its answer on, beside those the broker names: comma-separated, each exact or a prefix ending in `*` ([Reply queues of authorization requests](#reply-queues-of-authorization-requests-h-034)). |

### Reply queues of authorization requests (H-034)

The server publishes a decision with its own rights on the broker. It therefore
answers on the queue that a request's `reply_to` names only when that is

1. an exclusive queue the broker named (`amq.gen-…`; what the requesters bundled
   with the SDKs use), or RabbitMQ direct reply-to (`amq.rabbitmq.reply-to`); or
2. a queue listed in `AXIAM__AMQP__AUTHZ_REPLY_QUEUES`, for example
   `billing.authz-replies,orders.replies.*`: names separated by commas, each
   exact or a prefix of at least four characters that ends in one `*`. The other
   characters may be letters, digits and `_ . : -`. An entry that reaches names
   beginning `axiam.` or `amq.`, or is malformed, stops the server at start.

Any other request is decided too, and its answer goes to the shared
`axiam.authz.response` queue. There the broker drops it after 60 seconds, so that
answers nobody waits for do not pile up; the answer to a request without
`reply_to` stays until it is read. (RabbitMQ drops an expired message when it is
the oldest of the queue, so one behind an unread answer of the second kind stays
as long as that one.) The server then logs a warning that names the
tenant and the queue, at most one per tenant and minute. That warning is what you
see: the server also counts these answers, but the count is internal and is not
exported as a metric. A requester that reads only its own
queue times out, which denies. List only queues that belong to consumers of
decisions: whoever may publish requests can have the server write into every
listed queue.

## Minimal profile (no broker)

`AXIAM__AMQP__ENABLED=false` runs AXIAM with **SurrealDB only**: no RabbitMQ, no
`AXIAM__AMQP__URL`, no AMQP signing key. It is meant for a single node, an edge
site or a small deployment where a broker is more infrastructure than the
workload justifies. The default is `true`, and with it nothing on this page
applies.

### It is single-instance, by definition

**Run exactly one instance.** Without a broker nothing tells a second replica
about the first one's mutations — a revoked role, a changed permission — so a
second instance would serve stale authorization decisions and no setting makes
it correct. AXIAM does not trust a replica count to say so (it is the
orchestrator's knowledge, not the process's): the minimal profile holds a
**singleton lease** in SurrealDB and refuses to run beside another instance.

* the lease is the row `minimal_profile_lease:instance` (schema v83), claimed
  with a conditional write at start-up, valid for **30 s** and renewed every
  **10 s**;
* a boot that finds another instance's live lease **waits up to 45 s** for it
  to expire — a rolling update's old pod stops renewing when it stops — and then
  refuses to start;
* an orderly stop releases the lease, so a successor does not wait at all;
* an instance whose renewal finds the lease **taken by another instance logs
  once at `ERROR` and exits non-zero**, rather than keep running beside it. It
  exits through the orderly stop a `SIGTERM` takes — no new connections,
  in-flight requests finished, queued audit rows written — within **15 s**,
  after which a backstop ends the process regardless.

On Kubernetes that means `replicas: 1` and, for the rolling-update case,
`strategy: Recreate` (or `maxSurge: 0`); the 45 s wait covers a surge pod that
starts before the old one is gone, and a crash-looping pod simply tries again.
The clocks of two instances sharing a datastore must agree to well within the
30 s TTL, which any NTP-disciplined host does.

### Run it

```bash
just minimal-up      # SurrealDB + axiam-server, no broker
curl -s http://localhost:8090/health
just minimal-down    # stop; the data volumes are kept
just minimal-clean   # stop and DELETE the datastore and the audit dead-letter file
```

[`docker/docker-compose.minimal.yml`](../../docker/docker-compose.minimal.yml)
runs **one** `axiam-server` (there is no `deploy.replicas` in it, and the
fixed `container_name` makes Compose refuse `--scale`) and one SurrealDB — no
RabbitMQ, no broker TLS material, no Vault. It pulls the released server image
like `docker-compose.prod.yml` does, so `AXIAM_IMAGE_TAG` must name a release
that contains `AXIAM__AMQP__ENABLED` (an older image ignores the variable and
then refuses to boot for want of a broker); `just minimal-up` defaults it to the
workspace version. To build from the working tree instead, uncomment the
`build:` block on `axiam-server`.

On first run `just minimal-up` mints what the server needs into
`docker/.secrets/` (gitignored): the SurrealDB credentials, an Ed25519 JWT
keypair, `AXIAM__AUTH__PEPPER` (mandatory in a release build) and the
encryption keys the production stack seeds into Vault — email (without it no
mail is sent), GDPR pseudonym pepper (without it the erasure sweep is skipped),
MFA, federation, PKI and OPAQUE; only the AMQP signing key is left out. They
come from the environment (`AXIAM__AUTH__SECRET_PROVIDER=env`); the Vault path
of [`vault.md`](vault.md) works unchanged if you want it. The peppers and keys
are what stored hashes and sealed secrets were made with — back them up with the
datastore. The stack has its own Compose project name (`axiam-minimal`), so
its volumes can never be the dev or prod stack's.

Both ports are published on the loopback interface only: put a TLS-terminating
proxy in front of the REST port. The compose file also gives the server a
**40 s stop grace period** and a named volume for the audit dead-letter file
(below). An instance that loses its lease has 15 s, not 40, and cuts requests
still in flight after 5 s; [the grace period](#stopping-and-the-grace-period)
says what each stop can cut and by how much.

**On Kubernetes** the same profile is: `AXIAM__AMQP__ENABLED=false`, no
`AXIAM__AMQP__*` URL, TLS or signing-key settings, no RabbitMQ, **`replicas: 1`**
with `strategy: Recreate`, a `terminationGracePeriodSeconds` of at least 40 (the
default of 30 is too short; see
[the grace period](#stopping-and-the-grace-period)), and a small volume for
`AXIAM__GDPR_AUDIT_DLQ_FILE` — the server's
manifest runs with `readOnlyRootFilesystem: true`, so without a mounted path the
file sink cannot be written. `k8s/server/deployment.yml` mounts one (an
`emptyDir`; see [the audit dead-letter file](#the-audit-dead-letter-file) for
what that survives).

### What it does not provide

`GET /health` says so, in `unavailable` (see below):

| Not available | What happens instead |
|---|---|
| **Reactors** (`reactors`) | Enabling a registration through `POST`/`PUT /api/v1/reactors` answers **`409`** naming the profile, and the gRPC `ReactorAdminService` answers `FAILED_PRECONDITION`. A registration created with `enabled: false` is accepted, and so are disabling and deleting one. |
| **Asynchronous authorization over AMQP** (`amqp_authz`) | The authorization request consumer is not started. REST and gRPC authorization checks are unaffected. |
| **External audit ingestion over AMQP** (`amqp_audit_ingestion`) | The consumer that ingests audit events *published by other services* is not started. AXIAM's **own** audit events never touched AMQP — the audit middleware writes SurrealDB directly — and are unchanged. |
| **Cross-replica decision-cache invalidation** (`decision_cache_broadcast`) | There is no second replica to tell. The decision cache itself (`AXIAM__AUTHZ__DECISION_CACHE_ENABLED`) works, process-locally and exactly. |

**A minimal-profile server reads no AMQP queue.** It does not consume
`axiam.authz.request` or `axiam.audit.events`, whatever a broker holds, so a
service that publishes to a broker left running next to it is confirmed by that
broker while nothing reads the message. **A broker confirm never means AXIAM
recorded an event** (nor decided an authorization): it says only that the broker
accepted the message. A client that needs a decision uses REST or gRPC, which
are unchanged; a service that needs its events in AXIAM's audit trail needs the
full profile. The AMQP SDKs' READMEs say the same.

Everything that rode a broker queue still works, on **in-process queues**:

* **webhooks, SSF push, outbound SCIM and CIBA ping** run on one in-process
  dispatcher with the *same* deliverers, the *same* retry policy
  (`AXIAM__WEBHOOK__*`, `AXIAM__SSF_PUSH__*`, `AXIAM__SCIM_PUSH__*`,
  `AXIAM__CIBA_PING__*`: attempts, base and ceiling of the exponential
  backoff) and the *same* audit rows (`<kind>.delivery_attempt`,
  `.delivery_succeeded`, `.delivery_failed`) as the AMQP path, plus one the
  broker path has no use for, `<kind>.delivery_abandoned` (below);
* **transactional mail** (verification, password reset, notification rules, GDPR
  export notices, CIBA approval) is sent by an in-process worker with the same
  retry count and the same PII-minimal `email.delivery_failed` audit row, and
  needs `AXIAM__AUTH__EMAIL_ENCRYPTION_KEY` exactly as before.

### What is lost on restart

**Queued outbound messages and queued mail do not survive a restart.** There is
no durable queue: a delivery that is waiting for its turn or sleeping for a
retry when the process stops is gone, and there is **no dead-letter queue** —
for a delivery that exhausts its attempts the `<kind>.delivery_failed` audit row
is the whole record, so alert on it. A producer whose queue is full (1 024
messages per kind, 1 024 for mail) gets an enqueue error, which every producer
already logs and swallows; a retry that finds no free retry slot (1 024 may be
sleeping at once) is dead-lettered with the reason `in-process retry capacity
exhausted`. If a lost webhook is not acceptable, run the full profile.

What the dispatcher does record is that it lost a delivery. At an orderly stop,
and when a queue refuses an enqueue, it writes one terminal
**`<kind>.delivery_abandoned`** audit row (outcome `Failure`, the system actor,
the target as the resource) per lost delivery, with a fixed `reason`:
`in-process dispatcher stopped before the delivery completed`,
`in-process queue full; the delivery was not accepted` or
`in-process dispatcher not running; the delivery was not accepted`, and the
delivery id and the number of attempts already made. It is a different action
from `delivery_failed` on purpose: a restart is not a downstream outage, so the
`scim_delivery_failed` notification event (which matches
`scim_push.delivery_failed` only) does not mail anyone for it. Alert on
`delivery_abandoned` separately if a lost delivery matters to you; it is
written only when the process gets to stop in order (see below).

The row of a refused enqueue is handed to the audit middleware's queue (the one
request rows use) so the request that produced the event never waits on the
datastore for it. That queue keeps a quarter of its room (1 024 of 4 096 rows)
for request rows: a refusal row that finds only that reserve left is shed and
counted in `GET /health/jobs` `request_audit.outbound_abandoned_dropped`. It is
not a request row, so it is not counted in `request_audit.dropped`, not written
to the dead-letter file and does not turn `status` to `degraded`; a rising count
means an outbound queue is refusing faster than the audit trail records it.

A SCIM reconciliation is not refused for a full queue: it runs in the cleanup
task (or, on demand, on a task of its own), so it **waits for room** instead,
and sends only while more than a quarter of the 1 024-message queue is free, so
that live changes reported meanwhile are not refused behind it. It offers the
target's links first — the refused erasure `DELETE`s, then every other linked
account (what deprovisions an account that left scope, was disabled or erased) —
then the in-scope users and groups, and after reading the downstream, its
repairs. A large target therefore takes longer to reconcile (the queue drains at
the downstream's pace) but every run reaches its links. Its offers end only
when the queue is closed (the process is stopping), the run's five-minute
deadline has passed or a stop is requested; then the rest of that step is not
offered and is recorded as one more `scim_push.delivery_abandoned` row with
`refused_count`, and `scim_reconcile` turns red on `GET /health/jobs`. A run
that keeps hitting its deadline is a downstream slower than the target's size
allows in five minutes: the links, which come first, are the part that gets
done. A provisioning fan-out and a linked user's groups never wait (one runs on
the request that made the change, the other on the queue's own consumer): they
stop at their first refused enqueue and record the rest as one such row, and
reconciliation converges them. The producer's log line for a refusal is written for the
first refusal of a kind and then at most once a minute, with the number
suppressed since.

In audit terms, a restart loses the following, and nothing else:

* **A webhook, SSF, outbound SCIM or CIBA-ping delivery that was queued or
  waiting for a retry** at an *orderly* stop leaves a terminal
  `<kind>.delivery_abandoned` row (above). After a `SIGKILL`, an out-of-memory
  kill or a stop that overran its backstop it leaves at most a
  `<kind>.delivery_attempt` row and no terminal one. A delivery refused because
  its queue was full leaves a `delivery_abandoned` row too (and the producer's log
  line). Outbound SCIM is repaired by the next reconciliation; webhooks, SSF
  events and CIBA pings are not redelivered. Queued mail is not covered by the
  row: it has no per-message audit trail of this kind.
* **A Security Event Token** that the SSF outbox had released to the push queue
  is lost with it. Receivers must already treat SSF signals as hints (the
  threat model's T-405); in the full profile a queued push is at-least-once, in
  the minimal one it is not.
* **A GDPR export notice (`ExportReady` mail)** that was still queued cannot be
  re-sent: the download token exists only hashed in the datastore and its raw
  value travels only in that mail. The export is marked ready but the subject
  cannot download it, and no row says the notice was not sent. **The subject
  requests a new export.**

### Stopping, and the grace period

An orderly stop — `SIGTERM`, or a lost lease — stops accepting connections,
finishes the requests in flight, tells the cleanup task to stop (it starts no
further sweep, GDPR erasure, export or tenant purge), stops gRPC, gives the
minimal profile's singleton lease up so that a successor need not wait out its
TTL, and then **writes the audit rows the audit middleware still holds**, before
the process exits. Before that drain, in the minimal profile, each in-process
outbound queue is closed and one `<kind>.delivery_abandoned` row is written for
every delivery still queued or waiting for a retry. A `SIGKILL` or an
out-of-memory kill does none of that and loses what is queued.

The cleanup task is told to stop **before** the lease is given up: once it is,
a successor may start, and this instance must not start work beside it. After a
lost lease it is told at the loss as the renewal detects it — up to `renew_every`
(10 s) after a successor took over the expired lease, and in that gap this
instance's cleanup task runs beside it — not once the requests in flight have
been drained or cut. (Corrected 2026-10-15, #628: before 1.1.0 the cleanup task
was told only after the lease release — and after a lost lease, after the REST
cut and the gRPC stop, up to 7 s in, so the old instance could still start an
erasure or a tenant purge beside its successor — and the release itself was an
unbounded datastore call outside the stop's budget.)

**Give the container a termination grace period of at least 40 s.** A
`SIGTERM` stop has six bounded steps (`ORDERLY_STOP` in `boot.rs`, whose
arithmetic is checked when the server is built). The REST listener waits up to
**20 s** for requests in flight (`shutdown_timeout`, set explicitly; actix's own
default is 30 s). The gRPC server then gets up to **5 s** to finish its calls,
the lease release up to **1 s** (minimal profile; past it the release is
abandoned and a successor waits out the lease's TTL instead), the in-process
outbound queues up to **2 s** to account for what they hold, the audit queue up
to **5 s** to be written, and the cleanup task up to **5 s** to finish the sweep
it was in. That is 38 s, and 40 s leaves a 2 s margin. A
shorter grace period lets the orchestrator kill the process during the drain,
which loses exactly the audit rows the orderly stop exists to keep. Compose's
default is 10 s and Kubernetes' is 30 s, so both are set:
`stop_grace_period: 40s` in `docker-compose.prod.yml` and
`docker-compose.minimal.yml`, and `terminationGracePeriodSeconds: 40` in
`k8s/server/deployment.yml`. If you change a bound, move the grace period with
it.

**What a stop can cut, and by how much.** Two steps end work that has not
finished rather than wait for it:

* **The cleanup task, in every stop.** A sweep still running at its bound (5 s
  after the audit drain for `SIGTERM`, 2 s after a lost lease) is cut where it
  is. Every sweep is re-run by the next tick, so the next start resumes it.
  A GDPR erasure and a tenant purge are each a task of their own, which the cut
  of the cleanup task does not reach; the stop waits for the one under way
  within the same bound, and cuts it there. Each has a point of no return — the
  erasure's anonymization of the account, the purge's removal of the tenant
  row — after which no later sweep finds the work again. Before it, the work
  gives itself up as soon as the stop begins: the account stays due and its
  erasure claim is released, the tenant stays deleted and its purge claim is
  released, so the next start does the work at once; once the stop has begun it starts no new crossing (a crossing
  already being sent completes). So a stop
  can leave unfinished only:
  - an erasure or a tenant purge that crossed its point of no return **before**
    the stop began and still had not written its audit row when the bound ran
    out — `gdpr.user_pseudonymized` (and the completion of the deletion request)
    for an erasure, `tenants.purged` (the export time the purge used and how many
    audit entries it deleted and kept) for a tenant purge. It takes a datastore
    that did not answer the handful of statements left in the whole window after
    the stop began (5 to 18 s for `SIGTERM`, 2 to 13 s after a lost lease). The log
    says `an erasure or tenant purge that had passed its point of no return did
    not reach its audit row in time`. The erasure and its proof, or the
    purge, stand, and **the next start writes what the work still owed** (#689,
    schema v108; #737, 1.1.2): the point
    of no return leaves a marker in its own transaction —
    `user.erasure_audit_pending` on the erased account, a `tenant_purge_pending`
    row keyed by the tenant id — which the work clears with its row, and the
    first GDPR purge sweep and tenant purge sweep of the next start, on any
    replica, write what a marker still stands for, once. For a tenant purge
    that is the row the cut purge would have written (the marker keeps its
    export time and counts). For an erasure the sweep redoes the erasure's tail
    in its order: the erasure proof, unless the account has one (a cut before
    the proof leaves none); the second certificate revocation of #668, which
    is idempotent; then the row, which carries the pseudonym, `recovered:
    true` and `certificates_revoked: null` (the count was the cut purge's alone),
    and the deletion request is completed in the same transaction as the marker
    is cleared — never before the proof is written and that revocation has
    run: a failure of either leaves the marker to the next sweep. An erasure
    whose proof fails to write fails its tick and releases its marker, so the
    next sweep finishes it the same way. A row the cut work had already written
    is found and not written again. The log says `recorded an erasure whose
    unit was cut before its record` (with `wrote the erasure proof of an
    erasure cut before it` when the proof was missing) or `recorded a tenant
    purge whose unit was cut before its record`.
    The marker is the next start's at once when the cut work's drop guard
    released it — an erasure arms that guard from the stamp it writes, before
    its anonymization, so this holds from the anonymization on; when the
    release was not written — a `SIGKILL`, or a unit cut
    at the teardown's bound, whose guard releases the marker from a spawned task
    that the process exit may cancel — it is left to the one-hour lease, after
    which any replica's sweep records it. A row dead-lettered by the cut work (the datastore refused it)
    is not in the datastore, so the sweep writes it there too: replay the
    dead-letter file with that in mind;
    (Amended 2026-10-22, #737: until 1.1.2 this list had one more item — an
    erasure cut between its anonymization and its erasure proof was recorded
    and its request completed with no proof, without the second revocation,
    and only after the one-hour lease, because the marker's guard was armed
    after the proof. The recovery now writes both, and the guard is armed
    before the anonymization);
  - a data export cut after it was marked ready and before its mail was queued:
    a download nobody was told about, which expires after 24 h.

  A tenant purge cut or failing anywhere else releases its claim (from a drop
  guard, for a cut or a panic), so the next start's sweep no longer skips the
  tenant for the claim's one-hour lease. Only a release that is not written
  still leaves the tenant to the lease: a `SIGKILL`, and a unit **cut at the
  stop's bound** (typically a datastore too slow to answer the awaited release),
  which releases its claim from a spawned task that the process exit may cancel
  (the stop does not wait for it). (Corrected 2026-10-19, #687: this text named
  only the `SIGKILL`.) The
  purge of an orphaned tenant id holds its claim the same way from the moment
  its claim marker is written, and writes the marker only while the id still has
  rows to purge, so the next start's sweep takes a cut one over at once and
  records it once. (Corrected 2026-10-19, #714: before 1.1.1 a cut while the
  orphan purge read whether rows were left held the id for the lease, and could
  record an id another replica had already purged a second time.)
  Every replica runs the GDPR purge sweep too, and an erasure is claimed the
  same way (#738, 1.1.2): before its first destructive step the erasure takes
  an exclusive claim on the account — on its deletion request
  (`purge_claimed_at`), or, for an account deletion-pending without one, a
  stamp on the user row — and another replica's sweep that read the same
  account skips it without an error, so the account is erased once and its SSF
  `account_purged` goes out once. The claim is released on every exit before
  the anonymization (a failure, the stop, a cut or a panic), so the next sweep
  takes the account at once; only a release that is not written — a
  `SIGKILL`, or a unit cut at the stop's bound — leaves it to the one-hour
  lease, after which any replica's sweep takes it over. A released claim still
  refuses a cancel: the steps before the anonymization revoke what a cancel
  does not restore. A unit that stalled past the lease and then runs on finds
  the account no longer deletion-pending and stops before its audit scrub,
  writing nothing; the log says `another unit erased it`. One that stalls
  between that read and the scrub runs the scrub — which never touches the
  erasure's own `gdpr.user_pseudonymized` row — and stops at the
  anonymization, which writes only a deletion-pending account, before
  `account_purged`; the log says `erased by another unit`. Either way the
  account is anonymized once and `account_purged` goes out once. (Corrected
  2026-10-22, #738: before 1.1.2 two sweeps that read one due account both ran
  its erasure; the record stayed single, but the SSF notification went out
  twice and the later unit failed its tick on the proof. Corrected 2026-10-23,
  #784: until then a unit stalled past the lease re-ran the scrub, which nilled
  the actor of its successor's record, anonymized the account again and sent
  `account_purged` a second time.)
  (Corrected 2026-10-15, #655 and #624: before 1.1.0 the cut reached the
  erasure and the purge wherever they were, so an erasure cut between the
  anonymization and its audit row lost the row, a cut purge held its tenant for
  up to an hour, and one cut around the removal of the tenant row lost
  `tenants.purged`.) A SCIM target whose reconciliation is cut mid-run is
  reconciled again at its next daily run. The log says `the cleanup task's
  sweep did not finish in time` when the cleanup task itself is cut.
* **The requests in flight, after a lost lease.** An instance that loses its
  lease must not run beside its successor for longer than **15 s**
  (`LeaseTiming::lost_stop_deadline`), so its stop has a budget of its own
  (`LEASE_LOSS_STOP`): requests in flight **5 s**, gRPC 2 s, outbound queues
  1 s, audit drain 3 s, cleanup 2 s — 13 s; there is no lease release, as the
  lease is no longer this instance's. actix's drain is fixed at 20 s when
  the listener is bound and cannot be shortened for one stop, so a request still
  running 5 s after the loss is **cut** (the connection is closed without a
  response) and the teardown runs on; the log says `requests still in flight
  after a lost minimal-profile lease were cut`. Without the cut, a slow request
  held the drain until the backstop ended the process and the audit drain never
  ran. A `SIGTERM` stop never cuts a request before its 20 s.

An instance that loses its lease, or whose consumer or gRPC server dies, exits
non-zero after the stop. A backstop ends the process regardless if the stop
overruns: 15 s after it began for a lost lease, 39 s — the whole `SIGTERM`
budget and 1 s, inside the grace period — for a dead consumer or gRPC server.
A lease lost while a `SIGTERM` stop is already past its REST drain keeps the
`SIGTERM` bounds for the steps left, so its 15 s backstop can end that stop up
to 2 s early; the exit is non-zero either way.

### Audit durability

AXIAM's own audit rows are written straight to SurrealDB in both profiles; the
broker never carried them. What the profile changes for audit — the terminal
rows of deliveries lost on restart, external audit ingestion — is reviewed path
by path in
[`claude_dev/audit-durability-review-minimal-profile-2026-10-05.md`](../../claude_dev/audit-durability-review-minimal-profile-2026-10-05.md).

#### The session sweep (`session_sweep`)

The cleanup task's `session_sweep` job (on `GET /health/jobs`, run at the cleanup
interval by every replica) deletes `session` rows **24 hours** past their expiry
and the `session_client` rows (which clients took part in a session) that
nothing needs any more. A session stays while an unexpired refresh token of it,
or of its lineage, is not revoked, or was rotated within those 24 hours; a
participation stays while its session, its lineage or such a token exists, and
for 10 minutes after the job first finds none of them, so that a slow console
refresh, which replaces the session row, does not lose it. A run reads at most
10 000 rows of each table (20 pages of 500, each a range of record keys, so a
page costs the same however large the table is) and the next tick goes on where
it stopped, so the first runs after an upgrade, which find every session that
ever expired, work through the backlog over as many ticks as it needs. Once a
table has been read to its end the job leaves it alone for **six hours**, so an
expired row can stay about that much longer than 24 hours. The position is kept
in memory: every start, and every replica, begins with a pass of its own.

#### The refresh-token sweep (`oauth2_refresh_token`)

The cleanup task's `oauth2_refresh_token` job (on `GET /health/jobs`, run at the
cleanup interval by every replica) deletes the OAuth2 refresh-token rows whose
`expires_at` is more than **seven days** in the past, revoked or not
(`REFRESH_REPLAY_RETENTION`, #753, 1.1.2). The cutoff is the expiry, not the
revocation: a rotated token is recognised as a replay by its row (T-254), so a
revoked or rotated row whose expiry is still ahead is kept, and a token that
lapsed a week ago can no longer be redeemed or tell the session anything it
does not already carry. The table is therefore bounded by the refresh-token
lifetime plus a week. A run deletes at most 5 000 rows (10 batches of 500) and
the next tick continues, so the first run after an upgrade, which finds every row
expired since the deployment began, takes as many ticks as the backlog needs and
delays no other job; it runs after `vault_revocation`, `tenant_purge` and
`certificate_retention` in the tick (R112W1-02, #781). That week is also the bound on what is **recorded**
(R112W1-04, #783): a replay of a rotated token is audited as
`oauth2.refresh_token_replayed` only while its row exists, so on a `standard`
client until the row's expiry (issuance plus the refresh lifetime, 30 days by
default) plus seven days, and on a `fapi2` client, whose rotated row is
retired after the 60-second grace, for seven days and sixty seconds after
rotation. A later replay is refused exactly as before (`invalid_grant`) but
leaves no session marker and no audit row (T-254). A GDPR erasure deletes the user's rows outright, after
revoking them, as erasure step (a), before the point of no return, so an erasure
that was cut after the anonymization has them gone already and its recovery
(which redoes the proof, the second revocation and the record, not step (a))
needs no more. The step itself is idempotent. (Corrected 2026-10-22, #753: before 1.1.2
the erasure revoked a user's rows and nothing deleted any, so they stayed, with
`user_id`, `client_id`, the scopes and the DPoP key thumbprint, until the tenant
was purged.)

#### The audit dead-letter file

An audit row the datastore refuses is never lost to a log line alone (T19.27,
T-108). These go to a dead-letter file when `AXIAM__GDPR_AUDIT_DLQ_FILE` names
one:

* the two legally significant GDPR records written by the cleanup sweep and the
  tenant API, `gdpr.user_pseudonymized` (the erasure) and `tenants.deleted`;
* the two GDPR *request* records, `gdpr.data_export_requested` and
  `gdpr.erasure_requested` (the request itself has succeeded by then; only the
  record of it was refused);
* request-audit rows that were dropped or failed to append (below).

The records written by the sweep and by the GDPR handlers also go to a second
sink, a structured log event on the target `axiam.audit.dlq`.

1. **An append-only file**, named by `AXIAM__GDPR_AUDIT_DLQ_FILE`. One JSON line
   per record, `{"occurred_at", "reason", "entry"}`: `entry` holds the fields of
   an audit entry (`tenant_id`, `actor_id`, `actor_type`, `action`,
   `resource_id`, `outcome`, `ip_address`, `metadata`); `occurred_at` is when
   the event happened (RFC 3339, UTC) and `reason` is why the row is here
   (`channel_full`, `channel_closed` or `datastore_error`, never an error's
   text). For a request-audit row `occurred_at` is the moment the response
   finished, whatever the writer's queue or the datastore then took; for a GDPR
   record it is the moment the record was handed to the audit path, right after
   the action it records and before the datastore write that was refused. Files
   written before 1.0.1 hold the bare entry on each line, with neither field;
   the recipe below reads both. The server opens the file for append and never
   rewrites or truncates it. Each
   record is one write of the line and its newline, and the server syncs the
   file's data to the device before it counts the record as written (the GDPR
   records, per record; the request-audit rows, per batch), so a host crash does
   not take back a record the server reported. The directory entry is not synced
   separately: a crash moments after the file was first created can lose the
   file. The file is created with mode `0600`, and an existing file that group or
   others can read is restricted to `0600` when the server opens it (a server
   that cannot, because the file belongs to another user, logs a warning and
   writes anyway); the lines carry user and tenant identifiers, so keep a copy
   you make owner-only too. The GDPR request records are written on the
   runtime's blocking pool, not on a request worker. It is
   configured in every shipped deployment, always at
   `/var/lib/axiam/audit-dlq/gdpr-audit-dlq.jsonl`:

   | Deployment | Volume | Survives |
   |---|---|---|
   | `docker-compose.minimal.yml` (project `axiam-minimal`) | named volume `gdpr-audit-dlq` | container removal and recreation; lost only by `just minimal-clean` |
   | `docker-compose.prod.yml` (project `docker`) | named volume `gdpr-audit-dlq` | container removal and recreation; lost by `just prod-clean` (`down -v`) |
   | `k8s/` | `emptyDir` named `audit-dlq`, `sizeLimit: 256Mi` | a container restart (OOMKill, failed probe); **not** the pod's deletion (rollout, drain, eviction, node loss) |

   **The file's budget.** `AXIAM__GDPR_AUDIT_DLQ_MAX_BYTES` bounds it, in bytes:
   192 MiB (`201326592`) when unset, at least 1 MiB; a value that is not a whole
   number of bytes, or is below the minimum, fails the boot. Request-audit rows
   fill at most nine tenths of the budget; past that each is refused, counted in
   `not_recoverable`, and `/health/jobs` reports `dead_letter_full` (and
   `degraded`) until the file is replayed and moved with the server stopped. The
   last tenth is a reserve only the GDPR records write into, so a flood of
   request rows cannot crowd out an erasure record; a GDPR record that would
   cross the whole budget is refused too and kept on `axiam.audit.dlq` only. The
   size is checked before each write, so the file can pass the budget by at most
   one batch of rows. Each line's client-sized fields are cut with a
   `...[truncated]` marker: `action` (the request's method and path) to 512
   bytes and `ip_address` (the forwarded client address) to 64, which bounds a
   request row's line, envelope included, to about a kilobyte (the budget counts
   each line's bytes as written); the audit row in the datastore is cut
   the same way. Every shipped deployment states the budget: the ConfigMap key in
   `k8s/server/configmap.yml`, `AXIAM_GDPR_AUDIT_DLQ_MAX_BYTES` in both Compose
   files.

   Back the Compose volumes up with the datastore. A volume Compose creates is
   root-owned, so each file has a one-shot init service (`volume-init`,
   `gdpr-audit-dlq-init`) that hands it to the server's user (65532).

   **Why the Kubernetes volume is an `emptyDir`.** `axiam-server` is a
   Deployment of 2–10 replicas under an HPA, and the file is per replica. One
   PersistentVolumeClaim would be a `ReadWriteOnce` volume shared by every
   replica (a pod on another node cannot attach it), and one claim per replica
   means a StatefulSet, a different workload with a different rollout. So the
   manifests choose a spill volume that survives what is most likely, a
   container restart, and **replay the file before you roll the Deployment**
   while it holds rows. If the file must outlive the pod, replace the volume in
   `k8s/server/deployment.yml` with a per-replica one (a StatefulSet's
   `volumeClaimTemplates`, or a CSI ephemeral volume) and keep the path. The
   `sizeLimit` is a backstop that must never be reached: the kubelet enforces
   it by **evicting the pod, and eviction deletes the `emptyDir` and the file
   with it** — every unreplayed row, at the moment the file is fullest, and in a
   datastore outage on every replica at about the same time. The budget above is
   what keeps the file from reaching it, so keep `AXIAM__GDPR_AUDIT_DLQ_MAX_BYTES`
   below the `sizeLimit` and change the two together. On Compose the named
   volume has no limit and shares the Docker root with the datastore's volume;
   there the budget is what keeps a flood off the datastore's disk. The path is
   the ConfigMap key `AXIAM__GDPR_AUDIT_DLQ_FILE` in
   `k8s/server/configmap.yml`, so an overlay that replaces the container's
   `env` (the Raspberry Pi overlay does) keeps it.
2. **A structured log event** on the target `axiam.audit.dlq`, for the GDPR
   records. It is the only sink for them when the file variable is unset, so
   collect the container log as well.

**With the variable unset** the server logs one `WARN` at start (naming the
variable), a refused request-audit row is counted and logged only, and a refused
GDPR record is logged on `axiam.audit.dlq` only. Neither is recoverable from the
server afterwards.

**Anonymous `401` and `404` rows.** A request nobody speaks for, whose answer
records no decision, cannot crowd out the rows that matter. These rows have a
queue of their own (512 rows) that the writer reads only when the other queue is
empty, and an orderly stop writes both. One that finds its queue full, or whose
append fails, is counted in `request_audit.anonymous_dropped` and logged on
`axiam.audit.loss` at most once a minute at `WARN`. It is **not** written to the
dead-letter file, is not counted in `dropped` or `failed`, and does not turn
`status` to `degraded`. In this queue are:

* a `404` that no route matched;
* a `401` on a request with neither an `Authorization` nor a `Cookie` header,
  that no route matched or that the authentication check refused before a
  handler ran (`POST` under `/oauth2` excepted).

In both cases the request must carry no verified token and no statement of a
handler (a tenant, a sign-in attempt, an event to notify). A refused sign-in or
token request, a lockout and a refused credential are never in it.

The server does not read the file back. An operator **replays it into the trail
by hand**, once the datastore is healthy. There is no replay command; the file
is the recipe's input and each line maps one-to-one onto a `CREATE audit_log
SET …` statement. A JSON `null` has to become `NONE` (SurrealDB refuses `NULL`
for an optional field). With `jq` and the SurrealDB shell (the namespace and
database are `AXIAM__DB__NAMESPACE` / `AXIAM__DB__DATABASE`, both `axiam` in the
shipped files). Minimal profile; for `docker-compose.prod.yml` use the volume
`docker_gdpr-audit-dlq`, the container `axiam-surrealdb` and the credentials in
`docker/.secrets/stack-credentials.env`:

```bash
source docker/.secrets/minimal-credentials.env   # the datastore credentials
# a distroless image has no shell, so read the volume rather than the container:
docker run --rm -v axiam-minimal_gdpr-audit-dlq:/d busybox cat /d/gdpr-audit-dlq.jsonl > gdpr-audit-dlq.jsonl

# Only with AXIAM__AUDIT__MINIMISE=true and lines written before 1.10.0: they
# hold full client addresses, and the replay writes what a line holds. Drop them.
jq -c 'del(.ip_address, .metadata.forwarded_for_claimed, .metadata.client_ip_unverified,
    .entry.ip_address, .entry.metadata.forwarded_for_claimed, .entry.metadata.client_ip_unverified)
  | if .entry == null then del(.entry) else . end' gdpr-audit-dlq.jsonl > minimised.jsonl \
  && mv minimised.jsonl gdpr-audit-dlq.jsonl

jq -r '(if has("entry") then .entry else . end) as $e
  | (.occurred_at // null) as $at | (.reason // null) as $why | ($e.metadata // {}) as $m
  | ((if ($m|type) == "object" then $m else {original_metadata: $m} end)
     + (if $at then {occurred_at: $at} else {} end)
     + (if $why then {dead_lettered_reason: $why} else {} end)) as $meta
  # What an erasure leaves of a line whose actor it has erased.
  | ($meta | del(.forwarded_for_claimed, .client_ip_unverified)
     | reduce ("email", "username", "name", "display_name", "phone") as $k
         (.; if has($k) then .[$k] = "[redacted]" else . end)) as $clean
  | (if ($meta.grantee | type) == "object" and $meta.grantee.kind == "user"
     then $meta.grantee else null end) as $grantee
  # The account a question to a reactor was about.
  | (if $e.action | startswith("reactor.") then $meta.account_id else null end) as $about
  | def q: if . == null then "NONE" else @json end;
    def nil: "00000000-0000-0000-0000-000000000000";
    # The person a refused role assignment names, on either side of the change.
    def side($k): if ($e.action | IN("network_role.assign_refused", "network_role.unassign_refused"))
      and ($meta[$k] | type) == "object" then $meta[$k] else {} end;
    def without_user($k): {($k): (side($k) + {user: nil})} | tojson;
    def proof: "(SELECT VALUE pseudonym FROM erasure_proof WHERE user_id = \(q))[0]";
    "{ LET $a = \($e.actor_id | proof); LET $r = \($e.resource_id | proof); LET $g = \($grantee.id | proof); "
  + "LET $x = \(side("after").user | proof); LET $y = \(side("before").user | proof); "
  + "LET $q = \($about | proof); "
  + "LET $erased = $a != NONE AND \($e.action|@json) != \"gdpr.user_pseudonymized\"; "
  + "LET $m = IF $erased { object::extend(\($clean|tojson), { actor_pseudonym: $a }) } ELSE { \($meta|tojson) }; "
  + "LET $m = IF $g != NONE { object::extend($m, { grantee: \(($grantee // {}) + {id: nil} | tojson) }) } ELSE { $m }; "
  + "LET $m = IF $x != NONE { object::extend($m, \(without_user("after"))) } ELSE { $m }; "
  + "LET $m = IF $y != NONE { object::extend($m, \(without_user("before"))) } ELSE { $m }; "
  + "LET $m = IF $q != NONE { object::extend($m, { account_id: \"\(nil)\" }) } ELSE { $m }; "
  + "CREATE type::record(\"audit_log\", <string>rand::uuid::v7()) SET tenant_id = \($e.tenant_id|@json), "
  + "actor_id = IF $erased { \"00000000-0000-0000-0000-000000000000\" } ELSE { \($e.actor_id|@json) }, "
  + "actor_type = \($e.actor_type|@json), action = \($e.action|@json), "
  + "resource_id = IF $r != NONE { \"00000000-0000-0000-0000-000000000000\" } ELSE { \($e.resource_id | q) }, "
  + "outcome = \($e.outcome|@json), "
  + "ip_address = IF $erased { NONE } ELSE { \($e.ip_address | q) }, "
  + "organization_id = \($e.organization_id | q), "
  + "metadata = $m; };"' \
    gdpr-audit-dlq.jsonl \
  | docker exec -i axiam-minimal-surrealdb /surreal sql --endpoint ws://127.0.0.1:8000 \
      --ns axiam --db axiam --hide-welcome
```

On Kubernetes the pipeline is the same with two substitutions. Read the file from
the pod with an ephemeral container that shares the server's process namespace
(the image has no shell and no `tar`, so `kubectl cp` does not work):
`kubectl -n axiam debug -it <axiam-server-pod> --image=busybox --target=axiam-server -- cat /proc/1/root/var/lib/axiam/audit-dlq/gdpr-audit-dlq.jsonl > gdpr-audit-dlq.jsonl`
(the namespace enforces Pod Security `restricted`, so add `--profile=restricted` where
your `kubectl` has it). And pipe the statements into
`kubectl -n axiam exec -i surrealdb-0 -- /surreal sql …` with the datastore's
credentials. Those come from the container's own environment, so no password
appears in a command line. Do this for **each replica's** file. This path was not exercised against a cluster;
the statements are the same ones the test below checks.

The format and the statement are checked by `gdpr_audit_dlq_test.rs`
(`the_replay_recipe_in_the_docs_restores_dead_lettered_rows`): it takes the
`jq` filter out of this page, runs it over lines written by the dead-letter
writer, applies the statements to a migrated datastore and reads the rows back
and, because it reads the rows back through the audit repository, that each
replayed row is one AXIAM can list. The statement gives the row a UUID record
id (`rand::uuid::v7()`); an earlier form of this recipe let SurrealDB generate
the id, and AXIAM's audit list fails for the whole tenant while such a row is in
it (`invalid UUID`). Rows replayed with that form have to be removed with the
datastore's root account, which the table's append-only permission does not bind,
and replayed again with this one. The replayed row's `timestamp` is still the
moment of replay — the statement does not set it — but the event's own time is
recoverable: the recipe carries the line's `occurred_at` and `reason` into the
row's `metadata` as `occurred_at` and `dead_lettered_reason`, so the trail can
be read in the order things happened (a line from before 1.0.1 has neither, and
its replayed row carries neither; the `axiam.audit.dlq` log event then dates a
GDPR record, so keep the log with the file). A system-partition line (nil
`tenant_id`) may carry `organization_id` — a `tenants.deleted` or
`tenants.purged` record, or a request row whose organization was resolved — and
the recipe writes it back, so `GET /api/v1/audit-logs/system` returns the
replayed row to that organization; a line without one replays with none and is
returned to nobody, exactly as it would have been written. **A line written before someone was erased still names them.** Each statement
therefore looks the line's actor, its resource and the person a role change names
(the grantee, or the user of a refused one) up in the erasure
record (`erasure_proof`) and writes an erased person as the erasure's own scrub
would have left them: nil id, no client address, personal metadata keys
redacted. Replay with this statement, not one of your own, and against the
datastore that holds the erasure records. A tenant that has been purged since
has none left, so do not replay its lines (the nil-tenant records of its
deletion and purge are fine). Like every audit row, it can
neither be updated nor deleted afterwards, so **replay each line once**. Note how many lines you
replayed (`wc -l gdpr-audit-dlq.jsonl`) and start the next replay after them
(`tail -n +N`). Do not rename or delete the file while the server runs: the
request-audit writer keeps its handle open and would keep appending to the
renamed file. To start a fresh one, stop the server, move the file, start it.
An empty or missing file means no record has been dead-lettered. The same file
also receives request-audit rows that were dropped or failed to append, below.

#### Lost request-audit rows (`/health/jobs`)

The audit middleware records every request on a background worker, off the
request path, through a queue of 4 096 rows. A row is lost in two ways: the queue
is full when the request ends (**dropped**), or the datastore refuses the append
(**failed**). The response has already gone out either way (T-108).

`GET /health/jobs` (same exposure as before: server root, internal network only)
reports both in a `request_audit` object beside `jobs`:

| Field | Meaning |
|---|---|
| `dropped`, `failed` | Rows lost since this process started; they only go up. |
| `dead_lettered` | Lost rows written to the dead-letter file. |
| `not_recoverable` | Lost rows kept nowhere: no file is configured, or it could not take them. |
| `dead_letter_configured` | Whether `AXIAM__GDPR_AUDIT_DLQ_FILE` names a file. |
| `dead_letter_full` | Whether the file has reached the request rows' share of its budget (`AXIAM__GDPR_AUDIT_DLQ_MAX_BYTES`); further lost rows are refused by it and counted in `not_recoverable`. |
| `last_loss_at`, `recent_loss` | When the last row was lost; whether that was in the last 15 minutes. |

`status` is `degraded` while `recent_loss` is true and returns to `ok` by itself
once rows are being recorded again, and is `degraded` while `dead_letter_full`
is true, which only a replay and a restart clear; the endpoint stays HTTP 200, as for a
stalled job. Alert on `status == "degraded"`, or on the rate of `dropped +
failed`. The counters are per process: a restart resets them and each replica
reports its own. The server also logs one `ERROR` line on the target
`axiam.audit.loss` for the first lost row and then at most once a minute, naming
the totals.

**The dead-letter file takes these rows too.** When `AXIAM__GDPR_AUDIT_DLQ_FILE`
is set, each dropped or failed row is appended to the same file as the GDPR
records, in the same one-JSON-line form, and replayed with the same statement as
above. The write is queued to a writer task (up to 1 024 rows), so the request
path does no file I/O; a row the writer cannot keep — its queue is full, the
file is at its budget, or the file cannot be written — is counted in
`not_recoverable`. Each line carries the time the request finished and the
reason (`channel_full`, `channel_closed` or `datastore_error`); the
`axiam.audit.loss` log lines name the error itself. With
the variable unset the server logs one warning at start (it covers these rows
and the GDPR records alike) and lost rows are counted and logged only. Both
Compose files and the Kubernetes manifests set the variable; set it, on a
volume the server's user can write, in any other deployment.

Still lost: a row that was in the queue (or the writer's queue) when the process
was killed rather than stopped — an orderly stop drains both — and a row refused
when the file is not configured, not writable or full.

#### External audit producers

Before switching a deployment to the minimal profile, **stop or re-point every
service that publishes to `axiam.audit.events`.** Nothing consumes that queue:
there is no REST or gRPC route for an external audit event, so there is no other
ingestion path. A broker left running confirms the publish anyway, so the
producer is not told; and returning to the full profile later dead-letters
everything older than `AXIAM__AMQP__REPLAY_SKEW_SECS` (300 s by default) to
`axiam.audit.events.dlq`. AXIAM's **own** audit events are unaffected.

### Boot refusals

Each is an error that names `AXIAM__AMQP__ENABLED=false` and the fix; the
process does not start.

| Refused | Why | Fix |
|---|---|---|
| `AXIAM__AUTHZ__DECISION_CACHE_BROADCAST_ENABLED=true` | the broadcast has no transport | unset it |
| **any enabled reactor registration** in the datastore, in any tenant | a `fail_closed` reactor with no transport would deny `login.post_auth`, `user.pre_create`, `user.pre_update`, `grant.pre_assign`, `network.pre_profile_write` and `network.pre_segment_write` in every tenant that registered one | `PUT /api/v1/reactors/{id}` with `enabled: false` (or delete it), or run the full profile |
| **a second live instance** | see above | stop the other instance |

### `/health`

`GET /health` always answers `200` and now states the profile (additive — a
client that reads only `status` is unaffected):

```json
{ "status": "ok", "profile": "minimal",
  "unavailable": ["reactors", "amqp_authz", "amqp_audit_ingestion", "decision_cache_broadcast"] }
```

`profile` is `"full"` or `"minimal"`; `unavailable` is present only in
`minimal`.

### When to choose it, and how to move between profiles

| Choose the **minimal** profile when | Choose the **full** profile when |
|---|---|
| one instance is enough, now and for the foreseeable future | you need more than one instance (availability, rolling updates without a wait, load) |
| a webhook, SSF event or mail queued at the moment of a restart may be lost | a queued delivery must survive a restart — the broker holds it and the next run writes its audit row |
| you use none of Reactors, asynchronous authorization over AMQP, external audit ingestion over AMQP | you use any of them |
| a broker is more infrastructure than the workload justifies (a single node, an edge site, an evaluation) | you already run RabbitMQ, or need the cross-replica decision-cache invalidation |

**Minimal → full.** In this order:

1. Stop the minimal instance (an orderly stop releases the lease, and a
   delivery still queued in process is lost with it — stop the traffic that
   produces deliveries first and give the queue a minute to drain).
2. Provision RabbitMQ (TLS-only, see the sections above) and an AMQP signing key.
3. Start **one** instance with `AXIAM__AMQP__ENABLED=true` (or the variable
   removed), `AXIAM__AMQP__URL`, `AXIAM__AMQP__TLS__CA_CERT_PATH` and
   `AXIAM__AMQP__SIGNING_KEY`. `GET /health` now says `"profile": "full"` and has
   no `unavailable` list.
4. Only then add replicas, enable Reactors and point external audit producers
   back at `axiam.audit.events`. The `minimal_profile_lease` row stays in the
   datastore, unread by the full profile.

**Full → minimal.** The boot refusals above are the checklist, plus what no
refusal can see:

1. Run exactly one instance before the switch.
2. Disable (`PUT /api/v1/reactors/{id}` with `enabled: false`) or delete every
   Reactor registration in every tenant.
3. Unset `AXIAM__AUTHZ__DECISION_CACHE_BROADCAST_ENABLED`.
4. Stop or re-point every service that publishes to `axiam.audit.events`, and
   move any caller of asynchronous authorization over AMQP to REST or gRPC.
5. While the full profile is still running, let the broker's AXIAM queues
   (`axiam.webhook` and the queues of the other outbound kinds) drain: the minimal profile does not read
   them, so what is left there is neither delivered nor audited.
6. Set `AXIAM__AMQP__ENABLED=false`; the broker URL, TLS and signing-key
   settings are no longer needed. Check `GET /health` for `"profile": "minimal"`.

### Resting footprint

The whole-stack **resting** footprint, measured on 2026-10-05 — idle, **not under
load**, on a freshly migrated empty datastore (no tenant, no user, no traffic):

| | `axiam-server` | SurrealDB | RabbitMQ | **Whole stack** |
|---|---|---|---|---|
| **Minimal** (no broker) | 120.7 MiB | 86.6 MiB | — | **207.3 MiB** |
| Full (with RabbitMQ) | 130.3 MiB | 86.0 MiB | 114.6 MiB | **330.9 MiB** |

Median resident set (`VmRSS`) over the sampling window; the anonymous part
(heap and stacks, no mapped file pages) is 113.5 MiB for the minimal stack and
185.0 MiB for the full one. Dropping the broker saves about 124 MiB (37 %), of
which 10 MiB is the server's own AMQP machinery and the rest RabbitMQ. Repeat
runs of the minimal stack agreed to within 2 MiB (205.5–207.3 MiB).

How it was measured, so the number can be reproduced and not over-read:

* **Method.** `benchmarks/resting-footprint/measure.sh`: start SurrealDB (and
  RabbitMQ for the full stack) as containers, start the server, wait for
  `GET /ready` to answer `200`, settle for 60 s, then sample the resident set of
  every component every 5 s for 120 s (the run took 15–20 samples, because
  reading a container's processes is not instantaneous). Raw samples, summaries,
  server logs and the environment (versions, digests, host) are in
  `benchmarks/resting-footprint/2026-10-05/`.
* **Envelope.** SurrealDB 2 CPU / 1 GiB and RabbitMQ 1 CPU / 512 MiB, the caps
  the benchmark harness uses; **the server ran as the native release binary**
  (`--features jemalloc`, as the shipped image is built, built from commit `21f1521`),
  uncapped, next to the containers — not as a container. A measurement of the
  server *image* has not been taken.
* **Versions.** SurrealDB 3.2.5 (`surrealdb/surrealdb:v3`, digest
  `sha256:eb6dddd6…`), RabbitMQ `4-management-alpine` (digest `sha256:3ef7f7e8…`),
  on a 4-vCPU Linux 6.18 host. The measurement predates 1.1.0, whose manifests
  pin a newer engine (`v4.0.0` today; see the storage-engine section above); it
  has not been repeated on either.
* **What the RSS figure includes.** File-backed pages count (the server's own
  binary, ~32 MiB of its 121 MiB; SurrealDB's mapped datastore, ~62 MiB of its
  87 MiB), which a container's cgroup accounting largely does not — which is why
  these figures are not comparable cell for cell with the *under load*,
  container-averaged figures in the benchmark analysis (§5).
* **At rest means at rest.** Memory under load grows with the working set and the
  load; this is the floor, not the ceiling. SurrealDB's figure depends on the
  size of the datastore.

### Tests, by profile

The full REST and gRPC suites run without a broker (they build their state with
`AppState::for_test`), and `crates/axiam-server/tests/minimal_profile_boot.rs`
boots the real composition root with the flag off — no broker, no datastore
server — signs in, and watches a webhook and an SSF Security Event Token arrive
through the in-process dispatcher. The tests that need a live RabbitMQ (they are `#[ignore]`d and run against
`just dev-up`) are specific to the full profile and are skipped for the minimal
one: `amqp_recovery_test` and `reactor_containerized_test` in `axiam-amqp`, and
`webhook_consumer_test` in `axiam-api-rest`. Everything else — including the
reactor administration tests, which run both ways: `409` in the minimal profile,
`503` for a build that composes no transport — needs no broker.

## Outbound SSRF guard — same-network IdPs (`AXIAM__PKI__SSRF_ALLOWED_HOSTS`)

Every outbound fetch to an admin- or IdP-supplied URL is refused if the host
resolves to a non-globally-routable address. **A deployment whose IdP, webhook
consumer or MDS mirror lives on an internal network must name those hosts
explicitly**, or the fetch fails with `SsrfError::Blocked` at runtime:

```
AXIAM__PKI__SSRF_ALLOWED_HOSTS=keycloak.internal,idp.corp.example
```

Host names or literal IPs, comma-separated, matched **exactly** — no wildcards,
no suffix matching, no CIDRs. An entry may end in `:port` and then exempts that
port only (`keycloak.internal:8443`; an IPv6 literal takes brackets,
`[fd00::1]:8443`); without a port it exempts every port. Unset (the default)
means no exceptions at all.
The exception applies to the first hop only; redirect targets are always
validated strictly, and cloud metadata endpoints stay unreachable even for an
allowlisted host. Every use is logged.

The exception is about the address only. The certificate of such a host must
chain to a public CA: a private CA is not accepted for webhooks, SCIM, SSF,
federation or mail, and `SSL_CERT_FILE` does not change that.

**Guarded fetches do not use an egress proxy.** These fetches ignore
`HTTP_PROXY`, `HTTPS_PROXY` and `ALL_PROXY` (and their lowercase forms) even
when the server process has them set. The guard validates one resolved address
and connects to exactly that address; through a proxy the destination would be
named by hostname and re-resolved by the proxy, so the validated address would
no longer decide where the connection goes. If the network only permits egress
via a proxy, allow these fetches at the network layer instead (for example a
firewall rule or a transparent egress gateway).

The full reasoning, and the five properties that keep this from being a bypass,
are in [`../security-profiles.md`](../security-profiles.md#outbound-ssrf-guard--the-operator-override-sec-107).

## Email providers: where they may connect

An organization or tenant administrator chooses the email provider — an SMTP
host and port, or an HTTP provider's `api_url` — so AXIAM holds both to a rule
**you** set (#529). The check runs when a configuration is saved and again at
every send (the mail consumer's and the delivery self-test's), so a name
re-pointed after the save is caught at the next message.

- **SMTP** gets the directory's address guard: the host is resolved once and
  every address must pass the table in
  [Where a directory may be](#where-a-directory-may-be-the-address-guard-and-the-frame-cap)
  — loopback, unspecified, link-local (the cloud metadata service), multicast
  and special-purpose addresses are always refused, so is an address of this
  host on AXIAM's REST or gRPC port, and a private address only inside a network
  you list. The connection is then **pinned** to the address that was checked,
  and the server's certificate is still verified against the configured host
  name.
- **HTTP providers** (SendGrid, Postmark, Resend, Brevo) with an explicit
  `api_url` go through the outbound SSRF guard: `https` only, globally routable
  addresses only, never a redirect (the API key is a credential), and the one
  exception is a host named in
  [`AXIAM__PKI__SSRF_ALLOWED_HOSTS`](#outbound-ssrf-guard--same-network-idps-axiam__pki__ssrf_allowed_hosts).
  A provider's built-in URL is not affected.

- **`AXIAM__EMAIL__ALLOWED_PRIVATE_NETWORKS`** — comma-separated CIDR blocks (or
  single addresses) an SMTP provider may resolve into. Unset, no private address
  is admitted. **A deployment whose mail relay is on a private network —
  an in-cluster Postfix, a relay in the same VPC — must list that network**, or
  every send to it fails (upgrading from a release before #529, this is the one
  setting to check). A relay on `localhost` is refused whatever the list says:
  run it as its own service and list its network. As for the directory list, do
  not list the network AXIAM's own pods, services or load balancers are in, and
  an entry that does not parse is ignored and logged at `error`. Separate from
  `AXIAM__DIRECTORY__ALLOWED_PRIVATE_NETWORKS` on purpose: where mail relays
  live and where directories live are two decisions.

What an administrator sees of a refusal: saving answers `400`, and the delivery
self-test `400`, with one sentence for a host **name** whatever it resolved to
("does not resolve to an address this deployment permits an email connection
to") and the specific rule only for an address they typed. A connection that
fails after the guard admitted the address — refused, reset, timed out, a
failed TLS handshake — is one generic answer as well, and the
`email.delivery_failed` audit row's `error_class` reads `connection_error` for
all of them. The specific cause is in your log (`target: axiam::email`). The
self-test routes are rate-limited (`AXIAM__RATE_LIMIT__EMAIL_TEST_PER_MIN`).

## The issuer, and per-tenant path issuers (optional, T21.6)

`AXIAM__AUTH__OAUTH2_ISSUER_URL` — the deployment's issuer identifier.
`AXIAM__AUTH__TENANT_ISSUER_PATHS` — default `false`.

### The root issuer

`AXIAM__AUTH__OAUTH2_ISSUER_URL` is the `issuer` of the discovery document, the
`iss` of every token AXIAM mints, and the base every endpoint URL is built from.
It must be a **bare root URL** — `https://id.example.com`, not
`https://id.example.com/auth` — and the server refuses to start otherwise. It
must be `https` except on `localhost`, and it may carry neither a query nor a
fragment, which is what RFC 8414 §2 requires of an issuer identifier.

If it is unset the server falls back to `AXIAM__AUTH__JWT_ISSUER`, which is a
bare identifier rather than a URL. That is enough to sign tokens and not enough
to publish a conformant discovery document, so set it on any deployment a third
party talks to. Without an absolute `http(s)` issuer URL every `private_key_jwt`
client assertion and every signed CIBA request is refused, and discovery lists neither the method, its
`…_endpoint_auth_signing_alg_values_supported` members nor
`backchannel_authentication_request_signing_alg_values_supported`.

### Two ways to name a tenant

AXIAM is multi-tenant and one issuer serves every tenant, so something in the
request has to say which tenant it is for. There are two forms, and a deployment
chooses one at boot.

**`?tenant_id=` — the default.** Every endpoint that authenticates a client
takes a `tenant_id` query parameter, and the discovery document publishes the
endpoint URLs with it already attached:

```console
$ curl -s https://id.example.com/.well-known/openid-configuration\
?tenant_id=6f9619ff-8b86-d011-b42d-00c04fc964ff | jq -r .issuer,.token_endpoint
https://id.example.com
https://id.example.com/oauth2/token?tenant_id=6f9619ff-8b86-d011-b42d-00c04fc964ff
```

Note what the two lines say: the endpoints name the tenant, and the **issuer
does not**. It cannot — RFC 8414 §2 forbids a query component in an issuer
identifier, so `https://id.example.com?tenant_id=…` is not a legal issuer and
there is nothing else to put in the parameter. A client that is handed only an
issuer and derives discovery from it therefore always lands on the deployment's
default tenant (`AXIAM__AUTH__OAUTH2_DEFAULT_TENANT_ID`, or none).

For a browser-based relying party configured by hand that is fine: an operator
pastes the endpoint URLs and the query rides along. For an **MCP** server it is
not, because the MCP specification gives an MCP client exactly one thing — the
`authorization_servers` entry of the RFC 9728 protected-resource metadata — and
that entry is an *issuer*.

**`{root}/t/{tenant_id}` — the path form.** Set
`AXIAM__AUTH__TENANT_ISSUER_PATHS=true` and each tenant gains a second,
query-free issuer identifier:

```
https://id.example.com/t/6f9619ff-8b86-d011-b42d-00c04fc964ff
```

The path is **derived, never configured**. There is no per-tenant issuer
setting: a deployment sets the root issuer and the tenant path follows from it,
which is why the boot check above still insists the root be a bare URL.

**The Shared Signals transmitter needs it on a deployment of more than one
tenant** (D-55). A Security Event Token carries the tenant's issuer as `iss`,
so without per-tenant issuers every tenant's SETs would carry the root issuer
and the same key, and a receiver could not tell one tenant's from another's.
While the flag is off and the deployment holds more than one tenant (counted
across every organization), SSF is inactive for every tenant, exactly as if
`ssf_enabled` were off, and turning `ssf_enabled` on is refused with `400`. The
tenant count is re-read at least once a minute, and at once on the instance that
creates a tenant. A single-tenant deployment keeps the root issuer. See
[contract §32.3 rule 13](../../sdks/CONTRACT.md#323-server-rules-every-sdk-can-observe-normative).

### The three discovery forms

With the flag set, all three of the conventional ways a client turns an issuer
into a discovery URL are served, and all three return the identical document:

```console
# RFC 8414 §3.1 — insert the well-known segment after the host
$ curl -s https://id.example.com/.well-known/oauth-authorization-server/t/6f9619ff-8b86-d011-b42d-00c04fc964ff

# the same insertion at the OIDC discovery path
$ curl -s https://id.example.com/.well-known/openid-configuration/t/6f9619ff-8b86-d011-b42d-00c04fc964ff

# OpenID Connect Discovery 1.0 §4 — append to the issuer
$ curl -s https://id.example.com/t/6f9619ff-8b86-d011-b42d-00c04fc964ff/.well-known/openid-configuration
```

Three forms because clients disagree about which to derive, and a client that
picked any of them must find AXIAM. They are produced by one function, so they
cannot drift.

The document they return names the tenant issuer and endpoints under it, with
**no** `tenant_id` anywhere:

```console
$ curl -s https://id.example.com/t/6f9619ff-8b86-d011-b42d-00c04fc964ff/.well-known/openid-configuration \
  | jq -r .issuer,.token_endpoint,.jwks_uri
https://id.example.com/t/6f9619ff-8b86-d011-b42d-00c04fc964ff
https://id.example.com/t/6f9619ff-8b86-d011-b42d-00c04fc964ff/oauth2/token
https://id.example.com/t/6f9619ff-8b86-d011-b42d-00c04fc964ff/oauth2/jwks
```

Every OAuth2 endpoint is served under `/t/{tenant_id}` as well as at the root —
the same handlers, the same rate limits, the same behaviour — and the `iss` of
everything a request there mints is the tenant issuer: the access token, the ID
token, the RFC 9207 `iss` authorization-response parameter, and the
Back-Channel Logout token.

### One JWKS, many issuers

`jwks_uri` is re-based on the tenant path, but the key set behind it is the
**same key set** as the root issuer's, byte for byte. RFC 8414 permits an
authorization server to publish one key set for several issuer identifiers, and
AXIAM does: there is one signing key per deployment, not one per tenant.

That has a consequence worth stating plainly, because it is what the
implementation had to defend against. A tenant-`A` token and a tenant-`B` token
are signed by the same key, so **the signature does not say which tenant a token
is for**. AXIAM therefore checks two further things on every request:

* the token's `iss` and its `tenant_id` claim must agree — a token whose issuer
  names tenant `A` and whose claim says `B` is refused outright; and
* the tenant in the request's path must be the tenant the token was minted for
  — a tenant-`A` token presented under `/t/{B}` is refused with `401`, exactly
  as a request with no credential at all is.

Sending `?tenant_id=` on a `/t/{tenant_id}` path is refused with
`invalid_request`, agreeing or not. Two tenant selectors on one request is the
shape a confused-deputy bug takes, and a client that followed the tenant
discovery document never sends one.

### What an MCP server puts in `authorization_servers`

An MCP server publishes RFC 9728 protected-resource metadata naming the
authorization server that fronts it. What goes in `authorization_servers`
depends on which form this deployment serves:

| Mode | `authorization_servers` entry | What the MCP client reaches |
| --- | --- | --- |
| Default (`?tenant_id=`) | `https://id.example.com` | The deployment's default tenant, whatever the MCP server is scoped to |
| `TENANT_ISSUER_PATHS=true` | `https://id.example.com/t/{tenant_id}` | Exactly that tenant |

```jsonc
// The MCP server's /.well-known/oauth-protected-resource, path form
{
  "resource": "https://mcp.example.com",
  "authorization_servers": [
    "https://id.example.com/t/6f9619ff-8b86-d011-b42d-00c04fc964ff"
  ],
  "bearer_methods_supported": ["header"]
}
```

A single-tenant deployment needs none of this: one issuer already means one
tenant, and `AXIAM__AUTH__OAUTH2_DEFAULT_TENANT_ID` makes the bare document
name it. Turn the flag on when **one** AXIAM fronts MCP servers for **more than
one** tenant.

### With it off

Nothing above is mounted. `/t/{tenant_id}/…` and the two
`/.well-known/…/t/{tenant_id}` paths do not exist, no token can carry a tenant
issuer, and the only issuer AXIAM accepts on an inbound token is the root one —
which is what it accepted before this setting existed. The `?tenant_id=`
documents are byte-identical either way.

## Refresh-token replay revokes the session (G-C, #818)

A refresh token is single-use: every refresh rotates it, and presenting the
old one again is a **replay** (T-254). AXIAM has always refused that
presentation on a `standard` client and recorded it — a marker on the session
and an `oauth2.refresh_token_replayed` audit row. It now also **revokes the
session** the replayed token belongs to, as it already did for a replayed
authorization code (RFC 6749 §10.5; OAuth 2.0 Security BCP §4.14.2):

- the session is invalidated, so every access token carrying its `sid` stops at
  the next request, and — with the [revocation feed](#session-revocation-feed-optional-t-39--t-143)
  on — the session is published to `GET /oauth2/revocations`;
- every refresh token issued under that session is revoked, including the
  successor the first rotation returned, which is what an attacker who replayed
  first would be holding.

**Only the token's own client can trigger it.** The revocation runs when the
client presenting the replayed token is the client it was issued to and, for a
sender-constrained token (a public DPoP-bound client's), the request carries a
DPoP proof by the key the token is bound to — the same checks a successful
refresh of that token would pass. A rotated token presented through another
client, or without its key's proof, is refused and audited exactly the same
way but revokes nothing; its audit row says
`response: "refused_unverified_presenter"` and names the token's client in
`token_client_id` beside the presenting `client_id`. (That value means a
revocation that would otherwise have run was withheld: under
`oauth2.refresh_reuse_response = refuse` nothing would have run, and the row
says `refused` instead.) The same record is made
when a `fapi2` client's just-rotated token (still inside its 60-second grace)
is presented through another client; that presentation keeps its existing
answer, `invalid_grant` "refresh token was not issued to this client". A
leaked old token is therefore evidence of the leak, not a way for whoever found
it to sign the user out.

The client still receives `400 invalid_grant`, whether or not the revocation
succeeded. A failure is logged at `error`, and the audit row then says
`response: "revocation_failed"` with `failed_writes` naming the write that
failed (`session_invalidate`, `refresh_tokens_revoke`, or both) — query for it:
it is a replay whose successor may still be live.

**What "the session" covers.** It is the browser sign-in the replayed token
descends from, so the revocation reaches every client's refresh tokens issued
under that sign-in — not only those of the client that presented the token.
It ends the console (SSO) session too, signing the user out of every relying
party sharing it, **only while that session has not been refreshed since the
code was issued**: a refresh token names the session id current at
`/oauth2/authorize`, and a console refresh replaces the session row with one
under a new id, so after it the invalidation finds nothing and the console
session survives (the refresh tokens are still all revoked; F4-R12-03).
Ending the SSO session in that case would need a lineage key on the session,
which 1.2.0 does not have. **No back-channel logout is sent** to those relying parties;
their access tokens stop at the session check and, where it is on, through the
revocation feed. That is the power RP-initiated logout already gives a client,
exercised silently, and only the token's own client can exercise it (above).
Nothing outside that sign-in is touched: another device or browser of the same
user, on the same client or another, keeps working.

**Device grants (since 1.10.0).** A refresh token that a device obtained
(RFC 8628) names no session. Its family is the device's own chain of refresh
tokens: a refused replay revokes all of them, and the audit row says
`response: "revoked_family"`. The user's sessions and other devices keep
working, and the device has to be approved again. Its last access token names no
session either, so it runs out within its lifetime (15 minutes by default).
Refresh tokens from before 1.10.0 do not record which device they belong to. A
replay of one therefore signs out every device that the same user approved for
the same client before the upgrade.

**One token sent twice.** Any second use of a refresh token counts as a replay,
whether it comes later or overlaps with the first one, and whoever sends it:
the server cannot tell a retry from a thief.

- A client that lost the response to a refresh and sends it again gets
  `invalid_grant`. The successor it never received is revoked as well, so it has
  to sign in again, or have the device approved again.
- A client that sends one token in two requests at the same time gets at most
  one answer with tokens, and those are revoked too. Let concurrent callers wait
  for one refresh, as the AXIAM SDKs do.
- A `fapi2` client may repeat a refresh for 60 seconds.
- Under `refuse` the second request is only refused, and the tokens of the first
  one stay valid.

What is **not** a replay, and revokes nothing: a `fapi2` client's retry inside
its 60-second grace window (accepted, as FAPI 2.0 requires); a token revoked by
a logout of its session (D-N39), by `/oauth2/revoke` (RFC 7009), by a password
reset or by another user-wide revocation, and presented again (an ordinary
stale credential). A `fapi2` replay *after* the window is refused and revokes,
like a `standard` one.

The behaviour is the security setting `oauth2.refresh_reuse_response`
(`refresh_reuse_response` in the organization and tenant settings bodies):

| Value | On a refused replay |
|---|---|
| `revoke_session` **(default)** | Refuse, mark, audit, and revoke the session and its refresh tokens; for a device grant, its refresh tokens |
| `refuse` | Refuse, mark and audit only — the 1.1.x behaviour |

It is ordered like every other security setting: an organization baseline
that tenants inherit and may only **tighten** (`revoke_session` > `refuse`).
The audit row's `response` key records which response was applied:
`revoked_session`, `revoked_family` (a device grant), `refused` (the policy is
`refuse`), `refused_unverified_presenter` or `revocation_failed` (see above).

**Upgrade note.** The new default changes behaviour for every client on the
`standard` profile. A client that loses a rotation response and retries with
the old token was already refused and had to re-authorize; it now also signs
its user out of that session, which is the point. A client that sends two
refreshes with the same token concurrently — a client defect the BCP declines
to accommodate — will now see its session revoked rather than one request
refused. To keep the 1.1.x behaviour, set the organization baseline before
upgrading or right after:

```
PUT /api/v1/organizations/{org_id}/settings
{ ..., "refresh_reuse_response": "refuse" }
```

An organization settings `PUT` from a client written before 1.2.0 omits
`refresh_reuse_response`, and the field defaults, so such a `PUT` moves an
organization you set to `refuse` back to `revoke_session` — the stricter
direction, never a weakening. Re-send `"refresh_reuse_response": "refuse"`
from an updated client, or keep the older client away from organization
settings.

Schema migration v110 is additive (one optional column and one index on
`oauth2_refresh_token(tenant_id, session_id)`) and backfills nothing: a
settings row written before it reads as `revoke_session`.

The whole 1.2.0 upgrade (schema v110 to v113, native sign-in's per-provider and
per-client registration, the `fresh=1` hop parameter, the SDK server floor) is in
[`claude_dev/release-1.2.0-upgrade-notes.md`](../../claude_dev/release-1.2.0-upgrade-notes.md).

## Logout revokes the session's refresh tokens (D-N39, #839)

A single-session logout — `POST /api/v1/auth/logout`, RP-initiated logout
(`/oauth2/end_session` and its cookie hop `/oauth2/authorize/logout`) and SAML
single logout — ends the session **and revokes every OAuth2 refresh token
issued under it**, for every client and grant bound to it (authorization code
and native sign-in alike). The user's other sessions keep theirs. A token
revoked at logout is a stale credential when presented again
(`invalid_grant`), never a [replay](#refresh-token-replay-revokes-the-session-g-c-818).
The normative description is [`docs/api/logout.md`](../api/logout.md).

**A failed write fails the logout.** The refresh tokens are revoked first, and
the session is deleted only once that has succeeded. If either write fails, the
logout is reported as failed instead of as signed out: `/auth/logout` answers
`500`, `end_session` and the cookie hop answer a `500` page that does not
redirect to the relying party, and SAML single logout shows its
`revocation_failed` page. The server logs it at `error` with `failed_writes`
naming the write (`refresh_tokens_revoke` or `session_invalidate`).

**A failed logout is retryable with the credential that started it.** Because
the session is deleted last, every failure leaves it live, so the same request
repeated reaches it and completes the logout: the revocation's second pass is a
no-op and the delete then runs. The bearer token, the `id_token_hint` and a new
SAML `LogoutRequest` work as they did the first time; the failure pages clear
the API cookies, but on the two paths whose session is found through the
OP-session cookie (the cookie hop and IdP-initiated SAML logout) they keep that
cookie, so the user's "try again" reaches the session. (Until D-N43 the two
writes ran independently, and the common failure — session deleted, revocation
failed — left live refresh tokens the caller's own credential could no longer
reach; F4-R12-07.)

**A session that has refreshed: the lineage (#844, D-N43).** A refresh token
names the session id that was current when its grant was authorized at
`/oauth2/authorize`, and a console refresh (`POST /api/v1/auth/refresh`)
replaces the session row with one under a new id — the common case for any
browser session that outlives one 15-minute access token. Up to 1.2.0 that was
a limit of logout (F4-R12-08). Since schema v115 every session carries a
**lineage** key, minted at sign-in and copied by every console refresh, and
recorded on refresh tokens and session participants. `POST /auth/logout`, the
cookie-hop logout, RP-initiated logout and SAML single logout end the whole
lineage: every grant of the sign-in is revoked, an `id_token_hint` minted
before a refresh ends the console session that is live now, and back-channel
logout reaches every client that joined, each with the `sid` it was issued.
Nothing outside the sign-in is reached. No setting. A console session that
refreshed *before* the upgrade has already lost the id its older grants name;
those end as before (expiry, `/oauth2/revoke`, a user-wide revocation). Since
1.10.0 an authorization-code replay ends the lineage too; a refresh-token replay
([What "the session" covers](#refresh-token-replay-revokes-the-session-g-c-818)
above) keeps its per-session scope. See `docs/api/logout.md`.

## Session revocation feed (optional, T-39 / T-143)

`AXIAM__AUTH__REVOCATION_FEED_ENABLED` — default `false`.

An AXIAM access token is self-contained and valid for up to fifteen minutes,
and an SDK route guard verifies it locally. A logout, a role removal or an
account disable therefore does not reach a token already in a caller's hands
until it expires. The documented answer has been "route the decision through
gRPC introspection instead" — correct, and a network round trip **per
request**, which is why integrations rarely take it.

An ended session has an entry for its current id and one for each `sid` that an
application got before the console refreshed the session.

With this set, the server publishes `GET /oauth2/revocations`:

```json
{ "alg": "SHA-256", "issued_at": 1757664000, "ttl": 900,
  "revoked": ["i9N2lYMTV4FhA0husWjGYCqJXXTb7_fMBuomhWjSsgQ"] }
```

An SDK guard that polls it (contract §10.4, opt-in on that side too) rejects a
revoked session within **one poll interval** instead of one token lifetime.

**What the document does and does not disclose.** An entry is the base64url
SHA-256 of a session id — never an id, a subject, a tenant or a timestamp. A
session id is not a subject, so the feed says neither who was revoked nor how
many people are behind the entries; and a reader who does not already hold a
`sid` learns nothing they can use, because a UUIDv4 preimage space is not
walkable. That is a non-enumerability argument, not a guarantee, and it is
stated that way on purpose.

**What bounds it.** An entry is published for exactly one access-token
lifetime, after which every token naming that session has expired on its own
`exp` and the entry proves nothing. So the document's size tracks your
revocation rate over fifteen minutes and never your history. It is filtered on
read as well as swept: a sweep that falls behind makes the table large, never
the document wrong.

**What it is not.** It is not a control. A guard that cannot fetch the feed
behaves exactly as it does without it — the contract requires that, and it is
what stops a network blip from becoming an outage. The feed can only ever turn
an accept into a reject, never the reverse, and every local verification rule
still runs first and still decides.

**With it off** — the default — the route is not mounted, no `revoked_session`
row is written, and the deployment is byte-identical to one built before the
feed existed.

Turn it on where sign-out has to take effect faster than fifteen minutes and
routing every authorization decision through gRPC is too expensive. Leave it
off if neither is true: it is one more public endpoint, and an endpoint nobody
polls narrows nothing.

## Audit collection minimisation (optional, T-110)

`AXIAM__AUDIT__MINIMISE` — default `false`.

The audit log is append-only by design, which is in direct tension with the
Art. 17 erasure path AXIAM also offers: what is written into it cannot later be
removed, only aged out. `AXIAM__AUDIT_RETENTION_DAYS` bounds the *retention*
side (default 730 days, the table's only deletion path). This bounds the
**collection** side, which was previously not configurable at all.

With it on, four fields are reduced immediately before the append — after it
there is no second chance, by construction. A request row is reduced before it is
queued, so a [dead-letter line](#the-audit-dead-letter-file) holds no more than
the table would:

| Field | Becomes | Kept for |
|---|---|---|
| `ip_address` | the `/24` (IPv4) or `/48` (IPv6) prefix, e.g. `203.0.113.42` → `203.0.113.0/24` | seeing a pattern, correlating a burst, answering "was this the office" |
| `metadata.user_agent`, where a producer sets one | a coarse family — `Firefox`, `Chrome`, `curl`, `other` | the part an investigation reads |
| `metadata.forwarded_for_claimed`, `metadata.client_ip_unverified` | the same prefix as `ip_address` | the same; the log events of a token exchange that name `client_ip_unverified` shorten it too |

An address that does not parse is **dropped** rather than written through: a
value that cannot be parsed cannot be shown to have been minimised, and passing
it would be a silent hole in the control. A `host:port` string is handled, so
the common `realip_remote_addr` shape does not lose a field for no reason, and
a v4-mapped v6 address is minimised as the v4 address it is.

**What it does not touch, deliberately.** The structured metadata domain
producers write is accountability evidence other controls depend on — the
client, profile and disposition on a refresh-token replay (T-254), the names of
released claims (T-241), the provider and external subject on a JIT provision
(T-161). Dropping it would weaken three controls to narrow one, and none of it
is request metadata. The request-audit middleware itself records only
`http_status` and `authenticated`, which is pinned by a test rather than left
to habit.

**Erasure and export are unaffected.** The Art. 17 scrub clears `ip_address`
outright, so a truncated value is erased by exactly the same statement as a
whole one. The Art. 15 export's `audit_entries` section reads `action`,
`outcome`, `timestamp` and `resource_id` and never the address, so a data
subject's inventory is identical either way.

**Deployment-wide, and deliberately not per tenant.** Audit is an
accountability control the deployment relies on *including against a tenant
administrator*; a per-tenant switch would let a tenant weaken the evidence used
to investigate that tenant. It is the same argument that makes
`sensitive_scopes_enabled` disable-only for a tenant, applied to a control
where the tenant is a possible subject rather than a possible victim.

Off by default because turning it on reduces forensic precision, and that is a
lawful-basis judgement to make deliberately rather than inherit. **Both states
are logged at startup**, exactly as retention is: an operator opening an
incident needs to know, before they start reading rows, whether the addresses
in them are whole.

## Software Bill of Materials (SBOM and CBOM)

Every tagged release (`v*`) publishes a CycloneDX 1.5 SBOM for each Cargo
workspace member plus one for the frontend's npm dependency tree, generated
by the `sbom` job in
[`.github/workflows/release.yml`](../../.github/workflows/release.yml) via
`cargo cyclonedx` and `@cyclonedx/cyclonedx-npm` respectively. They are
attached as downloadable files (`*.cdx.json`) on the corresponding [GitHub
Release](https://github.com/ilpanich/axiam/releases), alongside the binary
tarballs — no separate registry or artifact host to check.

CycloneDX (over SPDX) because both ecosystems here already have an actively
maintained, OWASP-native generator that installs from the public
crates.io/npm registries, keeping the two SBOMs in one consistent format
with no paid registry or license key involved.

This satisfies CRA's SBOM/supply-chain-transparency expectation and ISO
27001 Annex A.5 asset-inventory theme; see `docs/compliance/FINDINGS.md`
(#SBOM-01) and `docs/compliance/asvs-l2-checklist.md` (§V14, SBOM-01 row)
for the compliance disposition.

### The cryptographic bill of materials (CBOM)

The same release page carries `axiam.cbom.cdx.json`: which algorithms
`axiam-server` uses, for what, which of them are deprecated and why, the names of
the secrets that key them, and the versions of the crates that implement them.
It is CycloneDX **1.6** (the first version with cryptographic assets; the SBOMs
are 1.5), made from the
[algorithm registry](../../claude_dev/crypto-policy.md#the-cbom) that the
released binary prints with `axiam-server --dump-crypto-policy`.

To get it and check that it was built by AXIAM's release workflow from the tag
you asked for:

```bash
TAG=vX.Y.Z
gh release download "$TAG" --repo ilpanich/axiam --pattern axiam.cbom.cdx.json
gh attestation verify axiam.cbom.cdx.json --repo ilpanich/axiam \
  --signer-workflow ilpanich/axiam/.github/workflows/release.yml \
  --source-ref "refs/tags/$TAG"
```

The algorithms of one use, here the signing of tokens:

```bash
jq -r '.properties[] | select(.name | startswith("axiam:use:jwt-signing:")) | "\(.name)  \(.value)"' \
  axiam.cbom.cdx.json
```

It lists what the registry lists, which is the server. It does not cover the admin
UI, the SDKs, the database, or the TLS that a library sets up for itself, and a
crate present in two versions in `Cargo.lock` is listed with both.

## Secrets

- [**Secrets and HashiCorp Vault**](vault.md) — where AXIAM's ten long-lived
  secrets come from, what each one costs to lose, running Vault for them, and
  the AWS/GCP/Azure/PKCS#11 alternatives. Read §5 before going to production:
  auto-unseal is the step most often deferred and the one that pages you at 3am.
