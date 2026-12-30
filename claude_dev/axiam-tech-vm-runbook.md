# `axiam.tech` VM runbook: OpenID certification target and public showcase

- **Date written**: 2026-12-12, against AXIAM **1.5.6** (`cccf02e`).
- **Purpose**: one small, long-lived VM on Infomaniak Public Cloud, provisioned with OpenTofu,
  that serves two purposes:
  1. **the public target of the OpenID Foundation certification runs** of issue #513 (G-1):
     OpenID Connect *Basic OP* and *FAPI 2.0 Security Profile (Final)*, driven from the
     **hosted** suite at `www.certification.openid.net`;
  2. **a public showcase** of AXIAM's full production stack (Vault, RabbitMQ, SurrealDB, the
     server with its in-process caches, the console), on the cheapest box that runs it safely.
- **Relationship to other documents.** This file covers *the machine and its deployment*.
  The others stay authoritative for what they cover, and this file defers to them instead of
  repeating them:

  | Document | What it remains the reference for |
  |---|---|
  | [`bench-vm-runbook.md`](bench-vm-runbook.md), [`infra/bench-vm/`](../infra/bench-vm/README.md) | The OpenTofu conventions reused here: exact provider pin, credentials from the openrc, state outside the repository |
  | [`public-backend-tls-design.md`](public-backend-tls-design.md) | Why certbot owns ACME, why the backend terminates its own TLS, `TRUSTED_HOPS` |
  | [`rpi5-prod-google-federation-guide.md`](rpi5-prod-google-federation-guide.md) | The Vault ceremony (§7), first-run bootstrap (§9), federation providers (§10–§11) |
  | [`fapi-conformance-runbook.md`](fapi-conformance-runbook.md) | How the harness registers clients, runs plans and reads verdicts |
  | [`fapi-certification-submission.md`](fapi-certification-submission.md) | The submission package, the pre-send checklist, the website wording |
  | [`docs/deployment/README.md`](../docs/deployment/README.md) | Every `AXIAM__…` setting used below |

- **Decisions taken with the maintainer (2026-12-12):**

  | Question | Decision |
  |---|---|
  | Hostnames | Issuer **`https://id.axiam.tech`**; mTLS back channel **`https://id.axiam.tech:8443`**; the apex `axiam.tech` redirects to the website |
  | Where the conformance suite runs | The **hosted** suite, `www.certification.openid.net`. Nothing of the suite runs on the VM |
  | Vault unseal | **Manual Shamir unseal**, 5 shares and a threshold of 3, held offline. A reboot needs a human |
  | TLS certificate | **Let's Encrypt** (chosen 2026-12-13). Option B stays written up (§7.4) for a later switch; nothing else depends on the choice |
  | DNS | The `axiam.tech` zone is on **Cloudflare** (free plan), managed by `tofu/dns/` (§6) |
  | Automation | **No manual steps** between `tofu apply` and a verified stack: `infra/axiam-tech-vm/run.sh install` (§5) |

---

## 0. Summary

| | |
|---|---|
| Flavor | **`a2_ram4_disk20_perf1`**: 2 vCPU, 4 GB RAM, 20 GB local disk |
| Cost (flavor only, excl. VAT, 730 h/month) | **€6.85/month** today; **€8.45/month** from 1 January 2027 (€0.00939/h → €0.01157/h) |
| OS | Ubuntu 24.04 LTS |
| Public ports | 22 (from your address only), 80 and 443 (everyone), 8443 (everyone, IPv4 only) |
| Stack | The production compose file with the **high-security profile** and a deployment override (§9.2), brought up by `axiam-tech-up` (§9.3), plus Caddy and certbot on the host |
| Automation | [`infra/axiam-tech-vm/`](../infra/axiam-tech-vm/README.md): `run.sh vm apply`, `run.sh dns apply`, `run.sh install` |
| Time to a working stack | About an hour, most of it DNS propagation and copying the five Vault shares |

---

## 1. Topology: what "TLS managed on the AXIAM side" can and cannot mean

### 1.1 Why a direct listener alone is not possible

The ideal reading of "TLS managed on the AXIAM side" is that the AXIAM server is the only public
listener: it presents the certificate on 443, asks for client certificates there, and nothing
else terminates TLS. That would make the deployment trivially auditable, and it is how the
benchmark harness's `p3-mtls` profile runs.

It does not work for an OpenID Provider with a browser login, for a reason found by the first
conformance run (2026-09-08) and recorded in `conformance/nginx-axiam.conf`:

1. An anonymous browser reaching `/oauth2/authorize` is redirected to **`/login` on the issuer's
   own origin** (`crates/axiam-oauth2/src/login_hop.rs`). `return_to` must be exactly
   `/oauth2/authorize?…`, and the server checks it against the deployment's own SPA origin.
2. The `axiam-server` binary does not serve `/login`: the console (the SPA) does. Serving the SPA
   from the server process was rejected on purpose (`public-backend-tls-design.md` §2.2): it
   would put a static-file server inside the process that holds the signing keys.
3. So the issuer origin must serve both the SPA and the API, which needs something in front that
   routes by path.

And the opposite shortcut, terminating everything at that front door, fails FAPI. OAuth2
client authentication by certificate (`tls_client_auth`, `self_signed_tls_client_auth`) refuses
the `X-Client-Certificate` proxy header **by construction**: FAPI 2.0 requires the authorization
server itself to verify the client's certificate during the handshake.

### 1.2 The split the conformance baseline already uses, and why it is the right shape

RFC 8705 §5 designed the answer, and AXIAM implements it: `mtls_endpoint_aliases`. The **front
channel** (SPA, `/login`, `/oauth2/authorize`, discovery, the admin API, and secret-based token
requests) is served on the issuer origin through an edge. The **back channel** for certificate
clients is AXIAM's own rustls listener, which verifies the peer certificate itself. Discovery
advertises the second URL through `AXIAM__AUTH__OAUTH2_MTLS_BASE_URL`.

This is **exactly the shape of every conformance run published under `docs/conformance/`**
(`conformance/suite.env`: `AXIAM_ISSUER` on the nginx front door, `AXIAM_MTLS_BASE_URL` on the
server's own port). Certifying the same shape the baseline ran on is the strongest argument for
it: the certification run then differs from the 2026-09-25 baseline only in the build and the
host, which is what the submission package's comparison step expects.

On this VM, TLS is handled on the AXIAM side in the sense that matters:

- **AXIAM terminates TLS on every hop that reaches it**: the public mTLS listener on 8443, and the
  leg from the edge to the server. No password, token or cookie crosses the host in clear.
- **AXIAM alone authenticates clients by certificate.** The edge never sees, forwards or asserts a
  client certificate.
- **One certificate, one renewal**, consumed by both the edge and AXIAM, which hot-reloads it
  (`SIGHUP` and an hourly poll, `AXIAM__SERVER__TLS__RELOAD_INTERVAL_SECS`).

### 1.3 The picture

```
                                   Internet
                 ┌─────────────────────┼──────────────────────────────┐
                 │ 80                  │ 443                          │ 8443 (IPv4 only)
                 ▼                     ▼                              │
   ┌──────────────────────────────────────────────┐                   │
   │ Caddy (host, systemd), TLS 1.3, X25519MLKEM768│                   │
   │  :80   ACME webroot, everything else → 308   │                   │
   │  :443  axiam.tech, www → website (302)        │                   │
   │        id.axiam.tech, routed by path:         │                   │
   └───────┬──────────────────────────┬───────────┘                   │
           │ /  (SPA, /login, …)       │ /api /oauth2 /.well-known     │
           │                           │ /scim /saml /uma2 /ssf        │
           ▼                           ▼  TLS 1.3, verified as         ▼  Docker DNAT,
   127.0.0.1:8081                 127.0.0.1:8090   id.axiam.tech   0.0.0.0:8443
   axiam-frontend                 ┌─────────────────────────────────────────────┐
   (nginx, SPA only)              │ axiam-server :8090 (one rustls listener)     │
                                  │ TLS 1.3, client_auth = optional_self_signed  │
                                  │ same leaf as Caddy, hot-reloaded             │
                                  └───┬──────────────┬──────────────┬───────────┘
                                      │ AMQPS        │ HTTP         │ HTTPS
                                      ▼              ▼              ▼
                                   RabbitMQ       SurrealDB       Vault (Raft)
                                   (loopback/bridge only; nothing else is published)
```

**One server listener serves both routes.** Caddy presents no client certificate and is served
anonymously, as `optional_self_signed` allows; a FAPI client on 8443 presents one and the
handshake verifies it. The server does not need a second port inside the container.

### 1.4 Rate-limit keying on this topology

Two kinds of peer reach the listener, and the server must read `X-Forwarded-For` from exactly one
of them:

| Path | Transport peer the server sees | Must the header be read? |
|---|---|---|
| Internet → Caddy → `127.0.0.1:8090` | the compose network's **gateway**, `172.28.80.1` (Docker's loopback proxy connects from it) | **yes**: Caddy appended the real client |
| Internet → `0.0.0.0:8443` (Docker DNAT) | the **real client address** (DNAT preserves the IPv4 source) | **no**: anything in it is client-written |

So: `AXIAM__RATE_LIMIT__TRUSTED_HOPS=0` (one appending proxy), and
`AXIAM__RATE_LIMIT__TRUSTED_PROXIES=172.28.80.1/32`, the gateway alone rather than the whole
`/24` that `prod-up-security` defaults to, because the frontend container is not in any API path
here.

**Why 8443 is published on IPv4 only.** For IPv6 clients, Docker hands a published port to its
userland proxy, which connects to the container *from the gateway address*, which is trusted. An
IPv6 client on 8443 could then write its own `X-Forwarded-For` and pick its rate-limit bucket.
Binding the port to `0.0.0.0` (not `[::]`), opening 8443 in the security group for IPv4 only, and
publishing **no AAAA record** for `id.axiam.tech` (§6) closes that. Revisit only together with
Docker's IPv6 NAT (`"ip6tables": true` and an IPv6 subnet on the compose network).

---

## 2. Sizing and cost: the cheapest flavor that is safe

### 2.1 What the stack needs

Measured resting footprint (`docs/deployment/README.md`, "Resting footprint", 2026-10-05, median
resident set): `axiam-server` 130 MiB, SurrealDB 86 MiB, RabbitMQ 115 MiB, **331 MiB** for the full
stack. The table adds the parts that measurement did not include. Those rows are **estimates**,
marked as such, to be replaced by the figures §10.3 records on the VM.

| Component | At rest | Working ceiling assumed | Source |
|---|---|---|---|
| Ubuntu 24.04 + dockerd + containerd | ~350 MiB | ~450 MiB | estimate |
| `axiam-server` | 130 MiB | ~400 MiB (Argon2id is memory-hard: about 19 MiB per hash in flight) | measured / estimate |
| SurrealDB 4 | 86 MiB | ~500 MiB (grows with the datastore) | measured / estimate |
| RabbitMQ 4 | 115 MiB | ~250 MiB | measured / estimate |
| Vault 1.20 (Raft) | ~100 MiB | ~200 MiB | estimate |
| Console nginx, Caddy | ~50 MiB | ~80 MiB | estimate |
| **Total** | **~0.85 GiB** | **~1.9 GiB** | |

The conformance load is small: a few hundred requests per plan, one tester at a time. CPU is not
the constraint; memory headroom is.

### 2.2 The candidates (Infomaniak general-purpose flavors, EUR/hour excl. VAT)

Source: Infomaniak's FAQ on the 1 January 2027 price change (updated 2026-12-09). vCPU and RAM
are read from the flavor names, which the FAQ does not spell out.

| Flavor | vCPU / RAM / local disk | now | from 2027-01-01 | per month, 2027 | Verdict |
|---|---|---|---|---|---|
| `a1_ram2_disk20_perf1` | 1 / 2 GB / 20 GB | 0.00577 | 0.00686 | €5.01 | **Refused.** See below |
| **`a2_ram4_disk20_perf1`** | **2 / 4 GB / 20 GB** | **0.00939** | **0.01157** | **€8.45** | **Chosen** |
| `a2_ram4_disk0` + volume | 2 / 4 GB / volume | 0.00725 | 0.00943 | €6.88 + volume | Possible, not cheaper once a volume is added, and network storage for SurrealDB's fsync |
| `a4_ram8_disk20_perf1` | 4 / 8 GB / 20 GB | 0.01664 | 0.02099 | €15.32 | Only if the suite had to run on the VM, which it does not |

**Why not 2 GB, although the stack rests at well under 1 GB.** With a manually unsealed Vault, an
out-of-memory kill is not a blip. If the kernel kills Vault, Docker restarts it **sealed**, and the
IdP stays down until a human unseals it. A 2 GB box keeps about 0.1 GiB of headroom over the
working ceiling of §2.1, before the page cache that SurrealDB's mapped datastore lives on. A
single vCPU would also serialise Argon2id hashes against every other request, which shows during
the interactive modules. 4 GB gives more than twice the working ceiling, for €3.44 a month more.

**Why local disk.** SurrealDB's `surrealkv` engine fsyncs on commit. A local disk is the cheaper
option here, and the closest to the hardware the benchmarks ran on. 20 GB holds the OS (~4 GB),
the five images (~1.5 GB) and years of a small datastore. §8.1 caps the logs, which are the only
thing that grows without bound.

**To check in the Manager before the first apply** (the FAQ does not state them): the price of the
public IPv4, whether `perf1` local disks are SSD, and that the flavor names use underscores in
`openstack flavor list` (the FAQ does; the bench-vm example uses dashes).

### 2.3 The showcase argument this sizing supports, and its limit

"The whole production stack (secret manager, broker, database, IdP, console) on 2 vCPU and 4 GB,
for €8.45 a month" is a claim this VM proves by existing. The **comparison** with Keycloak,
Zitadel and authentik must cite the measured resting footprints of all four stacks
(`bench-vm-runbook.md` §9.4 and the run reports), taken on one machine under one method. It must
not be inferred from this VM alone. §10.3 records the VM's own figures for that purpose.

---

## 3. Before you start

### 3.1 Accounts and access

- Infomaniak Public Cloud project, and its **OpenStack RC file** (Manager → Public Cloud → the
  project → API access). It is the only credential OpenTofu reads.
- DNS for `axiam.tech`: the zone is on Cloudflare; a scoped API token (§6.1).
- An account on `www.certification.openid.net` (Google or GitLab sign-in), and an **API token**
  from its token page, for the scripted runs (P-2). Setup: [`oidf-hosted-suite-setup.md`](oidf-hosted-suite-setup.md).
- The OpenPGP key that signs release tags, in your local keyring: the installer refuses an
  unsigned or wrongly signed tag (§9.1).
- Your SSH key pair (`~/.ssh/id_ed25519.pub`).

### 3.2 Tools on your PC

OpenTofu ≥ 1.6, the OpenStack CLI (`pipx install python-openstackclient`), `ssh`, `scp`, `gpg`,
`dig`, `nc`, `openssl`, and an AXIAM checkout for the conformance harness (§11).

### 3.3 Two repository changes this runbook depends on (landed 2026-12-12)

Both are on branch `claude/stoic-bell-yfiya8` with this runbook. **The VM no longer needs P-1**:
`axiam-tech-up` (§9.3) calls `docker compose` with both files itself, because `just prod-up`
cannot run against a Shamir-initialised Vault at all (§9.3). P-1 stays useful for any other
deployment with an override, and v1.5.6 can be deployed as it is. P-2 lives in the checkout on
your PC, which runs the harness.

- **P-1: `just prod-up` takes a deployment override file.** It runs `docker compose -f
  docker/docker-compose.prod.yml …` with an explicit `-f`, which disables Compose's own override
  mechanism (`COMPOSE_FILE`, `compose.override.yml`). With `AXIAM_COMPOSE_OVERRIDE=<path>`,
  `prod-up`, `prod-down` and `prod-clean` add `-f <path>`, and a path that does not exist stops
  the recipe (`docs/deployment/README.md`, "A deployment override file"). The VM uses it for the
  public 8443 port and the issuer settings (§9.2).
- **P-2: the conformance harness can talk to the hosted suite.** With `SUITE_API_TOKEN` set,
  `run-plan.sh`, `run-some.sh`, `export-evidence.py` and `drive-browser.mjs` send it as a bearer
  token, verify the hosted suite's certificate, and refuse to send the token over http or to the
  local suite (`fapi-conformance-runbook.md`, "Driving the hosted suite"). Without a token,
  the plans can still be created and run by hand in the hosted suite's web UI (§11.4).

---

## 4. Provision the instance with OpenTofu

### 4.1 The modules

Two root modules under [`infra/axiam-tech-vm/tofu/`](../infra/axiam-tech-vm/README.md), on the
conventions of `infra/bench-vm/`: providers pinned exactly, credentials only from the
environment, local state outside the repository (`~/axiam-infra/state/axiam-tech/{vm,dns}/`),
offline `tofu test`s with mocked providers.

| Stage | Provider | Creates | Credentials |
|---|---|---|---|
| `tofu/vm/` | `terraform-provider-openstack/openstack` 3.4.0 | key pair, security group (22 from your CIDRs, 80/443 v4+v6, 8443 v4 only), persistent public port, instance | your sourced openrc (`OS_*`) |
| `tofu/dns/` | `cloudflare/cloudflare` 5.30.0 | A records for `id`, apex and `www`, **DNS-only**; CAA for the chosen CA | `CLOUDFLARE_API_TOKEN` |

What the VM stage enforces, each for a reason given earlier:

- **A persistent public port** (`persistent_port = true`, the default). The address belongs to a
  Neutron port with `prevent_destroy`, so rebuilding the VM keeps it and the DNS never changes.
  If Infomaniak refuses a port on `ext-net1` (O-4), set `persistent_port = false`: the instance
  then attaches to the network directly and a rebuilt VM gets a new address (re-run `run.sh dns
  apply`).
- **A floor of 4 GiB RAM and 20 GB disk** (`modules/sizing/`): a smaller flavor fails at `plan`
  (§2.2).
- **SSH never open to the world**: `ssh_allowed_cidrs` refuses `0.0.0.0/0` and `::/0`.

The tests: `./run.sh vm test` (8 runs) and `./run.sh dns test` (5 runs).

### 4.2 Apply

On your PC, in `infra/axiam-tech-vm/`:

```bash
cp tofu/vm/example.tfvars tofu/vm/axiam-tech.auto.tfvars
```

Edit it: `ssh_allowed_cidrs` (your address, `curl -fsS https://ifconfig.me`), and the flavor's
spelling if `openstack flavor list` shows another one. Then:

```bash
source ~/Downloads/<project>-openrc.sh && ./run.sh vm plan
```

Read the plan: one key pair, one security group with 5 public rules and your SSH rule(s), one
port, one instance, the sizing gate. Nothing else. Then:

```bash
./run.sh vm apply
```

`./run.sh vm output` prints the addresses and the SSH command.

---

## 5. Order of the work

```
 run.sh vm apply ─▶ run.sh dns apply ─▶ run.sh check-dns ─▶ run.sh install ─▶ /bootstrap in the browser
   (§4)               (§6)                                   (§7–§10, one command)   (§9.6)
                                                                    │
     §11 certification (oidf-hosted-suite-setup.md) ◀──────────────┘ ─▶ §12 showcase ─▶ §13 operations
```

`run.sh install` copies [`infra/axiam-tech-vm/host/`](../infra/axiam-tech-vm/README.md) to the VM
and runs `install.sh` under `sudo`. The stages, in order, are `preflight base docker caddy
checkout cert edge config stack units verify`. Each stage checks what is already done, so a
re-run after a failure is safe, and `run.sh install --from <stage>` resumes. It stops once, on
the first run, to show the Vault shares (§9.4).

**§7 to §10 describe what the installer does**, so that every step can be reviewed and,
if needed, repeated by hand. Read them; you no longer need to type them.

---

## 6. DNS (Cloudflare)

The zone is on Cloudflare's free plan, which is enough: the records are plain DNS, and every
Cloudflare feature that would sit in the path is deliberately off.

| Name | Type | Value | Why |
|---|---|---|---|
| `id.axiam.tech` | A | the VM's IPv4 | The issuer, and the 8443 back channel |
| `axiam.tech`, `www.axiam.tech` | A | the VM's IPv4 | Redirect to the website (`publish_apex`) |
| `id.axiam.tech` | **no AAAA** | none | §1.4. Clients trying IPv6 on 8443 would find no listener |
| `axiam.tech` | CAA | `0 issue "letsencrypt.org"` (`ca = "letsencrypt"`) | Only the chosen CA may issue; `caa_iodef` adds the report address |
| `axiam.tech` | CAA | `0 issuewild ";"` (with any `ca`) | No CA may issue a wildcard; without it the `issue` record would allow one |

**Every record is DNS-only** (`proxied = false`, the grey cloud). Proxying is per hostname and
covers **every** HTTPS port Cloudflare proxies, 8443 included: a proxied `id.axiam.tech`
would make Cloudflare terminate TLS on 443 and on 8443 alike. The certificate would be
Cloudflare's, and client certificates would end at Cloudflare's edge instead of reaching
AXIAM, which breaks `tls_client_auth`, `self_signed_tls_client_auth` and certificate-bound
tokens. The DNS stage sets `proxied = false` explicitly and its tests assert it. Putting the
WAF in front is possible only with a hostname split, and costs things: see
[`axiam-tech-cloudflare-waf.md`](axiam-tech-cloudflare-waf.md).

**Cloudflare's own CAA records.** While Universal SSL is enabled on the zone, Cloudflare adds
CAA records for the CAs it uses itself, so the zone may answer with more `issue` values than the
one this stage writes. That widens who may issue, and does not block Let's Encrypt. To keep only
yours, disable Universal SSL (SSL/TLS → Edge Certificates), which is harmless here because no
record is proxied. `./run.sh check-dns` prints the CAA set the world sees.

**Set `ca`.** With `ca = null` (the module's default) no CAA record exists and any public CA may
issue for `axiam.tech`; SSL Labs reported exactly that on 2026-12-15 ("DNS CAA: No"). Let's
Encrypt is the CA in use (§7.2), so `ca = "letsencrypt"` in `axiam-tech.auto.tfvars`, then
`./run.sh dns apply`. It does not affect renewals: Let's Encrypt is the CA it names. Switching to
Sectigo (§7.4) means changing `ca` **before** the first Sectigo order, not after.

### 6.1 The Cloudflare API token

1. Dashboard → **My Profile** (top right) → **API Tokens** → **Create Token** → template
   **Edit zone DNS** → **Use template**.
2. **Permissions**: `Zone` · `DNS` · `Edit`, the template's only line. Add nothing else.
3. **Zone Resources**: `Include` · `Specific zone` · `axiam.tech`. Never "All zones".
4. Optional but recommended: **Client IP Address Filtering** with your PC's address, and a
   **TTL** (end date) a few weeks out. Renew it when you need it again.
5. **Continue to summary** → **Create Token**. Cloudflare shows the token **once**. Keep it in
   your password manager.
6. The Zone ID: **axiam.tech** → **Overview**, right-hand column, "Zone ID". It is not a secret;
   it goes into `tofu/dns/axiam-tech.auto.tfvars`.

Apply, in `infra/axiam-tech-vm/`:

```bash
cp tofu/dns/example.tfvars tofu/dns/axiam-tech.auto.tfvars
```

Set `zone_id`, `ca = "letsencrypt"` and `caa_iodef`. Then read the token without echoing it,
so it reaches neither the screen nor the shell history:

```bash
read -rs CLOUDFLARE_API_TOKEN && export CLOUDFLARE_API_TOKEN
```

```bash
./run.sh dns plan && ./run.sh dns apply && ./run.sh check-dns
```

`run.sh` passes the VM's address from the VM stage's state; it is never typed. Wait until
`check-dns` is green before `run.sh install`: its preflight refuses to request a certificate for
names that do not resolve to the VM yet, because Let's Encrypt rate-limits failed validations.

---

## 7. The TLS certificate: two options

Both options produce the same two files, a full chain and its private key. One install script
(§7.3) puts them where Caddy and the server read them and tells both to reload. Nothing else in
this runbook depends on which CA signed the leaf.

### 7.1 The comparison

| | **A. Let's Encrypt** (certbot, HTTP-01) | **B. Infomaniak SSL** (Sectigo-signed) |
|---|---|---|
| Price | free | yearly fee (check the Manager) |
| Validity of one certificate | 90 days today, renewed at day 60. LE plans to shorten it further; hot reload makes that harmless | at most **199 days** since 2026-03-15, **99 days** from 2027-03-15, 46 days from 2029-03-15 (CA/Browser Forum ballot SC-081). A "1-year" product is delivered as several shorter certificates |
| Renewal | automatic, twice-daily timer, deploy hook (§7.2) | **manual**: new CSR, validation, download, install (§7.4), every few months, and more often each year |
| Trust for the OIDF suite, browsers, SDKs | ISRG Root X1, in every current trust store | Sectigo roots, in every current trust store |
| Validation level | DV | DV; OV/EV only for a higher price, and no client shows OV/EV differently |
| Fit with TLS terminated by AXIAM | **already the reference design** (`public-backend-tls-design.md` §3): certbot owns ACME, Caddy and the server consume the same files, the server reloads on `SIGHUP` | works the same way, with a human in place of the timer |
| Failure mode | a hook that was never exercised (§7.2 tests it) | a forgotten calendar reminder, and an IdP with an expired certificate |

**Recommendation: A.** Let's Encrypt is not a compromise on AXIAM-side TLS: AXIAM's hot reload was
built for it, and the shrinking validity periods turn the one real advantage of a paid certificate
(less frequent work) into a disadvantage. B makes sense only if an organisation asking for OV
validation is in view. Whichever you pick, **use an ECDSA P-384 key** (the project's rule for
anything a browser validates; `CLAUDE.md`, Security Standards).

### 7.2 Option A: Let's Encrypt (the one in use; stages `cert` and `edge`)

Caddy cannot start without a certificate, so the first issuance uses certbot's own listener on
port 80. Renewals then use Caddy's webroot.

On the VM (after §8.1–§8.3):

```bash
sudo mkdir -p /var/www/certbot /etc/axiam/tls && sudo systemctl stop caddy 2>/dev/null || true
```

```bash
sudo certbot certonly --standalone --key-type ecdsa --elliptic-curve secp384r1 -d id.axiam.tech -d axiam.tech -d www.axiam.tech --agree-tos -m <maintainer contact> --no-eff-email
```

Install the hook that runs after every renewal. It delegates to the install script of §7.3:

```bash
sudo tee /etc/letsencrypt/renewal-hooks/deploy/axiam.sh >/dev/null <<'EOF'
#!/usr/bin/env bash
# certbot sets RENEWED_LINEAGE to /etc/letsencrypt/live/<name>.
set -euo pipefail
exec /usr/local/sbin/axiam-install-cert "$RENEWED_LINEAGE/fullchain.pem" "$RENEWED_LINEAGE/privkey.pem"
EOF
sudo chmod 700 /etc/letsencrypt/renewal-hooks/deploy/axiam.sh
```

After §8.4 (Caddy running), switch renewals to the webroot and prove the whole loop:

```bash
sudo sed -i -e 's/^authenticator = standalone/authenticator = webroot/' -e '/^\[renewalparams\]/a webroot_path = /var/www/certbot,' /etc/letsencrypt/renewal/id.axiam.tech.conf
```

```bash
sudo certbot renew --dry-run
```

```bash
sudo certbot renew --force-renewal && docker logs axiam-server 2>&1 | grep -i 'leaf certificate' | tail -2
```

The last line must show the server reloading the leaf. A hook nobody has seen fire is the usual
cause of an expired certificate on a running server. The forced renewal counts against Let's
Encrypt's limit of 5 duplicate certificates a week; run it once, not in a loop.

### 7.3 The install script (both options)

```bash
sudo tee /usr/local/sbin/axiam-install-cert >/dev/null <<'EOF'
#!/usr/bin/env bash
# axiam-install-cert <fullchain.pem> <privkey.pem>
# Installs one leaf for its two consumers and tells both to reload it.
set -euo pipefail
FULLCHAIN="$1"; KEY="$2"
AXIAM_TLS="/home/ubuntu/axiam/docker/.secrets/server-tls"

# Refuse a pair that does not match: a half-written pair must never replace a good one.
[[ "$(openssl x509 -in "$FULLCHAIN" -noout -pubkey | openssl sha256)" == \
   "$(openssl pkey -in "$KEY" -pubout | openssl sha256)" ]] || { echo "key does not match leaf" >&2; exit 1; }

# 1. Caddy. The packaged unit runs it as user `caddy` from the start (it never
#    runs as root), so the key is readable by group caddy and nobody else.
install -d -o root -g root -m 0755 /etc/axiam/tls   # the key's own mode protects it
install -o root -g caddy -m 0644 "$FULLCHAIN" /etc/axiam/tls/fullchain.pem
install -o root -g caddy -m 0640 "$KEY"       /etc/axiam/tls/privkey.pem
if systemctl is-active --quiet caddy; then systemctl reload caddy; fi

# 2. axiam-server: distroless, non-root uid 65532. Match the owner instead of
#    loosening the key's mode.
install -d -o 65532 -g 65532 -m 0750 "$AXIAM_TLS"
install -o 65532 -g 65532 -m 0644 "$FULLCHAIN" "$AXIAM_TLS/fullchain.pem"
install -o 65532 -g 65532 -m 0600 "$KEY"       "$AXIAM_TLS/privkey.pem"

# 3. SIGHUP re-reads the pair for the REST and gRPC listeners; the hourly poll
#    is the safety net if the container is down now.
docker kill -s HUP axiam-server 2>/dev/null || true
EOF
sudo chmod 700 /usr/local/sbin/axiam-install-cert
```

Run it once now, so the files exist before anything starts:

```bash
sudo /usr/local/sbin/axiam-install-cert /etc/letsencrypt/live/id.axiam.tech/fullchain.pem /etc/letsencrypt/live/id.axiam.tech/privkey.pem
```

(For option B, pass the two files of §7.4 instead.)

### 7.4 Option B: Infomaniak SSL (Sectigo)

**To verify in the Manager before buying:** that the product delivers a certificate for an
external server from **your own CSR** (rather than only installing it on Infomaniak hosting), and
which domain-control validation methods it offers (DNS CNAME/TXT, HTTP file, e-mail).

1. Create the key and the CSR on the VM. The key never leaves it:

   ```bash
   sudo install -d -m 0700 /etc/axiam/tls-src && cd /etc/axiam/tls-src
   ```

   ```bash
   sudo openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -keyout privkey.pem -out id.axiam.tech.csr -subj "/CN=id.axiam.tech" -addext "subjectAltName=DNS:id.axiam.tech,DNS:axiam.tech,DNS:www.axiam.tech"
   ```

2. Paste `id.axiam.tech.csr` into the order, complete the validation, and download the leaf and the
   intermediate bundle.
3. Build the full chain, leaf first, intermediates after, **no root**, then install it:

   ```bash
   sudo sh -c 'cat id_axiam_tech.crt sectigo-intermediates.pem > /etc/axiam/tls-src/fullchain.pem'
   ```

   ```bash
   sudo /usr/local/sbin/axiam-install-cert /etc/axiam/tls-src/fullchain.pem /etc/axiam/tls-src/privkey.pem
   ```

4. Put a reminder in two calendars at **30 days before** `notAfter`:

   ```bash
   openssl x509 -in /etc/axiam/tls-src/fullchain.pem -noout -enddate
   ```

5. CAA must say `sectigo.com` (§6). Remove the certbot timer (`sudo systemctl disable --now
   certbot.timer`) so nothing else touches the files.

---

## 8. The host

Stages `base`, `docker` and `caddy` of `install.sh` do all of §8.

### 8.1 Base system

SSH in (`tofu output ssh`). Then:

```bash
sudo apt-get update && sudo apt-get -y full-upgrade && sudo timedatectl set-timezone UTC
```

```bash
sudo apt-get install -y git curl jq python3 openssl certbot just unattended-upgrades debian-keyring debian-archive-keyring apt-transport-https
```

`just` from Ubuntu 24.04's archive is enough for the recipes used here (`just --version`).

**2 GB of swap**, as a cushion rather than as capacity: it turns a transient spike into slowness
instead of an OOM kill of Vault (§2.2):

```bash
sudo fallocate -l 2G /swapfile && sudo chmod 600 /swapfile && sudo mkswap /swapfile && sudo swapon /swapfile && echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab && echo 'vm.swappiness=10' | sudo tee /etc/sysctl.d/90-swappiness.conf && sudo sysctl --system >/dev/null
```

**Unattended security upgrades stay on**, unlike on the benchmark VM: this machine faces the
internet for months. Two exceptions follow from the manual unseal. **No automatic reboot**, and
**no automatic restart of Docker**: restarting `dockerd` restarts every container, and a restarted
Vault comes back sealed.

```bash
printf 'Unattended-Upgrade::Automatic-Reboot "false";\nUnattended-Upgrade::Package-Blacklist { "docker-ce"; "docker-ce-cli"; "containerd.io"; "docker-compose-plugin"; };\n' | sudo tee /etc/apt/apt.conf.d/52axiam-unattended
```

```bash
printf '$nrconf{override_rc} = { qr(^docker) => 0, qr(^containerd) => 0 };\n' | sudo tee /etc/needrestart/conf.d/axiam.conf
```

Docker and containerd are upgraded by hand, in a maintenance window (§13.2).

### 8.2 Docker Engine

From Docker's own apt repository (Ubuntu's `docker.io` lags behind; Compose ≥ 2.24 is required):

```bash
sudo install -m 0755 -d /etc/apt/keyrings && sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc && echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "$VERSION_CODENAME") stable" | sudo tee /etc/apt/sources.list.d/docker.list >/dev/null
```

```bash
sudo apt-get update && sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
```

Bounded logs: the 20 GB disk has no room for unbounded JSON logs.

```bash
echo '{ "log-driver": "local", "log-opts": { "max-size": "20m", "max-file": "5" } }' | sudo tee /etc/docker/daemon.json && sudo systemctl restart docker && sudo usermod -aG docker ubuntu
```

Log out and back in. Membership of the `docker` group is root-equivalent; that is acceptable on a
single-purpose VM with one operator.

> **Docker publishes past host firewalls.** Do not rely on `ufw` here. What protects the stack is
> the security group (§4.1) and the `127.0.0.1` bindings in `docker-compose.prod.yml`. The only
> port this runbook publishes on all interfaces is 8443, and only on IPv4.

### 8.3 Caddy

```bash
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | sudo gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg && curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' | sudo tee /etc/apt/sources.list.d/caddy-stable.list >/dev/null && sudo apt-get update && sudo apt-get install -y caddy && sudo systemctl stop caddy
```

Caddy must be ≥ 2.10 for X25519MLKEM768 (`caddy version`). Now do §7 (the certificate), then
come back to §8.4.

### 8.4 The Caddyfile

Differences from the Pi guide's file, each for a reason: `auto_https off` and an explicit `:80`
block, so redirects and the ACME webroot never depend on Caddy's automatic behaviour; TLS 1.3
and the post-quantum group pinned (`docs/deployment/README.md`, "The edge"); the backend route
covers **every** server scope (`/scim`, `/saml`, `/uma2` and `/ssf` exist since the Pi guide was
written); and the apex redirects to the website.

The response headers are set at the edge, once, for everything behind it (added 2026-12-15
after an SSL Labs run, which graded the edge **A** and found nothing wrong with TLS itself):

- **HSTS on every response.** Only the console's nginx sent it before, so `/api/*`, `/oauth2/*`
  and `/.well-known/*`, the paths an OAuth client actually calls, went without. The `>` prefix
  defers the header and *replaces* nginx's copy rather than sending two. The value is the
  console's (`max-age=31536000; includeSubDomains`), so no browser sees a change of policy.
- **HSTS on the apex without `includeSubDomains`.** On `axiam.tech` that directive would bind
  every name in the zone, including any this VM does not serve, for a year. It is also what
  HSTS **preload** requires; preloading is a separate, deliberate decision (it is effectively
  irreversible for months and covers the whole zone), so it is not taken here.
- **No `Server` and no `Via`.** The console answered `Server: nginx/1.31.7`, an exact version
  for anyone matching it against advisories; `Via` named Caddy. Neither carries anything a
  client needs.
- **`X-Content-Type-Options: nosniff` where the upstream set none** (`?`): the backend's error
  responses, the redirects. A header an upstream did set is left alone.

What SSL Labs reports that is deliberately **not** changed: TLS 1.2 is off (clients that only
speak TLS 1.2, Java 11.0.3 in the simulation among them, fail; `docs/deployment/README.md`, "The
edge"); no OCSP stapling and no Must-Staple, because Let's Encrypt ended its OCSP service in 2025
and the leaf carries a CRL distribution point only; no session tickets and no 0-RTT, which is
the safer default for an authorization server (0-RTT data is replayable).

The MDN HTTP Observatory graded the same edge **A+** (115/100, 12/12 tests) on 2026-12-15. What
it lists as not implemented stays so, for these reasons:

- **`Cross-Origin-Opener-Policy`.** `/login` and `/consent` are console pages inside
  `/oauth2/authorize`. A relying party that signs in through a popup (`signinPopup` in
  `oidc-client-ts`, for example) reads the result through `window.opener`; `same-origin` on any
  page of that chain severs it and breaks the client.
- **`Cross-Origin-Resource-Policy`.** `same-origin` would stop other sites, and webmail that
  fetches images from the reader's browser, from loading anything from the issuer, such as an
  image a mail template links to. The gain does not justify finding out which.
- **`Cross-Origin-Embedder-Policy`.** Useful only to unlock cross-origin isolation, which the
  console does not use.
- **`style-src 'unsafe-inline'`** in the console's CSP, the only CSP point Observatory notes.
  Removing it is a change to the frontend (`docker/nginx.conf.template`), to be proven against
  every console page first, not an edge setting.

```bash
sudo tee /etc/caddy/Caddyfile >/dev/null <<'EOF'
{
	auto_https off
	admin localhost:2019
}

# Applied when the response is written (a deletion defers the whole block), so
# they also act on what an upstream sent: no product or version banner (the
# console's nginx sends its exact version), and nosniff where none was set.
(axiam_headers) {
	header {
		-Server
		-Via
		?X-Content-Type-Options nosniff
	}
}

http://id.axiam.tech, http://axiam.tech, http://www.axiam.tech {
	import axiam_headers
	handle /.well-known/acme-challenge/* {
		root * /var/www/certbot
		file_server
	}
	handle {
		redir https://{host}{uri} 308
	}
}

(axiam_tls) {
	tls /etc/axiam/tls/fullchain.pem /etc/axiam/tls/privkey.pem {
		protocols tls1.3
		curves x25519mlkem768 x25519
	}
}

https://axiam.tech, https://www.axiam.tech {
	import axiam_tls
	import axiam_headers
	# No includeSubDomains here: on the apex it would bind every name in the
	# zone, including ones this VM does not serve (runbook §8.4).
	header >Strict-Transport-Security "max-age=31536000"
	redir https://ilpanich.github.io/axiam/ 302
}

https://id.axiam.tech {
	import axiam_tls
	import axiam_headers
	encode zstd gzip

	# HSTS on every response, set here once: the backend sends none, so before
	# this only the console's pages carried it. `>` replaces the console's copy
	# instead of adding a second header.
	header >Strict-Transport-Security "max-age=31536000; includeSubDomains"

	# Headers a client must never assert for itself. X-Forwarded-For is NOT
	# deleted: Caddy appends the real peer and the server reads from the right.
	request_header -X-Client-Certificate
	request_header -X-Real-IP

	# Every scope axiam-server serves (crates/axiam-api-rest/src/server.rs).
	# `/oauth2/*` and not `/oauth2*`: the console has a route /oauth2-clients.
	@backend path /api/* /oauth2/* /.well-known/* /scim/* /saml/* /uma2/* /ssf/*
	handle @backend {
		reverse_proxy https://127.0.0.1:8090 {
			transport http {
				# The backend presents the public leaf: verify it against the
				# public roots under its real name. Not a bypass.
				tls_server_name id.axiam.tech
			}
		}
		header Cache-Control "no-store"
	}

	# Everything else is the console: /login, /consent and the SPA's routes.
	# /health, /ready and /health/jobs are deliberately not routed (probe them
	# on the loopback, §10.1).
	handle {
		reverse_proxy 127.0.0.1:8081
	}
}
EOF
```

```bash
sudo caddy validate --config /etc/caddy/Caddyfile && sudo systemctl enable --now caddy
```

Then finish §7.2 (switch renewals to the webroot, dry run).

---

## 9. The AXIAM stack

### 9.1 The checkout, at a verified release tag (stage `checkout`)

Deploy a **release**, never a branch: the certification is of a digest-pinned image
(`fapi-certification-submission.md`, Step 1). `install.env` names the git tag (`AXIAM_TAG`), the
image tag (`AXIAM_IMAGE_TAG`) and the fingerprint of the key that signs release tags
(`TAG_SIGNING_KEY_FPR`). `run.sh install` exports that **public** key from your keyring into the
upload. The installer clones `https://github.com/ilpanich/axiam.git` into `~/axiam`, imports the
key, and checks out the tag **only if** `git verify-tag --raw` reports `VALIDSIG` for exactly
that fingerprint. Release tags are OpenPGP-signed (`git cat-file -p v1.5.6` shows the
signature). A tag that is unsigned, or signed by another key, stops the installer before
anything is deployed.

### 9.2 The deployment override (stage `config`)

`~/axiam-tech/compose.override.yml`, rendered from
`infra/axiam-tech-vm/host/compose.override.yml.tmpl`. It sits **outside** the checkout, so
checking out the next release cannot clobber it:

| Setting | Value | Why |
|---|---|---|
| port | `0.0.0.0:8443:8090` | The mTLS back channel (§1.2). IPv4 only (§1.4). The same listener as `:8090` |
| `AXIAM__AUTH__JWT_ISSUER`, `…OAUTH2_ISSUER_URL` | `https://id.axiam.tech` | The issuer |
| `AXIAM__AUTH__OAUTH2_MTLS_BASE_URL` | `https://id.axiam.tech:8443` | RFC 8705 §5 `mtls_endpoint_aliases` |
| `AXIAM__AUTH__OAUTH2_DEFAULT_TENANT_ID` | the certification tenant, set with `axiam-tech-up --tenant` | §11.3 |
| `AXIAM__SERVER__TLS__CLIENT_CA_PATH` | `/etc/axiam/server-tls/client-ca.pem` | Trust anchors for `tls_client_auth` |
| `AXIAM_HEALTHCHECK_URL` + `extra_hosts` | `https://id.axiam.tech:8443/health`, `id.axiam.tech:host-gateway` | The container probe defaults to `https://127.0.0.1:8090`, which fails the hostname check against a public leaf: the server would read `unhealthy` for ever. Inside the container the issuer now resolves to the Docker host, so the probe, and any call the server makes to its own public URL, takes the public path |

Three more settings come from `install.env`, each optional. Left empty, the line is left out of the
override and the server uses its own default. The installer checks their form first, because a value
the server refuses would stop it at start:

| In `install.env` | Server setting | When |
|---|---|---|
| `PASSWORD_HASH_1_7_COMPAT` | `AXIAM__AUTH__PASSWORD_HASH_1_7_COMPAT` | `true` before the first start after 1.7, while going back to 1.7 is still possible |
| `DEPLOYMENT_OPERATORS` | `AXIAM__DEPLOYMENT_OPERATORS` | The user IDs that may create organizations. Needed here, because this VM was set up before AXIAM recorded its first administrator. `./run.sh accounts` lists them |
| `AMQP_AUTHZ_REPLY_QUEUES` | `AXIAM__AMQP__AUTHZ_REPLY_QUEUES` | Only for a program on the VM itself that uses a fixed reply queue |

The certification window's two rate limits live in a **separate** file, `window.override.yml`,
layered only while the window is open (§11.3). An empty `AXIAM__RATE_LIMIT__…_PER_MIN` is not
"the default", so the values are never left blank (this closes O-8).

`client-ca.pem` must exist and parse while client certificates are accepted. Until the
conformance CA arrives (§11.2), the installer puts there a CA whose **private key was destroyed
the moment it was created**: nothing can chain to it, so the placeholder accepts no client
certificate at all. Never point that file at a public root bundle: every certificate any public
CA ever issued would then pass the handshake.

### 9.3 The bring-up: `axiam-tech-up`, not `just prod-up` (stage `stack`)

**`just prod-up` cannot run this VM's Vault.** It initialises Vault with one unseal key, writes
key and root token to `docker/.secrets/vault-init.json`, reads them back on **every** run to
unseal, re-seed and mint a fresh server token, and exits when that file is absent:

```
✗ Vault reports it is initialised but docker/.secrets/vault-init.json is missing or empty.
```

A Shamir Vault has, by design, no such file. The Pi guide's §7.3 says to keep calling `prod-up`
after its manual ceremony, which hits this exit. That is a documentation defect there, and is
recorded in §15 (O-10).

So `/usr/local/bin/axiam-tech-up` (source: `infra/axiam-tech-vm/host/axiam-tech-up`) does what
`prod-up-security` does, with the Vault part replaced:

- **On every run:** mint the stack credentials and the JWT key pair if absent, with the same
  refusal as `prod-up` when data volumes outlive their credentials file. Generate the broker and
  Vault listener certificates if absent. Start Vault.
- **On the first run only:** initialise Vault with **5 shares and a threshold of 3** and print
  the shares once (§9.4). Then unseal with three of them, seed `secret/axiam`
  (`scripts/vault-seed.sh`), write the `axiam` policy (`scripts/vault-policy.sh`), issue the
  server's token as an **orphan** with the `axiam` policy and a 768 h period, and **revoke the
  root token**. The token must be an orphan: a child of the root token is revoked with it, and
  the server would boot with a dead token. The first test of this script found exactly that.
- **When Vault is sealed:** ask for shares, input hidden, until it unseals. Without a terminal
  (systemd at boot), it stops with a message instead.
- **Then:** renew the server token, export it, and `docker compose -f
  docker/docker-compose.prod.yml -f ~/axiam-tech/compose.override.yml [-f window.override.yml]
  up -d` with the high-security profile, `AXIAM_TLS_ENABLED=true`,
  `AXIAM_TLS_CLIENT_AUTH=optional_self_signed`, `AXIAM_BACKEND_SNI=id.axiam.tech`,
  `TRUSTED_HOPS=0`, `AXIAM_TRUSTED_PROXIES=172.28.80.1/32` (§1.4), the WebAuthn RP ID
  `axiam.tech` and origin `https://id.axiam.tech`. Wait until `/health` answers on the loopback.

Its other uses, from your PC (`./run.sh up …` runs it over SSH):

| Command | Effect |
|---|---|
| `./run.sh up` | unseal if sealed, then (re)start the stack |
| `./run.sh up --window on` / `off` | open / close the certification window (§11.3) |
| `./run.sh up --tenant <uuid>` | the tenant the bare discovery document describes (§11.3) |
| `./run.sh up --status` | Vault state, window, tenant, containers |
| `./run.sh up --reset-all-data` | **destroys** the Vault, SurrealDB and RabbitMQ volumes, after you type the issuer host. For a Vault initialised by something else (for example a manual `just prod-up`, which `axiam-tech-up` detects and refuses to use) on a VM that holds nothing yet |

**Tested** on 2026-12-13 against the real v1.5.6 compose file and images, in a disposable
Docker host, with a private CA standing in for Let's Encrypt. Each of these worked:

- the first-run init, seed, policy, orphan token, root revocation and renewal;
- a Vault restart unsealed from three typed shares (blank input ignored, progress shown), and
  the non-interactive refusal;
- the whole stack healthy, with Vault key custody, TLS 1.3 on REST and gRPC, the client anchor
  loaded, and `TRUSTED_PROXIES=172.28.80.1/32`;
- discovery on 8443 with `issuer` `https://id.axiam.tech` and the mTLS aliases on 8443;
- `--window on|off` and `--tenant`, with bad input refused.

That run found two defects, both fixed before this commit: the token revoked together with root,
and the probe-name problem in §9.2. The footprint at rest was **354 MiB for the whole stack**:
server 97, RabbitMQ 109, Vault 86, SurrealDB 56, console 6.

### 9.4 Vault, with a manual Shamir unseal

The decision for this VM is a real seal, not the single key of `prod-up` stored next to the
sealed data. Read the Pi guide's §7.1 table for why the alternative is "manual" rather than
auto-unseal.

1. On the first run, the installer prints five shares and waits until you type
   `I HAVE SAVED THEM`. Then it clears the screen. **Clear your terminal's scrollback too**.
2. Copy each share to a different place, where the copies do not fail together. **None of them
   goes on the VM, in its snapshots, in this repository, or into a chat.** Three of five unseal.
3. No root token survives the first run. For a task that needs one (a re-seed after an upgrade
   that adds a secret, a re-key, a policy change beyond `vault-policy.sh`), generate a temporary
   one with `vault operator generate-root` and three shares, use it, and revoke it.
4. Write down, in the operator notes: *"axiam.tech runs a manually unsealed Vault. Every Vault
   restart (reboot, Docker upgrade, OOM kill) needs three shares and a human: `./run.sh up`."*

### 9.5 Start on boot, and the token's renewal (stage `units`)

- `axiam-stack.service` runs `axiam-tech-up` at boot. Vault starts **sealed**, so the unit fails
  with the message above until you run `./run.sh up`. That is the cost of the decision in §9.4.
- `axiam-vault-token-renew.timer` renews the server's Vault token **daily**. The token is
  periodic (768 h) and the server does not renew it itself. Without the timer, a VM left alone
  for 32 days would lose access to Vault. If Vault is sealed when the timer fires, the renewal
  fails and is logged (`journalctl -u axiam-vault-token-renew`); the next `./run.sh up` renews
  the token.

### 9.6 First-run bootstrap

The one step left to you after `run.sh install`, because it needs a password typed by a human.
Do it **right away**: until it is done, anyone who knows the bootstrap e-mail could claim the
instance. Open `https://id.axiam.tech/bootstrap` and use the address in `BOOTSTRAP_ADMIN_EMAIL`;
the server refuses any other (Pi guide §9, which also has the API variant with the setup token).
Then, in the console, enrol a passkey or TOTP for the admin **before** anything else, and record
the organization slug.

---

## 10. Verify, hop by hop

The installer's `verify` stage runs the checks of §10.1–§10.2 that work from the VM itself,
plus a simulated renewal (the deploy hook, run without issuing a certificate). It then records
the footprint of §10.3. From your PC, `./run.sh check-ports` covers the port scan of §10.2. The
commands below are the manual equivalents.

### 10.1 Each layer on its own

From the VM: the server's own listener, bypassing Caddy (health endpoints are only here):

```bash
curl -fsS --resolve id.axiam.tech:8090:127.0.0.1 https://id.axiam.tech:8090/health && echo ' ← server'
```

From your PC, through Caddy:

```bash
curl -fsS https://id.axiam.tech/.well-known/openid-configuration | jq '{issuer, token_endpoint, mtls_endpoint_aliases}'
```

`issuer` must be `https://id.axiam.tech`, and `mtls_endpoint_aliases.token_endpoint` must start
with `https://id.axiam.tech:8443/`. The mTLS port, directly:

```bash
curl -fsS https://id.axiam.tech:8443/.well-known/openid-configuration | jq -r .issuer
```

The console, and a route that must **not** reach the backend:

```bash
curl -fsS -o /dev/null -w '%{http_code}\n' https://id.axiam.tech/login; curl -fsS https://id.axiam.tech/health/jobs | head -c 60
```

The second command must return the console's `index.html`, not JSON.

### 10.2 TLS posture

```bash
openssl s_client -connect id.axiam.tech:443 -servername id.axiam.tech -tls1_2 </dev/null 2>&1 | grep -E 'alert|Cipher is'
```

```bash
openssl s_client -connect id.axiam.tech:8443 -servername id.axiam.tech -tls1_2 </dev/null 2>&1 | grep -E 'alert|Cipher is'
```

Both must refuse TLS 1.2. With OpenSSL ≥ 3.5,
`openssl s_client -groups X25519MLKEM768 -connect id.axiam.tech:443 </dev/null 2>&1 | grep -i 'group'`
shows the hybrid group on 443, and the same command against 8443 shows it on AXIAM's own listener.
The `verify` stage of `install.sh` checks that the running Caddy prefers the group on 443. In a
browser, the developer tools' security panel names it.

The edge's response headers (§8.4): HSTS on the backend's paths as well as the console's, and
neither `Server` nor `Via`:

```bash
curl -sSI https://id.axiam.tech/.well-known/openid-configuration | grep -iE '^(strict-transport-security|server|via):'
```

Only the `strict-transport-security` line may come back. Stage `verify` checks the same.

Port 8443 asks for a certificate without requiring one: `openssl s_client` without `-cert` must
complete the handshake and print `Acceptable client certificate CA names` (the contents of
`client-ca.pem`).

Nothing else may answer: from your PC, every port except 22 (from you), 80, 443 and 8443 must
time out, and 8443 must not answer over IPv6:

```bash
nc -zvw3 id.axiam.tech 8090; nc -zvw3 id.axiam.tech 5671; nc -zvw3 id.axiam.tech 8200; nc -6 -zvw3 "$(tofu -chdir=infra/axiam-tech-vm/tofu output -raw ipv6)" 8443
```

### 10.3 Keying, and the footprint for the showcase

Keying: sign in once through `https://id.axiam.tech` and once with any client on 8443. In the
audit log (console, or `GET /api/v1/audit-logs`) both rows must carry **your PC's public address**,
never `172.28.80.1`. A forged `X-Forwarded-For: 198.51.100.1` sent to 8443 must not change it.
Record the boot line that echoes `TRUSTED_PROXIES`, and confirm there is no "every peer's header"
`WARN`.

The footprint, for the showcase claims of §2.3. Take it at rest, 10 minutes after the stack is
healthy, and again during the certification run:

```bash
{ date -u; free -m; docker stats --no-stream --format 'table {{.Name}}\t{{.MemUsage}}\t{{.CPUPerc}}'; } | tee -a ~/axiam-tech/footprint.log
```

Replace the estimates in §2.1 with these figures, and keep the log.

---

## 11. The certification runs, from the hosted suite

**Step by step, including the hosted suite's UI: [`oidf-hosted-suite-setup.md`](oidf-hosted-suite-setup.md).**
This section keeps the reasoning. On the VM, the window and the tenant are now
`./run.sh up --window on|off` and `./run.sh up --tenant <uuid>`, instead of editing files by hand.

### 11.1 What changes compared with the local runs

The plans, the client registration and the judgement rules stay exactly as in
`fapi-conformance-runbook.md`. What changes is where things are:

| | Local runs (2026-09-xx baseline) | This VM |
|---|---|---|
| Suite | pinned image (`conformance/suite.env`) on the same host | `www.certification.openid.net`, the version the hosted suite runs **on the day**, recorded from its UI |
| `AXIAM_ISSUER` | `https://host.docker.internal:<front door>` | `https://id.axiam.tech` |
| `AXIAM_ADMIN_BASE_URL` | `https://localhost:8444` | `https://id.axiam.tech` |
| `AXIAM_MTLS_BASE_URL` | `https://host.docker.internal:8445` | `https://id.axiam.tech:8443` |
| Front door | `conformance/nginx-axiam.conf` | Caddy (§8.4) |
| Server certificate | `gen-certs.sh`'s private CA | the public leaf of §7 |
| Client certificates | `gen-certs.sh` | the same script, on **your PC** |

The hosted suite runs a **newer version** than the pin, so expect verdict differences from the
baseline that come from the suite, not from AXIAM. The runbook's comparison step (§3) applies, with
the suite version recorded on each side.

**Prove reachability first.** Before the plans, create a one-module plan in the hosted UI
(`fapi2-security-profile-final-discovery-end-point-verification`, or the Basic plan's discovery
module) with the configuration of §11.4. It must pass. Then run one `tls_client_auth` module, which
proves the suite reaches 8443 and AXIAM accepts the conformance CA. Forty red modules caused by one
unreachable port cost an afternoon.

### 11.2 Tenant, clients, certificates

On your PC, in an AXIAM checkout at the **same tag** as the VM:

1. Create a **dedicated** tenant for certification (for example `certification`) in the console,
   in the organization your administrator belongs to: the registrars reach it from that
   administrator's session. Keep it separate from any showcase tenant (§12) and change
   nothing in it between certification and re-certification.
2. `just conformance-certs` writes `conformance/certs/` (CA-issued and self-signed client
   certificates). Copy **only** `ca.crt` to the VM as the client-CA bundle:

   ```bash
   scp conformance/certs/ca.crt ubuntu@id.axiam.tech:/tmp/client-ca.pem
   ```

   ```bash
   ssh ubuntu@id.axiam.tech 'sudo install -o 65532 -g 65532 -m 0644 /tmp/client-ca.pem ~/axiam/docker/.secrets/server-tls/client-ca.pem && rm /tmp/client-ca.pem'
   ```

   Private keys stay on your PC. The hosted suite receives the client keys through the plan
   configuration (§11.4); that is how the suite authenticates, and it is the reason those
   certificates are test-only and issued by a test-only CA.
3. In `conformance/suite.local.env` (never committed): `AXIAM_ISSUER=https://id.axiam.tech`,
   `AXIAM_ADMIN_BASE_URL=https://id.axiam.tech`,
   `AXIAM_MTLS_BASE_URL=https://id.axiam.tech:8443`, `AXIAM_TENANT_ID`, `AXIAM_ORG_SLUG`,
   `AXIAM_TENANT_SLUG`, `SUITE_BASE_URL=https://www.certification.openid.net` and
   `SUITE_API_TOKEN`.
4. `AXIAM_ADMIN_TOKEN=… just conformance-register` creates the three FAPI clients with
   `profile: "fapi2"`, and `just conformance-register-basic` the Basic OP static client. Check that
   their `redirect_uris` point at
   `https://www.certification.openid.net/test/a/<alias>/callback` (`register-clients.sh` derives
   them from `SUITE_BASE_URL`).
5. `conformance/scripts/register-user.sh` creates the test user the browser modules sign in as
   (read its header for the variables it takes).

### 11.3 The certification window

During the runs, every request comes from the suite's few egress addresses, and the browser
modules sign in dozens of times a minute. Raise the two limits that would otherwise answer `429`,
**only for the window**, exactly as `serve-axiam.sh` does locally. Then point discovery at the
certification tenant:

```bash
infra/axiam-tech-vm/run.sh up --tenant <certification tenant UUID>
```

```bash
infra/axiam-tech-vm/run.sh up --window on
```

Each command re-applies the configuration: Compose recreates `axiam-server` only, and Vault keeps
running unsealed. The tenant is stored in `~/axiam-tech/settings.env` on the VM and survives
re-runs of the installer. The window is the file `~/axiam-tech/window.on`, which layers
`window.override.yml` (login and end-session limits at 600 a minute).

`AXIAM__AUTH__OAUTH2_DEFAULT_TENANT_ID` makes the **bare** discovery document name the
certification tenant, which is the shape an OP is certified as: one issuer, one tenant. It is not a
fallback for requests (`crates/axiam-auth/src/config.rs`), so it stays in place after the window
(§11.7).

### 11.4 Running the plans

Scripted (P-2): `just conformance-run` (the three FAPI variants) and `just conformance-run-basic`, as in
the conformance runbook, then the interactive modules. `just conformance-report` renders the
results.

By hand, in the hosted UI (no API token needed): see
[`oidf-hosted-suite-setup.md`](oidf-hosted-suite-setup.md) §4.2 for each step and the variant of
each of the four plans. Complete each interactive module in a clean browser profile: that browser
is the one the certification evidence shows.

Rendered plans carry client keys and secrets. Never commit them, and delete them from your PC
after the submission (`fapi-certification-submission.md` §3, "Never attach").

### 11.5 What to record during the run

For each plan: the plan id, the hosted suite's version (footer of the UI), the AXIAM image digests,
and every `REVIEW` and `WARNING` log id. The `docker inspect` line gives the digests:

```bash
docker inspect --format '{{.Config.Image}} {{index .RepoDigests 0}}' axiam-server axiam-frontend
```

Verify the signatures of what is running (the release workflow signs with cosign, keyless):

```bash
cosign verify ghcr.io/ilpanich/axiam/server@<digest> --certificate-identity 'https://github.com/ilpanich/axiam/.github/workflows/release.yml@refs/tags/v<version>' --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Then the footprint (§10.3) once during the run.

### 11.6 After the run

Everything from here is the existing process, unchanged: the reports and evidence under
`docs/conformance/` **beside** the earlier ones, `REVIEW-JUDGEMENTS.md`, the pre-send checklist,
the signed declaration (`fapi-certification-submission.md` §3–§5). The deployment description the
form asks for is §1.3 of this file.

**To verify on the Foundation's pages before submitting:** whether a plan must be marked *public*
or *published for certification* in the hosted UI, and the exact string expected in the "Conformance
Test Suite Software" field (the OP submission page asks for `www.certification.openid.net` and the
suite version).

### 11.7 Close the window

The tenant set with `--tenant` is already permanent (§11.3), so closing the window is one command.
It returns the two limits to their defaults:

```bash
infra/axiam-tech-vm/run.sh up --window off
```

Verify with a burst of
40 anonymous `GET /oauth2/authorize` from your PC: the 31st must answer `429`.

Keep the certification clients and their tenant for re-certification. Rotate the conformance CA,
and the client keys the hosted suite has seen, before any re-certification run.

---

## 12. The showcase

### 12.1 What to show, and how to keep it separate

- A **separate organization and tenant** (for example `demo`), never the certification tenant.
  Anything a visitor can change must not be able to reach the certified configuration.
- **No open self-registration** on a public showcase unless it comes with e-mail verification
  (which needs SMTP; §12.3) and the default rate limits. Prefer pre-created read-only demo
  accounts, rotated after each event.
- The landing link is `https://id.axiam.tech/` (the console). Discovery
  (`/.well-known/openid-configuration`) and JWKS are the two URLs worth putting on a slide next to
  the OpenID mark, once granted (`fapi-certification-submission.md` §6 for the wording).
- The footprint log of §10.3, beside the cross-system resting footprints of the benchmark runs, is
  the evidence for "less than the competitors" (§2.3).

### 12.2 Federation ("Sign in with X")

The Pi guide's §10–§11 apply unchanged, with `https://id.axiam.tech` as the base for every
redirect URI. `AXIAM__AUTH__OAUTH2_ISSUER_URL` is what AXIAM builds the Apple and SAML redirect URIs
from, which is why it is set in §9.2 and not left to its default.

### 12.3 E-mail (optional)

Transactional mail (verification, reset, alerts) needs an SMTP submission account: an Infomaniak
mail account on `axiam.tech` over port 587/465, with SPF, DKIM and DMARC records in the zone. It is
not needed for the certification. Many clouds block outbound port 25, so do not plan on direct
delivery.

---

## 13. Operations

### 13.1 Reboots and restarts

| Event | What happens | What to do |
|---|---|---|
| Server container restart, `axiam-tech-up` re-apply | Vault untouched | nothing |
| Vault container restart, Docker restart, VM reboot, OOM kill of Vault | Vault **sealed**, server unhealthy | `./run.sh up` and 3 shares (§9.4) |
| Server token expired (Vault sealed for > 32 days, timer never ran) | server cannot read Vault | `generate-root` with 3 shares, issue a new orphan token as in §9.3, write it to `docker/.secrets/vault-server-token`, revoke the root token, `./run.sh up` |
| Certificate renewal | `SIGHUP`; the next handshake uses the new leaf | check the reload line in the logs after the first one (§7.2) |

An external uptime check on `https://id.axiam.tech/.well-known/openid-configuration` (any free
monitor) is the cheapest way to learn about a sealed Vault before a visitor does.

### 13.2 Upgrading AXIAM

**The step-by-step guide is [`infra/axiam-tech-vm/UPGRADE.md`](../infra/axiam-tech-vm/UPGRADE.md):**
what to decide before, what can go wrong at each step, and the way back. This section only says how
the command works.

```bash
./run.sh upgrade --dry-run <version>
./run.sh upgrade <version>
```

In order, and stopping at the first failure:

1. Reads which release really runs on the VM, and refuses an older one: going back is another
   command. Coming from 1.7, it also refuses until `PASSWORD_HASH_1_7_COMPAT` is decided (§9.2).
2. Asks `ghcr.io` (anonymously, the images are public) whether `server:<version>` and
   `frontend:<version>` exist with a `linux/amd64` image. A release whose Release workflow is
   still building them is refused **before anything changes**.
3. Prints the plan. `--dry-run` ends here. Otherwise it asks for a confirmation, and rewrites
   `AXIAM_TAG` and `AXIAM_IMAGE_TAG` in `host/install.env` (the previous file is
   `host/install.env.bak`; a failure in points 4 or 5 puts the old version back).
4. Runs the stages `checkout`, `images`, `cert` and `edge`: the tag's signature is verified and the
   images are pulled while the old release still answers.
5. Backs up (§13.3), with AXIAM stopped, and goes on only with a proven copy on your PC.
6. Runs the stages from `config` on: the server starts and migrates the database, and `verify` also
   compares the database's migration with the last one in the release's own code, and prints the
   server's warnings. Vault's image does not change, so Vault stays unsealed.

Going back has two forms, `./run.sh rollback --keep-data <version>` and `./run.sh rollback
<archive>`. The guide says when to use which, and what each loses. If a later release's notes say
that it adds a secret to `secret/axiam`, re-seed first with a temporary root token (§9.4, point 3);
the step from 1.7.1 adds none.

**A release that touches the OAuth2/OIDC surface triggers a re-run of the plans** (§11) against the
new digest (the re-certification commitment in the §X5.4 letter). The release after 1.7.1 does.

Docker and containerd upgrades, which unattended-upgrades skips (§8.1): in a window, `apt-get
upgrade` them, then `./run.sh up` and three shares.

#### SurrealDB, RabbitMQ and Vault

They are third-party components and need no new AXIAM release:
[`infra/axiam-tech-vm/UPGRADE-STACK.md`](../infra/axiam-tech-vm/UPGRADE-STACK.md) is the guide.

```bash
./run.sh upgrade-stack --dry-run
./run.sh upgrade-stack [surrealdb|rabbitmq|vault ...]
./run.sh rollback-stack [surrealdb|rabbitmq|vault ...]
```

The versions, with digests, are in `host/stack-versions.env`. The VM records what it runs in
`~/axiam-tech/stack.env`, which wins over the versions a release names. The certified AXIAM image does not
change, but its surroundings do: note the component versions with the conformance results.

### 13.3 Backups

```bash
./run.sh backup
```

One archive with everything AXIAM needs: the database (a copy of its volume, and an export as text
beside it), a snapshot of Vault, `docker/.secrets/` without the TLS key, which can be issued again,
and `~/axiam-tech/`. Not in it: messages waiting in RabbitMQ (mail and webhooks not yet sent).

- It asks for **three shares**. A snapshot needs a root token, and this VM has none; the script
  makes a temporary one and revokes it.
- **AXIAM stops** while the database is copied and tested, so that the copy is one consistent state.
- It **tests the copy** in throwaway containers without a network: the database must show the same
  migration and the same number of rows in every table, and Vault must open with your shares and
  give the server its secrets.
- The archive ends up on your PC, in `~/axiam-infra/backups/axiam-tech/`. The VM keeps the two
  newest. Do it on a schedule you will actually keep: a backup that only exists on the VM does not
  survive the case it is for.

`./run.sh rollback <archive>` puts the **database** back on the same VM. It leaves Vault and
`docker/.secrets/` alone, and refuses an archive whose database credentials differ.

#### Rebuilding a lost VM from an archive

For a VM that is gone, with its disk. You need a new, empty VM on the same public address
(`./run.sh vm apply`), an archive that was made **with** Vault's part, and three of your five shares:

```bash
./run.sh rebuild ~/axiam-infra/backups/axiam-tech/axiam-<version>-<time>.tar
```

It installs the release the archive was made with, gets a new TLS certificate, puts the secrets,
the database and Vault's data back, and starts AXIAM. It asks for your three shares twice: to test
Vault's copy, and to unseal the real one. It refuses a VM that already holds data. Issuer, signing
key, passwords, sessions and the shares are those of the archive; everything written after it is
lost, as with a restore.

- If it stops before AXIAM starts, run it again. It removes the volumes it had begun to fill.
  If it stops later, go on with `./run.sh install --from config`.
- The server's Vault token lives for 32 days without renewal. **An archive older than that still
  holds all secrets, but the test of Vault's copy fails**, because it reads them with that token.
  There is no script for this case; so take a backup at least once a month.
- Check afterwards as after an upgrade (`infra/axiam-tech-vm/UPGRADE.md`, step 5).

Rehearsed twice in the closed test system, with 1.7.1 and with the release after it: all sign-ins,
sessions and tokens of the archive worked. Not rehearsed: a real new VM, and with it the stages
`base`, `docker` and `caddy` (O-14).

### 13.4 Snapshots of the instance

An OpenStack image of this VM contains `docker/.secrets/` **in clear** (stack credentials, the
JWT private key) and Vault's Raft data (encrypted, and safe only because the unseal shares are
not on the VM). Treat an image as a secret. Prefer the backups of §13.3 to images. If you take
one, keep it in the same project and delete it once a newer backup exists.

### 13.5 Cost control and tear-down

The port's `prevent_destroy` makes `tofu destroy` refuse on purpose: deleting the instance is
usually what you want, and releasing the public address almost never is. To stop paying for
compute while keeping the address, delete the instance only:

```bash
./run.sh vm destroy-instance
```

A later `./run.sh vm apply` recreates it on the same address; then run `./run.sh install`
again and unseal. The data volumes were on the instance's disk, so take a backup **before** you
delete it. Then use `./run.sh rebuild <archive>` (§13.3) in place of `./run.sh install`, or start clean.

To delete everything: `./run.sh dns destroy`, then remove the `prevent_destroy` line in
`tofu/vm/main.tf`, `./run.sh vm apply`, and `tofu -chdir=tofu/vm destroy`. Revoke the Cloudflare
token when you no longer need it.

---

## 14. Security notes

- **Public surface**: 80 (redirect and ACME), 443 (Caddy), 8443 (AXIAM's own rustls listener,
  IPv4). SSH only from the operator's address. Vault, RabbitMQ, SurrealDB, the gRPC listener and the
  health endpoints are bound to the loopback or the bridge, and none is routed by Caddy.
- **The rate limiters run at their shipped values**, except inside the certification window.
  This VM is not the benchmark posture: never copy `BENCH_*` or `rl=neutralized` settings here.
- **No credential is in OpenTofu, its state, cloud-init or this repository.** The OpenStack
  credentials stay in the openrc, the stack's secrets in Vault and `docker/.secrets/` on the VM,
  and the conformance keys on the operator's PC.
- **The client-CA bundle names test CAs only.** Remove the conformance CA from it when
  certification ends if no client still uses it, and never add a public root bundle (§9.2).
- **The high-security profile** (caches off, 5-minute access tokens, per-request gRPC session
  checks) is the posture certified and shown. Its throughput cost (`docs/deployment/README.md`,
  "Production profiles") is irrelevant at this traffic, and it is the posture worth demonstrating.

---

## 15. Open points

| # | Point | Who/where |
|---|---|---|
| O-1 | ~~The TLS option~~ **Let's Encrypt**, decided 2026-12-13 | done |
| O-2 | P-1 and P-2 (§3.3) are on the branch. P-2 is needed on your PC; the VM no longer needs P-1 (§9.3) | maintainer |
| O-3 | Price of the public IPv4, `perf1` disk type, flavor name spelling (§2.2) | Infomaniak Manager |
| O-4 | Port resource on `ext-net1` accepted, or fallback to a network attachment (§4.1) | first `tofu apply` |
| O-5 | Sectigo certificate from your own CSR, and its DCV methods (§7.4) | Infomaniak Manager, only for option B |
| O-6 | Hosted suite reaches 8443; plan publication and the "suite software" field (§11.1, §11.6) | first reachability plan; the Foundation's pages |
| O-7 | Whether the fee waiver covers Basic OP (`fapi-certification-submission.md` §1) | the Foundation |
| O-8 | ~~An empty `…_PER_MIN` override~~: avoided with a separate window file (§9.2) | done |
| O-9 | ~~Promote the HCL to `infra/axiam-tech-vm/`~~: done, with tests and the installer (§4, §5) | done |
| O-10 | `rpi5-prod-google-federation-guide.md` §7.3 tells you to keep running `just prod-up` after a Shamir init, and `prod-up` then exits (no `vault-init.json`). Its scoped token is also never renewed. Either `prod-up` learns a "Vault already initialised elsewhere" mode, or the guide adopts `axiam-tech-up`'s flow | maintainer |
| O-11 | Not yet run: stages `preflight`, `base`, `docker`, `caddy`, `cert` and `edge` on a real Ubuntu 24.04 VM with real DNS, and the browser-driven modules against the hosted suite | first `run.sh install`; first plan |
| O-13 | `rpi5-prod-google-federation-guide.md` §4.5 says "Caddy starts as root and reads the files before dropping" and installs the key `0600 root`. The Debian/Ubuntu `caddy` package runs Caddy as user `caddy` from the start, so it cannot read that key. On axiam.tech this stopped Caddy, and the dry-run renewal failed (2026-12-14); fixed here with the key `root:caddy 0640` in a `0755` directory (a `0750` directory then hid the certificate from the operator's `axiam-tech-up`). The Pi guide needs the same fix | maintainer |
| O-14 | `./run.sh rebuild` (§13.3) once on a real, spare VM | maintainer |
| O-12 | Port 8443 is AXIAM's own listener, so `/health`, `/ready` and `/health/jobs` answer there to anyone, although Caddy hides them on 443 (§8.4). The conformance baseline has the same shape. Decide whether `/health/jobs` should need authentication, or be bound to the loopback only | maintainer |
