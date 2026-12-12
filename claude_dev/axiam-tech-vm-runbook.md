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
  | TLS certificate | **Both options are written up** (§7). The maintainer chooses later. The rest of the runbook does not depend on the choice |

---

## 0. Summary

| | |
|---|---|
| Flavor | **`a2_ram4_disk20_perf1`**: 2 vCPU, 4 GB RAM, 20 GB local disk |
| Cost (flavor only, excl. VAT, 730 h/month) | **€6.85/month** today; **€8.45/month** from 1 January 2027 (€0.00939/h → €0.01157/h) |
| OS | Ubuntu 24.04 LTS |
| Public ports | 22 (from your address only), 80 and 443 (everyone), 8443 (everyone, IPv4 only) |
| Stack | `just prod-up` with the **high-security profile**, plus a deployment override (§9.2), plus Caddy and certbot on the host |
| Time to a working stack | About half a day, most of it DNS propagation and the Vault ceremony |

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
- DNS for `axiam.tech`: access to its zone (Infomaniak Manager if the domain is registered there).
- An account on `www.certification.openid.net`, and an **API token** from its user page, for the
  scripted runs (P-2).
- Your SSH key pair (`~/.ssh/id_ed25519.pub`).

### 3.2 Tools on your PC

OpenTofu ≥ 1.6, the OpenStack CLI (`pipx install python-openstackclient`), `ssh`, `rsync`,
`dig`, `openssl`, and an AXIAM checkout for the conformance harness (§11).

### 3.3 Two small repository changes this runbook depends on

Neither exists today. Each is a few lines, and both are worth landing upstream rather than
patching on the VM:

- **P-1: `just prod-up` takes a deployment override file.** It runs `docker compose -f
  docker/docker-compose.prod.yml …` with an explicit `-f`, which disables Compose's own override
  mechanism (`COMPOSE_FILE`, `compose.override.yml`). The VM needs one: the public 8443 port and
  the issuer settings (§9.2). Proposed: when `AXIAM_COMPOSE_OVERRIDE` is set, `prod-up` and
  `_prod-compose` append `-f "$AXIAM_COMPOSE_OVERRIDE"`. **Until it lands**, make the same
  one-line change in the VM's checkout (§9.2 shows it) and keep it visible with `git diff`.
- **P-2: the conformance harness can talk to the hosted suite.** `conformance/scripts/run-plan.sh`,
  `run-some.sh`, `register-clients.sh` and `export-evidence.py` call `SUITE_BASE_URL` with
  `curl -k` and no credential. The hosted suite's API needs `Authorization: Bearer <token>`, and it
  presents a publicly trusted certificate. Proposed: send the header when `SUITE_API_TOKEN` is
  set, and drop `-k` unless the host is `localhost.emobix.co.uk`. **Until it lands**, the plans
  can be created and run by hand in the hosted suite's web UI (§11.4), which is slower but
  produces the same evidence.

---

## 4. Provision the instance with OpenTofu

### 4.1 The module

A new root module, **`infra/axiam-tech-vm/tofu/`**, on the conventions of `infra/bench-vm/tofu/`:
provider pinned exactly, credentials only from the environment, local state outside the
repository. It differs from the benchmark VM in three ways:

- **A persistent public port.** The public address belongs to a Neutron port that outlives the
  instance (`prevent_destroy`), so rebuilding the VM does not change the address the DNS points
  at.
- **A floor on RAM** instead of a floor on vCPUs (§2.2).
- **Web ports open to everyone**, and 8443 for IPv4 only (§1.4).

`versions.tf`:

```hcl
terraform {
  required_version = ">= 1.6"
  backend "local" {}

  required_providers {
    openstack = {
      # Same exact pin as infra/bench-vm/. Bump both together, deliberately.
      source  = "terraform-provider-openstack/openstack"
      version = "3.4.0"
    }
  }
}

# No arguments: the provider reads OS_* from the sourced openrc. A credential
# in HCL or tfvars would land in the state.
provider "openstack" {}
```

`variables.tf`:

```hcl
variable "name" {
  type    = string
  default = "axiam-tech"
}

variable "flavor_name" {
  description = "Exact name from `openstack flavor list`. See the runbook §2.2."
  type        = string
  default     = "a2_ram4_disk20_perf1"
}

variable "min_ram_mib" {
  description = "Refuse smaller flavors: an OOM kill restarts Vault sealed (runbook §2.2)."
  type        = number
  default     = 4096
}

variable "image_name_regex" {
  type    = string
  default = "^Ubuntu 24\\.04"
}

variable "network_name" {
  description = "The public network (`openstack network list`); ext-net1 on Infomaniak."
  type        = string
  default     = "ext-net1"
}

variable "ssh_public_key_path" {
  type    = string
  default = "~/.ssh/id_ed25519.pub"
}

variable "ssh_allowed_cidrs" {
  description = "Your own address(es), e.g. [\"203.0.113.7/32\"]. Never 0.0.0.0/0."
  type        = list(string)

  validation {
    condition = length(var.ssh_allowed_cidrs) > 0 && alltrue([
      for c in var.ssh_allowed_cidrs : can(cidrhost(c, 0)) && c != "0.0.0.0/0" && c != "::/0"
    ])
    error_message = "ssh_allowed_cidrs needs at least one specific CIDR, and never 0.0.0.0/0 or ::/0."
  }
}
```

`main.tf`:

```hcl
data "openstack_compute_flavor_v2" "this" {
  name = var.flavor_name
}

data "openstack_images_image_v2" "ubuntu" {
  name_regex  = var.image_name_regex
  most_recent = true
}

data "openstack_networking_network_v2" "public" {
  name = var.network_name
}

resource "terraform_data" "sizing_gate" {
  input = data.openstack_compute_flavor_v2.this.ram

  lifecycle {
    precondition {
      condition     = data.openstack_compute_flavor_v2.this.ram >= var.min_ram_mib
      error_message = "Flavor ${var.flavor_name} has ${data.openstack_compute_flavor_v2.this.ram} MiB RAM; at least ${var.min_ram_mib} MiB is required (runbook §2.2)."
    }
    precondition {
      condition     = data.openstack_compute_flavor_v2.this.disk >= 20
      error_message = "Flavor ${var.flavor_name} has no 20 GB local disk; this module does not boot from a volume."
    }
  }
}

resource "openstack_compute_keypair_v2" "this" {
  name       = var.name
  public_key = trimspace(file(pathexpand(var.ssh_public_key_path)))
}

resource "openstack_networking_secgroup_v2" "this" {
  name        = "${var.name}-edge"
  description = "SSH from the operator; 80/443 from everyone; 8443 (mTLS) from everyone over IPv4 only."
}

locals {
  public_rules = {
    http_v4  = { port = 80, ethertype = "IPv4", cidr = "0.0.0.0/0" }
    http_v6  = { port = 80, ethertype = "IPv6", cidr = "::/0" }
    https_v4 = { port = 443, ethertype = "IPv4", cidr = "0.0.0.0/0" }
    https_v6 = { port = 443, ethertype = "IPv6", cidr = "::/0" }
    # IPv4 only, on purpose: runbook §1.4.
    mtls_v4 = { port = 8443, ethertype = "IPv4", cidr = "0.0.0.0/0" }
  }
}

resource "openstack_networking_secgroup_rule_v2" "public" {
  for_each = local.public_rules

  security_group_id = openstack_networking_secgroup_v2.this.id
  direction         = "ingress"
  ethertype         = each.value.ethertype
  protocol          = "tcp"
  port_range_min    = each.value.port
  port_range_max    = each.value.port
  remote_ip_prefix  = each.value.cidr
}

resource "openstack_networking_secgroup_rule_v2" "ssh" {
  for_each = toset(var.ssh_allowed_cidrs)

  security_group_id = openstack_networking_secgroup_v2.this.id
  direction         = "ingress"
  ethertype         = strcontains(each.value, ":") ? "IPv6" : "IPv4"
  protocol          = "tcp"
  port_range_min    = 22
  port_range_max    = 22
  remote_ip_prefix  = each.value
}

# The public address lives on this port, not on the instance: a rebuilt VM
# keeps it, and the DNS records of §6 never change. `tofu destroy` refuses
# while this guard is in place; that is intended (runbook §13.5).
resource "openstack_networking_port_v2" "public" {
  name               = "${var.name}-public"
  network_id         = data.openstack_networking_network_v2.public.id
  security_group_ids = [openstack_networking_secgroup_v2.this.id]
  admin_state_up     = true

  lifecycle {
    prevent_destroy = true
  }
}

resource "openstack_compute_instance_v2" "this" {
  name        = var.name
  flavor_id   = data.openstack_compute_flavor_v2.this.id
  image_id    = data.openstack_images_image_v2.ubuntu.id
  key_pair    = openstack_compute_keypair_v2.this.name
  depends_on  = [terraform_data.sizing_gate]

  network {
    port = openstack_networking_port_v2.public.id
  }

  metadata = {
    purpose = "axiam-oidf-certification-and-showcase"
  }

  # A new image would otherwise replace a running IdP on the next apply.
  lifecycle {
    ignore_changes = [image_id]
  }
}
```

`outputs.tf`:

```hcl
locals {
  ips  = openstack_networking_port_v2.public.all_fixed_ips
  ipv4 = one([for ip in local.ips : ip if !strcontains(ip, ":")])
  ipv6 = try(one([for ip in local.ips : ip if strcontains(ip, ":")]), null)
}

output "ipv4" {
  value = local.ipv4
}

output "ipv6" {
  description = "Not published in DNS for id.axiam.tech (runbook §1.4)."
  value       = local.ipv6
}

output "ssh" {
  value = "ssh ubuntu@${local.ipv4}"
}

output "dns_records" {
  description = "Create these by hand in the zone (runbook §6)."
  value = [
    "id.axiam.tech.   A     ${local.ipv4}",
    "axiam.tech.      A     ${local.ipv4}",
    "www.axiam.tech.  A     ${local.ipv4}",
  ]
}
```

`example.tfvars` (copy to `axiam-tech.auto.tfvars`, which must be gitignored; it contains no
secret):

```hcl
flavor_name       = "a2_ram4_disk20_perf1"
ssh_allowed_cidrs = ["203.0.113.7/32"]   # curl -fsS https://ifconfig.me
```

> **If Infomaniak refuses a port on `ext-net1`** (some OpenStack clouds reserve provider-network
> ports for Nova), replace the `network { port = … }` block with
> `network { uuid = data.openstack_networking_network_v2.public.id }`, attach the security group
> through `security_groups = [openstack_networking_secgroup_v2.this.name]` on the instance, and
> drop the port resource. The only cost is that a rebuilt VM gets a new address, so the DNS
> records change. Record which variant the first apply used.

### 4.2 Apply

On your PC:

```bash
source ~/Downloads/<project>-openrc.sh
```

```bash
openstack flavor list --sort-column RAM | grep -E 'a2.ram4|a1.ram2'
```

```bash
mkdir -p ~/axiam-infra/state/axiam-tech && chmod 700 ~/axiam-infra/state/axiam-tech
```

```bash
cd axiam/infra/axiam-tech-vm/tofu && tofu init -backend-config="path=$HOME/axiam-infra/state/axiam-tech/terraform.tfstate"
```

```bash
tofu plan -out=plan.bin
```

Read the plan: one key pair, one security group with 5 public rules and your SSH rule(s), one port,
one instance. Nothing else. Then apply it:

```bash
tofu apply plan.bin
```

```bash
tofu output dns_records
```

Commit the `.terraform.lock.hcl` that `init` wrote (as `infra/bench-vm/README.md` asks).

---

## 5. Order of the work

```
 §4 tofu apply ─▶ §6 DNS ─▶ §8 host ─▶ §7 certificate ─▶ §8.4 Caddy ─▶ §9 stack + Vault ─▶ §10 verify
                                                                                          │
                       ┌──────────────────────────────────────────────────────────────────┘
                       ▼
     §11 certification window (rate limits raised) ─▶ §11.7 revert ─▶ §12 showcase ─▶ §13 operations
```

§7 and §8 are interleaved because certbot runs on the host before Caddy can start.

---

## 6. DNS

In the `axiam.tech` zone, create the records `tofu output dns_records` printed, with a short TTL
(300 s) until §10 passes, then raise it:

| Name | Type | Value | Why |
|---|---|---|---|
| `id.axiam.tech` | A | the VM's IPv4 | The issuer, and the 8443 back channel |
| `axiam.tech`, `www.axiam.tech` | A | the VM's IPv4 | Redirect to the website (optional) |
| `id.axiam.tech` | **no AAAA** | none | §1.4. Clients that would try IPv6 on 8443 would find no listener |
| `axiam.tech` | CAA | `0 issue "letsencrypt.org"` **or** `0 issue "sectigo.com"` | Only the CA you chose may issue for the domain (§7). Add `0 iodef "mailto:<maintainer contact>"` |

Check propagation from outside before any certificate request; Let's Encrypt rate-limits failed
validations:

```bash
dig +short A id.axiam.tech @1.1.1.1; dig +short AAAA id.axiam.tech @1.1.1.1; dig +short CAA axiam.tech @1.1.1.1
```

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

### 7.2 Option A: Let's Encrypt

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

# 1. Caddy (starts as root, reads before dropping privileges).
install -m 0644 "$FULLCHAIN" /etc/axiam/tls/fullchain.pem
install -m 0600 "$KEY"       /etc/axiam/tls/privkey.pem
systemctl reload caddy 2>/dev/null || true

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

```bash
sudo tee /etc/caddy/Caddyfile >/dev/null <<'EOF'
{
	auto_https off
	admin localhost:2019
}

http://id.axiam.tech, http://axiam.tech, http://www.axiam.tech {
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
	redir https://ilpanich.github.io/axiam/ 302
}

https://id.axiam.tech {
	import axiam_tls
	encode zstd gzip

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

### 9.1 The checkout, at the release tag

Deploy a **release**, never a branch: the certification is of a digest-pinned image
(`fapi-certification-submission.md`, Step 1).

```bash
git clone https://github.com/ilpanich/axiam.git ~/axiam && cd ~/axiam && git checkout --detach v1.5.6 && git verify-tag v1.5.6
```

`git verify-tag` needs the maintainer's public key in your keyring. Import it first if the command
says so. Do not skip the check.

### 9.2 The deployment override

**P-1 in place** (§3.3), or, until it lands, the same change made locally in the checkout. In
`justfile`, on the line in `prod-up` that starts the stack, change
`docker compose -f docker/docker-compose.prod.yml up -d` to:

```bash
docker compose -f docker/docker-compose.prod.yml ${AXIAM_COMPOSE_OVERRIDE:+-f "$AXIAM_COMPOSE_OVERRIDE"} up -d
```

`git diff` must show exactly that one line. Then write the override, **outside** the checkout so a
`git checkout` of the next release cannot clobber it:

```bash
mkdir -p ~/axiam-tech && cat > ~/axiam-tech/compose.override.yml <<'EOF'
# axiam.tech: what differs from docker/docker-compose.prod.yml + prod-security.env.
# Every value is argued in claude_dev/axiam-tech-vm-runbook.md.
services:
  axiam-server:
    ports:
      # The mTLS back channel (§1.2). IPv4 only (§1.4). Same listener as :8090.
      - "0.0.0.0:8443:8090"
    environment:
      AXIAM__AUTH__JWT_ISSUER: "https://id.axiam.tech"
      AXIAM__AUTH__OAUTH2_ISSUER_URL: "https://id.axiam.tech"
      # RFC 8705 §5: certificate clients are sent here.
      AXIAM__AUTH__OAUTH2_MTLS_BASE_URL: "https://id.axiam.tech:8443"
      # The certification tenant (§11.2). Empty until it exists.
      AXIAM__AUTH__OAUTH2_DEFAULT_TENANT_ID: "${AXIAM_CERT_TENANT_ID:-}"
      # Client certificates for tls_client_auth chain to this bundle; the
      # self-signed variant needs none (optional_self_signed).
      AXIAM__SERVER__TLS__CLIENT_CA_PATH: "/etc/axiam/server-tls/client-ca.pem"
      # Raised only inside the certification window (§11.3); defaults otherwise.
      AXIAM__RATE_LIMIT__LOGIN_PER_MIN: "${AXIAM_LOGIN_PER_MIN:-}"
      AXIAM__RATE_LIMIT__END_SESSION_PER_MIN: "${AXIAM_END_SESSION_PER_MIN:-}"
EOF
```

> **Check before relying on it:** that an **empty** `AXIAM__RATE_LIMIT__…_PER_MIN` reads as "use the
> default" and does not stop the boot. If the server refuses it, delete the two lines outside the
> certification window instead of leaving them empty.

The client-CA file must exist and parse when `CLIENT_AUTH` is not `off`. Until §11.2 brings the
conformance CA, use AXIAM's own organization CA once you have one, or the CA that
`scripts/gen-server-tls.sh` creates (§9.3). A file that names a CA you do not use costs nothing.
Never point it at a public root bundle: every certificate any public CA ever issued would then
pass the handshake.

### 9.3 The bring-up script

It reproduces `just prod-up-security` with three differences: the leaf is the public certificate
of §7 rather than a private one; `TRUSTED_PROXIES` names the gateway alone (§1.4); and the native
listener accepts client certificates (`optional_self_signed`).

```bash
cat > ~/axiam-tech/up.sh <<'EOF'
#!/usr/bin/env bash
# Bring up (or re-apply) the axiam.tech stack. Vault must be unsealed (§9.4).
set -euo pipefail
cd "$HOME/axiam"

export AXIAM_IMAGE_TAG="1.5.6"
export AXIAM_PROD_PROFILE="security"
export AXIAM_COMPOSE_OVERRIDE="$HOME/axiam-tech/compose.override.yml"
source "$HOME/axiam-tech/window.env" 2>/dev/null || true   # §11.3, absent outside it

# The server terminates TLS 1.3 with the leaf of §7 (installed by axiam-install-cert).
export AXIAM_TLS_ENABLED="true"
export AXIAM_TLS_CLIENT_AUTH="optional_self_signed"
export AXIAM_BACKEND_ORIGIN="https://axiam-server:8090"
export AXIAM_BACKEND_SNI="id.axiam.tech"     # public leaf: verified against system roots

# One appending proxy (Caddy), reaching the server from the network gateway only.
export AXIAM__RATE_LIMIT__TRUSTED_HOPS="0"
export AXIAM_TRUSTED_PROXIES="172.28.80.1/32"

# Passkeys bind to the RP ID for good: changing it later invalidates every one.
export AXIAM_WEBAUTHN_RP_ID="axiam.tech"
export AXIAM_WEBAUTHN_RP_ORIGIN="https://id.axiam.tech"
export AXIAM_BOOTSTRAP_ADMIN_EMAIL="<maintainer contact>"

# prod-security.env points the gRPC listener at the same pair; it stays bound
# to the loopback (not published), as in the reference deployment.
test -s docker/.secrets/server-tls/fullchain.pem || { echo "run axiam-install-cert first (§7.3)" >&2; exit 1; }
test -s docker/.secrets/server-tls/client-ca.pem || { echo "client-ca.pem missing (§9.2)" >&2; exit 1; }

exec just prod-up
EOF
chmod 700 ~/axiam-tech/up.sh
```

Two consequences of not calling `prod-up-security`:

- `scripts/gen-server-tls.sh` does not run, so no private server CA is created. If you want one
  as a placeholder `client-ca.pem` until §11.2, run `bash scripts/gen-server-tls.sh` once and copy
  its `ca.pem`. It skips existing material and never rotates silently.
- `AXIAM_BACKEND_CA` keeps its default, the system bundle, which verifies the public leaf.

### 9.4 Vault, with a manual Shamir unseal

`just prod-up` writes one unseal key next to the sealed data (`docker/.secrets/vault-init.json`).
That is no seal at all, and the decision for this VM was a real one.

1. Run `~/axiam-tech/up.sh` once, so `prod-up` mints the stack credentials, the broker and Vault
   listener certificates and the JWT key pair, and seeds Vault.
2. Then follow **[`rpi5-prod-google-federation-guide.md`](rpi5-prod-google-federation-guide.md)
   §7.2–§7.5** exactly: start clean, `vault operator init -key-shares=5 -key-threshold=3`, KV v2,
   the read-only `axiam` policy, a scoped non-root token, the proof of that scope, and the backup.
   Read its §7.1 table first: it is the reason the decision here is "manual". Every command applies
   unchanged on this VM (the container names are the same).
3. Distribute the five shares to places that do not fail together. **None of them goes on the VM,
   in its snapshots, or next to the root token.** Then revoke the root token.
4. Write down, in the operator notes: *"axiam.tech runs a manually unsealed Vault. Every Vault
   restart (reboot, Docker upgrade, OOM kill) needs three shares and a human."*

**After any restart of Vault**, the order is: unseal 3 times, then re-run `up.sh`. Docker does not
re-evaluate `depends_on: service_healthy` on restart, so the server will have crash-looped while
Vault was sealed.

```bash
docker exec -e VAULT_ADDR=https://127.0.0.1:8200 -e VAULT_CACERT=/vault/tls/ca.pem -it axiam-vault vault operator unseal
```

(Check the in-container CA path once against `docker/docker-compose.prod.yml`'s Vault volume.)

### 9.5 Start on boot

The unit brings the stack up; it cannot unseal Vault. After a reboot the server waits, unhealthy,
until you unseal and run `up.sh` again. That is the cost of the decision in §9.4.

```bash
sudo tee /etc/systemd/system/axiam-stack.service >/dev/null <<'EOF'
[Unit]
Description=AXIAM stack (axiam.tech). Vault starts SEALED: unseal, then re-run up.sh.
After=docker.service network-online.target
Requires=docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
User=ubuntu
WorkingDirectory=/home/ubuntu/axiam
ExecStart=/home/ubuntu/axiam-tech/up.sh

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload && sudo systemctl enable axiam-stack.service
```

### 9.6 First-run bootstrap

Follow the Pi guide's §9 (`POST /api/v1/admin/bootstrap`, fail-closed on
`AXIAM_BOOTSTRAP_ADMIN_EMAIL` or the setup token), against `https://id.axiam.tech`. Then, in the
console: enrol a passkey or TOTP for the admin **before** anything else is public, and record the
organization and tenant slugs.

---

## 10. Verify, hop by hop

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

### 11.1 What changes compared with the local runs

The plans, the client registration and the judgement rules stay exactly as in
`fapi-conformance-runbook.md`. What changes is where things are:

| | Local runs (2026-09-xx baseline) | This VM |
|---|---|---|
| Suite | pinned image (`conformance/suite.env`) on the same host | `www.certification.openid.net`, the version the hosted suite runs **on the day**, recorded from its UI |
| `AXIAM_ISSUER` | `https://host.docker.internal:<front door>` | `https://id.axiam.tech` |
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

1. Create a **dedicated** organization and tenant for certification (for example `oidf` /
   `certification`) in the console. Keep it separate from any showcase tenant (§12) and change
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
   `AXIAM_MTLS_BASE_URL=https://id.axiam.tech:8443`, `AXIAM_TENANT_ID`, `AXIAM_ORG_SLUG`,
   `AXIAM_TENANT_SLUG`, `SUITE_BASE_URL=https://www.certification.openid.net` and, with P-2,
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
cat > ~/axiam-tech/window.env <<'EOF'
# The certification window (runbook §11.3). Delete this file when the runs end (§11.7).
export AXIAM_CERT_TENANT_ID="<certification tenant UUID>"
export AXIAM_LOGIN_PER_MIN=600
export AXIAM_END_SESSION_PER_MIN=600
EOF
```

```bash
~/axiam-tech/up.sh
```

`up.sh` re-applies the configuration. Compose recreates `axiam-server` only, and Vault keeps
running and stays unsealed. A recreated server re-reads its secrets from Vault, which is why Vault
must be unsealed before running it.

`AXIAM__AUTH__OAUTH2_DEFAULT_TENANT_ID` makes the **bare** discovery document name the
certification tenant, which is the shape an OP is certified as: one issuer, one tenant. It is not a
fallback for requests (`crates/axiam-auth/src/config.rs`), so it stays in place after the window
(§11.7).

### 11.4 Running the plans

With P-2: `just conformance-run` (the three FAPI variants) and `just conformance-run-basic`, as in
the conformance runbook, then the interactive modules. `just conformance-report` renders the
results.

Without P-2, in the hosted UI: **Create a new test plan** → choose the plan → paste the JSON that
`conformance/scripts/render-plan.sh` renders for each of the four plan files
(`conformance/plans/`), with the variant block of `fapi-certification-submission.md` §1 → **Run all
tests**. Complete each interactive module in the browser the suite opens. That browser is the one
the certification evidence shows, so use a clean profile.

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
cosign verify ghcr.io/ilpanich/axiam/server@<digest> --certificate-identity-regexp 'https://github.com/ilpanich/axiam/.github/workflows/release.yml@.*' --certificate-oidc-issuer https://token.actions.githubusercontent.com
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

First make the tenant permanent: add the line `export AXIAM_CERT_TENANT_ID="<uuid>"` to `up.sh`,
above `exec just prod-up`, so discovery keeps describing the certified tenant. Then drop the window
and re-apply, which returns the two limits to their defaults:

```bash
rm ~/axiam-tech/window.env && ~/axiam-tech/up.sh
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
| Server container restart, `up.sh` re-apply | Vault untouched | nothing |
| Vault container restart, Docker restart, VM reboot, OOM kill of Vault | Vault **sealed**, server unhealthy | unseal ×3 (§9.4), then `up.sh` |
| Certificate renewal | `SIGHUP`; the next handshake uses the new leaf | check the reload line in the logs after the first one (§7.2) |

An external uptime check on `https://id.axiam.tech/.well-known/openid-configuration` (any free
monitor) is the cheapest way to learn about a sealed Vault before a visitor does.

### 13.2 Upgrading AXIAM

On the VM: fetch the new tag, `git verify-tag`, re-apply the one line of P-1 if it has not landed
upstream yet, change `AXIAM_IMAGE_TAG` in `up.sh`, run `up.sh`. Read the release's upgrade notes
first (`claude_dev/release-*-upgrade-notes.md`, `docs/deployment/README.md`, "Upgrading…").
**A release that touches the OAuth2/OIDC surface triggers a re-run of the plans** against the new
digest (the re-certification commitment in the §X5.4 letter).

Docker and containerd upgrades, which unattended-upgrades skips (§8.1): in a window, `apt-get
upgrade` them, then unseal and run `up.sh`.

### 13.3 Backups

- Vault: `vault operator raft snapshot save`, as in the Pi guide's §7.5 (consistent while running).
- SurrealDB: the export procedure of `docs/deployment/README.md`, "Storage engine".
- `docker/.secrets/` (stack credentials, JWT keys, broker and Vault TLS) and `~/axiam-tech/`.

Pull them off the VM to your PC (`rsync` over SSH) on a schedule you will actually keep. A backup
that only exists on the VM does not survive the case it is for.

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
tofu destroy -target=openstack_compute_instance_v2.this
```

To delete everything, remove the `prevent_destroy` line, `tofu apply`, then `tofu destroy`, then
delete the DNS records.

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
| O-1 | The TLS option, A or B (§7.1) | maintainer |
| O-2 | P-1 and P-2 (§3.3): land upstream, or keep the local edit and the manual hosted runs | maintainer; both are small and can be prepared on request |
| O-3 | Price of the public IPv4, `perf1` disk type, flavor name spelling (§2.2) | Infomaniak Manager |
| O-4 | Port resource on `ext-net1` accepted, or fallback to a network attachment (§4.1) | first `tofu apply` |
| O-5 | Sectigo certificate from your own CSR, and its DCV methods (§7.4) | Infomaniak Manager, only for option B |
| O-6 | Hosted suite reaches 8443; plan publication and the "suite software" field (§11.1, §11.6) | first reachability plan; the Foundation's pages |
| O-7 | Whether the fee waiver covers Basic OP (`fapi-certification-submission.md` §1) | the Foundation |
| O-8 | An empty `…_PER_MIN` override reads as the default (§9.2) | first `up.sh` |
| O-9 | Promote §4.1's HCL to `infra/axiam-tech-vm/` with offline `tofu test`s, as `infra/bench-vm/` has | on request |
