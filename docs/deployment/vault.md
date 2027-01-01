# Secrets and HashiCorp Vault

AXIAM holds ten long-lived secrets. Two of them — the JWT signing key and the
OPAQUE setup key — are the difference between "an attacker read your database"
and "an attacker owns your identity provider".

This document covers where they come from, how to run Vault for them, what has
to be done by hand, and what to use instead if you are not a Vault shop.

---

## 1. What AXIAM needs, and what it does not care about

AXIAM's requirement is small and worth stating before any of the setup below,
because most of that setup is convenience:

> A KV v2 secret at `<mount>/<path>` whose fields are named after the constants
> in `crates/axiam-core/src/secrets.rs`.

That is all. AXIAM does not care who runs Vault, whether it is HA, or how it is
unsealed. If your organisation already runs Vault, point
`AXIAM__AUTH__VAULT_ADDR` at it, create the policy in §5, and skip everything
else here.

### The secrets

| Field | Shape | What losing it costs |
|---|---|---|
| `opaque_setup_key` | 32-byte hex | **A password reset for every user in every tenant.** It encrypts each tenant's OPRF seed; without it no OPAQUE record can be opened. |
| `jwt_private_key_pem` | Ed25519 PEM | **Total compromise.** Whoever holds it can mint a token for any principal in any tenant. |
| `pki_encryption_key` | 32-byte hex | **CA compromise.** It encrypts CA private keys at rest *under database custody*; a leak lets an attacker issue certificates every mTLS client trusts. CAs whose keys are in Vault do not depend on it — see [CA key custody](../pki/README.md#ca-key-custody). Still needed to open any CA created before you switched. |
| `auth_pepper` | text | Every stored password hash and client secret stops verifying if it is lost, or replaced without `auth_pepper_previous`; a leak makes offline attack on stolen hashes cheaper. |
| `auth_pepper_previous` | text | **Optional** — only during a rotation of `auth_pepper`. Passwords and client secrets not yet rewritten stop verifying. Never minted; `just vault-seed` keeps it when it is there. |
| `opaque_session_key` | 32-byte hex | In-flight OPAQUE exchanges (120 s) are invalidated. Cheap to rotate — deliberately separate from the setup key for exactly this reason. |
| `mfa_encryption_key` | 32-byte hex | Stored TOTP secrets become undecryptable. |
| `federation_encryption_key` | 32-byte hex | Stored IdP client secrets become undecryptable. |
| `email_encryption_key` | 32-byte hex | Stored SMTP and mail API credentials and GDPR export files become undecryptable. |
| `directory_encryption_key` | 32-byte hex | **Optional** — only needed for the LDAP / Active Directory identity source. Stored directory bind secrets become undecryptable and must be re-entered (the directory itself is untouched). Absent, the directory feature is unavailable and the server still starts. |
| `<key>_previous` | 32-byte hex | **Optional**, for the `*_encryption_key` fields, `opaque_setup_key` and `opaque_session_key`, only while [that key is being changed](README.md#changing-an-encryption-key). Removed too early, what was still sealed with it can no longer be opened. Never minted; `just vault-seed` keeps it. |
| `gdpr_pseudonym_pepper` | 32-byte hex | Existing audit pseudonyms stop linking to new ones; the audit trail breaks. |
| `amqp_signing_key` | 32-byte hex | AMQP message signing is mandatory and has no unsigned path, so a release build **refuses to start** without it. Rotating it needs producers and consumers moved together. |
| `jwt_public_key_pem` | Ed25519 or P-384 PEM | Not secret, but a mismatched pair is a confusing outage. The server refuses to start with one. |
| `jwt_second_private_key_pem`, `jwt_second_public_key_pem` | PEM pair of the other algorithm | **Optional**, to [sign with ES384](README.md#signing-with-es384) beside EdDSA. Clients that registered its algorithm get no tokens. Never minted; `just vault-seed` keeps it. |
| `jwt_next_public_keys_pem` | Public PEM, one or more | **Optional**, only during a [rollover](README.md#rotating-the-jwt-signing-key). Replicas reject the tokens of the next key. Never minted; `just vault-seed` keeps it. |
| `jwt_previous_public_keys_pem` | Public PEM, one or more | **Optional**, only during a rollover. Tokens signed by the old key stop verifying. Never minted; `just vault-seed` keeps it. |
| `audit_signing_key_pem` | P-384 private PEM | Signs the [audit log](README.md#signed-audit-log). `just vault-seed` mints it, also into a Vault seeded by an earlier release; without it the server starts and signs nothing. Whoever holds it and the datastore can sign a changed log. |
| `audit_previous_public_keys_pem` | Public PEM, one or more | **Optional**, after the audit key was replaced. Batches signed by the old key no longer verify. Never minted; `just vault-seed` keeps it. |

`just vault-status` prints which of these your Vault holds — presence only,
never values.

#### The datastore and broker credentials (T-132's follow-up)

Three more, and they behave differently enough to be worth their own table:

| Field | Shape | Environment fallback |
|---|---|---|
| `db_username` | text | `AXIAM__DB__USERNAME` |
| `db_password` | text | `AXIAM__DB__PASSWORD` |
| `amqp_url` | `amqps://user:pass@host:5671/vhost` | `AXIAM__AMQP__URL` |

Until 1.0.0-beta13 these were the one class of secret that **had** to be in the
container spec, whatever provider you configured. They were read by the
configuration loader before any provider existed, so a deployment that put
every key in Vault still had its datastore password in the pod spec — which is
the exact sentence T-132 was closed on. They are now fetched from the provider,
in the same round trip as everything above, and the Vault token becomes the
only credential your manifest has to carry.

Three things about them:

- **The environment variables stay, permanently.** `env` is a supported
  provider kind — a single-node deployment, the dev Compose file and the E2E
  stack all use it deliberately — so deprecating the variables would deprecate
  the provider that reads them.
- **A WARN, in one case only.** If you configure a *non-`env`* provider and a
  value still arrives from the environment, the server logs one `WARN` at boot
  naming the variable. That is the case where you believe something untrue.
  Under `env` there is nothing to warn about.
- **They are never minted.** See below.

`just vault-status` reports their presence too, and an absence is not the
failure an absent `jwt_private_key_pem` is — the server falls back and says so.

### Seeding them

`just vault-seed` mints every **key** above that is missing and leaves every one
that is present alone. If nothing is missing it writes nothing, so a re-run adds
no KV version. If the latest version of the secret was deleted (`vault kv
delete`), it stops instead of minting new keys: restore the version with `vault
kv undelete`, or, only where there is no data to keep, remove the secret for
good with `vault kv metadata delete`.

**The three credentials are never minted**, and the difference is the point. A
256-bit key is meaningful only to AXIAM, so inventing one for an empty slot is
exactly what seeding is for. A datastore password has to match what SurrealDB
was configured with, and a broker URL has to name a broker that exists;
inventing either gives you a Vault that looks configured and a server that
cannot connect — strictly worse than an empty slot you were told about. So they
are seeded only from the environment, when you supply them, and an existing
value in Vault always wins over one in your shell: rotating the datastore
password in Vault and then re-running the seeder with a stale variable must not
silently undo the rotation (T-231).

#### The policy needs no change

`docker/vault/axiam-policy.hcl` already grants `read` on `secret/data/axiam`,
and the three new fields live in that same KV entry. The policy is path-based,
not field-based, so nothing was added — worth stating, because "add the new
secrets to the policy" is the reasonable first assumption and following it
would mean editing a file that did not need editing. It targets whatever Vault you point it at:

```sh
export VAULT_ADDR=https://vault.internal:8200
export VAULT_TOKEN=<a token with create/update on the KV path>
export VAULT_CACERT=/etc/ssl/certs/your-ca.pem   # recommended
just vault-seed
```

Everything is generated from a CSPRNG — `secrets.token_hex(32)` for the keys,
`secrets.token_urlsafe(48)` for the pepper, and `openssl genpkey -algorithm
ed25519` for the signing keypair, which is piped between processes and **never
written to disk**.

The idempotence is not politeness. Re-running the seeder is something you will
do — after adding a key, after a restore, by accident — and regenerating
`opaque_setup_key` costs a password reset for every user in every tenant while
regenerating `jwt_private_key_pem` invalidates every token in flight. An
existing value is always preserved. The one deliberate exception is a keypair
you supply explicitly through `JWT_PRIVATE_KEY_PEM` / `JWT_PUBLIC_KEY_PEM`,
which is how `just prod-up` moves the pair it generated on disk into Vault.

**X.509 material is not seeded here, and that is deliberate.** The broker's
AMQPS certificate reaches the server as a *file path*
(`AXIAM__AMQP__TLS__CA_CERT_PATH`), mounted into a container that cannot read
Vault; and Vault cannot hold the certificate that fronts Vault. `just tls-certs`
generates both, idempotently.

Organization **CA signing keys** are a third case, and they *can* live in Vault
— but not seeded here, because there is nothing to seed. They are created at
runtime, one per CA, and AXIAM writes them itself under a prefix you configure.
Nothing about them is known at deployment time, so the seeder has no work to do.
See [CA key custody](../pki/README.md#ca-key-custody) for how to turn it on and
what policy the token needs. The certificates themselves stay in the database:
they are public, and a second copy in Vault would be a second source of truth
for something the database already owns.

---

## 2. Choosing a provider

`AXIAM__AUTH__SECRET_PROVIDER` selects one. An unknown value is **refused at
startup** rather than falling back, because a typo silently reverting to `env`
presents as "OPAQUE stopped working" with nothing in the logs explaining why.

| Value | Use it when | Honest assessment |
|---|---|---|
| `env` (default) | Development, and any deployment not yet ready to run a KMS. | Simple and universal. Puts the setup key in your pod spec, your Compose file, your CI variables and `/proc/<pid>/environ`. |
| `file` | Your platform mounts secrets as files: Docker secrets, Kubernetes `Secret` volumes, Vault Agent Injector, External Secrets, the AWS/GCP CSI drivers. | **Not a security improvement over `env`** — same trust boundary. It exists because it is the shape those tools produce. |
| `vault` | Production. | The key never enters a container spec, a Compose file, a CI variable or a shell history. Access is authenticated per workload, audited, and revocable *after the fact*. Rotation is a write rather than a redeploy. |

### What none of them do

The key must reach the AXIAM process to decrypt anything, so **none of these
defends against a compromised application server.** Vault defends against the
ways keys actually leak — a config file in git, an over-shared CI variable, a
`kubectl describe pod`, a backup of an orchestrator's etcd — not against an
attacker with code execution on the server.

The construction that *would* is envelope encryption against a Transit-style
API where the plaintext key never leaves the KMS, at the cost of a network round
trip per seal and open. AXIAM's `SecretProvider` trait is the place to add it,
and doing so requires no change to any authentication code.

### Why the seeds are in the database

A reasonable question, and the answer is that only the *ciphertext* is:
`opaque_server_setup` rows are AES-256-GCM, and the key comes from the provider
above. Moving the seeds to a file on the server volume would put them on the
same side of the trust boundary as the key, break replicas (a tenant created on
one would be unopenable on another), lose transactionality with the credential
rows, and turn a lost volume into total tenant lockout. See
[`claude_dev/opaque-design.md`](../../claude_dev/opaque-design.md) for the full
argument.

---

## 3. Local development

Vault is **optional** locally and off by default.

```bash
just dev-up      # SurrealDB + RabbitMQ. No Vault; provider stays `env`.
just vault-up    # Adds a dev-mode Vault and seeds every secret into it.
just vault-status
```

`just vault-up` prints the three exports that switch your local server over.

Dev-mode Vault is in-memory, starts unsealed, listens on plain HTTP and uses a
fixed root token. Every one of those is wrong for production — which is the
point: it removes the unseal ceremony from your edit-compile-run loop.

---

## 4. The Compose stack

Vault is **mandatory** here and `just prod-up` does the whole ceremony:
generates TLS material, starts Vault, initialises it, unseals it, seeds the
secrets, then starts the server.

```bash
just prod-up
```

It runs **Raft (integrated) storage** and gives the server a **token scoped to
`secret/axiam`** — read-only on the deployment's startup secrets, and able to
write only under `secret/axiam/ca-keys/` — not the root token. The same two
things §5 asks a production deployment for, and applied from the same file
(`docker/vault/axiam-policy.hcl`), so that the local stack and the documented
ceremony cannot quietly drift apart. Seeding uses its own credential, because
the seeding token and the serving token were never the same thing (§5.4).

Exactly **one** thing about this stack is deliberately not production, and it is
the important one:

> **The unseal key is written to `docker/.secrets/vault-init.json`** — the same
> disk as the sealed data. That is not Shamir's scheme with the shares stored
> badly; it is no seal at all, and anyone who can read the disk can unseal. It
> exists so a local stack survives `docker compose restart` without a human.
> **Never do this on a real deployment**, and do not automate it and call the
> problem solved: configure auto-unseal (§5.3) instead.

`just prod-clean` removes that file along with the volume it describes.

One implementation detail is worth knowing before you read `docker ps` and
wonder: a second, short-lived container — `axiam-vault-data-perms` — runs
immediately before Vault and exits. `hashicorp/vault` runs as the unprivileged
`vault` user and the image does not contain `/vault/data`, so Docker creates
that path itself when the Raft volume is first mounted, owned by `root`. Vault
cannot write its bolt file into a root-owned directory and fails to start (§8).
That container hands the directory over and does nothing else; it is the Compose
equivalent of the `fsGroup: 1000` that `k8s/vault/statefulset.yml` relies on.

### 4.1 Migrating a stack that predates Raft

Earlier revisions of `docker/vault/vault.hcl` used the `file` backend at
`/vault/file`. The current file uses Raft at `/vault/data` **on a new named
volume**, so an existing stack is left completely intact rather than pointed at
silently — Raft would refuse to start on a `file` directory, which is a
confusing failure rather than a migration.

Two ways forward:

* **Re-seed** a fresh Vault (`just prod-clean && just prod-up`). Simplest, and
  correct for a local stack — but it mints a **new OPAQUE setup key**, which
  means every OPAQUE-registered user must reset their password. Read that
  sentence twice before running it against anything with real users.
* **Migrate** with `vault operator migrate` from the old directory to the new
  one, following [HashiCorp's storage-migration
  guide](https://developer.hashicorp.com/vault/docs/commands/operator/migrate).
  Take a copy of both volumes first.

`k8s/vault/statefulset.yml` changed the same way, and its PVC mount path moved
with it; the same two options apply.

---

## 5. Production: what you must do by hand

The manifests in `k8s/vault/` deploy a single-node Vault with Raft storage —
production-*shaped*, not production-*ready*, the gap being auto-unseal (§5.3). Most teams should run
[HashiCorp's Helm chart](https://github.com/hashicorp/vault-helm) with Raft and
3–5 replicas instead, or use an existing Vault. Either way, the steps below are
what AXIAM needs and none of them can be automated safely.

### 5.1 TLS

Vault's listener must be TLS. The token AXIAM presents on every fetch is a
bearer credential for the setup key; over plaintext, anything on the pod network
can take it.

Provide a certificate for `vault.axiam.svc.cluster.local` as a Secret named
`vault-tls` with `tls.crt` and `tls.key`. With cert-manager:

```yaml
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: vault-tls
  namespace: axiam
spec:
  secretName: vault-tls
  issuerRef: { name: your-issuer, kind: ClusterIssuer }
  dnsNames:
    - vault.axiam.svc.cluster.local
    - vault
```

Then tell AXIAM which CA to trust. `AXIAM__AUTH__VAULT_CA_CERT_PATH` points at a
PEM bundle mounted into the server; it is **additive**, so a Vault behind a
publicly-trusted certificate needs nothing and can leave it unset:

```yaml
env:
  - name: AXIAM__AUTH__VAULT_CA_CERT_PATH
    value: /etc/axiam/vault-tls/ca.pem
```

This is not optional detail for a private issuer. The server's HTTP client is
built on rustls with its trust anchors compiled in, so there is no
`SSL_CERT_FILE` or system trust store to drop a certificate into — an unnamed CA
fails at the handshake, and the startup panic reports only "error sending
request", which points at the network rather than at trust.

### 5.2 Initialise — once, and never again

```bash
kubectl exec -n axiam vault-0 -- vault operator init \
    -key-shares=5 -key-threshold=3 -format=json
```

**This output is printed once and cannot be recovered.** It contains five unseal
key shares and a root token.

- Give each share to a **different person**. Three of the five must cooperate to
  unseal, which is the entire point of Shamir's scheme — do not put all five in
  one password manager, and do not put them in the same place as the root token.
- The root token should be used for §5.3 and §5.4 and then **revoked**:
  `vault token revoke <root-token>`. Generate a new one with
  `vault operator generate-root` on the rare occasions you need it.

### 5.3 Configure auto-unseal — do this before you go live

Without it, every restart — a node drain, an upgrade, an OOM kill — leaves Vault
sealed and AXIAM unable to start, until three people are woken up. This is the
single most important production step and the one most often deferred.

Uncomment the appropriate `seal` block in `k8s/vault/statefulset.yml` (or
`docker/vault/vault.hcl`, which carries the same set commented):

```hcl
seal "awskms" {
  region     = "eu-west-1"
  kms_key_id = "arn:aws:kms:eu-west-1:123456789012:key/abcd-..."
}
```

Then migrate: `vault operator unseal -migrate` (three shares), once.

#### If you have no cloud KMS

Every Vault OSS seal type needs something outside the box. The honest options,
including for a home lab or an air-gapped site:

| Seal | What it needs | Notes |
|---|---|---|
| `gcpckms` | GCP Cloud KMS | **~$0.06 per key per month.** The cheapest real answer by an order of magnitude, and it works fine from a home connection — the only cloud footprint is one key. |
| `awskms` | AWS KMS | ~$1 per key per month. Same shape. |
| `azurekeyvault` | Azure Key Vault | Same shape. |
| `transit` | A **second** Vault, elsewhere, already unsealed | Good if you already run one. A second Vault on the *same* host solves nothing — it needs unsealing too. |
| `pkcs11` | An HSM **and a Vault Enterprise licence** | Not available on the open-source binary. Vault OSS cannot auto-unseal from a TPM, whatever hardware the machine has. |

A script that unseals from shares stored on the machine is **not** auto-unseal:
it removes the seal rather than automating it, and it is strictly worse than
Shamir because the shares are now in one place and that place is the one an
attacker already has.

If none of the above is acceptable, that is a legitimate decision — but the
resulting deployment is one where **every restart needs a human with three
shares**, and it should be described that way in your runbook rather than as
production.

**`just vault-status` now says which one you are running.** AXIAM cannot
configure auto-unseal for you — everything above needs a cloud KMS, a second
Vault, or an Enterprise licence — but since beta12 it stops being silent about
the answer. The report gains a **Seal** section reading
`sys/seal-status` (unauthenticated, so it answers even when your token is wrong
and even when the Vault is sealed):

```
  seal (T-216):
    SHAMIR    no auto-unseal; every restart needs 3 of 5 key share(s),
              entered by a human before AXIAM can serve a single login.
              Not production. docs/deployment/vault.md §5.3 has the option
              table — GCP Cloud KMS at roughly $0.06 per key per month is
              the cheapest real answer.
```

Any auto-unseal type from the table above reads `OK` instead. A Vault that is
**sealed right now** gets its own separate line, because that is a state
somebody is about to fix, not a statement about which seal is configured — and
conflating the two would train an operator to ignore both. A `sys/seal-status`
request that fails reports `unknown`, never `OK`: a check that could not reach
Vault has learned nothing, and reporting the absence of bad news as good news is
the failure this exists to remove.

This is a **check, not a seal**. T-216 stays open; what changes is that its gap
is now something a smoke test can assert on rather than something a runbook
merely claims.

### 5.4 Enable KV v2 and create AXIAM's policy

The policy lives in [`docker/vault/axiam-policy.hcl`](../../docker/vault/axiam-policy.hcl)
so that the file quoted here, the file `just prod-up` applies, and the file the
server is actually checked against are one file:

```bash
vault secrets enable -path=secret -version=2 kv

VAULT_ADDR=https://vault.example:8200 VAULT_TOKEN=<root> \
    scripts/vault-policy.sh          # or: vault policy write axiam docker/vault/axiam-policy.hcl
```

It grants two different things, and the difference is the point:

```hcl
# The deployment's fixed startup secrets. READ ONLY — the server reads this path
# once at boot and never writes it. A leaked AXIAM token must not be a key to
# the rest of your Vault, nor a way to REPLACE the JWT signing key.
path "secret/data/axiam"     { capabilities = ["read"] }
path "secret/metadata/axiam" { capabilities = ["read"] }

# Organization CA signing keys, written at runtime — one secret per CA. Nothing
# here is known at deployment time, so nothing is seeded; AXIAM creates each
# secret itself when a CA is generated and deletes it on revocation.
path "secret/data/axiam/ca-keys/*"     { capabilities = ["create", "read", "update"] }
path "secret/metadata/axiam/ca-keys/*" { capabilities = ["delete"] }
```

**The second half is not optional if you generate CAs**, and its absence is the
most confusing failure this document has ever described, because everything
looks right: the server boots, reports `secret provider ready provider=vault`,
passes its health check, and serves every request. Then the first CA generation
answers

```
Internal error: vault: https://vault:8200/v1/secret/data/axiam/ca-keys/<org>/<ca>
answered 403 Forbidden on write — the token's policy is missing this rule: ...
```

because CA key custody **inherits `AXIAM__AUTH__VAULT_ADDR` and
`AXIAM__AUTH__VAULT_TOKEN`** when no `AXIAM__PKI__VAULT_*` pair is set — the
intended arrangement for the overwhelmingly common case of one Vault. See
[CA key custody](../pki/README.md#ca-key-custody).

Two ways out, and the first is the default for a reason:

- **One token, two scopes** — the policy above. The token stays read-only on
  everything that matters and can write only under `ca-keys/`.
- **Two tokens** — leave this policy read-only, put the CA-key rules in a
  policy of their own, and hand the server the second token as
  `AXIAM__PKI__VAULT_TOKEN`. Worth it when PKI keys live in a different Vault,
  or when you want the two credentials revocable independently. Both tokens then
  sit in the same process environment, so the security gain is separability, not
  isolation.

Either can be applied to a **running** deployment. Vault evaluates a policy on
every request rather than freezing it into the token when the token is issued,
so re-writing the policy repairs the server's existing token in place — no
restart, no re-initialisation, no re-seed, and nothing already stored is
touched. On the Compose stack that is `just vault-policy`.

#### Checking that the policy is the one actually in force (T-180)

Writing the policy and *attaching* it are two steps, and nothing in AXIAM can
tell the difference between a token scoped like the above and a root token —
both read the secret successfully. `just vault-status` asks Vault what the token
it holds is allowed to do and says so:

```
  token scope (T-180):
    ok           secret/data/axiam: read
    ok           secret/metadata/axiam: read
    ok           secret/data/axiam/ca-keys/probe/probe: create, read, update
    ok           secret/metadata/axiam/ca-keys/probe/probe: delete
```

The report reads both directions. A path granting more than AXIAM asks for is
`OVER-SCOPED` with the reason; one granting less is `MISSING`, naming the
capabilities it lacks:

```
  token scope (T-180):
    ok           secret/data/axiam: read
    MISSING      secret/data/axiam/ca-keys/probe/probe: (none)  (needs create, read, update)
```

That second line is what a stack looks like right up until its first CA
generation, and asking for it is why the check is worth running before you need
it. It is a warning rather than an error because one correct deployment produces
it: CA keys in the database, or held by a separate `AXIAM__PKI__VAULT_TOKEN`.

The `ca-keys/probe/probe` paths are probes, not CAs. Vault answers
`sys/capabilities-self` about a *request* path, matching it against the policy's
globs, so a path that will never exist reports exactly what the real ones get —
and the ids are deliberately not UUIDs, so an audit log reader can tell a
capability probe from a CA.

The scope report comes from `sys/capabilities-self`, so it reflects the token in
hand rather than the policy you believe is attached to it; capabilities are not
secrets and are printed in full, while secret values still never are.

To make it fail rather than warn — in a deployment smoke test, say — add
`--strict`:

```sh
# The token is read from a descriptor, so that it is not in any command line.
hdr() { printf 'header = "X-Vault-Token: %s"\n' "$VAULT_TOKEN"; }
curl -fsS --config <(hdr) -X POST \
    --data "$(python3 scripts/vault-status.py --print-paths)" \
    "$VAULT_ADDR/v1/sys/capabilities-self" > caps.json
curl -fsS --config <(hdr) "$VAULT_ADDR/v1/secret/data/axiam" \
    | python3 scripts/vault-status.py --capabilities caps.json --strict
```

`--strict` now also fails when **auto-unseal is not confirmed** — a Shamir
seal, a seal type the report does not recognise, or a `sys/seal-status` request
that did not answer. Being sealed at that instant does not fail it: that is
transient, and failing a correctly configured deployment for it would be noise.

`just vault-status` deliberately does **not** pass `--strict`: the dev stack it
points at runs a fixed root token on a Shamir Vault — both on purpose — so both
findings are expected there, and failing on them would train everyone to ignore
the check.

The seeding token is a different, short-lived credential — it needs
`create`/`update` on `secret/data/axiam` and is not the token the server runs
with. Do not widen the server's policy to seed: the CA-key rules above are the
only writes it should ever hold, and they reach nothing the seeder touches.

### 5.5 Seed the secrets

```bash
export VAULT_ADDR=https://vault.example:8200
export VAULT_TOKEN=<a token with write on secret/data/axiam>
JWT_PRIVATE_KEY_PEM="$(cat jwt_ed25519.pem)" \
JWT_PUBLIC_KEY_PEM="$(cat jwt_ed25519.pub.pem)" \
    scripts/vault-seed.sh
```

The script **never regenerates a secret that already exists** — re-running it
after adding a key, or after a restore, is safe. That behaviour is unit-tested
(`scripts/test_vault_seed_payload.py`) precisely because getting it wrong would
mean a password reset for every user.

That guarantee rests on the read, so the read is treated as the load-bearing
step it is:

- It **waits for an active node**, not merely a listening or unsealed one.
  Vault with Raft storage returns from `sys/unseal` while the node is still a
  standby contending for leadership, and every request in that window is
  refused. `sys/health` answers 200 only when the node can actually serve.
- Only **HTTP 200 or 404** may reach the payload builder. A 403 from a revoked
  or under-scoped token, a 503 from a sealed Vault, a 500 from a standby node,
  a TLS failure — none of these say the path is empty, and the seeder now stops
  rather than minting a fresh set of keys over whatever is there.
- The write is **pinned with KV v2's `cas`** to the version that was read, so
  even a correct read that has gone stale cannot be overwritten blindly.

`scripts/test_vault_seed_shell.py` drives the real script against a Vault that
misbehaves in each of those ways and asserts on what was written, because the
failure this prevents lived in the shell around a correct pure function, not in
the function.

Every run writes a new version of the whole secret with **every field that was
there**, including fields the script does not know.

#### Getting back a field an earlier seeder removed

Up to and including 1.8.0, each run of the seeder (`just vault-seed`, and every
`just prod-up`) removed the fields it did not know from the new version, among
them `directory_encryption_key` and `saml_pairwise_key`. The older versions
still hold them, but KV v2 keeps only 10 by default and every run adds one, so
look before you run anything again. These commands print names, never values:

```bash
vault kv metadata get -mount=secret axiam                  # current_version, max_versions
cur=12                                                     # current_version from above
for v in $(seq "$cur" -1 1); do
    printf 'version %s: ' "$v"
    vault kv get -mount=secret -version="$v" -format=json axiam \
        | jq -r '.data.data // {} | keys | join(" ")'
done
```

Copy each missing field from the newest version that has it (here 7), without
showing it, then restart the server:

```bash
vault kv get -mount=secret -version=7 -field=saml_pairwise_key axiam \
    | vault kv patch -mount=secret axiam saml_pairwise_key=-
```

If somebody has set a **new** value for the field since, decide first: putting
the old `directory_encryption_key` back makes the bind secrets saved under the
new one unreadable, and the two `saml_pairwise_key` values give users different
identifiers. If no version holds the field any more, restore it from a backup of
Vault.

### 5.6 Authenticate AXIAM — prefer Kubernetes auth over a static token

A static token in `k8s/server/secret.yml` works and is what the manifests ship
with, because something must bootstrap the trust chain. It is not the best
answer: it does not rotate, and it sits in etcd.

With the Kubernetes auth method, the Secret disappears entirely and the pod
authenticates with its ServiceAccount token, which Kubernetes rotates:

```bash
vault auth enable kubernetes
vault write auth/kubernetes/config \
    kubernetes_host="https://$KUBERNETES_PORT_443_TCP_ADDR:443"

vault write auth/kubernetes/role/axiam \
    bound_service_account_names=axiam-server \
    bound_service_account_namespaces=axiam \
    policies=axiam \
    ttl=1h
```

AXIAM's provider takes a token rather than performing the login exchange itself,
so pair this with the [Vault Agent
Injector](https://developer.hashicorp.com/vault/docs/platform/k8s/injector),
which does the login and writes a rotating token to a shared volume. Then set
`AXIAM__AUTH__VAULT_TOKEN` from that file, or switch to
`AXIAM__AUTH__SECRET_PROVIDER=file` and let the injector template the secrets
directly.

> **Contributing:** native Kubernetes auth — AXIAM performing the login exchange
> itself and renewing its own lease — is a natural addition to
> `axiam_auth::secrets` and would remove the injector from this picture. It is
> not implemented today.

### 5.7 Verify before you rely on it

```bash
kubectl exec -n axiam deploy/axiam-server -- env | grep AXIAM__AUTH__VAULT
kubectl logs -n axiam deploy/axiam-server | grep 'secret provider ready'
```

The startup log names the provider that answered. That line exists because the
commonest OPAQUE misconfiguration is believing a key came from somewhere it did
not.

### 5.8 Timeouts

Every HTTP client AXIAM aims at Vault is bounded, so a Vault that accepts a
connection and never answers fails the call instead of hanging it.

| Client | Request bound | Connect bound | Where |
|---|---|---|---|
| Startup secret read (bootstrap client and the private-CA client) | 10 s | 5 s | `axiam-auth` `secrets.rs` (`VAULT_TIMEOUT`, `VAULT_CONNECT_TIMEOUT`) |
| CA signing-key custody (KV) | 10 s | — | `axiam-pki` `ca_key_store.rs` |
| Vault PKI engine (signing) | 60 s | — | `axiam-pki` `vault_pki.rs` |

The bounds are compiled in, not configurable. A stalled Vault at startup now
stops the server after ~10 s with `vault: request to <url> failed (timed out)`,
naming the host and never the token, rather than blocking boot indefinitely.

---

## 6. Rotation

Rotation cost differs enormously between these secrets, which is why AXIAM
splits them rather than using one key for everything.

| Secret | Cost | Procedure |
|---|---|---|
| `opaque_session_key` | Invalidates in-flight exchanges (≤120 s). | Write the new value, restart. Do it whenever you like. |
| `jwt_private_key_pem` | None with a rollover; written over in one go, all existing access and ID tokens become invalid. | [Below](#rolling-over-the-jwt-signing-key). |
| `auth_pepper` | None, with the old value kept in `auth_pepper_previous`; without it, **every stored password hash and client secret is invalidated.** | Follow [Rotating `AXIAM__AUTH__PEPPER`](README.md#-rotating-axiam__auth__pepper). Passwords are rewritten as their owners sign in, and password checks cost twice as much until `auth_pepper_previous` is removed. |
| `opaque_setup_key`, `mfa`/`federation`/`email`/`directory`/`pki` keys | None with the old value kept as `<name>_previous` and the stored values re-encrypted; written over in one go, **what was sealed with the old key can no longer be opened.** | [Changing an encryption key](README.md#changing-an-encryption-key): `<name>_previous`, a swap in one write, `axiam-server rekey`. |

The `<name>_previous` fields are optional, exist only during such a change and
are never minted; `just vault-seed` keeps them.

The asymmetry is the reason `opaque_session_key` and `opaque_setup_key` are two
keys rather than one: sharing them would put the cheap rotation and the
catastrophic one on the same schedule, and an operator faced with that does
neither.

### Rolling over the JWT signing key

Three writes, each followed by a restart of every replica. The reasons, the
checks, the leaked-key case (which also means ending every session), the
destruction of old versions, the way back and the return to 1.8 are in
[Rotating the JWT signing key](README.md#rotating-the-jwt-signing-key).

| Step | One write (`vault kv patch -mount=secret axiam …`) | Then wait |
|---|---|---|
| 1. Publish the new key | `jwt_next_public_keys_pem=@jwt_new.pub.pem` | 15 minutes; 24 hours with third-party verifiers. Their cached key sets must hold the new key before it signs. |
| 2. Switch (first unset or renew `AXIAM__AUTH__JWT_PREVIOUS_KEYS_UNTIL`: a date left from an earlier change refuses the old key at once) | `jwt_private_key_pem=@jwt_new.pem jwt_public_key_pem=@jwt_new.pub.pem jwt_previous_public_keys_pem=@jwt_old.pub.pem jwt_next_public_keys_pem=` | The access-token lifetime plus 60 s and a margin (20 minutes by default): until then, tokens of the old key are live. |
| 3. Retire the old key | `jwt_previous_public_keys_pem=`, and clear `AXIAM__AUTH__JWT_PREVIOUS_KEYS_UNTIL` (not a Vault field) | |

With the default mount and path; use `AXIAM__AUTH__VAULT_MOUNT` and
`AXIAM__AUTH__VAULT_PATH` if you changed them. `scripts/vault-seed.sh` keeps
the two rollover fields, but a `JWT_PRIVATE_KEY_PEM` and `JWT_PUBLIC_KEY_PEM`
you pass to it replace the active pair; it prints both key ids. It writes
nothing when only one of the two is set, or when the public key passed is listed
in `jwt_previous_public_keys_pem` (a stale file of the retired key).

**Back up `opaque_setup_key` and `jwt_private_key_pem` separately from your
database backups.** A restore that brings back records without the key that
opens them is not a restore.

---

## 7. Not using Vault?

The provider is an interface, not a Vault dependency. The three below all work
today via `file` plus a CSI driver; each would also be a small, self-contained
implementation of `SecretProvider` if you prefer a direct integration.

### AWS Secrets Manager / KMS

```yaml
# Secrets Store CSI driver + AWS provider
apiVersion: secrets-store.csi.x-k8s.io/v1
kind: SecretProviderClass
metadata: { name: axiam-secrets, namespace: axiam }
spec:
  provider: aws
  parameters:
    objects: |
      - objectName: "axiam/opaque_setup_key"
        objectAlias: "opaque_setup_key"
      - objectName: "axiam/jwt_private_key_pem"
        objectAlias: "jwt_private_key_pem"
```

Mount it at `/run/secrets` and set:

```yaml
AXIAM__AUTH__SECRET_PROVIDER: "file"
AXIAM__AUTH__SECRET_DIR: "/run/secrets"
```

Use IRSA so the pod authenticates with its ServiceAccount rather than static
credentials.

### GCP Secret Manager

Same shape, with the GCP provider and Workload Identity:

```yaml
spec:
  provider: gcp
  parameters:
    secrets: |
      - resourceName: "projects/P/secrets/axiam-opaque-setup-key/versions/latest"
        path: "opaque_setup_key"
```

### Azure Key Vault

```yaml
spec:
  provider: azure
  parameters:
    usePodIdentity: "false"
    useVMManagedIdentity: "true"
    keyvaultName: "axiam-kv"
    objects: |
      array:
        - |
          objectName: opaque-setup-key
          objectAlias: opaque_setup_key
          objectType: secret
```

### PKCS#11 / an HSM

An HSM is the strongest option and the one that would genuinely survive a
compromised server, because the key never leaves the device. It needs the
envelope-encryption variant described in §2 rather than the `file` shortcut:
every seal and open becomes a call into the HSM. Implement `SecretProvider`
over your PKCS#11 library and select it in
`axiam_auth::secrets::SecretProviderKind::build`.

---

## 8. Troubleshooting

| Symptom | Cause |
|---|---|
| `secret provider configuration is invalid: AXIAM__AUTH__SECRET_PROVIDER=...` | Typo in the provider name. Valid values are `env`, `file`, `vault`. Refused rather than defaulted, on purpose. |
| `secret provider ... could not be initialised: vault: ... answered 403` | The token's policy does not grant `read` on `secret/data/axiam`. See §5.4. |
| `vault: .../secret/data/axiam/ca-keys/<org>/<ca> answered 403 Forbidden on write` — everything else works | The policy grants the startup-secret rules and not the CA-key ones, so the server boots and serves but cannot store a CA signing key. Apply [`docker/vault/axiam-policy.hcl`](../../docker/vault/axiam-policy.hcl) — `just vault-policy` on the Compose stack. It takes effect on the next request: **no restart, no re-init, no re-seed, nothing already stored is lost.** `just vault-status` reports the same thing as `MISSING` before you hit it. See §5.4. |
| `vault: ... answered 403 Forbidden on read` for a CA that used to work | Same cause seen from the other side — the write succeeded under a wider policy that has since been narrowed. The key is still in Vault; restore `read` on `secret/data/axiam/ca-keys/*`. |
| `... answered 503` | Vault is sealed. See §5.3 — if this happened after a restart, you need auto-unseal. |
| Vault restart-loops with `Error initializing storage of type raft: failed to create fsm: failed to open bolt file: open /vault/data/vault.db: permission denied` | The Raft volume is owned by `root` and Vault runs as `vault`. Compose fixes this with the `vault-data-perms` service (§4); if you removed it, or you mount `/vault/data` from the host, `chown -R 100:1000` the directory. In Kubernetes this is `fsGroup: 1000` on the pod. |
| `chown: /vault/config: Read-only file system`, then `Could not chown /vault/config` | Cosmetic. The image entrypoint chowns `/vault/config` on every start and that mount is read-only on purpose. Set `SKIP_CHOWN=true` (the Compose stack does; `k8s/vault/statefulset.yml` calls `vault` directly and never runs the entrypoint). It is never the reason Vault failed to start — look further down the log. |
| `vault-0` crash-looping with `unable to set CAP_SETFCAP effective capability: Operation not permitted` | A `k8s/vault/statefulset.yml` from 1.8.0 or earlier: the image entrypoint needs a capability the pod drops. Apply the current manifest, which sets `command:`, then `kubectl -n axiam delete pod vault-0` (a StatefulSet does not replace a broken pod by itself) and unseal. Setting `SKIP_SETCAP` alone is not enough: the entrypoint then loads the config twice and Vault stops with `address already in use`. |
| OPAQUE endpoints return `503` | One or both OPAQUE keys are absent. `just vault-status`, or check the startup warning naming which half is missing. |
| `... must be 64 hex characters` | A secret in Vault is truncated or not hex. Caught at startup deliberately, rather than at the first login that needs it. |
| Startup succeeds but a key is silently absent | Check the `secret provider ready` log line names the provider you expect. `env` is the default and a typo in `AXIAM__AUTH__SECRET_PROVIDER` would have been refused — but an unset variable falls back to `env` quietly by design. |
| Every login answers `500` with `Cryptography error: AES-GCM decrypt: aead::Error`, on a deployment that worked yesterday | A key in Vault no longer matches the one the datastore was sealed with — `opaque_setup_key` for OPAQUE logins, `mfa_encryption_key` at the TOTP step. The data is fine; the key is wrong. **The old key is almost certainly still in Vault**: KV v2 keeps the last 10 versions. See §8.1. |

### 8.1 Recovering a key that was replaced

KV v2 is versioned, and a replaced secret is not a lost one. Ten versions are
kept by default, so the key the datastore was sealed with is still there unless
it has been overwritten ten times since.

Find the version that still holds the working key:

```sh
export VAULT_ADDR=https://vault.example:8200
vault kv metadata get secret/axiam          # every version and when it was written
vault kv get -version=<n> secret/axiam      # the fields as they were then
```

Compare `opaque_setup_key` across versions — the one that changed on the day
logins broke is the boundary. Then put the working value back **without
disturbing anything that legitimately changed since**:

```sh
OLD=$(vault kv get -version=<n> -field=opaque_setup_key secret/axiam)
vault kv patch secret/axiam opaque_setup_key="$OLD"
```

`patch` rather than `put`: it updates one field and leaves the rest of the
current version alone. Restart the server so it re-reads its secrets, and the
existing OPAQUE records open again — no password reset for anybody.

If every kept version carries the same wrong key, the original is gone. There is
no cryptographic recovery: every affected user needs a password reset (OPAQUE),
and every affected TOTP enrolment has to be redone (`mfa_encryption_key`).
Restoring a Raft snapshot taken before the overwrite is the only other route —
`just vault-status` will not tell you, because it reports presence and never
values.
