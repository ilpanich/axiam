# AXIAM PKI / Certificate Guide

**Milestone:** `1.0.0` — first stable release
**Last verified:** 2026-10-09

Task-oriented walkthrough of the certificate lifecycle: issuing an
organization CA certificate, issuing leaf certificates for users, services,
or IoT devices, binding a certificate for mTLS authentication, and
revocation. See also: [Admin Guide](../admin/README.md),
[Deployment Guide](../deployment/README.md), [API docs](../api/README.md).

## Security model

- Certificates are X.509, generated with **RSA-4096**, **Ed25519**,
  **ECDSA P-384** or **ECDSA P-521** keys (`key_algorithm`: `Rsa4096`,
  `Ed25519`, `EcdsaP384`, `EcdsaP521`). See [Choosing a key
  algorithm](#choosing-a-key-algorithm): it decides who can validate the chain.
- **Private keys are returned exactly once**, in the response body of the
  generate call, and are **never stored server-side**. Save the
  `private_key_pem` field immediately — it cannot be retrieved again; if
  lost, revoke the certificate and issue a new one.
- CA signing private keys are the one exception that IS persisted. Where they
  are kept is a per-CA decision — see [CA key custody](#ca-key-custody) below.
- Every leaf certificate is issued under an organization CA certificate
  (`issuer_ca_id`) and inherits its trust chain.

## Issue an organization CA certificate

CA certificates are organization-scoped and are the trust root every leaf
certificate in that organization chains to.

> **`subject` is a common name, not a distinguished name.** Every AXIAM
> certificate — root CA, signing CA, leaf — has exactly one DN component, so
> `subject` carries that name directly: `Acme Corp Root CA`, `device-001`,
> `jdoe@example.com`. A single `CN=` prefix is understood and stripped, once,
> so a request written from an older example still produces the certificate it
> meant (before 1.0.0-beta16 it produced a DN of `CN=CN=Acme Corp Root CA`).
> Anything else containing `=` — `O=Acme, OU=Devices, CN=device-001` — is
> refused with `400`: the certificate has one CN, and silently discarding the
> components you asked for would be worse than saying so. The stored `subject`
> is the normalised value, so the row and the certificate always agree.
>
> **The name must be printable and short (1.1.0, #649).** A common name ends up
> in log lines, FreeRADIUS `files` entries, ACLs and terminals, so AXIAM refuses
> with `400` a `subject` that:
>
> - is longer than **64 characters** — characters (Unicode scalar values), not
>   bytes, which is how RFC 5280 states `ub-common-name` (`SIZE (1..64)`): 64
>   two-byte letters are accepted, 65 characters are not;
> - holds a **control character** (`char::is_control`: a newline, a tab, NUL,
>   DEL, the C1 range) or any **whitespace other than a single space** between
>   words — a trailing newline is refused, not trimmed away;
> - holds an **invisible or reordering format character**: the bidirectional
>   controls (U+202A–U+202E, U+2066–U+2069, U+200E/U+200F, U+061C), the
>   zero-width characters (U+200B–U+200D, U+2060, U+FEFF), the line and
>   paragraph separators (U+2028/U+2029) and the soft hyphen — a name that
>   *reads* `press-07` while being something else defeats the operator who reads
>   it; or
> - starts or ends with a space, or has **two spaces in a row**.
>
> The refusal says which rule applied and does not repeat the value. The same
> rules apply to the common name of a CSR you submit to `sign-csr`, which AXIAM
> refuses rather than rewrites — and, since the 1.1.0 review (R110W1-02), to the
> value of **every other attribute** of the CSR's subject (`O`, `OU`, `C` and
> the rest), and a subject with **more than one** common name is refused. A
> `vault_pki` CA signs the CSR's subject as given, so what AXIAM would not let
> through in a name it must not let through in an `OU` either; a CA whose key
> AXIAM holds keeps only the common name, so the other attributes are checked
> and then dropped, except a `C`, `O` or `OU` it can vouch for
> ([which attributes](#which-csr-subject-attributes-are-certified)). The common
> name must not contain `=`, as in the API's `subject` field: rendered without
> escaping, `gw,O=Partner` reads as two attributes. A `vault_pki` root with no
> `intermediate_subject` takes `<subject> Intermediate Authority`; if that would pass 64 characters the
> request is refused and asks for `intermediate_subject`.
>
> **Recommended for a `Device` or `Service` name that another system reads:**
> match `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$` — letters, digits, `.`, `_` and
> `-`, starting with a letter or digit, at most 64 characters (the
> [FreeRADIUS recipe](freeradius.md#the-key-is-the-serial) tells its table
> writer to refuse anything else). AXIAM does not enforce this narrower
> pattern: `ACME Corp Root CA`, `jdoe@example.com` and non-Latin names are
> legitimate common names. Certificates issued before 1.1.0 keep the names they
> have; the rules apply to a request, not retroactively.

```
POST /api/v1/organizations/{org_id}/ca-certificates
{
  "subject": "Acme Corp Root CA",
  "key_algorithm": "EcdsaP384",
  "validity_days": 3650
}
```

Response (`201`) is a `GeneratedCaCertificate`: the stored CA certificate
metadata plus `private_key_pem` — the CA's signing private key, returned
only this once. Store it in your secrets manager immediately (or, in a
Kubernetes deployment, seed it into `AXIAM__AUTH__PKI_ENCRYPTION_KEY`-protected
storage per your operational process) — AXIAM itself never persists the
plaintext key.

### The form of a returned private key

Every private key AXIAM generates and returns — a CA's here, a leaf's under
[Issue a leaf certificate](#issue-a-leaf-certificate) — is an unencrypted
PKCS#8 `-----BEGIN PRIVATE KEY-----` block.

- **Ed25519** is returned in RFC 8410 **version 1** form: the PKCS#8
  `PrivateKeyInfo` with `version` INTEGER 0 holding the 32-byte seed and
  nothing else (48 bytes of DER). The longer form, RFC 5958's `OneAsymmetricKey`
  **v2** (`version` INTEGER 1, the seed plus a `[1] publicKey` attribute, 83
  bytes), is what the cryptographic library underneath AXIAM serialises by
  default, and OpenSSL 3.0 — Ubuntu 24.04's `wpa_supplicant` and `eapol_test`,
  and many device images — refuses it (`DECODER routines::unsupported`). The
  seed fixes the public key, so the shorter form loses nothing, and the
  readers that take the long form (OpenSSL 3.2+ among them) take this one too. There is no request option to choose: `openssl pkey -in key.pem -noout`
  succeeds on what you receive.
- **RSA-4096** is the ordinary PKCS#8 `RSAPrivateKey`, unchanged.
- **ECDSA P-384 / P-521** is PKCS#8 wrapping an RFC 5915 `ECPrivateKey` with
  its named curve; OpenSSL 1.1 and later read it.

A key issued before 1.1.0 is in the longer form; a stored CA key keeps working
in either, and a device that cannot read an older key is re-issued rather than
converted (the key is returned once and is not retained to convert).

## Import a CA you already have (BYOK)

Generation makes a key AXIAM chose. Import takes one your organization already
has — from an offline root, an existing internal PKI, or an HSM ceremony — and
puts AXIAM in the chain rather than at the top of it. Without it, every
AXIAM-issued certificate chains to a root nothing else in your estate trusts.

```
POST /api/v1/organizations/{org_id}/ca-certificates/import
{
  "public_cert_pem": "-----BEGIN CERTIFICATE-----\n...",
  "private_key_pem": "-----BEGIN PRIVATE KEY-----\n..."
}
```

Note what the body does **not** contain: subject, validity window, key
algorithm. All three are read out of the certificate. A request that could name
them separately could name a subject the certificate does not have, and AXIAM
would enforce the claim while every relying party read the certificate.

The certificate is refused unless it is genuinely usable as a CA:

| Refusal | Why |
| --- | --- |
| Not a PEM-encoded X.509 certificate | Nothing to import. |
| More than one PEM block | AXIAM records and shows one certificate per CA. Import each CA on its own, and the chain above it not at all. |
| The TLS stack does not accept it as a trust anchor (bytes after the certificate, for example) | It could be flagged for mTLS, but no listener could trust it. |
| Basic Constraints does not say `CA:TRUE` | A leaf imported as a CA appears in the issuing-CA list and everything it signs is rejected by anything that checks the chain. |
| Already expired | Leaf validity is capped to the CA's, so it could never issue anything. |
| Public key algorithm is not Ed25519, RSA, or ECDSA on P-384 or P-521 | AXIAM cannot sign with it. A P-256 CA is refused by name: AXIAM does not issue under P-256 CA keys, which the Chrome Root Program stops accepting in Chrome 164 (2027-03-15). |
| The supplied key does not match the certificate | Storing the pair would produce a CA that lists as issuable and dies at the first signature. |

`private_key_pem` is **optional**, and the two cases are genuinely different:

- **With a key**, AXIAM takes custody of it (see below) and can issue against
  the CA.
- **Without one**, the certificate is registered as a trust anchor and nothing
  more. It records custody `external`, and `/api/v1/certificates` refuses to
  issue against it with a message saying so — rather than failing at the point
  of use with an error about a missing key.

AXIAM stores the certificate alone, encoded anew: text around it, such as what
`openssl x509 -text` prints, is accepted and dropped.

Importing needs `ca_certificates:generate`, the same permission as generating:
from every relying party's point of view the two are the same act, because both
decide what this organization's certificates chain to.

Importing an RSA root from an existing PKI is one of the things this endpoint is
for — but it is not the *only* way to get one. `POST .../ca-certificates` with
`Rsa4096` works, under every custodian (`crates/axiam-pki/src/crypto.rs:70-102`:
the key is generated by the `rsa` crate and handed to rcgen as PKCS#8, because
rcgen's `ring` backend signs with an RSA key perfectly well and simply does not
make one). Four tests pin it, generation and self-signature included.

The real trade-off is **time**, not support. RSA-4096 key generation is
probabilistic prime search: seconds on a server CPU, and tens of seconds — with
a wide variance between one run and the next — on the small ARM hardware an
edge deployment runs on. It happens inside `spawn_blocking` behind the crypto
semaphore, so it does not stall the request path, but the call itself is slow
and a client timeout set for Ed25519 will fire. Ed25519 generation is
instantaneous, and so is P-384, which is the default for a leaf. Choose
RSA-4096 when something in the fleet verifies neither.

## Choosing a key algorithm

The same four values apply to CAs (generated, intermediate, imported) and to
leaves (generated or CSR-signed). A CA signs with the hash matched to its key:
SHA-256 for RSA, SHA-384 for P-384, SHA-512 for P-521, Ed25519 for Ed25519.

| `key_algorithm` | AXIAM and the SDKs (rustls, Go, Java, .NET, OpenSSL) | Browsers | Notes |
| --- | --- | --- | --- |
| `Ed25519` | yes | **no** | Fast, small. New certificates may use it, with a warning in the console, until 2027-12-31; see below. Chrome refuses an Ed25519 TLS leaf (`ERR_SSL_VERSION_OR_CIPHER_MISMATCH`), and NSS cannot even import an Ed25519 root, so a browser cannot validate any chain with Ed25519 in it. |
| `Rsa4096` | yes | yes | Slow to generate (seconds; see above). |
| `EcdsaP384` | yes | yes, as a leaf and as a CA | **The choice for a `Server` certificate a browser will see**, and for a CA whose chains a browser validates. Fast to generate. |
| `EcdsaP521` | yes (AXIAM's listeners accept P-521 since 1.5.0) | as a **CA** in Chrome today; **not** as a TLS leaf | Chrome negotiates no P-521 signature in the handshake, so a P-521 server leaf fails. A P-521 root is outside the Chrome and Mozilla root-program policies: it works only as a locally installed anchor, for as long as browsers keep allowing that. Use it for CAs and device keys. **Not for the gRPC listener's own certificate:** gRPC clients on BoringSSL (Java's grpc-netty-shaded, Python's grpcio) offer no P-521 signature scheme and cannot verify a P-521 server leaf — give gRPC a P-384 or RSA leaf (under any CA, P-521 included). |

Measured with Chrome for Testing 158 against chains made by OpenSSL, each root
installed as a local anchor: P-384 root → P-384 leaf, P-521 root → P-384 leaf,
P-384 root → P-256 leaf and RSA root → RSA leaf load; any Ed25519 or P-521
leaf fails the handshake; an Ed25519 root cannot be installed in NSS 3.98.

**`key_algorithm` of a leaf is optional since 1.10.0 and defaults to
`EcdsaP384`**; an OpenPGP key (`POST /api/v1/pgp-keys`) defaults to `Rsa4096`.
NIST lists curves below 384 bits, P-256 and Ed25519, as deprecated, and as
disallowed for new signatures after 2027-12-31; verifying existing ones stays
allowed
([timelines](https://csrc.nist.gov/projects/crypto-transitions/timelines), read
2027-01-01). AXIAM still issues Ed25519 when asked for it. The console shows a
notice and the server logs a warning. Certificates you already have keep
working: replace Ed25519 CAs and leaves at their next renewal.

There is no `EcdsaP256`. The Chrome Root Program refuses P-256 **CA** keys from
Chrome 164 (2027-03-15), so AXIAM does not start issuing under them; a P-256 CA
import and a P-256 CSR are refused with a message naming P-384.

Post-quantum signatures (ML-DSA) are not offered yet, neither as a key AXIAM
generates nor as a signature its TLS listeners accept: their certificate
profile and TLS code points are not final, and no browser validates them.
Key exchange is post-quantum already — see the Deployment Guide.

## CA key custody

Every CA record says who holds its signing key, in a `key_custody` field with
three values:

| Custody | Where the key is | How it gets there |
| --- | --- | --- |
| `database` | AES-256-GCM ciphertext in the CA record, under `pki_encryption_key` | The default, and what every AXIAM deployment had before this was configurable |
| `vault` | A HashiCorp Vault KV v2 secret; the record holds only a path | `AXIAM__PKI__VAULT_ADDR` + `AXIAM__PKI__VAULT_TOKEN` configured |
| `vault_pki` | Inside Vault's **PKI secrets engine**, and nowhere else — AXIAM never holds it | `AXIAM__PKI__CA_KEY_STORE=vault_pki` |
| `external` | Nowhere in AXIAM | An import with no `private_key_pem` |

**It is recorded per CA, not read from configuration**, and that is the point.
A deployment that adopts Vault does not thereby move the CAs it already has:
those records still say `database`, their keys are still sealed into them, and
the signing path asks the record rather than the environment. Switching custody
is a decision about *new* CAs.

### Why Vault rather than the database

Database custody is a real control with a bounded reach, and it is worth being
plain about the bound: the key and the thing that opens it are in the same blast
radius. Whoever holds a database dump *and* one process's `pki_encryption_key`
holds every CA in the deployment, and nothing anywhere records that they read
it.

A key in Vault is a different proposition. Access is a policy that can be scoped
and revoked, every read is audited by something that is not AXIAM, and a
database dump on its own is inert.

### Configuring Vault custody

```sh
AXIAM__PKI__VAULT_ADDR=https://vault.internal:8200
AXIAM__PKI__VAULT_TOKEN=<token with create/read/delete on the prefix>
AXIAM__PKI__VAULT_MOUNT=secret            # optional, Vault's own default
AXIAM__PKI__VAULT_PREFIX=axiam/ca-keys    # optional
AXIAM__PKI__VAULT_CA_CERT_PATH=/etc/ssl/vault-ca.pem   # see below
AXIAM__PKI__CA_KEY_STORE=vault            # optional; implied by the two above
```

An address and a token with no explicit `CA_KEY_STORE` means `vault` — an
operator who wired up both did so in order to use it, and a third variable whose
only outcome is being forgotten is not a safety feature. Setting
`CA_KEY_STORE=vault` *without* them is a **startup failure**, not a fallback: an
operator who asked for Vault and silently got the database would have exactly
the property they were trying to stop having.

#### One Vault, addressed once

If you have already pointed the **secret provider** at Vault, you do not need
any of the `AXIAM__PKI__VAULT_*` variables. With no PKI-specific address and
token set, CA key custody inherits `AXIAM__AUTH__VAULT_ADDR` and
`AXIAM__AUTH__VAULT_TOKEN`, and the startup log says so:

```
INFO  CA signing key custody resolved  custody=vault  vault_inherited=true
```

This is not a convenience. Before it, a deployment that set the secret
provider's pair, saw `secret provider ready provider=vault` at startup, and
reasonably concluded its CA keys were in Vault got this instead:

```
INFO  secret provider ready              provider=vault
INFO  CA signing key custody resolved    custody=database
```

Every organization and tenant CA private key sealed into a `ca_certificate`
row, because custody read a second, independent variable pair and found
neither. One Vault addressed by two independent pairs is a trap whichever way
an operator falls into it.

Set the `AXIAM__PKI__VAULT_*` pair only when PKI keys genuinely live in a
**different** Vault; it wins outright when present. `VAULT_CA_CERT_PATH` falls
back independently of the credentials, since a separate token against the same
listener still needs the same trust anchor.

The remaining way to end up with database custody beside a working Vault is to
write `AXIAM__PKI__CA_KEY_STORE=database` yourself, and that is now a startup
warning naming what is at stake:

```
WARN  CA signing keys are being sealed into the database although Vault custody
      is configured and reachable. A database dump plus one process's
      AXIAM__AUTH__PKI_ENCRYPTION_KEY then yields every CA private key in this
      deployment, and nothing records the read.
```

If you see that line and did not intend it, unset `AXIAM__PKI__CA_KEY_STORE`
and migrate the CAs you already have — the next section.

`VAULT_CA_CERT_PATH` is required whenever Vault's listener certificate comes
from an internal PKI. reqwest is built with `rustls-tls`, whose roots are
compiled in, so there is no `SSL_CERT_FILE` to fall back on and the handshake
simply fails. An unreadable file is a startup failure rather than a silent
fallback to the built-in roots.

Each CA gets its **own** secret at `<mount>/data/<prefix>/<org_id>/<ca_id>`,
with the PEM in a single `private_key_pem` field — one per CA rather than one
secret with a field per CA, because Vault policy paths are the unit of access
control. A policy that grants read on one organization's CAs and not another's
is a path glob; it could not be written at all if every key shared one secret.

A minimal policy:

```hcl
path "secret/data/axiam/ca-keys/*" {
  capabilities = ["create", "read", "update"]
}
path "secret/metadata/axiam/ca-keys/*" {
  capabilities = ["delete"]
}
```

**One glob covers both tiers.** A tenant signing CA is a `ca_certificate` row
like any other — it carries a `tenant_id` and a `parent_ca_id`, and that is the
whole difference — and `CaKeyStore::store` is keyed by `(organization_id,
ca_id)` with no tenant segment. An organization root and every tenant
intermediate beneath it therefore sit side by side under `<org_id>/`, and the
rules above reach all of them. Leaf certificates need nothing here at all:
their private keys are returned once at issuance and never stored, so
`CertService` only ever *loads* a CA key to sign with.

A `<org>/<tenant>/` layout would let one policy grant one tenant's CAs and not
another's, and it was not chosen: it would make a CA's Vault path depend on a
column that is NULL for every organization CA, and a locator that could no
longer be rebuilt from the id alone. A deployment that wants per-tenant scoping
gets it a level up, by setting `AXIAM__PKI__VAULT_PREFIX` per tenant and giving
each its own token.

**If you inherited the secret provider's token — the section above — these rules
must be on _that_ token's policy**, and this is the one part of the arrangement
that does not announce itself. The startup log says `custody=vault
vault_inherited=true`, the server boots, the health check passes, every request
is served, and the first CA generation answers:

```
Internal error: vault: https://vault:8200/v1/secret/data/axiam/ca-keys/<org>/<ca>
answered 403 Forbidden on write — the token's policy is missing this rule: ...
```

Nothing earlier could have said so: no CA had been generated, so nothing had
asked the token to write. AXIAM's own policy file
[`docker/vault/axiam-policy.hcl`](../../docker/vault/axiam-policy.hcl) carries
both halves — read-only on the startup secrets, writes confined to the CA
prefix — and `just vault-policy` applies it. Vault evaluates policies per
request, so a running deployment is repaired in place: no restart, no
re-initialisation, no re-seed, and nothing already stored is touched.
`just vault-status` reports the gap as `MISSING` before a CA generation reports
it as a 403.

Revocation deletes the Vault *metadata* path, not the data path: a KV v2 delete
on the data path soft-deletes the latest version and leaves it readable by
version number, which for a CA signing key is not deletion. A failure to reach
Vault during revocation is logged and does not block the revocation — the record
is the truth of what exists, and AXIAM will not sign with a revoked CA whatever
the custodian still holds. What is left behind is a CA signing key, and under
`vault_pki` a live issuer: AXIAM signs nothing with it, but whoever may reach it
in Vault can, so delete it there.

### Moving a CA you already have into Vault

Because custody is recorded **per CA**, configuring Vault does not move the CAs
that already exist — their keys stay sealed in their rows, and the signing path
keeps reading the record rather than the environment. That is what lets adoption
be non-disruptive, and it is also why adopting Vault alone does not get your
existing keys out of the database.

Move one explicitly:

```
POST /api/v1/organizations/{org_id}/ca-certificates/{id}/migrate-custody
```

or press **Move to Vault** beside the CA's *Key* column in the admin UI. Both
require `ca_certificates:manage`.

The response names both ends of the move:

```json
{
  "ca_certificate_id": "…",
  "previous_custody": "database",
  "key_custody": "vault",
  "key_locator": "axiam/ca-keys/<org_id>/<ca_id>"
}
```

**Effective immediately — no restart.** The row is the authority on where a key
lives and the signing path reads it per request.

The order is copy, record, then release: the key is loaded from the custodian
the row names, handed to the configured one, and only then is the row updated
and the old copy deleted. When the record is refused, the CA stays exactly as it
was, issuance is unaffected and the copy is released again. When writing the
record fails in any other way (a timeout, a lost connection), it may still take
effect, so the copy is kept and a `WARN` names the CA id and the copy's location:
**run the move again**, which uses that copy. If you do not want to move the key
after all, delete the copy, but only once the CA still names the old custodian. A
failure of the final delete leaves the key at the old custodian, where it has to
be deleted by hand. If AXIAM itself stops half-way, the copy stays at the new
custodian with no record naming it, and in the PKI engine that copy is a live
issuer: **run the move again**, which finds it and completes. That is possible
ten minutes after the first move started: one move at a time holds a lease on
the CA, and a second one is answered `409` until the first has ended or its
lease has run out. Nodes still on a version before the lease do not respect it,
so move no key during a rolling upgrade. The row's own
ciphertext is cleared in the same statement that records the new custodian — a key in Vault *and* still sealed in
its row has not been moved, it has been duplicated.

Three cases are refused rather than silently doing nothing:

- the CA is already under the configured custodian;
- the CA is `external` — AXIAM holds no key for it, so there is nothing to move;
- the CA is under `vault_pki`, which never hands its key over. That is the
  stronger property, and migrating out of it would weaken the CA.

### A CA whose row could not be written

The custodian holds the key before AXIAM writes the CA's row. When the database
refuses the row (the same CA imported twice, for example) and a read confirms
that there is none, AXIAM deletes the key again, under `vault` and `vault_pki`.
After any other failure (a timeout, a lost connection, a read that fails) the row
may still exist, so the key is kept and a `WARN` names the CA id and the key's
location. Look for the CA; if it does not exist, delete the key in Vault. A
process that stops between the two writes leaves the key without a log line.

### What KV custody is not

Under `vault` custody the key still reaches AXIAM's memory to sign with. Vault
holds it and audits access; it does not perform the signature. That is custody,
and it is a real improvement on a database column — but it is not the strongest
thing available.

`vault_pki` is. Read on.

## Custody in Vault's PKI engine (`vault_pki`)

Vault's PKI secrets engine generates the key inside itself, exposes no API that
exports it, and signs on AXIAM's behalf. The private key of a CA under this
custodian has **never existed in the AXIAM process**. A compromise of AXIAM —
a memory dump, a malicious build, an operator with a shell — yields
certificates that Vault's audit log records, and no key.

The arrangement follows [HashiCorp's own PKI walkthrough][pki-tutorial]
literally:

1. `POST <root_mount>/root/generate/internal` — a root whose key stays in Vault.
   `internal` rather than `exported` is what makes that true.
2. `POST <int_mount>/intermediate/generate/internal` — a second key, also kept,
   and a CSR.
3. `POST <root_mount>/issuer/<root>/sign-intermediate` — the root signs it, with
   `max_path_length=0` so the intermediate can sign leaves and nothing else.
4. `POST <int_mount>/intermediate/set-signed` — the signed certificate goes back
   to the mount holding its key, which is now an issuer.
5. `POST <int_mount>/issuer/<int>/sign-verbatim` — every leaf, thereafter.

[pki-tutorial]: https://developer.hashicorp.com/vault/tutorials/pki/pki-engine

The two tiers are not ceremony. A root that signs exactly one intermediate and
nothing else can have that intermediate revoked and replaced without
redistributing the trust anchor, which is the one PKI operation that is
otherwise impossible to perform quietly. Pass `issue_from_root: true` to skip
the intermediate; the default does not, and the default is the safer one.

### Both ways in: generate, or bring your own

| | What happens | What AXIAM keeps |
| --- | --- | --- |
| `POST .../ca-certificates` | Vault generates the root and the intermediate | The certificates. No key, and `private_key_pem` is **absent** from the response |
| `POST .../ca-certificates/import` with `private_key_pem` | The key and certificate go to Vault as one bundle (`issuers/import/bundle`) | The certificate. The key is not stored here |

On the import path the supplied key does pass through AXIAM's memory on its way
to Vault — it has to, because AXIAM is what received the HTTP request. What the
operator gets is that AXIAM never *stores* it and every later use of it is
Vault's.

### What the response looks like

A generated `vault_pki` CA answers with **no** `private_key_pem`, because there
is none, and with `chain_pem` holding the root's certificate. Keep it: Vault
returns a generated root's certificate exactly once, and without it nothing
outside Vault can validate a chain to an AXIAM-issued leaf. Leaf issuance
returns `chain_pem` too, for the same reason.

RSA-4096 CAs generate under this custodian as they do under the others — Vault
makes the key rather than AXIAM, which on small hardware is the one practical
difference, because the prime search happens on the Vault host instead.

### Configuring PKI custody

```sh
AXIAM__PKI__VAULT_ADDR=https://vault.internal:8200   # shared with KV custody
AXIAM__PKI__VAULT_TOKEN=<token with the policy below>
AXIAM__PKI__VAULT_CA_CERT_PATH=/etc/ssl/vault-ca.pem # as for KV custody
AXIAM__PKI__VAULT_PKI_ROOT_MOUNT=pki                 # optional, Vault's own convention
AXIAM__PKI__VAULT_PKI_INT_MOUNT=pki_int              # optional
AXIAM__PKI__CA_KEY_STORE=vault_pki                   # required — not implied
```

The address and token are the same two variables KV custody uses: one Vault
should not be configured twice. `CA_KEY_STORE=vault_pki` is required rather than
implied, because an address and a token alone still mean `vault` — moving where
new CAs' keys are *generated* is not something an upgrade should do on its own.

Both mounts are enabled by the operator, not by AXIAM, and shared by every CA.
Enabling a mount per CA would need `sys/mounts` write, a permission that can
rewrite the whole Vault; sharing two mounts and addressing issuers by the id
Vault minted keeps the token's policy to the PKI paths themselves. Vault has
supported multiple issuers per mount since 1.11.

```sh
vault secrets enable -path=pki pki
vault secrets tune -max-lease-ttl=87600h pki
vault secrets enable -path=pki_int pki
vault secrets tune -max-lease-ttl=43800h pki_int
```

**Tune the mounts.** A PKI mount's `max_lease_ttl` defaults to 30 days, and
Vault silently caps a longer request to it rather than failing — a ten-year root
becomes a month-long one. AXIAM records what came back rather than what it asked
for, so the record stays truthful, and logs Vault's warning at `WARN`. Neither
is a substitute for tuning the mount.

A minimal policy:

```hcl
path "pki/root/generate/internal"        { capabilities = ["update"] }
path "pki/issuer/+/sign-intermediate"    { capabilities = ["update"] }
path "pki/revoke"                        { capabilities = ["update"] }
path "pki/issuer/+"                      { capabilities = ["delete"] }
path "pki/key/+"                         { capabilities = ["delete"] }

path "pki_int/intermediate/generate/internal" { capabilities = ["update"] }
path "pki_int/intermediate/set-signed"        { capabilities = ["update"] }
path "pki_int/issuers/import/bundle"          { capabilities = ["update"] }
path "pki_int/issuer/+/sign-verbatim"         { capabilities = ["update"] }
path "pki_int/revoke"                         { capabilities = ["update"] }
path "pki_int/issuer/+"                       { capabilities = ["delete"] }
path "pki_int/key/+"                          { capabilities = ["read", "delete"] }
path "pki_int/keys/import"                    { capabilities = ["update"] }
```

`pki_int/keys/import`, and `read` on `pki_int/key/+`, let AXIAM import a CA's
key under a name made of the CA's id and find it again. That is what makes a
[move into this engine](#moving-a-ca-you-already-have-into-vault) that was
interrupted safe to repeat. A policy without them still works: AXIAM logs a
warning at each import, and an interrupted one then has to be cleaned up by hand.
Reading a key returns its name and type, never the key.

`sign-verbatim` takes the CSR's subject and extensions as given, because AXIAM
has already decided what the certificate says — subject, validity, algorithm,
and the tenant policy behind them. A Vault role would restate a subset of those
rules in a second place and the two would drift. The cost is real and worth
naming: the policy on that path is what stands between a compromised AXIAM and a
certificate for any name at all. An operator who wants Vault to enforce names as
well can add a role against the same issuer; what they cannot do is have
neither.

That was measured against Vault 1.18.3 and 1.20: `sign-verbatim` copies every
extension a CSR requests into the certificate, except `basicConstraints`. A CRL
distribution point, AIA or authority key identifier in the CSR replaces the one
Vault would have written. So whoever may call that path can also put a
certificate-signing key usage or a private identity extension, such as the Active
Directory SID, on a leaf. AXIAM refuses such a CSR before Vault sees it; a caller
with the Vault token is not bound by that. The leaves AXIAM asks for carry only
key usage, extended key usage, the two key identifiers, subjectAltName and the
URLs configured on the mount. Details:
[the measurement](../../claude_dev/vault-sign-verbatim-measurement-2026-12-28.md).

Revocation deletes the issuer and then the key, at both tiers — in that order,
because Vault refuses to delete a key an issuer still references. A tenant
signing CA has one tier of its own to delete (the root above it is the
organization's) and is then revoked on the root's mount; see below.

### Revoking a leaf, and the list relying parties read

Vault, not AXIAM, signs a `vault_pki` CA's certificate revocation list: Vault
signs on AXIAM's behalf only certificate requests, so AXIAM's own CRL route
answers `404` for such a CA. Revoking one of its leaves
(`POST /api/v1/certificates/{id}/revoke`) therefore also revokes it in Vault,
with `POST <int_mount>/revoke` and the certificate's serial, through the same
address and token issuance uses — hence `pki_int/revoke` in the policy above.
Vault's list names the leaf from its next rebuild.

AXIAM's revocation is written first and stands whatever Vault answers: device
sign-in and the mTLS client methods refuse the certificate at once either way.
The request tries Vault twice within ten seconds; if Vault refuses or cannot be
reached, the route still answers `200`, an audit row
`certificate.vault_revocation_pending` records why, and the cleanup job's
`vault_revocation` sweep (`GET /health/jobs`) forwards it on a later tick,
retrying until Vault accepts. The same sweep forwards revocations that come from
no request — a directory deprovisioning revokes a user's certificates in bulk —
and, on the first tick after an upgrade, the revocations of such leaves made
before 1.0.0. Vault answers a second revocation of the same serial with
success, so a retry is harmless. A leaf of a CA that has itself been revoked is
not forwarded: revoking the CA deleted its issuer from Vault, and the CA's own
revocation goes on its parent's list instead (below).

**A revocation Vault keeps refusing.** The sweep does not ask again at every
tick. Each refusal is recorded on the certificate row (schema v95:
`vault_forward_attempts`, `vault_forward_last_error`, `vault_next_attempt_at`)
and pushes its next attempt out: one minute, doubling, to a ceiling of six
hours. A row is read soonest-due first, so a serial Vault refuses for good (one
a `no_store` role never recorded, a mount since reconfigured) does not hold back
the revocations behind it. A replica claims a row by writing its next-attempt
date before it asks Vault, and only the replica whose write matched asks, so
several replicas sweeping at once cost one call per row, not one each. The
recorded reason is a status and a short message, cut to 256 characters; it
never holds a token or a response body.

While a row has failed fewer than twelve times, a refusal fails the
`vault_revocation` job in `/health/jobs`, as before. From the twelfth failure —
about a day of attempts — the job stops failing for that row and the count of
such rows is reported as a separate job, `vault_revocation_failing`, which is
unhealthy while any row has reached it. The row is still retried every six
hours; clearing it is the operator's: fix the Vault mount or policy so the
revoke call succeeds, and the next retry forwards it. A revocation Vault cannot
ever accept (a serial it never recorded) stays in that count until the
certificate expires, since a `no_store` role has nothing for Vault to revoke and
the leaf is bounded by its validity.

**Revoking a tenant signing CA.** A tenant signing CA under a `vault_pki`
organization CA was signed by that CA's root in Vault (`pki/issuer/<root>/sign-intermediate`),
so the list relying parties check for it is the root's, which Vault signs.
Revoking it (`POST /api/v1/organizations/{org_id}/ca-certificates/{id}/revoke`,
or deleting its tenant) releases its issuer and key from `pki_int` and then
revokes its certificate with `POST <root_mount>/revoke` and its serial — hence
`pki/revoke` in the policy above. (For an organization CA whose key locator
records no root, imported or created with `issue_from_root`, it is that CA's
own mount.) The order is deliberate: Vault refuses to revoke a serial that is
still an issuer in the same mount, and once the tenant CA's issuer is deleted
its serial is a stored certificate like any leaf's. A CA signed from a caller's
CSR (`external` custody) is forwarded the same way; one signed in AXIAM before
its parent's key moved into Vault is not, since Vault never recorded it, and
AXIAM's own list for the parent names it either way.

**One mount for parent and children.** The order above is a dependency, not a
courtesy, wherever a parent signs from the mount that also holds its
subordinates' issuers (an organization CA whose key locator records no root):
while the revoked CA's issuer is still in that mount, Vault refuses the
forward with `adding issuer (id: …) to its own CRL is not allowed`. The issuer
is deleted after AXIAM's revocation is written, and a delete that failed (it is
logged and does not undo the revocation) or a process that died in between
would leave the CA refused at every forward. The `vault_revocation` sweep
therefore recognises that refusal and deletes the CA's own issuer and key again
before it forwards — before the forward when the row has already recorded the
refusal, else right after the refused forward and with one more forward in the
same attempt. Deleting what is already gone is not an error, and only the
revoked CA's own issuer and key are ever deleted. With a root and an
intermediate mount (the usual layout) the refusal does not arise. Vault's
`POST <mount>/issuer/<child>/revoke`, which would put the issuer on its
signer's list without deleting it, is not used: it needs Vault 1.11 or later.

Everything that applies to a leaf applies here: AXIAM's revocation stands
whatever Vault answers, the request tries twice within ten seconds (a tenant
deletion once per CA, within one ten-second budget for all of them), a refusal
is recorded as `ca_certificate.vault_revocation_pending` in the organization's
audit log (and as `signing_ca_vault_revocations_pending` on the tenant
deletion's record), and the `vault_revocation` sweep retries it with the same
backoff and claim, from the CA's row (schema v96: `vault_revoked_at` and the
three backoff columns on `ca_certificate`), which keeps the certificate and its
parent after the key is gone and until eight days after it expires. A CA
refused twelve times counts in `vault_revocation_failing` with the leaves. On
the first tick after an upgrade, the sweep forwards the subordinate CAs revoked
before 1.0.1.

**Where relying parties fetch the list.** Leaves of a `vault_pki` CA carry
Vault's own profile, not an AXIAM distribution point. Configure the
distribution point Vault writes into them on the issuing mount, and point
relying parties at Vault's per-issuer list:

```sh
# Each issuer's list, DER — the issuer id is in the CA's key locator
# (`issuing.issuer`), also shown by `vault list pki_int/issuers`:
curl https://vault.internal:8200/v1/pki_int/issuer/<issuer_id>/crl/der

# Have Vault name it in every certificate it signs from now on:
vault write pki_int/config/urls enable_templating=true \
    crl_distribution_points='{{cluster_aia_path}}/issuer/{{issuer_id}}/crl/der'
vault write pki_int/config/cluster aia_path=https://vault.internal:8200/v1/pki_int
```

The list must be reachable by the relying parties, which an internal Vault
listener may not be; publishing it elsewhere is Vault's configuration, not
AXIAM's. Vault rebuilds its list on each revocation unless its CRL is
configured for periodic or delta rebuilds (`pki_int/config/crl`).

### What `vault_pki` does not remove

The subscriber's key. Leaf keys are generated by AXIAM and returned once,
exactly as under every other custodian, **unless the caller brings a CSR** —
see "Or bring a CSR" below, where the key never exists on the server at all.
What `vault_pki` custody moves is the *signature*; a CSR carries the public
half and nothing else.

## Issue a leaf certificate

Leaf certificates are tenant-scoped and are issued for a user, a service, or
an IoT device — set `cert_type` accordingly:

```
POST /api/v1/certificates
{
  "issuer_ca_id": "<ca-certificate-uuid>",
  "subject": "jdoe@example.com",
  "cert_type": "User",
  "key_algorithm": "EcdsaP384",
  "validity_days": 365,
  "metadata": {}
}
```

`cert_type` is one of `User` (authenticate a human user), `Service`
(authenticate a service/service-account), `Device` (authenticate an IoT
device), or `Server` (a certificate a TLS server presents — see
[Server certificates](#server-certificates-and-the-names-they-may-carry)).
Response (`201`) is a `GeneratedCertificate`: the stored
certificate metadata plus `private_key_pem`, again returned only once — and,
when the issuing CA is under `vault_pki` custody, `chain_pem` holding the chain
the signer returned. A tenant may cap `validity_days` via its
`max_certificate_validity_days` metadata setting; requests exceeding that cap
are rejected.

### Serial numbers (1.1.0)

Every certificate AXIAM signs itself — a generated leaf, a CSR-signed leaf, a
root CA, an intermediate CA — carries a fresh serial of 20 random octets from
the operating system's CSPRNG, top bit clear (positive, and within the 20 octets
RFC 5280 §4.1.2.2 allows). A certificate Vault's PKI engine signs carries the
random serial Vault chose. The serial is therefore never a function of the key:
the same CSR signed twice yields two certificates with two serials, and
revoking one leaves the other off the CRL.

**Correction (2026-10-14, #653).** Before 1.1.0 AXIAM left the serial to
`rcgen`, which wrote the first 20 bytes of SHA-256 over the subject public key.
Two certificates one CA issued on one key (a CSR signed twice, a re-issue on a
retained key) carried the same serial, contrary to RFC 5280 §4.1.2.2, and a CRL
entry for one revoked both. Certificates issued before the upgrade keep the
serial they were issued with; a pair that already shares one stays a pair, and
revoking one still lists both until both are revoked or expired. Re-issue the
pair on fresh serials if that matters to you.

The database records each certificate's serial (lower-case hex of the serial's
big-endian magnitude, the bytes a CRL entry carries) and refuses a second
certificate under the same issuing CA with the same serial (schema v99, unique
on `(issuer_ca_id, serial)`; a CA is keyed on `(parent_ca_id, serial)`, and a root
CA, whose serial is its own issuer's choice, is not recorded). Rows written
before v99 have no recorded serial and are not indexed, so the upgrade cannot
fail on a pair that already shares one.

### A user certificate names its account (`user_id`, 1.0.1)

A `User` certificate can say which account it was issued for: send `user_id`
(the user's id) on `POST /api/v1/certificates` or `POST
/api/v1/certificates/sign-csr`, and every read of the certificate returns it.
It is optional, accepted only with `cert_type: User`, must name a user of the
tenant being acted on that has not been deleted or erased, and, when the
request also carries `metadata.user_id`, the two must agree — each refusal is a
`400` naming the problem. It does not change what the certificate
authenticates as: that is still the service account it is bound to.

What it changes is which certificates are revoked when an account loses its
credentials — **linking it to a directory entry, an administrator deleting it,
and the Art. 17 erasure purge** all revoke the account's still-active `User`
certificates:

- a certificate whose `user_id` is the account is revoked;
- a certificate whose `user_id` names **another** account is never revoked on
  this account's behalf, whatever its common name or metadata says;
- a certificate with no `user_id` — every certificate issued before 1.0.1
  (schema v98 copies nothing into the new column), and a `User` certificate
  issued without one — falls back to the 1.0.0 convention: revoked when its
  `metadata.user_id` names the account, or when its subject common name equals
  the account's username or email, ignoring case — the name match bounded
  twice:
  - only a certificate **issued since the account was created** matches by
    name: one older than the account was not issued for it;
  - a name **another account of the tenant also holds**, ignoring case, as its
    username or email and in any status, matches nothing: usernames and
    emails are unique only case-sensitively, so `alice` and `Alice` can both
    exist, and deleting or erasing one must not revoke the other's
    certificate.

  Within those bounds the name match still errs towards revoking — an unbound
  certificate issued after the account, under its unambiguous name, is revoked
  with it even if it was meant for someone else — and an unbound certificate
  of the account that falls outside them (older than the account, or under a
  shared name) stays active: revoke it by id
  (`POST /api/v1/certificates/{id}/revoke`). Issuing with `user_id` is how to
  avoid both.

The revocations are dated, so they are on the issuer's
[revocation list](#certificate-revocation-lists) at once, and under a
`vault_pki` CA the cleanup job's `vault_revocation` sweep forwards them to
Vault. Revoked rows are kept, not deleted, until they expire, as every revoked
certificate is.

### Which CA a caller may issue under

A signing CA row carries the tenant it signs for, and both leaf paths read it.
An `issuer_ca_id` outside the caller's reach answers **404**, not 403: a CA you
may not use is a CA you cannot see, and the refusal is made before the CA's own
state is read, so it cannot be used to learn that some other tenant's CA exists,
is revoked, or has expired.

| Issuing CA | Ordinary tenant principal | Principal in the organization scope |
| --- | --- | --- |
| The signing CA of the tenant being acted on | issues | issues |
| Another tenant's signing CA | **404** | **404** |
| An organization-level CA (the trust anchor) | **404** | issues |
| A CA of another organization | **404** | **404** |

"The tenant being acted on" is the caller's own tenant, or whichever tenant it
named in `X-Axiam-Tenant` and was allowed to act on. An organization
administrator issuing under a particular tenant's signing CA therefore names
that tenant on the request, exactly as for every other tenant-scoped call.

Before AXIAM 1.0.0-beta17 the issuing CA was scoped to the **organization**
only: any principal holding `certificates:generate` could name any CA of the
organization, including a sibling tenant's signing CA and the organization
anchor above it. The resulting leaf was recorded under the caller's tenant with
another tenant's issuer, and chained to the root every relying party in the
organization trusts.

**Upgrading.** Certificates already issued that way are left exactly as they
are: AXIAM does not revoke on your behalf, because revocation is an operator's
act with consequences for whatever is presenting those certificates right now.
Find them by listing each tenant's certificates and comparing `issuer_ca_id`
against that tenant's signing CAs; revoke what should not exist and re-issue it
under the right CA. A deployment whose tenants were issuing leaves directly
under the organization CA needs a signing CA per tenant
(`POST /api/v1/organizations/{org}/tenants/{tenant}/signing-cas`) before its
tenant administrators can issue again — which is the tier those CAs exist for.

### Server certificates, and the names they may carry

A `Server` certificate is the one AXIAM leaf a TLS **server** can present: it
carries `subjectAltName` entries and `extendedKeyUsage: serverAuth`. Signed by a
tenant CA under the organization root, it is trusted by every relying party
that trusts that root — a browser, a gateway, an MQTT client — so the names it
may carry are fenced, and the fence is written by the organization:

```
POST /api/v1/certificates
{
  "issuer_ca_id": "<tenant-signing-ca-uuid>",
  "subject": "api.lakeside.internal",
  "cert_type": "Server",
  "key_algorithm": "EcdsaP384",
  "validity_days": 90,
  "subject_alt_names": [
    { "dns": "api.lakeside.internal" },
    { "dns": "*.plant.lakeside.internal" },
    { "ip": "10.0.0.5" }
  ]
}
```

Every SAN, **and the common name**, must be admitted by the tenant's effective
`server_cert_allowed_names` setting. The list is **empty by default, and empty
refuses every `Server` request** with `400` — no deployment issues a server
certificate until an organization administrator says for which names.
`subject_alt_names` is required for `Server` (TLS clients match the host
against the SAN list and ignore the common name) and refused with `400` on every
other type. DNS and IP names only; URI and e-mail SANs are not offered.

The list lives in the settings hierarchy
(`PUT /api/v1/organizations/{org}/settings`, field `server_cert_allowed_names`;
read back as `certificate.server_cert_allowed_names`). Three entry forms:

| Entry | Admits | Does not admit |
| --- | --- | --- |
| `.lakeside.internal` | `a.lakeside.internal`, `a.b.lakeside.internal`, `*.lakeside.internal` | `lakeside.internal` itself, `xlakeside.internal` |
| `lakeside.internal` | `lakeside.internal` only | anything below it, `*.lakeside.internal` |
| `10.0.0.0/8`, `fd00::/8`, `10.0.0.5` | an IP SAN of the same family inside the prefix | the other family |

The rules, each pinned by a test:

- A leading dot means **strictly below**, matched on label boundaries. The apex
  is a different name — often the organization's own — so list it without the
  dot when it is meant.
- Names compare **case-insensitively**. A **trailing dot** is refused, in
  entries and requests alike.
- **Internationalised names** must be written as A-labels (`xn--…`); a Unicode
  label is refused rather than converted, so there is one spelling to match.
- A **wildcard** is a whole leftmost `*` label in a request, admitted by a
  suffix entry at or above the rest (`*.a.x` by `.a.x` or `.x`). Entries never
  contain `*`, and `a*.x` or a bare `*` is refused.
- An **IPv4-mapped IPv6** address (`::ffff:10.0.0.5`) is refused in requests and
  entries; write the IPv4 address. A CIDR with host bits set is refused with the
  canonical form named.

**Tenants may only narrow it.** A tenant override
(`PUT /api/v1/settings`, same field) may remove entries or narrow one
(`.plant.lakeside.internal` under `.lakeside.internal`, `10.1.0.0/16` under
`10.0.0.0/8`); an entry no organization entry covers is refused with `400`. If
the organization later shrinks its list, each tenant's effective list is the
**intersection** of the two, computed on every read — a tenant never keeps a
name the organization withdrew, and never gains one it had removed.

**Under `vault_pki` custody** a generated `Server` leaf is issued normally: AXIAM
puts the admitted names in the CSR it builds itself, because Vault's
`sign-verbatim` reads SANs from the CSR and ignores `alt_names` and `ip_sans`. A
`Server` certificate from **your own CSR** (`sign-csr`) is refused under a
`vault_pki` CA for the same reason — the names would have to come from the CSR,
which may not carry any. Use `POST /api/v1/certificates` there, or a CA whose
key AXIAM holds.

A `Server` certificate **authenticates nobody**: binding one to a service
account is refused with `400`, device login refuses it, and its `serverAuth`
usage fails the `clientAuth` check every client-certificate verifier makes.

**In the admin console.** *Certificates → Generate Certificate* and *Sign a
CSR* offer the `Server` type. Choosing it opens a list of names, one row per
name, each a DNS name or an IP address; the list is required for `Server` and
not shown for any other type, so a `User`, `Service` or `Device` request is
sent exactly as before. The console checks only that each row is filled in.
Whether a name is admitted is the server's decision, and its `400` — an
off-list name, a Unicode label, a trailing dot, a wildcard that is not a whole
leftmost label, an IPv4-mapped address, or a `Server` CSR under a `vault_pki`
CA — is shown in the dialog word for word.

The list itself is edited in three places, each explaining the three entry
forms, that an empty list refuses every `Server` request, and that a tenant
may only narrow: the organization's **Settings** tab (the baseline), a tenant's
own **Settings** page (its override, shown as the effective list the server
reads back), and the tenant detail page's **Security Overrides** panel, where
*Override Server certificate names* unchecked means "follow the organization"
and checked with no entries means "this tenant issues none". A widening is
refused by the server with `400`, and the console shows that refusal as it
comes rather than checking coverage itself.

The fence is AXIAM's. X.509 `nameConstraints` in the tenant CA itself — so the
fence would also hold for a relying party that never talks to AXIAM — is
deliberately not built yet: changing the list would then mean re-issuing the
CA.

### What every leaf may be used for

Since 1.0.0-beta17 every leaf carries `keyUsage` and `extendedKeyUsage`, from
one profile both leaf paths and both custodians share:

| Type | Key | keyUsage | extendedKeyUsage |
| --- | --- | --- | --- |
| `User`, `Service`, `Device` | Ed25519, ECDSA | digitalSignature | clientAuth |
| `User`, `Service`, `Device` | RSA | digitalSignature, keyEncipherment | clientAuth |
| `Server` | Ed25519, ECDSA | digitalSignature | serverAuth |
| `Server` | RSA | digitalSignature, keyEncipherment | serverAuth |
| `SamlSigning` (internal) | RSA-4096 | digitalSignature | documentSigning |

`SamlSigning` is the tenant SAML identity provider's assertion-signing leaf
(`id-kp-documentSigning`, RFC 9336, so no TLS verifier accepts it; no SANs). It is
internal-only: it is not a value of the API's `cert_type`, it is never a
certificate row, and it is issued, sealed under `pki_encryption_key` and stored by
the SAML IdP credential service rather than through `POST /certificates`.

**Upgrading.** Before 1.0.0-beta17 leaves carried neither extension, which
X.509 reads as "any usage" (and, under `vault_pki` custody, generated leaves
carried Vault's default `keyUsage` with no `extendedKeyUsage`). The profile only
narrows: a `User`, `Service` or `Device` certificate keeps every use AXIAM has
ever made of it — mutual-TLS client authentication, device login, RFC 8705
`tls_client_auth` — and loses only the ability to act as a TLS server, which it
never had in practice because it carried no SAN. Certificates issued before the
upgrade are not re-issued and keep carrying neither extension; they behave as
they always did until they are rotated. A consumer that pinned "no key usage
extension" on an AXIAM leaf — nothing in AXIAM does — needs to accept the
profile.

### Or bring a CSR

If you already hold the key — generated on a hardware token, an HSM, or
anywhere else you would rather AXIAM never see — send the certificate signing
request instead of asking AXIAM to make a key for you:

```
POST /api/v1/certificates/sign-csr
{
  "issuer_ca_id": "<ca-certificate-uuid>",
  "csr_pem": "-----BEGIN CERTIFICATE REQUEST-----\n...\n-----END CERTIFICATE REQUEST-----",
  "cert_type": "Service",
  "validity_days": 365,
  "metadata": {}
}
```

`certificates:generate` is the required permission — signing a CSR mints a
certificate under your CA exactly as generating one does, and is gated the
same way. A few rules follow directly from what it means to sign someone
else's key rather than mint your own:

- **Possession is proved, not assumed.** The request is only accepted if its
  self-signature verifies — that is what a PKCS#10 signature is for, and a
  CSR that does not verify against its own declared key never reaches the CA.
  A malformed or unsigned CSR is refused with `400`, and so is one signed with
  RSA and SHA-1.
- **The name and key are kept, not restated.** `subject` and `key_algorithm`
  are read off the CSR itself, not accepted as separate request fields, so
  there is no second place for those two facts to disagree. `subject` is the
  common name; for the rest of the CSR's subject see
  [Which CSR subject attributes are certified](#which-csr-subject-attributes-are-certified).
- **Any requested extension other than `basicConstraints` and the key's own
  `subjectKeyIdentifier` is refused outright — not silently dropped.** That
  covers `subjectAltName`, `keyUsage`, `extendedKeyUsage`, CRL distribution
  points, authority information access, certificate policies, the Microsoft
  certificate template extensions Windows `certreq` adds, and any private OID.
  A `subjectKeyIdentifier` — which OpenSSL and `certreq` add by default — is
  accepted when its value is the key's identifier (SHA-1 of the public key, as
  OpenSSL, Windows and Vault compute it, or SHA-256 truncated to 160 bits as
  RFC 7093 and Go compute it); any other value is refused, so a leaf never
  carries an identifier you chose, whichever custodian signs it. A `Server` certificate's names
  go in the request's `subject_alt_names` field, never in the CSR, and its
  usages are AXIAM's profile. A CSR asking for any of them
  is rejected with `400` before signing, on any custodian. This is stricter
  than it needs to be for the in-process signer, which would simply overwrite
  them — but under Vault custody, `sign-verbatim` honours the CSR's key usage
  extensions when the CSR carries them, discarding whatever AXIAM's request
  otherwise says about key usage. Silently stripping the extensions would
  therefore keep the promise "a CSR's requested extensions never reach the
  certificate" true against one signing custodian and false against the
  other, for the identical request. Refusing the request up front keeps the
  promise true everywhere, at the cost of asking you to submit a plainer CSR.
  `basicConstraints` needs no such rule: a CA-requesting CSR comes back a
  leaf either way, since the in-process path overwrites it and Vault ignores
  it. As a second line, every issued leaf — generated or CSR-signed, on
  every custodian — is checked against AXIAM's leaf profile before it is
  stored: not a CA, and no extension other than basicConstraints, key usage,
  extended key usage, subjectAltName, subject and authority key identifiers,
  CRL distribution points, Freshest CRL, authority information access and
  certificate policies. The list is strict (measured against Vault
  1.18.3 and 1.20), so one unexpected extension stops issuance under that
  CA until the profile is reviewed. Since 1.10.0 the values are compared as well: the
  leaf must verify under the CA it was requested from and carry its name as the issuer, and
  state the subject, key, names and usages that were asked for. Its validity is exact when
  AXIAM signs; Vault may shorten it, and its clock may differ by an hour. The
  revocation list, issuer and policy pointers Vault adds are its operator's settings and are
  not compared. Under `vault_pki`, a leaf that fails the
  check is also **revoked in Vault** (which keeps what `sign-verbatim`
  issues) before the request fails; if Vault cannot be reached, the serial is
  logged for revocation by hand.
- **Key policy is enforced on the actual key, not its label.** The CSR's
  public key must be Ed25519, ECDSA on P-384 or P-521 (signed with SHA-256,
  SHA-384 or SHA-512 — `openssl req` uses SHA-256 unless told otherwise), or
  RSA with a *measured* modulus of at least 4096 bits — an RSA-2048 key is refused even if something upstream of you
  labelled it otherwise, because AXIAM reads the SPKI itself rather than
  trusting a name.
- **The response carries no key.** It is a plain `Certificate` — the same
  shape `GET`ting a certificate back returns — with no `private_key_pem`
  field at all, because there is no key for AXIAM to have returned. Do not
  expect the field to be present-but-null; look for the certificate and
  chain only.
- **Custody note.** Everything else about the certificate — validity bounds,
  issuer checks, revocation, and how it binds to a service account or
  authenticates a device over mTLS — works exactly as it does for a
  server-generated leaf. The only thing that differs is who held the private
  key before the certificate existed.

The same request over `curl`:

```bash
curl -X POST https://axiam.example.com/api/v1/certificates/sign-csr \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d @- <<EOF
{
  "issuer_ca_id": "$CA",
  "csr_pem": "$(sed ':a;N;$!ba;s/\n/\\n/g' service.csr.pem)",
  "cert_type": "Service",
  "validity_days": 365
}
EOF
# → 201, a Certificate with no private_key_pem field — the key stayed on
#   whatever device produced service.csr.pem.
```

### Which CSR subject attributes are certified

Relying parties authorize on a certificate's `O` and `OU` — Kubernetes reads
`O` as a group — so a CSR may only state there what AXIAM knows to be true.
The rule is the same for `certificates/sign-csr` and `signing-cas/sign-csr`:

| CSR attribute | CA whose key AXIAM holds (`database`, `vault`) | `vault_pki` CA |
|---|---|---|
| `CN` (exactly one) | kept | kept |
| `CN` that contains `=`, or starts with `system:` (see below) | refused with `400` | refused with `400` |
| `C`, one value of two capital letters | kept | kept |
| any other `C` | dropped | refused with `400` |
| `O` equal to the AXIAM organization's name | kept | kept |
| `OU` equal to the tenant's name | kept | kept |
| any other `O` or `OU` | dropped | refused with `400` |
| `O` or `OU` that starts with `system:` or contains `=`, even as the organization's or tenant's name | dropped | refused with `400` |
| `L`, `ST`, `street` | dropped | leaf: **copied by Vault's `sign-verbatim`**, refused with `400` if the value contains `=`; signing CA: dropped |
| any other attribute (`serialNumber`, `UID`, `emailAddress`, `DC`, ...) | dropped | leaf: refused with `400`, naming it; signing CA: dropped |

- The comparison is exact: case, spacing and Unicode normalisation all count.
- Where `O` or `OU` is repeated, every value must match, or the attribute is
  treated as foreign.
- The tenant is the one the certificate is issued in (for a signing CA, the one
  it is for). The organization's own scope is not a tenant, so no `OU` matches
  there.
- Kubernetes gives names that start with `system:` rights of their own
  (`O=system:masters` is cluster administrator). An organization or a tenant
  may be called that, but no certificate carries the name as `O` or `OU`. The
  test ignores case and surrounding spaces.
- Kubernetes reads the common name as the user name, and `system:` names have
  rights there too (`system:kube-controller-manager`). In a cluster that trusts
  an AXIAM CA, anyone who may have a certificate issued could become that user.
  Such a common name is therefore refused with `400` on every issuance path:
  generated leaves and CAs as well as CSRs. An operator who issues a cluster's
  own certificates with AXIAM allows it for the whole deployment with
  `AXIAM__PKI__ALLOW_SYSTEM_COMMON_NAMES=true`. `O` and `OU` stay refused.
- `=` starts a new attribute where a subject is written without escaping, so it is
  refused in every common name, and an organization's or a tenant's name that
  contains it is not certified.
- **`vault_pki` leaves:** `sign-verbatim` signs the CSR's subject as it is, so
  `L`, `ST` and `street` reach the certificate unchecked against anything. They
  name a place, not a holder: a relying party must not authorize on them.

**Upgrading.** Under a CA AXIAM holds the key for, certificates signed from a
CSR now carry `C`, and a matching `O`/`OU`, where they used to carry the common
name only. Under `vault_pki`, a `sign-csr` request with any other `O` or `OU`
(for example `openssl req -subj "/O=Acme Ltd/..."` where the organization is
named `Acme`) is now refused, and a signing CA signed from a CSR now carries
`C` and the matching `O`/`OU`.

**Upgrading past 1.7.1.** Under `vault_pki`, a leaf CSR whose subject has a
`serialNumber`, `UID`, `emailAddress`, `DC` or any other attribute that is not
in the table above is refused with `400`: remove it from the CSR. A `C` that is
not two capital letters is refused there and dropped elsewhere, and a common
name that contains `=` is refused everywhere. A common name that starts with
`system:` is refused everywhere, for generated certificates too, unless
`AXIAM__PKI__ALLOW_SYSTEM_COMMON_NAMES=true` is set: set it before the upgrade if
AXIAM issues certificates such as `system:node:<name>`. Certificates issued
before stay valid.

## Bind a certificate for mTLS

**Every certificate that authenticates — `Service` *and* `Device` — must be
bound to a service account first.** A certificate identifies a key; a service
account is what AXIAM authorizes. Without the bind there is nothing for the
authenticated connection to *be*, and the login is refused with `401`
(`axiam-pki::mtls::DeviceAuthService::authenticate_device` resolves
`get_bound_service_account` and returns "certificate is not bound to a service
account" when it answers `None` — `crates/axiam-pki/src/mtls.rs:154-160`).

Earlier revisions of this guide said the opposite for devices — that a `Device`
certificate needs no bind and that looking for a bind endpoint was looking for
something that does not exist. That was wrong, and wrong in the direction that
costs an afternoon: the fleet is commissioned, the certificates verify, and
every device is refused with no obvious reason.

The order, once:

1. **Create the service account.** `POST /api/v1/service-accounts` — this is
   the identity the device or service will act as.
2. **Issue the certificate**, in the same tenant
   (`POST /api/v1/certificates`), with `cert_type` `Device` or `Service`.
3. **Bind it.**

   ```
   POST /api/v1/service-accounts/{sa_id}/bind-certificate
   { "certificate_id": "<certificate-uuid>" }
   ```

   Requires the **`certificates:bind`** permission. Both the certificate and
   the service account must belong to the caller's tenant, the certificate
   must not be a `Server` certificate (refused with `400`: it names a host and
   cannot authenticate a client), and it must be **`Active`** and **not expired** — a revoked or expired certificate
   binds happily and then fails every device sign-in, so the bind refuses it with
   `400` rather than leaving a service account that is configured for mTLS and
   cannot connect.
4. **Then the device authenticates**, over mTLS.

What happens at that fourth step is what the old paragraph described correctly:
AXIAM computes the presented certificate's SHA-256 fingerprint, looks the
certificate up by it, checks it is `Active` and unexpired, cryptographically
verifies the chain, and requires that chain to reach a CA an operator flagged
as an **mTLS trust anchor** (the walk is up the chain, because a tenant signing
CA is an intermediate and deliberately not itself an anchor). Only then does it
resolve the bound service account. Each of those is necessary; none of them is
sufficient, and the fingerprint match least of all.

### The token a device gets back is bound to its certificate

`POST /api/v1/auth/device` answers with an access token carrying an RFC 8705
`cnf` claim:

```json
{ "cnf": { "x5t#S256": "<base64url SHA-256 of the presented certificate, unpadded>" } }
```

The token is therefore **not** a bearer credential. AXIAM refuses it on any
connection that does not present the same certificate again, and so must every
relying party that verifies AXIAM's tokens itself — contract §10.1 rule 9 makes
the check mandatory in all eleven SDKs, and phrases it as *reject when you
cannot verify* rather than *verify when you can*: a validator that does not
understand `cnf` must refuse the token, never read it as unbound.

The reasoning is the point of the endpoint. A device proves possession of a
private key to obtain this token. Handing back a bearer credential throws that
proof away at the moment it becomes useful: a token read off the device's flash,
lifted from a log, or captured from a misconfigured egress proxy would be as
good as the key the device went to the trouble of protecting. With the claim, a
stolen token is worth nothing without the key.

**Where the claim is not made, and why.** The token carries no `cnf` when the
certificate reached AXIAM through the `X-Client-Certificate` header rather than
a TLS handshake AXIAM itself terminated — the trusted-proxy deployment enabled
by `AXIAM__AUTH__TRUST_FORWARDED_CLIENT_CERT`. On that deployment the
certificate is present at login and absent from every later request, because it
never travelled further than the proxy. Minting a bound token there would mint a
credential AXIAM itself would refuse on its first use. Those deployments get
bearer device tokens, exactly as before; moving the boundary is a deployment
decision — terminate mTLS at AXIAM — and not something a claim can paper over.

**Over gRPC**, the check reads the certificate rustls verified for the
connection. That listener asks for one only when
`AXIAM__GRPC_TLS_CLIENT_AUTH` is `optional` or `required` (see
[the deployment guide](../deployment/README.md#the-grpc-listener-tls-and-client-certificates)).
Under the default, `off`, a certificate-bound token presented there has no
evidence to match and is refused. That is the fail-closed direction. With client
authentication on, a device presents the same certificate it logged in with,
and its token is accepted over gRPC as it is over REST.

**Upgrading.** A token minted before this change carries no `cnf` and is
accepted exactly as it always was; the check is "if `cnf` is present". The
migration therefore lasts one access-token lifetime and costs nobody a refusal.

## Turn on mutual TLS using a CA AXIAM generated

Binding a certificate (above) tells AXIAM which principal a certificate
belongs to. It does not tell the **TLS listener** to ask for one. That is a
separate switch, and this section is about setting it without hand-copying
certificates onto the server.

### The two settings, and why they used to be manual

The rustls listener verifies client certificates when two environment
variables are set:

| Variable | Meaning |
|---|---|
| `AXIAM__SERVER__TLS__CLIENT_AUTH` | `off` (default), `optional`, or `required` |
| `AXIAM__SERVER__TLS__CLIENT_CA_PATH` | PEM bundle of the CAs client certificates may chain to |

Setting them by hand means getting a copy of your organization CA's
certificate onto the server volume yourself, keeping it in step with the CA
you actually issue from, and remembering to replace it when you rotate — for
a CA that AXIAM generated, holds, and already shows you on a page.

### Flagging a CA instead

Mark an organization CA as an mTLS trust anchor, from the organization's
**Certificates** tab (the *Trust for mTLS* action) or over the API:

```
PUT /api/v1/organizations/{org_id}/ca-certificates/{id}/mtls-trust-anchor
{ "enabled": true }
```

Requires `ca_certificates:manage` — its own permission, because deciding what
the deployment accepts as a client identity is a broader act than issuing
under a CA.

An organization may have 32 flagged CAs that are active and in date; one more is
refused with `409`. The listener is shared, and a handshake has a bounded
number of signature checks, so no organization may use them up. CAs that were flagged before
1.10.0 stay flagged and trusted, however many they are.

**Known limit.** The bound is per organization. Four or more organizations that act
together, each flagging CAs under the name of another organization's CA, can still use up
the signature checks of a handshake, and that organization's devices then cannot connect with
a certificate. Nobody gains access by it. `ca_certificates:manage` is needed in each of them, and each flag is in the
audit log: revoke the CAs, or remove their flag, to end it. Where organizations do not trust one another, give
`CLIENT_CA_PATH` a bundle of your own, which then decides alone.

AXIAM then, **immediately and without a restart**:

1. collects every flagged CA that is `Active` and unexpired, across all
   organizations (there is one TLS listener per process, presenting one trust
   store);
2. installs that set on the running listener, which asks for a certificate from
   then on (`CLIENT_AUTH=optional`, unless you set it);
3. writes their **public** certificates as a single PEM bundle to
   `AXIAM__SERVER__TLS__CLIENT_CA_BUNDLE_PATH` — defaulting to
   `client-ca-bundle.pem` beside `AXIAM__SERVER__TLS__CERT_PATH`.

Every start reads the same set from the database, so a restart reaches the same
state.

`optional`, never `required`: a server that suddenly refuses every client
without a certificate would lock every browser out of the admin UI the moment
you flag a CA — including yours. `optional` verifies a certificate when one is
offered and leaves password and passkey logins working, which is what an IoT
deployment actually wants: devices authenticate by certificate, people do not.

### Whose anchor: `tls_client_auth`

The listener's trust store is the union of every organization's flagged CAs,
and any organization administrator with `ca_certificates:manage` can flag one —
an imported CA whose key they hold offline included. Until 1.0.0 (R1W1-02) an
OAuth2 `tls_client_auth` client was authenticated by a DN or SAN match under
*any* of those anchors, so one organization could mint a certificate carrying
another organization's client DN and obtain that client's tokens.

The listener now records, for each client certificate, the chain the handshake
verified it through (the fingerprints of each intermediate and of the anchor),
and the token endpoint accepts a `tls_client_auth` certificate only when:

- **AXIAM issued it in the client's own tenant** — a leaf issued in a sibling
  tenant, even under the same organization CA, is refused; or
- AXIAM did not issue it, and its chain **ends at a CA the client's organization
  holds**, active and in date, with **every CA on the chain that AXIAM records**
  held by the client's organization (a tenant signing CA: by the client's
  tenant). An anchor no organization holds — one placed in an operator's own
  `CLIENT_CA_PATH` bundle and never imported — is refused too: import it into
  each organization whose clients use it (a keyless import; it needs no flag
  when your bundle already carries it).

Either way a certificate AXIAM issued stands only while **every CA above it** is active
and in date: revoking an organization CA also ends what its tenants' signing CAs issued,
and nothing more is issued under them. Device sign-in asks the same up to the flagged CA.

Device sign-in is unaffected (it binds the certificate to a service account of
one tenant), and so is `self_signed_tls_client_auth`, whose credential is the
pinned thumbprint.

### Your own settings always win

If you have set `CLIENT_AUTH` or `CLIENT_CA_PATH` yourself, AXIAM fills in only
what you left unset and logs what it did. A `required` you configured is never
relaxed to `optional`, and a bundle you curated is never replaced with one
assembled from database rows.

That holds at runtime too, not only at boot. When the listener was built from a
`CLIENT_CA_PATH` of your own, flagging or un-flagging a CA re-reads **your**
bundle rather than installing the flagged set, exactly as the next start would
— so a flagged CA is trusted only if your bundle carries it, and an edit you
made to your bundle is picked up by the next flag change. That includes a
`CLIENT_CA_PATH` that names the very file the flagged-CA bundle would be written
to (`client-ca-bundle.pem` beside `CERT_PATH`, or `CLIENT_CA_BUNDLE_PATH`):
whether the path is yours is decided from your configuration before boot
touches anything, and a file you named is never written — boot logs a warning
that the flagged CAs are not trusted, and every reload re-reads your file.
The response to the flag change says so too: its `message` names
`CLIENT_CA_PATH` as what decides, and `trusted_anchors` counts the CAs in your
bundle. To stop trusting a CA there, take it out of the bundle; un-flagging it is
not enough.

Under `CLIENT_AUTH=required`, un-flagging the last CA when the listener reads
the flagged-CA bundle **fails closed**: the listener keeps requesting a client
certificate and refuses every one (`trusted_anchors: 0`) until a CA is flagged
again. It neither keeps trusting the CA you just un-flagged nor drops
`required` to "no certificate requested". Boot is stricter still and unchanged:
it refuses to start with no anchors under any `CLIENT_AUTH` you set other than
`off`, so after a restart in that state the server does not come up until
`CLIENT_AUTH` is changed or `CLIENT_CA_PATH` names a bundle of yours. Flagging a CA
needs the running server, so flag the next one before you restart. Earlier releases let a flag change replace your bundle, drop
`required` to "no certificate requested", or keep the un-flagged CA trusted
until the next restart (audit lead N19, wave-5 review).

### When no CA is flagged

The last CA can be un-flagged, revoked, or simply expire. Whether any is flagged is
decided from the database, not from the bundle file. "Follows the flagged CAs"
below means a REST listener without a `CLIENT_CA_PATH` of yours, and a gRPC
listener whose `AXIAM__GRPC_TLS_CLIENT_CA_PATH` is the bundle AXIAM writes.

| Listener | At start | While running |
|---|---|---|
| REST, follows the flagged CAs, `required` | the server refuses to start | refuses every client |
| REST, follows the flagged CAs, `optional` set by you | the server refuses to start | asks for no certificate |
| REST, follows the flagged CAs, `optional_self_signed` | the server refuses to start | asks for no certificate, so OAuth2 clients with a self-signed certificate cannot sign in either |
| REST, follows the flagged CAs, `off` in your configuration | starts, asks for no certificate | asks for no certificate |
| gRPC, follows the flagged CAs, `required` | **starts, refuses every client**, logs it | refuses every client |
| gRPC, follows the flagged CAs, `optional` | starts, asks for no certificate, so a certificate-bound token is refused | the same |
| Either, on a bundle of your own that is empty or unreadable | the server refuses to start | keeps its previous set |

A gRPC listener under `required` with nothing flagged does not stop the server
(since 1.8), because flagging a CA needs the running server. The first CA flagged
is trusted without a restart.

**A bundle file that lists CAs while none is flagged.** AXIAM starts every bundle it
writes with a comment line, `# Written by AXIAM from the CAs flagged as mTLS trust
anchors.` Such a file is out of date and is not trusted. A file without that line,
as 1.7 wrote it, counts as AXIAM's too when every certificate in it belongs to a CA
that AXIAM has on record, flagged or not. When a gRPC listener is configured on
such a file, the server replaces it, seconds after the start, by one that lists
nothing. Any other file is taken to be one you wrote
by hand at that path: the gRPC listener trusts it, the server does not write to it,
and a warning at start names it. **A bundle you write by hand belongs at a path of
its own**, because three limits follow:

- If you copied the certificate of a CA that AXIAM holds into that file yourself
  and never flagged the CA, it is no longer trusted there. Flag it, or move your
  bundle.
- The same happens when somebody imports the CAs your file lists. Any organization
  may import a public certificate (`ca_certificates:generate`), and once all of them
  are on record AXIAM takes the file for its own: gRPC no longer trusts it.
- A file left by 1.7 with the CA of an organization that was deleted before the
  first start of 1.8 looks like one of yours, so that CA stays trusted. Look for the
  warning and delete the file. The same holds when 1.8 recognised the file but could
  not write to it, and the organization was deleted before a later start.

If the file cannot be read, or the database fails just when the server asks whose it
is, the gRPC listener does not take it: at start it trusts nothing, later it keeps
the set it has. The question is asked again after 5 seconds, then at growing
intervals up to the configured one, so a file of yours is trusted at the first of
these tries that gets an answer. A bundle at a path of its own that cannot be read
still stops the start.

**Before AXIAM replaces a file without its comment line**, whoever wrote it, it keeps
a copy beside it as `<name>.replaced-<hash>` and logs that. The hash is of the
content, so no copy replaces another, also when several replicas share the volume, and
the same file is copied once. Delete the copies you do not need. If the copy cannot be written, the file is left as it is, which is
logged at `ERROR` and tried again; what the listeners trust does not depend on it.

**If the flagged CAs cannot be read at start**, a gRPC listener on that bundle starts
with what the file lists, or with nothing if it cannot be used. The first read that
works brings it in step: the flagged CAs, or, when none is flagged, the table above.
If none is flagged and it cannot be told whose the file is, the listener keeps what
the file listed, an un-flagged CA included, until a later try can tell. It is tried 5 seconds after the start, then at growing intervals up to the configured
one, with or without a broker.

### What is trusted of a flagged CA

Exactly one certificate per flagged CA: the one AXIAM recorded and shows,
found in the stored text by its fingerprint. Releases before 1.8 stored whatever
text was imported, and every certificate in it was trusted once the CA was
flagged. Startup logs a warning for each stored CA with more than one PEM block;
if a second CA in it was meant to be trusted too, import it on its own and flag
it. No listener reads anything else that is stored, but `GET` of such a CA still
returns the whole text, and the `chain_pem` of a tenant CA made under it before 1.8
may hold the further certificates: do not install either as a trust store unread.

A flagged CA whose stored certificate cannot be used is left out, is named in the
log at `ERROR`, and stops no other CA from being trusted or removed. If it was
trusted before, it no longer is.

A CA flagged by one organization is trusted by the listener, which serves every
organization. An organization can import and flag the public certificate of a CA
it does not own. That lets clients of that CA complete a handshake; it does not
sign them in. A device certificate must be on record in the tenant, and
`tls_client_auth` accepts only a CA of the client's own organization.

### The private key never leaves its custodian

Only `public_cert_pem` is written to the volume. The CA's signing key stays
wherever its custodian put it — in Vault, under your own policy (see
[CA key custody](#ca-key-custody)) — and is never copied to disk.

Nothing is weakened by the copy. A trust anchor is public by construction: it
is what the server hands every client during the handshake, and every device
that validates an AXIAM-issued chain already holds it.

### How it applies without a restart

rustls builds its `RootCertStore` once, when the listener is constructed, and
actix-web binds that config for the life of the process — which is why this
used to take effect only at the next boot.

What rustls *does* consult per handshake is the **verifier**. AXIAM installs a
`ReloadableClientCertVerifier` that delegates to a swappable anchor set, so the
config has something permanent to hold while what it trusts changes underneath
it. Flagging a CA rebuilds the set from the database, swaps it in from memory,
and then writes the bundle. Startup does the same. The bundle file is for
whatever else reads it, so a volume that is read-only, full or gone keeps no
un-flagged CA trusted and does not switch client verification off: the failure is
logged at `ERROR` and the write is tried again. Until 1.8 the file came first, and
a listener kept its old set when it could not be written.

The verifier is installed even when `client_auth` is `off`, and starts in
exactly that posture: it offers no client authentication until anchors exist.
That is what lets a deployment that boots with no flagged CA reach the anchored
state without a restart — the decision made when the listener is constructed is
the one that cannot be revisited.

Properties worth knowing:

- **Connections already established keep the verifier they handshook with.**
  That is correct rather than a limitation: a certificate accepted a moment ago
  does not become invalid mid-connection. Ending a session that is already
  authenticated is what session revocation is for.
- **Expiry is checked on every request.** Removing an anchor leaves open
  connections alone; the expiry of a certificate does not. When a connection is
  opened, resumed or not, the listener notes the earliest `notAfter` on the path
  the client certificate verifies through: its own, that of each intermediate,
  and that of the trust anchor. After that moment the REST listener answers
  `401` and closes, and the gRPC listener answers `UNAUTHENTICATED`; a new
  connection is accepted only if another path is valid, for example through a
  cross-signed CA or the CA's renewed certificate. Without one the gRPC listener
  closes it, and the REST listener answers `401` and closes.
- **Removing an anchor ends TLS session resumption.** A resumed session skips
  the client-certificate check, so when a CA leaves the trust store both
  listeners forget every session opened before, and offer no new one for 30
  seconds. The next connection of each client is a full handshake. A change that
  only adds a CA ends nothing. The listeners serve every organization, so an
  administrator of one who keeps flagging and un-flagging a CA keeps resumption
  off for all of them. That costs CPU time and latency and nothing else, and each
  change is in the audit log.
- **A set that cannot be installed changes nothing.** The replacement is parsed
  and the verifier fully built before anything is swapped, so a malformed bundle
  of your own leaves the listener verifying exactly as it was. The flag is still saved, the
  response says that it could not be applied (`restart_required: true`), and the
  server tries again by itself.
- **`restart_required` is usually `false`.** It is `true` when there was no
  listener to reload into (a plaintext deployment), or when the reload of one of
  the listeners failed. The response also carries `trusted_anchors`, the number of
  CAs the HTTPS listener now trusts (without one, the gRPC listener), and a
  `message` that names the listeners the change reached and those it did not. A CA
  that is revoked or has expired can be flagged; the message then says that it is
  not trusted.

### Every replica follows

The replica that serves the request reloads its own listeners and sends a
signed AMQP broadcast (exchange `axiam.mtls.trust_anchors.reload`) that says
"read again" and nothing else. Every other replica then reads the flagged CAs
from the database itself, REST and gRPC listener alike. The message carries no
anchors, so the broker never decides what a listener trusts. This needs no
setting beyond the AMQP signing key every replica shares; the user AXIAM
connects as must be allowed to declare and bind the exchange.

Each replica also re-reads the database every
`AXIAM__SERVER__TLS__TRUST_ANCHOR_RELOAD_INTERVAL_SECS` seconds (default 60),
and whenever it reconnects to the broker. That is what brings a change whose
message was lost, and the only way in a deployment without a broker. The
interval, plus the seconds the read itself takes, is therefore the longest an
un-flagged or revoked CA stays trusted for new connections on another replica
while the database can be read. It cannot be turned off; values outside 5 to 3600
are brought into that range with a warning in the log. A CA that expires leaves the
trust store by the same read. From 30 days before the *last* flagged CA expires,
that read logs a warning once a day.

- **A read that fails changes nothing.** The listeners keep the set they have,
  the failure is logged at `ERROR`, and the read is tried again after 5 seconds,
  then at growing intervals up to the configured one. Only a read that
  succeeded and found no flagged CA empties the set.
- **A replica in which nothing changed does nothing.** It compares what it read
  with what it installed, so files are written, and an operator's own
  `CLIENT_CA_PATH` bundle is read again, only after a flag change, as before.
- **The last CA leaves both listeners.** See
  [When no CA is flagged](#when-no-ca-is-flagged).

A replica of a release before 1.8 neither sends nor receives the message. While
both run side by side, a change made on the older one reaches the newer by the
periodic read, and a change made on the newer one reaches the older at its next
restart or flag change. Un-flag and revoke CAs before or after a rolling
upgrade, not during it, or restart the older replicas.

### Full walkthrough

```bash
# 1. Generate the organization CA in the admin UI, or:
curl -X POST https://axiam.example.com/api/v1/organizations/$ORG/ca-certificates \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"subject":"Acme Root CA","key_algorithm":"Ed25519","validity_days":3650}'
# With Vault custody configured, the signing key is created in Vault and the
# response carries no private_key_pem. That is the intended shape.

# 2. Flag it as an mTLS trust anchor.
curl -X PUT \
  https://axiam.example.com/api/v1/organizations/$ORG/ca-certificates/$CA/mtls-trust-anchor \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"enabled":true}'
# → {"restart_required":false, "trusted_anchors":1,
#    "message":"This CA is now in the mTLS client trust store of this
#    server's HTTPS listener. Clients presenting a certificate it issued are
#    verified by TLS itself, on connections opened from now on; other replicas
#    follow shortly. 1 CA(s) are trusted."}

# 3. Give the bundle a place the server can write to. It defaults to the
#    directory of CERT_PATH, which is often a read-only mount; the Kubernetes
#    manifests and the production compose file set this already.
export AXIAM__SERVER__TLS__CLIENT_CA_BUNDLE_PATH=/etc/axiam/tls/client-ca-bundle.pem

# 4. No restart. Issue a Device certificate under that CA and hand it to the
#    device (see "Issue a leaf certificate" above). It authenticates by mTLS on
#    its next connection.
#
#    A restart is still fine and reaches the same state — the startup log names
#    the bundle and the resulting mode:
#    "mTLS client trust store built from flagged organization CAs"
#      anchors=1 bundle=/etc/axiam/tls/client-ca-bundle.pem client_auth=Optional
```

If flagged CAs exist but no bundle path can be derived, startup logs a warning
and leaves client authentication **off** — a permissive failure, not a hole,
since `optional` admits nobody it would otherwise have refused. It never
refuses to boot: the flag is set at runtime through the API, and failing
startup would let one admin request brick the next restart.

## Revoke a certificate

Revoking a CA certificate:

```
POST /api/v1/organizations/{org_id}/ca-certificates/{id}/revoke
```

Revoking a leaf (user/service/device) certificate:

```
POST /api/v1/certificates/{id}/revoke
```

Revoke a leaf certificate immediately if its private key may have been
exposed, if the user/service/device it authenticates is decommissioned, or
as part of routine credential rotation. Revoke a CA certificate only when
retiring that CA entirely — every leaf certificate it issued becomes
untrusted once its issuing CA is revoked, so plan a migration to a new CA
(issue the new CA, re-issue leaf certificates under it, then revoke the old
CA) rather than revoking a CA that still has active leaf certificates
depending on it.

### Revocation reach

Revoking sets the status on the certificate's row in AXIAM's store, with the
date of the first revocation. Where a revocation stops a certificate depends on
who validates it:

| Where the certificate is validated | Does a revocation reach it? |
|---|---|
| AXIAM's device sign-in by certificate (`POST /api/v1/auth/device`) | **Yes, at once.** `DeviceAuthService::authenticate_der` reads the certificate's status on every device sign-in, and a revoked CA anywhere in the chain refuses the leaf |
| OAuth2 `tls_client_auth` and `self_signed_tls_client_auth` | **Yes, at once** (since #565). After the registered subject, SAN or thumbprint matches, the presented certificate is looked up by fingerprint, and one AXIAM issued that is revoked or expired — or whose issuing CA is — is refused with `invalid_client`. A certificate AXIAM did not issue (a self-signed one, or one from an external CA a listener anchors) is not in AXIAM's inventory; under `self_signed_tls_client_auth` it is decided by the thumbprint, and under `tls_client_auth` by its chain's anchor, which must be a CA of the client's organization (see [Whose anchor](#whose-anchor-tls_client_auth)) |
| The TLS handshake, on either listener | **No, not yet.** Neither listener's handshake consults the revocation list, so a revoked leaf still completes one. It authenticates nothing by itself — every decision above reads the status — but an access token bound to the certificate (RFC 8705 §3) before the revocation stays usable until it expires. Loading the lists into the listeners' verifiers is planned for `1.0.x` |
| A relying party that validates AXIAM-issued certificates itself — a FreeRADIUS server doing EAP-TLS, a VPN gateway, a peer service terminating its own mTLS | **Yes, at its next fetch of the issuer's CRL** — see [Certificate revocation lists](#certificate-revocation-lists). AXIAM runs no OCSP responder, so the delay is the relying party's fetch interval, at most the list's `nextUpdate` |

### Deleting a tenant revokes its certificates

Deleting a tenant (`DELETE /api/v1/organizations/{org_id}/tenants/{tenant_id}`)
revokes, before its `204`, every unexpired certificate of the tenant and every
signing CA of the tenant — through the same paths a single revocation takes, so
a `vault_pki` leaf is forwarded to Vault and a CA's key is released by its
custodian — and the tenant purge then **keeps** each revoked certificate and
CA row (without the certificate's `metadata` and without the CA's sealed key)
until eight days after its `notAfter`, when the cleanup job removes it — the
longest a list keeps an expired entry (below), plus a day. So a deleted
tenant's certificates appear on their issuers' lists from the deletion until
they expire, the ones revoked before the deletion included, and every
AXIAM sign-in that reads a certificate's status refuses them. Before 1.0.0
(R1W1-01) a deletion revoked none of them, and the purge deleted the rows, which
took a leaf revoked before the deletion back off its organization CA's list.

One difference: a CA whose key Vault's PKI engine holds (`vault_pki` custody)
publishes no list AXIAM signs. Its list is Vault's, and a revocation in AXIAM is
forwarded to Vault so that list names the leaf (threat **T-470**, mitigated in
1.0.0) — see [Revoking a leaf, and the list relying parties
read](#revoking-a-leaf-and-the-list-relying-parties-read). A relying party
validating such a leaf fetches Vault's list, not AXIAM's.

### Certificate revocation lists

Each issuing CA whose key AXIAM holds publishes a certificate revocation list
(RFC 5280 §5, version 2, DER) at

```
GET /pki/v1/{org_id}/ca/{ca_id}/crl
```

- **Unauthenticated**, because a relying party fetches it before it can validate
  anything, and **rate-limited** per IP in a bucket of its own,
  `AXIAM__RATE_LIMIT__CRL_PER_MIN` (default 60 a minute; never moved by a
  profile preset).
- **Signed with the CA's own key**, fetched from the custodian that holds it —
  the database or Vault's KV engine — exactly as certificates are signed;
  RSA-4096 and Ed25519 CAs alike.
- **`nextUpdate`** is `AXIAM__PKI__CRL_NEXT_UPDATE_SECS` after `thisUpdate`
  (default `86400`, one day; accepted range 300 to 604800 seconds, anything
  else stops startup), and never past the CA's own expiry. The list carries a
  CRL number and an authority key identifier equal to the CA's subject key
  identifier.
- **The same list from every replica.** Time is cut into *refresh epochs*,
  half the `nextUpdate` interval long and aligned to the Unix epoch, so every
  replica cuts at the same instants. `thisUpdate` is the start of the epoch the
  list was signed in, or the newest revocation on the list if that is later
  (never before the CA's own `notBefore`, and never past the epoch's last
  second); the CRL number is that `thisUpdate` in seconds, shifted left 24
  bits, plus the number of entries. Both are functions of the revocations and
  the epoch alone, so every replica states the same list and number for the
  same state in the same epoch. An Ed25519 or RSA CA signs it deterministically,
  so the bytes and `ETag` match too, and a relying party behind a load balancer
  revalidates to `304` wherever its request lands. An ECDSA signature is
  randomised: the replicas' bytes and `ETag`s differ, and a revalidation at
  another replica downloads the list again.
- **When the CRL number only grows.** RFC 5280 §5.2.3 asks for a number that
  increases with every list, and some relying parties discard a list whose
  number is lower than the one they hold. AXIAM's number grows with every
  change of the list, an entry leaving included, on two conditions:
  - **the interval is unchanged** — see *Changing the interval* below;
  - **the replicas' clocks agree within half a refresh epoch** (a quarter of the
    interval; keep them NTP-synchronised, which is far tighter). For as long as
    two replicas disagree about which side of an epoch boundary they are on, a
    relying party alternating between them can be handed the previous epoch's
    list again — never an older one, and never when it fetches again at its
    list's `nextUpdate`.

  The datastore's clock is not a condition. It writes the revocation date, and
  a date ahead of the signing replica's clock could otherwise lie past the end
  of the epoch; `thisUpdate` is never later than the epoch's last second and
  no entry states a date later than `thisUpdate`, so the next epoch's list
  always has a greater number (#615). What remains is that `thisUpdate` can be
  ahead of the replica's clock, and of a strict relying party's, by as much as
  the datastore's clock leads — never past the epoch's end — and a strict
  relying party refuses the list as "not yet valid" for that long. Keep the
  datastore's clock synchronised with the replicas'.
- **Changing the interval** (`AXIAM__PKI__CRL_NEXT_UPDATE_SECS`). Epochs are
  cut from it, so a new value cuts new epochs, and the number can step back
  once: raising the interval moves the current epoch's start back, and
  lowering it ends an expired entry's stay sooner while `thisUpdate` may stay
  put. Nothing a relying party trusted is withdrawn by the step — a lower
  number never lacks a revocation the higher one carried, only entries that
  expired. A relying party that keeps its list until `nextUpdate`, refuses a
  lower number, and fetches again at `nextUpdate` is offered a greater number
  then, as long as the new value is at most twice every value its list may
  have been signed under. So:
  - **lowering** the interval is safe, in one step;
  - **raising** it goes at most to twice the current value at a time, with one
    old interval between two raises (one day to seven: two days, then four
    after a day, then seven after two more);
  - **during a rolling restart**, while some replicas run the old value and
    some the new, keep the two within a factor of two of each other (the
    steps above do), or finish the restart within the new interval.

  Raised in one larger step, the number stays below the last one served for
  up to half the new interval, and a relying party of that kind can find its
  list past `nextUpdate` with nothing newer it accepts until then. OpenSSL's
  own CRL check does not compare numbers; a fetch job that refuses a lower
  one, as the [FreeRADIUS recipe](freeradius.md) advises, is a relying party
  of this kind.
- **Entries**: every certificate the CA signed and revoked that has not yet
  expired, or expired during the current or the previous refresh epoch — so an
  entry appears on a list issued after its expiry, as RFC 5280 §3.3 requires,
  and leaves only at an epoch boundary — its leaves in every tenant, a deleted tenant's included, and the
  subordinate CAs it signed, so an organization CA's list names a revoked tenant
  signing CA. Each carries the
  serial and the revocation date; a certificate revoked before 1.0.0, when the
  date was not yet recorded, is listed from its own `notBefore`. No reason code
  is recorded, so none is listed.
- **Served as** `application/pkix-crl`, with an `ETag` and `Last-Modified`; a
  matching `If-None-Match` answers `304`. `Cache-Control: public, max-age` runs
  to the end of the refresh epoch — at most half the `nextUpdate` interval —
  and not to `nextUpdate`: a shared cache revalidates at least that often
  rather than serving a list from before a revocation for the whole interval,
  and revalidating an unchanged list is a `304`. The list is signed once and
  kept until the set of revocations changes or its epoch ends, so revalidating
  costs no signature and a revocation is in the very next response from the
  origin. A relying party may still trust a list it holds until its
  `nextUpdate`.
- **`404`** for a CA that does not exist in that organization and, alike, for a
  CA that publishes no list: a revoked or expired CA (its own status is on its
  parent's list), an imported trust anchor AXIAM holds no key for, and a
  `vault_pki` CA, whose list Vault publishes (see [above](#revoking-a-leaf-and-the-list-relying-parties-read)).
  The route does not say which, nor point at Vault: it is unauthenticated, and
  which custodian holds a CA's key — or where that custodian listens — is not an
  outsider's business.
- **`503`** when the list has to be re-signed and no permit of the crypto gate
  that issuance and password hashing share comes free within five seconds. A
  list that has not changed is served from the cache and needs no permit, and
  each CA is re-signed on its own, so a slow custodian (a Vault round trip)
  holds up only its own CA's changed list. Whether a list changed is decided
  from each revoked certificate's fingerprint and revocation date; the
  certificates are read only when the list is signed.
  One re-sign per CA runs at a time and its outcome is shared: a request that
  finds one in flight waits for it at most the same five seconds, then
  answers `503`, and is handed the re-sign's own `503` when it fails — so
  callers queued on a saturated gate all answer within about five seconds,
  not five seconds each in turn. A re-sign is not abandoned when the caller
  that started it hangs up; its list is served to the next request.

**The distribution point.** Every certificate AXIAM signs in-process from
1.0.0 on — leaves issued by `POST /api/v1/certificates` and by
`POST /api/v1/certificates/sign-csr`, and tenant signing CAs — carries a CRL
distribution points extension naming its issuer's list as an absolute URL. The
base is `AXIAM__PKI__CRL_BASE_URL` when set (an `http` or `https` URL; plain
`http` is fine, the list is signed), else the issuer URL
(`AXIAM__AUTH__OAUTH2_ISSUER_URL`). With neither an absolute URL, the extension
is omitted and the server logs a warning at startup; point relying parties at
the route by hand. Certificates issued earlier carry no distribution point:
configure their relying parties with the URL, or re-issue them. Leaves of a
`vault_pki` CA carry Vault's own profile and no AXIAM distribution point; their
relying parties read Vault's list.

**A relying party.** A FreeRADIUS server doing EAP-TLS reads CRLs from files
(`check_crl = yes` with the lists in its `ca_path`), so fetch each issuing
CA's list on a schedule shorter than `nextUpdate` and convert it with
`openssl crl -inform DER -outform PEM`. AXIAM still does not speak RADIUS, but
[802.1X with an AXIAM-issued Device certificate](freeradius.md) is the whole
recipe for this consumer — trust anchor, fetch job, FreeRADIUS configuration and
the revocation lag it implies — and an end-to-end test runs it against a real
FreeRADIUS.
