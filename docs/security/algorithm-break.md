# When a cryptographic algorithm breaks

What to do when an algorithm that AXIAM uses is broken, or is suspected to be.
It describes AXIAM 1.9.0. Detailed procedures are linked, not repeated.

Three facts to know before you start:

- **AXIAM has no switch that replaces an algorithm.** For most uses there is
  exactly one, compiled in. Then the answer is: limit the damage now, and
  install a new release later.
- **A new key is not a new algorithm.** Rotating a key helps when one key is
  exposed. It does not help when the algorithm itself can be attacked.
- **Some damage cannot be undone.** See
  [What cannot be repaired](#4-what-cannot-be-repaired).

Contents: [1. First hour](#1-first-hour) ·
[2. Families at a glance](#2-families-at-a-glance) ·
[3. Procedures](#3-procedures) ·
[4. What cannot be repaired](#4-what-cannot-be-repaired) ·
[5. Communication and records](#5-communication-and-records) ·
[6. Rehearsal](#6-rehearsal)

## 1. First hour

### Is AXIAM affected?

1. **Find the algorithm in the registry.** It lists every use of cryptography in
   the server crates: purpose, accepted algorithms, the current one, deprecated
   ones, parameters and keys. Three forms of it:

   | Where | How |
   |---|---|
   | The running version | `axiam-server --dump-crypto-policy` |
   | A release, from 1.9.0 | the CycloneDX CBOM `axiam.cbom.cdx.json` published with it ([download and verify](../deployment/README.md#the-cryptographic-bill-of-materials-cbom)) |
   | The source | [`crates/axiam-core/src/crypto_policy.rs`](../../crates/axiam-core/src/crypto_policy.rs) |

2. **Note the `id` of every entry that names it.** The tables below use these ids.
3. **Look beyond the registry.** It does not cover random number generation,
   the TLS that a library sets up for itself, the admin UI, the SDKs or the
   database. Your TLS proxy, broker, datastore, Vault, identity providers and
   relying parties have their own cryptography.

The registry is a description, not a setting. Editing it changes nothing.

### What kind of break is it?

The answer decides what you do. Read the announcement for these words.

| Break | Meaning | What it changes for you |
|---|---|---|
| Hash: **collision** | Somebody can make two different inputs with one digest | Matters where the attacker chooses what is signed or hashed (signatures, certificates, SAML). A stored digest of a random token stays safe. HMAC usually stays safe |
| Hash: **preimage** or second preimage | Somebody can find an input for a given digest | Far worse. Token digests, fingerprints and thumbprints stop naming one thing |
| Signature: **forgery** | Somebody can make a signature without the key | Rotating keys does not help. Every verifier of that algorithm must stop trusting it |
| Signature: **key recovery** | Somebody can compute the private key from the public one | Every published public key is a leaked key. Note the cost per key: if it is high, start with the keys that matter most |
| **Confidentiality** (encryption, key exchange) | Somebody can read what was encrypted | Data recorded or copied earlier becomes readable, also years later ("harvest now, decrypt later") |
| **Integrity** (signature, MAC, AEAD tag) | Somebody can change data or invent it | Matters from now on. What was verified before the attack was possible was genuine |

Then ask two questions. Can the attack be done today, or is it a forecast? Does
the attacker need something first: a copy of the database, a position on the
network, an account?

A large quantum computer would break every public-key algorithm in this page at
once: Ed25519, RSA, ECDSA, X25519, the NIST curves and ristretto255. AXIAM
offers post-quantum key exchange in TLS, but no post-quantum signature.

## 2. Families at a glance

"Needs a release" means: no setting removes the algorithm. A new AXIAM version
must do it, and often new SDK versions too.

| Family | Registry ids | What an attacker gains | By configuration today | Needs a release | Still exposed afterwards |
|---|---|---|---|---|---|
| Ed25519 | `jwt-signing`, `client-jws`, `federation-id-token`, `tls-peer-signature`, `x509-issuance`, `x509-chain-signature`, `pgp-signature` | Tokens for any principal; client assertions; certificates | Cut off access ([3.1](#31-jwt-signing)); tokens, clients and CAs move to another algorithm | SDKs and services that accept `EdDSA` only; AXIAM's own tokens can move to ES384 | Anything a resource server accepted on the strength of a forged token |
| RSA (PKCS#1 v1.5, PSS) | `client-jws`, `federation-id-token`, `fido-metadata`, `webauthn`, `saml-signature-in`, `saml-signature-out`, `x509-issuance`, `x509-chain-signature`, `tls-peer-signature`, `tls-cipher-suites`, `pgp-signature`, `pgp-session-key` | Forged SAML assertions, ID tokens, certificates; reading OpenPGP exports | Move clients, CAs and OpenPGP signing keys off RSA; stop encrypted exports; narrow or disable providers; turn the SAML identity provider off | SAML signing (RSA only), incoming SAML algorithms, the metadata signature | Signatures already relied on; exported files |
| ECDSA | `jwt-signing` (with a P-384 key), `client-jws`, `federation-id-token`, `apple-client-secret`, `webauthn`, `saml-signature-in`, `x509-issuance`, `x509-ec-signature`, `x509-chain-signature`, `tls-peer-signature` | As above, for ECDSA keys; passkey sign-in as the user | Move clients and CAs; remove passkeys | Which passkey algorithms are offered; Sign in with Apple | Passkeys registered again with the same algorithm |
| SHA-256 as a plain digest | `jwt-key-id`, `native-login-nonce`, `pkce`, `jwk-thumbprint`, `dpop-access-token-hash`, `stored-token-digest`, `revocation-feed`, `content-digest`, `erased-email-placeholder`, `certificate-fingerprint`, `x509-key-identifier`, `client-secret-hash` (old rows) | With preimages: certificate or key substitution, use of copied token digests | Protect the database; end sessions | All of it | Copies of the database |
| SHA-1 | `breached-password-lookup`, `totp`, `saml-signature-in` (opt-in), `x509-key-identifier`, `pgp-encryption` (integrity), `saml-test-support` | Collisions: forged SAML or certificate signatures made with SHA-1 | Keep `allow_sha1_signatures` off; turn off the breached-password check | SHA-1 certificate chains, TOTP, OpenPGP exports | Old exports |
| HMAC, HKDF | `totp`, `client-secret-hash`, `webhook-signature-v1`, `webhook-signature-v2`, `amqp-signature`, `amqp-key-derivation`, `saml-pairwise-id`, `audit-pseudonym`, `ciba-hint-cap`, `opaque-decoy`, `at-rest-key-id` | Forged webhooks or broker messages; recovered MAC keys | Change the keys; receivers require `v2`; restrict the broker | The MAC itself | Messages already accepted |
| AES (GCM, CBC, CFB) | `at-rest-legacy`, `at-rest-envelope`, `opaque-exchange-state`, `tls-session-ticket`, `tls-cipher-suites`, `pgp-encryption` | Stored secrets, recorded traffic, exports | Protect database and backups ([3.2](#32-encryption-at-rest)) | All of it | Every copy made before |
| Argon2id, scrypt | `password-hash`, `password-pepper-version`, `opaque-key-stretching` | Cheaper password guessing from a copy of the database | Pepper secret, password policy, lockout ([3.3](#33-password-hashes-and-pepper)) | The function and the server's hash parameters | Hashes already copied |
| OPAQUE (ristretto255) | `opaque-suite` | Offline guessing from records or recorded exchanges | Turn OPAQUE off ([3.9](#39-opaque)) | A new suite | Records and traffic copied before |
| TLS | `tls-version`, `tls-key-exchange`, `tls-cipher-suites`, `tls-peer-signature`, `tls-session-ticket` | Reading or altering traffic | Terminate TLS at your own edge; prefer strong groups outbound ([3.7](#37-tls)) | Groups, suites and signatures of AXIAM's listeners | Recorded traffic |

## 3. Procedures

Each procedure says what you need, what to do, how to check, how to go back and
who notices. Take a database backup before any change that writes data.

API paths assume an administrator token with the matching permission.

**Changing a setting (3.3, 3.8, 3.9).** `PUT /api/v1/organizations/{org_id}/settings`
and `PUT /api/v1/tenants/{tenant_id}/settings` **replace the whole object**. A
field you leave out goes back to its default, or a tenant loses its stricter
value for it, `mfa_enforced` included. The organization's `GET` answer groups the
fields (`password`, `lockout`, `mfa`, ...); its `PUT` takes them without the
groups. So `GET` it first, keep the answer for the way back, and send every field
of every group at the top level, with the one change. For a tenant, send its own
overrides only, not the values it inherits. `GET` on the tenant's settings answers
`404` when it has none: the way back is then `DELETE`. In the answer, a field that
is `null` or missing is inherited. `DELETE` removes **every** override; use it
only if there is no other.
The tenant routes work only for the tenant you are signed in to: repeat the step
in each tenant that has overrides.

### 3.1 JWT signing

`jwt-signing`, `jwt-key-id`. AXIAM signs access, ID, logout and internal tokens
with one key pair: Ed25519 (`EdDSA`, the default) or P-384 (`ES384`, since 1.10).
A second pair of the other algorithm can sign for the clients that registered it.

**If one key is exposed or recovered**, follow
[If the private key leaked](../deployment/README.md#if-the-private-key-leaked).
It has the preconditions, the steps and the checks. Do not use the gentle
rollover for this case. Everybody signs in again, and services that verify
tokens locally must drop their cached key set.

**If Ed25519 itself is broken**, move to a P-384 key
([Signing with ES384](../deployment/README.md#signing-with-es384)), or to an
Ed25519 key if ECDSA is broken. Not with the gentle order described there, which
keeps the old key accepted: write the new pair as in the leaked-key case, with
no `second`, `next` or `previous` key of the broken algorithm, and clear
`id_token_signed_response_alg` on the clients that name it. Every service and
SDK that verifies AXIAM's tokens itself must accept the other algorithm; one
that does not refuses every token until it is updated. While you prepare, or if
your verifiers cannot move yet:

1. **Restrict who can reach AXIAM and the services that accept its tokens.**
   Firewall, reverse proxy, VPN, the NetworkPolicies of the
   [deployment guide](../deployment/README.md#network-policies). This is the
   only measure that stops a forged token.
2. **Set `AXIAM__GRPC__STRICT_REVOCATION=true`.** A user token must then name a
   live session on gRPC as it must on REST
   ([posture](../security-profiles.md#session-revocation-posture-rest-vs-grpc-a4j10)).
   It does not cover tokens of service accounts and OAuth2 clients, which have no
   session.
3. **Tell owners of resource servers.** One that only verifies the signature
   accepts a forged token. Ask them to restrict access.
4. If key recovery is slow and expensive, rotate the key often with the
   [rollover](../deployment/README.md#rotating-the-jwt-signing-key). This limits
   how long a recovered key is useful.

Shorter token lifetimes do **not** help against forgery: the forger writes the
expiry.

- **Check:** `GET /oauth2/jwks` lists the expected keys only; a request from
  outside the allowed network fails.
- **Way back:** undo the network rules; unset the setting.
- **Affected:** everybody behind the restriction; gRPC clients of device-grant
  tokens are refused in strict mode.

### 3.2 Encryption at rest

`at-rest-legacy`, `at-rest-envelope`, `at-rest-key-id`, `opaque-exchange-state`.
AES-256-GCM, for MFA secrets, passkeys, OPAQUE setups, webhook, federation,
mail, directory, SCIM and SSF credentials, and CA, SAML and OpenPGP private keys.

**If a key is exposed**, follow
[Changing an encryption key](../deployment/README.md#changing-an-encryption-key)
and [If an encryption key leaked](../deployment/README.md#if-an-encryption-key-leaked):
`<name>_previous`, a swap, `axiam-server rekey`. Precondition:
`AXIAM__AUTH__AT_REST_FORMAT` is `envelope` or `envelope_only`, and every replica
runs 1.9. The guide has the checks (`rekey --status`), the way back and the rows
`rekey` cannot rewrite.

**If AES-256-GCM is broken**, `rekey` does not help: both stored forms use it.
It needs a new AXIAM release. Until then:

1. Restrict access to the datastore, its volumes and its backups.
2. Delete backups you no longer need, and encrypt the rest with something else.
3. Assume that a copy which left your control can be read. Plan to replace the
   secrets in it, as the leaked-key section lists them. Do it after the fix, or
   at once for CA and other private keys.

`export_job` files and CIBA ping data are not re-encrypted by `rekey`; they
expire.

- **Check:** review datastore and backup access.
- **Affected:** replacing secrets means new TOTP enrolment for users, new
  certificates for devices, new secrets for webhook receivers and others.

### 3.3 Password hashes and pepper

`password-hash`, `password-pepper-version`. Argon2id, with the pepper as a
secret input. An attacker needs a copy of the database; without the pepper the
copied hashes are of little use.

**What you can do today:**

1. Protect the database and the pepper, separately.
2. Raise the password policy (`min_length`, the character rules,
   `hibp_check_enabled`, `max_failed_login_attempts`) in the organization or
   tenant settings ([these calls replace everything](#3-procedures)). It applies
   to passwords set from then on.
3. Ask users to enrol a second factor, or set `mfa_enforced`.
4. **Pepper exposed:** follow
   [Rotating the pepper](../deployment/README.md#-rotating-axiam__auth__pepper).
   It names the check (a count of hashes per pepper version) and the way back.
   It protects hashes written from then on, not copies already made.

**Replacing Argon2id or changing its server parameters needs a new release.** A
stored hash that does not have the current pepper and parameters is rewritten
when its owner next enters the password. Signing in with a passkey, OPAQUE or an
identity provider rewrites nothing.

**Accounts that never come back** keep their old hash. No command rewrites it,
because AXIAM does not know the password. Choose:

| Action | How | Effect |
|---|---|---|
| Disable the account | `PUT /api/v1/users/{user_id}` with `"status": "Inactive"` | Ends its sessions and refresh tokens. Reversible with `"status": "Active"` |
| Send a reset | `POST /api/v1/auth/reset` for the address | The hash is renewed only when the user completes it. Needs working mail and a verified address |
| Set a new password | SCIM `PATCH` ([SCIM](../api/scim-provisioning.md)) | Needs a SCIM client; refused where OPAQUE is required |
| Delete | `DELETE /api/v1/users/{user_id}` | Not reversible |

No setting forces a password change at the next sign-in.

- **Affected:** users; while `AXIAM__AUTH__PEPPER_PREVIOUS` is set, password
  sign-in does twice the hashing work.

### 3.4 OAuth2 client and service-account secrets

`client-secret-hash`. Secrets are random, and stored as HMAC-SHA-256 under a key
derived from the pepper. Rows from before that form are plain SHA-256.

1. **Find old rows.** They do not start with `v2.hs256$`:

   ```sql
   SELECT id, tenant_id FROM oauth2_client
   WHERE client_secret_hash != '' AND !string::starts_with(client_secret_hash, 'v2.hs256$');
   SELECT id, tenant_id FROM service_account
   WHERE client_secret_hash != '' AND !string::starts_with(client_secret_hash, 'v2.hs256$');
   ```

   Such a row is rewritten the next time the client authenticates.
2. **Service account:** `POST /api/v1/service-accounts/{sa_id}/rotate-secret`.
   It ends every access token the account holds; other replicas accept them for up
   to `AXIAM__DB__RECORD_CACHE_TTL_SECS` (5 s by default).
3. **OAuth2 client:** there is no rotation route. Register a new client, move the
   application to it, then delete the old one
   (`DELETE /api/v1/oauth2-clients/{id}`), which ends the tokens that name it.
4. **Or stop using a secret:** register clients with `private_key_jwt` or mutual
   TLS ([FAPI 2.0 profile](../admin/fapi2-profile.md)).

- **Check:** the old secret is refused at `/oauth2/token`.
- **Way back:** none for a rotated or deleted secret.
- **Affected:** applications need the new secret or `client_id`; users may be
  asked to consent again.

**Client signatures** (`client-jws`: PS256, ES256, EdDSA, ES384 for `private_key_jwt`,
DPoP and signed CIBA requests). The accepted list is compiled in. But AXIAM
verifies an assertion against the keys **you registered**: replace the `jwks` of
each client (or what its `jwks_uri` serves) with keys of a sound type, and
remove the old ones. DPoP proof keys belong to the client; have it change them.

### 3.5 TOTP and passkeys

**TOTP** (`totp`) is HMAC-SHA-1 for every enrolment. No algorithm is stored per
enrolment, and no setting changes it or turns TOTP off. Known SHA-1 collisions
do not break HMAC-SHA-1. A replacement needs a new release. If TOTP secrets are
exposed, `POST /api/v1/users/{user_id}/reset-mfa` removes all second factors of
the user, passkeys included, and ends their sessions.

**Passkeys** (`webauthn`): AXIAM offers ES384, RS256 and ES256. Each stored
credential records its algorithm (column `webauthn_credential.algorithm`).

1. **Find the affected ones:**
   `GET /api/v1/tenants/{tenant_id}/webauthn/compliance-report`, or per user
   `GET /api/v1/users/{user_id}/mfa-methods`. Empty means unknown (the passkey
   could not be decrypted); treat it as affected.
2. **Make sure the user has another way in.**
3. **Remove:** `DELETE /api/v1/users/{user_id}/mfa-methods/{method_id}`. This
   leaves the user's sessions open, and it is refused for the last method of a
   user with MFA. If the passkey may have been misused, or is the only method,
   call `POST /api/v1/users/{user_id}/reset-mfa` instead: it removes all second
   factors and ends the sessions.

**Limits.** No policy acts on the algorithm, so a user can register the same
kind again. Restricting it needs a new release. Until then you can refuse
`/api/v1/auth/webauthn/` at your reverse proxy, which stops passkey sign-in and
registration altogether.

- **Check:** run the report again.
- **Way back:** users register again.
- **Affected:** those users; tell them before you remove anything.

### 3.6 X.509 certificates and CAs

`x509-issuance`, `x509-ec-signature`, `x509-chain-signature`,
`x509-key-identifier`, `certificate-fingerprint`. You choose `key_algorithm`:
`Rsa4096`, `Ed25519`, `EcdsaP384` or `EcdsaP521`
([what each works with](../pki/README.md#choosing-a-key-algorithm)). The hash
follows the key. There is no post-quantum choice.

1. **List what is affected:** `GET /api/v1/organizations/{org_id}/ca-certificates`
   and `GET /api/v1/certificates` show `key_algorithm`. Include certificates you
   imported or that are signed outside AXIAM.
2. **Create a new CA** with a sound algorithm
   ([how](../pki/README.md#issue-an-organization-ca-certificate)), and tenant
   signing CAs if you use them.
3. **Distribute it** to every relying party, and flag it as an
   [mTLS trust anchor](../pki/README.md#turn-on-mutual-tls-using-a-ca-axiam-generated).
4. **Reissue** leaves ([how](../pki/README.md#issue-a-leaf-certificate)), bind
   them again, install them on devices and services. Replace server certificates
   too.
5. **Revoke** the old leaves, then the old CA
   ([how](../pki/README.md#revoke-a-certificate)). If forgery is practical now,
   revoke the old CA first and accept the outage.
6. **Make relying parties fetch the new
   [revocation list](../pki/README.md#certificate-revocation-lists).** A list
   signed with a broken algorithm can be forged as well; also remove the old CA
   from their trust stores.

- **Check:** a test client with the new certificate signs in; one with the old
  certificate is refused.
- **Way back:** a revocation is not reversible. Keep the old CA until the new
  chain works, if you can afford to.
- **Affected:** every device, service and relying party. TLS handshakes of
  AXIAM's listeners do not consult revocation lists
  ([reach](../pki/README.md#revocation-reach)).

Device sign-in looks the certificate up by its SHA-256 fingerprint in AXIAM's
inventory and then checks the CA's signature. `tls_client_auth` with a
certificate AXIAM did not issue relies on the chain alone: remove that anchor.
AXIAM refuses RSA with SHA-1 on certificate chains and certificate requests
since 1.10.0. A trust anchor's signature over itself is not checked, and is no
evidence either way.

### 3.7 TLS

`tls-*`. The listeners are TLS 1.3 and offer, in this order, three post-quantum
hybrid groups and then X25519, P-256 and P-384.

**No setting changes the groups, suites or signature algorithms of AXIAM's
listeners.** That needs a new release. Until then:

1. **Terminate TLS at your own edge proxy** and set the versions and groups
   there ([the edge](../deployment/README.md#the-edge-tls-13-and-post-quantum-key-exchange)).
   The hop behind the proxy still uses AXIAM's TLS: keep it on a private
   network. Proxies in front of client certificates need
   [their own setup](../deployment/README.md#client-certificates-through-a-proxy).
2. **Outbound**, `AXIAM__OUTBOUND_TLS__PREFER_STRONGEST_KEX=true` offers
   SecP384r1MLKEM1024 first
   ([details](../deployment/README.md#outgoing-connections-prefer-the-strongest-key-exchange)).
   It is a preference; a peer can still pick another group.
3. **Client certificates:** stop trusting the affected CA. Un-flag it
   (`PUT /api/v1/organizations/{org_id}/ca-certificates/{id}/mtls-trust-anchor`
   with `{"enabled": false}`). If you set `CLIENT_CA_PATH` yourself, take the CA
   out of that bundle: un-flagging is then not enough.
   `AXIAM__SERVER__TLS__CLIENT_AUTH=off` alone does not help, because a flagged
   CA turns client certificates on again
   ([your own settings](../pki/README.md#your-own-settings-always-win)). Devices
   under that CA can no longer authenticate by certificate.
4. **Server certificate with a broken key type:** install a new one; the
   listeners reload it on `SIGHUP`.
5. **Directories** may be reached over TLS 1.2. Upgrade the directory server.

Session tickets use keys of the running process; a restart discards them.

- **Check:** connect with `openssl s_client` and read the negotiated version and
  group.
- **Way back:** restore the proxy configuration.
- **Affected:** old clients that cannot meet the new edge rules.

### 3.8 SAML

`saml-signature-in`, `saml-signature-out`, `saml-pairwise-id`.

**Incoming** (AXIAM as service provider): RSA and ECDSA with SHA-2. SHA-1 is
accepted only for a provider whose configuration has `allow_sha1_signatures`.

1. `GET /api/v1/federation-configs` and look for `allow_sha1_signatures: true`.
2. `PUT /api/v1/federation-configs/{id}` with `"allow_sha1_signatures": false`
   (the default). The identity provider must then sign with SHA-2.
3. For any other algorithm, disable the provider (`"enabled": false`).
   `allowed_algorithms` does not restrict SAML signatures.

**Outgoing** (AXIAM as identity provider): RSA with SHA-256 only, with an
RSA-4096 key. If RSA or SHA-256 is broken, this needs a new release; set
`saml_idp_enabled` to `false` in the settings until then
([these calls replace everything](#3-procedures)).

**Signing key exposed:** issue a credential into the `next` slot
(`POST /api/v1/tenants/{tenant_id}/saml/idp-credentials`), give service providers
its certificate, then `promote` it, which retires the old one.

`saml_pairwise_key` derives the persistent NameID. **Do not change it** unless
you accept that every user gets a new account at every service provider.

- **Check:** a test sign-in; the audit log.
- **Way back:** re-enable the provider or the setting.
- **Affected:** users of those providers or applications cannot sign in there.

### 3.9 OPAQUE

`opaque-suite`, `opaque-key-stretching`, `opaque-decoy`. One suite; another one
needs a new release. OPAQUE is off by default.

1. Set `opaque_mode` to `disabled`, in the organization settings
   (`PUT /api/v1/organizations/{org_id}/settings`) and in every tenant override,
   which may be stricter (`PUT /api/v1/tenants/{tenant_id}/settings`). Read
   [the note on settings](#3-procedures) first: both calls replace everything.
2. Users then sign in with their password, which the server does see.
3. If records or the OPAQUE setup key were copied, have users set new passwords.
4. A weakness in Argon2id as the client's stretching function: `opaque_ksf` can
   be changed or raised; a record keeps the old parameters until the password is
   set again ([note](../admin/README.md#after-a-change-of-opaque_ksf)).

- **Check:** `POST /api/v1/auth/opaque/login/start` no longer starts an exchange.
- **Way back:** restore the setting.
- **Affected:** SDKs and the admin UI fall back to password sign-in.

### 3.10 Federation algorithms

`federation-id-token`, `native-login-nonce`, `apple-client-secret`.

1. For each OpenID provider, `PUT /api/v1/federation-configs/{id}` with
   `allowed_algorithms` narrowed to sound ones, for example `["ES256"]`. The
   provider must offer one of them.
2. If it cannot, set `"enabled": false`.
3. Sign in with Apple signs its client secret with ES256 and offers no other
   choice: disable the provider if ECDSA is broken.
4. [Native sign-in](../api/native-sign-in.md) and
   [federated token exchange](../api/federated-token-exchange.md) trust the same
   provider signatures; turn them off per provider (`native_login`,
   `token_exchange`).

Then review accounts linked or created through the provider since the attack
became possible.

- **Check:** a test sign-in.
- **Way back:** restore the configuration.
- **Affected:** users of that provider. Make sure administrators have another way
  to sign in.

### 3.11 Webhooks

`webhook-signature-v1` (HMAC-SHA-256), `webhook-signature-v2` (HMAC-SHA-512).
AXIAM sends both, and no setting drops `v1`.

1. **Have every receiver require `v2`** (`require_v2` in the SDK helper,
   [contract §13](../../sdks/CONTRACT.md)). This is what protects against a
   forged `v1`.
2. **Change the secrets** if they may be recovered:
   [Changing a webhook's secret](../admin/README.md#changing-a-webhooks-secret).
   Use `secret_grace_secs: 0` for an exposed one.
3. If both MACs are in doubt, set the webhook's `enabled` to `false`, or make the
   receiver confirm every event through the API before it acts.

- **Check:** the receiver refuses a delivery with only `v1`.
- **Way back:** restore the receiver or the webhook.
- **Affected:** receivers.

### 3.12 AMQP message signing

`amqp-signature`, `amqp-key-derivation`. HMAC-SHA-256 under keys derived with
HKDF-SHA-256 from `AXIAM__AMQP__SIGNING_KEY` (`amqp_signing_key` in a secret
provider). Another algorithm needs a new release.

First restrict the broker: who may connect and publish, and TLS
([securing the broker](../deployment/README.md#securing-the-broker-amqp-over-tls)).

**To change the key**, plan an interruption. There is no previous-key setting.

1. Stop SDK producers, reactors and consumers.
2. Let AXIAM drain its queues, including the retry queues.
3. Stop every replica. Set the new key. Start them.
4. Give every producer and reactor its new tenant key.
5. Start them.

Messages signed with the old key, dead letters included, are refused afterwards;
send those events again from their source.

- **Check:** no `bad_signature` rows in the system audit log
  ([watching](../admin/internal-queue-signing.md#watching-it)).
- **Way back:** restore the old key the same way.
- **Affected:** all AMQP clients.

### 3.13 OpenPGP

`pgp-signature`, `pgp-encryption`, `pgp-session-key`. Keys are `Ed25519` or
`Rsa4096`, per tenant. `Ed25519` keys sign only; encrypted exports need
`Rsa4096`, so if RSA is broken there is no sound choice for exports until a new
release.

1. `GET /api/v1/pgp-keys`; create a key of a sound type (`POST /api/v1/pgp-keys`);
   give its public key to whoever verifies or decrypts.
2. `POST /api/v1/pgp-keys/{id}/revoke` on the old one.
3. The content cipher (AES-256-CFB, with a SHA-1 integrity check) cannot be
   chosen. If it is broken, stop creating encrypted exports and protect existing
   files by other means until a new release.

OpenPGP signs audit entries only when asked
(`POST /api/v1/pgp-keys/sign-audit-batch`), and AXIAM does not store the signature.
The automatic [signatures over the audit log](../deployment/README.md#signed-audit-log)
use ECDSA P-384 with SHA-384 over SHA-256 digests, and no setting changes that. If one
of them is broken, keep a copy of the log and of `audit_signature` outside AXIAM,
timestamped by another party, and wait for the release.

- **Affected:** auditors and recipients of exports.

### 3.14 Other digests and keys

SHA-256 uses such as token digests, PKCE, thumbprints and the revocation feed
cannot be changed by configuration. With a preimage attack: restrict access to
the database, end sessions
([suspend a tenant](../admin/tenant-suspension.md), or the datastore step of the
leaked-key procedure), and wait for the release. `audit-pseudonym` uses
`gdpr_pseudonym_pepper`; changing it changes the pseudonyms written from then on.
`breached-password-lookup` sends five hex characters of a SHA-1 digest to Have I
Been Pwned, whose API defines it; `hibp_check_enabled: false` stops it.
`fido-metadata` matters only where the
[attestation policy](../admin/authenticator-policies.md) `mode` is not `none`.

## 4. What cannot be repaired

| What | Why | What remains to do |
|---|---|---|
| Recorded network traffic | A later fix does not re-encrypt what somebody stored | Assume passwords, tokens, secrets and personal data in it are known; replace what can be replaced |
| Copies of the database and backups | `rekey` changes the live database only | Replace the secrets inside them; destroy copies you control |
| Exported files | They have left AXIAM | Ask recipients to delete them |
| Signatures without an independent timestamp | Once forgery is possible, nobody can show that a signature was made before it | Rely on other records of when you received the document |
| Audit data and batch signatures | The audit log is append-only through the API but its automatic signatures prove nothing once their algorithm is broken. An OpenPGP signature exists only if you asked for one and kept it | Keep copies and their digests outside AXIAM, timestamped by another party |
| Personal data already read | Disclosure does not expire | Check your duty to notify |

## 5. Communication and records

- **Record** times, the advisory, the registry entries affected, each change and
  who made it, and what you accepted to leave exposed.
- **Tell** application owners, relying parties, device operators and users what
  they must do, before a change that signs them out where you can.
- **Check** whether personal data may have been read or changed, and your
  deadlines for reporting a breach.
- **Report a weakness in AXIAM privately**, as [`SECURITY.md`](../../SECURITY.md)
  describes. Do not open a public issue with details.

## 6. Rehearsal

In a test deployment with a copy of your configuration, not in production:

1. Run `axiam-server --dump-crypto-policy` and find the entries for one algorithm.
2. Do a full [JWT key rollover](../deployment/README.md#rotating-the-jwt-signing-key),
   and once the [leaked-key procedure](../deployment/README.md#if-the-private-key-leaked).
3. Run `axiam-server rekey --status` and `--dry-run` (both write nothing), then
   [change one encryption key](../deployment/README.md#changing-an-encryption-key).
4. Create a second CA, reissue one device certificate, revoke the old one, and
   watch a relying party pick up the list.
5. Change a webhook secret with `require_v2` on at the receiver.
6. Turn OPAQUE and one identity provider off and on.

Write down how long each took and who you needed. On production, `rekey --status`,
`rekey --dry-run` and the compliance report only read, and are safe to run.
