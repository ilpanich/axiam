# Crypto-agility assessment

Status: assessment, 2026-12-22. Read-only review of `ilpanich/axiam` `main` at `a67f1afa6d` (release
1.7.1) and the `origin/main` of the eleven SDK repositories. Nothing here is implemented yet; the work
items are scheduled as batch **B11** in [`security-next-round-plan.md`](security-next-round-plan.md).

## 1. Why this matters

Crypto-agility is the ability to replace a cryptographic algorithm, or a key, without a flag day: no
mass logout, no offline re-encryption, no simultaneous release of the server, the eleven SDKs and every
relying party. Three trends make it a requirement rather than a nicety:

1. **Post-quantum migration.** ML-KEM (FIPS 203) is already deployed in TLS; ML-DSA (FIPS 204) and
   SLH-DSA (FIPS 205) will follow for signatures. Every signature that outlives its verifier's
   upgrade window (JWTs, certificates, audit signatures) needs a dual-run path.
2. **Faster cryptanalysis.** AI-assisted analysis may shorten the time between a published weakness
   and a practical attack. The response time is bounded by the slowest component to change.
3. **Key compromise** is operationally identical to an algorithm break for the affected key: the same
   rotation machinery serves both.

The property to aim for: **every stored or transmitted cryptographic object names its algorithm and its
key, verifiers accept a configured set of both, and writers use one configured current choice.** Then a
break is a configuration change followed by a background drain, not a release.

## 2. Maturity scale

| Level | Meaning |
|---|---|
| 0 | Algorithm and key hard-coded; nothing in the data identifies either |
| 1 | Algorithm (or parameters) identified in the data or on the wire, but only one key or choice is accepted |
| 2 | Several keys or algorithms accepted at once (rotation), old and new coexist |
| 3 | Negotiated or dual-run, with a lazy upgrade path that drains old objects automatically |

## 3. Inventory

Code references are to `main` at `a67f1afa6d`.

| Use | Primitive and where chosen | Agility mechanism | Who changes if replaced | Level |
|---|---|---|---|---|
| Access, ID and logout JWTs | Ed25519; signed `axiam-auth/src/token.rs:763`, verified `Validation::new(EdDSA)` `:2107`, `:2177`; `kid` = SHA-256 of the key `:828` | `alg` and `kid` in the header, but one key loaded at startup: "No key-rotation mechanism exists today" (`axiam-oauth2/src/jwks_cache.rs:27`); `build_jwks` accepts only a 44-byte Ed25519 SPKI (`oidc.rs:720-737`); discovery advertises `["EdDSA"]` (`oidc.rs:547`) | Server, CONTRACT, 11 SDKs, external RPs | **1** |
| SDK local JWT verification | CONTRACT §12.4 rule 1: `alg` MUST be exactly `EdDSA` (`sdks/CONTRACT.md:3669`); e.g. Python `_jwks.py:612`, TS `jwks.ts:818`, Java `JwksVerifier.java:652`, C `jwks.c:119-123` | `kid` lookup with one re-fetch per cooldown (rule 2): SDKs already survive an Ed25519 → Ed25519 rotation. No algorithm allow-list | CONTRACT + 11 SDKs | **1** |
| Purpose tokens (WebAuthn state, MFA) | Same Ed25519 key, no `kid` (`token.rs:771-790`; `webauthn.rs:789`, `:853`, `:883`, `:928`) | Server-internal | Server | 1 |
| Inbound DPoP and `private_key_jwt` | `PERMITTED_ALGORITHMS = PS256, ES256, EdDSA`, the key decides the algorithm (`axiam-oauth2/src/jose.rs:47`) | Central allow-list | Server (+ SDK signers) | 2 |
| Data at rest, AES-256-GCM (TOTP secrets, passkeys, webhook secrets, OPAQUE setup, federation, directory, SCIM, SSF, email settings) | `axiam-auth/src/crypto.rs:45` (`b64(nonce‖ct)`), `:97` (split columns); duplicate implementations `axiam-db/src/repository/email_config.rs:34`, `axiam-pki/src/crypto.rs:166` | No version byte, no key id, no associated data; one key per purpose (`axiam-auth/src/config.rs:309-366`), no `*_PREVIOUS`; federation stores `key_version` but it is the constant `1` (`axiam-federation/src/secrets.rs:26`) and decryption ignores it; no re-encryption tool | Server + data migration | **0** |
| CA private keys at rest | `axiam-pki/src/crypto.rs:166` (raw nonce‖ct) | Unversioned; custody recorded per CA (`database` / `vault` / `vault_pki` / `external`, `docs/pki/README.md:214-228`) | Server + data | 1 |
| Passwords | Argon2id m=19456 t=2 p=1 (`axiam-auth/src/password.rs:85-87`), pepper prepended (`:100`) | PHC string; verification reads algorithm, version, parameters and salt from the stored string (section 4.2), so old hashes keep verifying. **No rehash on login**, **no previous pepper** (section 5, gap 2) | Server | **1** |
| Client and service-account secrets | `v2.hs256$` HMAC (`axiam-auth/src/client_secret.rs:24-70`) | Algorithm tag in the stored value, lazy compare-and-swap upgrade after a successful verification (`:372`), `PEPPER_PREVIOUS` dual-verify | Server | **3** (reference pattern) |
| OPAQUE | ristretto255 / SHA-512 / 3DH (`axiam-opaque/src/lib.rs:88-101`), KSF Argon2id or scrypt per record (`:234`) | Suite stored per record (`axiam-core/src/models/opaque.rs:173`) and named on the wire; SDKs MUST refuse an unknown suite (CONTRACT §23.4 rule 3). One suite exists; a suite change needs re-registration (a record cannot be converted) | Shared core (FFI / WASM): SDKs rebuild, no recode | 2 |
| OPAQUE session seal | `axiam-auth/src/opaque.rs:831-866` | `SEALED_VERSION` inside the plaintext; short-lived | Server | 1 |
| WebAuthn | `webauthn-rs` 0.6.3 (section 4.1) | Library-chosen list; each stored credential carries its own COSE key and algorithm | Server (library upgrade) | 1–2 |
| TOTP | HMAC-SHA1 fixed (`axiam-auth/src/totp.rs:50`) | None. Low impact: HMAC-SHA1 is not broken and authenticator apps limit the choice | Server + users' apps | 0 |
| Webhooks | HMAC-SHA256 (`v1`) and, since contract 1.75, HMAC-SHA-512 (`v2`): `t=…,v1=…,v2=…` (`axiam-api-rest/src/webhook.rs`) | CONTRACT §13: unknown schemes are ignored and both versions are sent together; `v2` also covers the delivery id and the event type. A replaced secret signs beside the new one for `secret_grace_secs` | Server, CONTRACT §13, SDKs, receivers | 2 (format) / 1 (rotation) |
| AMQP message signing | HMAC-SHA256 with HKDF per tenant, `key_version` on the wire (`axiam-amqp/src/messages.rs:30-52`) | Versioned with a minimum-version gate; one master key | Server + 7 SDKs | 2 |
| TLS (server and SDKs) | One provider (`axiam-core/src/tls.rs:14-26,52`): X25519MLKEM768 first; REST and gRPC TLS 1.3 only (`axiam-api-grpc/src/tls_incoming.rs:356`); LDAP still allows TLS 1.2 (`axiam-directory/src/tls.rs:82`) | Negotiated; CONTRACT §6.2 and §6.3 bind all eleven SDKs | — | **3** |
| X.509 issuance and CRL | `KeyAlgorithm` = RSA-4096, Ed25519, P-384, P-521 (`axiam-core/src/models/certificate.rs:41`) | Algorithm stored per certificate; open SDK enum since contract 1.71 §34.15; several CAs per organization, "new CA, re-issue, revoke old" migration (`docs/pki/README.md:1346`); a schema assertion on `key_algorithm` means a new value needs a migration; ML-DSA excluded on purpose (`docs/pki/README.md:204`) | Server, RPs, browsers | 2 |
| SAML IdP signing | `rsa-sha256` constant (`axiam-api-rest/src/saml_idp/sign.rs:30`) | Active and next credentials published (`idp_metadata.rs:19-23`); inbound allow-list without SHA-1 (`saml_idp/request.rs:99-106`) | Server + SPs | 2 |
| OIDC federation (inbound) | Allow-list `RS*` / `ES*` (`axiam-federation/src/oidc.rs:1336-1340`); Apple ES256 (`apple.rs:112`) | Set by the upstream IdP | Server | 2 |
| GnuPG audit signing and exports | Ed25519Legacy or RSA-4096, SHA-256, SEIPDv1 (`axiam-pki/src/pgp.rs:187,236,258`) | OpenPGP is self-describing; v4 keys only (no v6, no AEAD, no PQC) | Server + consumers | 1 |
| Refresh tokens, handles, digests | 256-bit random, unversioned SHA-256 hex (`token.rs:2447`); about 40 separate `Sha256` call sites | None, but a 256-bit hash of a 256-bit random value is not at practical risk (Grover gives 128-bit security) | Server | 0 (low impact) |
| Fixed by a standard | PKCE S256 (`axiam-oauth2/src/pkce.rs:8`); HIBP SHA-1 k-anonymity (`axiam-auth/src/policy.rs:136`); SKI SHA-1 or truncated SHA-256 (`axiam-pki/src/ca.rs:1702-1721`); mTLS thumbprint SHA-256 | Not security-bearing, or the standard fixes it | — | n/a |

## 4. Verified library behaviour

### 4.1 WebAuthn (`webauthn-rs` 0.6.3, `webauthn-rs-proto` 0.6.3)

- AXIAM builds the relying party with `WebauthnBuilder::new(rp_id, origin).rp_name(...).build()`
  (`axiam-auth/src/webauthn.rs:200-205`) and sets no algorithm list.
- The builder's default is `COSEAlgorithm::secure_algs()` (`webauthn-rs-0.6.3/src/lib.rs:305`), which is
  **ES384, RS256, ES256** (`webauthn-rs-proto-0.6.3/src/cose.rs:45-57`). EdDSA is commented out
  upstream ("Testing required"); ES256 is kept with the note "demoted due to possible ECDSA P256
  weakness, but retained … as some older authenticators *only* support this algorithm". The list is
  passed to every ceremony as `pubKeyCredParams` (`lib.rs:568`, `:625`, `:893`, `:1181`, `:1489`).
- The 0.6.3 builder has **no public setter** for the list (its public methods are `allow_subdomains`,
  `allow_any_port`, `append_allowed_origin`, `timeout`, `rp_name`,
  `danger_set_user_presence_only_security_keys`, `build`). AXIAM cannot change it without dropping to
  `webauthn-rs-core`, which the code deliberately avoided (`webauthn.rs:1387-1390`).
- Verification is per credential: each stored passkey keeps its COSE public key, so retiring an
  algorithm for new registrations does not break existing ones.

Consequences:
1. **Registration algorithms are library-controlled, not configurable.** To drop ES256 or RS256, or to
   add a post-quantum COSE algorithm (ML-DSA, draft COSE identifiers), AXIAM depends on an upstream
   release. There is no per-tenant policy today.
2. **No inventory of credential algorithms.** AXIAM does not record which COSE algorithm each
   credential uses in a queryable column, so it cannot answer "how many users would be locked out if
   RS256 were withdrawn?" without deserialising every passkey.
3. **Platform authenticators** (Apple, Google, Windows Hello) are the real constraint for post-quantum
   passkeys; the server side is necessary but not sufficient.

### 4.2 Password hashing (`argon2` 0.6.0, `password-hash` 0.6.1)

- `axiam-auth` (and `axiam-db`, `axiam-opaque`) resolve `argon2` 0.6.0 (`Cargo.lock`; the 0.5.3 copy is
  used only by `pgp` and SurrealDB).
- `verify_password` (`axiam-auth/src/password.rs:125-150`) parses the PHC string and calls
  `Argon2::default().verify_password(input, &parsed_hash)`.
- The blanket `PasswordVerifier<PasswordHash>` impl (`password-hash-0.6.1/src/lib.rs:197-223`) recomputes
  the hash with the stored **salt, algorithm identifier, version and parameters**
  (`hash.algorithm`, `hash.version`, `Params::try_from(hash)`), and `hash_password_customized`
  (`argon2-0.6.0/src/lib.rs:650-679`) builds a fresh `Argon2` from them, keeping only the `secret`
  (none here) from the `Argon2::default()` instance. The comparison is constant-time (`Output`).

Consequences:
1. **Confirmed: parameter changes are safe.** Raising `production_params()` never invalidates existing
   hashes; they verify with their own parameters.
2. **But nothing upgrades them.** No code compares a verified hash's parameters with the current ones
   (`rehash` appears only in `client_secret.rs`). A cost increase reaches only users who change or reset
   their password.
3. **The verifier has no floor.** It accepts whatever the string names: `argon2i`, `argon2d`, or
   parameters far below policy. This is not exploitable without database write access (there is no
   hash-import path: SCIM writes only plaintext passwords, `axiam-scim/src/users.rs:1078`, and reactor
   hooks may not patch `password_hash`, `axiam-core/src/models/reactor.rs:690-705`), but a policy floor
   at verification is cheap defence in depth and the natural trigger for a rehash.
4. **The pepper is mixed in by concatenation** (`format!("{p}{password}")`, `password.rs:100`) rather
   than through Argon2's `secret` input, and only the current pepper is tried. See gap 2.

## 5. Gaps, ranked by impact if the primitive breaks × cost to migrate today

1. **JWT signing (impact: total; cost: high).** A break or key compromise forces a flag day: new key in
   the environment, every outstanding token invalid, every RP and SDK must already trust the new key,
   and nothing can be pre-published because the JWKS holds one key. Adding ML-DSA needs a CONTRACT change
   and eleven SDK releases, because §12.4 rule 1 rejects any `alg` other than `EdDSA`.
2. **Pepper rotation locks out every password user, and the documentation says it does not (impact:
   total for password users; cost: low).** `docs/deployment/README.md` (pepper rotation procedure) states
   "Password hashes are unaffected by this procedure". They are affected: `hash_password` prepends
   `AXIAM__AUTH__PEPPER`, login verifies with the current pepper only (`axiam-auth/src/service.rs:659-664`),
   and `pepper_previous` applies to client secrets only (its doc comment, `axiam-auth/src/config.rs:295-304`).
   An operator following the documented procedure would lock out every password account (OPAQUE accounts
   are unaffected). **Fix first.**
3. **Data at rest (impact: high; cost: medium).** No version, key id or associated data: rotating
   `MFA_ENCRYPTION_KEY` or `PKI_ENCRYPTION_KEY` is a flag day with offline re-encryption, and without
   associated data a ciphertext can be moved between rows or columns undetected.
4. **No central policy or inventory (impact: response time; cost: medium).** Algorithm choices are
   scattered (AES-GCM implemented three times, about 40 SHA-256 call sites); there is no CBOM and no
   "algorithm break" runbook, so the first hours of an incident would be spent finding the uses.
5. **WebAuthn algorithm list is not ours to set (impact: medium; cost: depends on upstream).**
6. **Smaller items.** No webhook secret-rotation overlap; TOTP fixed to SHA-1; PGP v4 only; LDAP allows
   TLS 1.2; no Argon2 verification floor.

## 6. Roadmap

The order follows section 5. Items 1–4 make a break an operational procedure without touching any SDK;
item 5 is the only one that needs the contract and all eleven SDKs, and items 2 and 4 prepare it.

| # | Change | Repositories | Contract | Effort |
|---|---|---|---|---|
| CA-01 | Correct the pepper-rotation text in `docs/deployment/README.md` (warning now) | axiam | none | XS |
| CA-02 | Password migration: verify with the current pepper, then `pepper_previous`; rehash after a successful login when the pepper, the Argon2 parameters or the algorithm differ from current; refuse hashes below a policy floor; optionally move the pepper into Argon2's `secret` input under a new tagged format | axiam | none | S |
| CA-03 | JWT signing keyring: N keys with states pending / active / retired; JWKS publishes pending + active + retired-until-max-token-lifetime; verification by `kid`; purpose tokens get a `kid`; rollover runbook | axiam | none (SDKs already handle `kid` rotation) | M |
| CA-04 | Versioned at-rest envelope `axe1:<kid>:<alg>:b64(nonce‖ct)`, AAD = table, record id, field; keyring with previous keys; re-encrypt on read plus a background `rekey` job with progress; one implementation in `axiam-core` replacing the three copies | axiam (+ additive migration) | none | M |
| CA-05 | Central `CryptoPolicy` registry in `axiam-core`: allowed and current algorithms per use, deprecation flags; a test that fails on direct primitive use outside it; CycloneDX CBOM generated in CI from the registry and `Cargo.lock` | axiam | none | M |
| CA-06 | Algorithm-break runbook `docs/security/algorithm-break.md`: per use, the switch, keyring step, re-encrypt job, contract bump and SDK release order | axiam | none | S |
| CA-07 | JWT algorithm allow-list: replace §12.4 rule 1 with "the algorithm is the matching JWK's `alg`, from a compile-time SDK allow-list, never chosen by the token header"; ship ML-DSA-65 as allowed-but-unused, then dual-publish and switch per tenant or client (`id_token_signed_response_alg`) | CONTRACT + 11 SDKs | minor bump | L |
| CA-08 | Webhooks: `v2=` (HMAC-SHA-512 or KMAC) beside `v1=`; several `v1=` values during a secret-rotation grace window | axiam, CONTRACT §13, SDKs | additive | S–M |
| CA-09 | WebAuthn: record each credential's COSE algorithm in a column; per-tenant allowed-algorithm policy for new registrations (upstream setter or patch); track upstream EdDSA and ML-DSA support | axiam (+ upstream) | none | M |
| CA-10 | OPAQUE: a second suite and automatic re-registration at the next successful login when the record's suite is deprecated (P-256 for FIPS, later a PQ hybrid) | axiam-opaque, axiam | additive suite name | M |
| CA-11 | PKI post-quantum: `MlDsa65` and composite variants behind a feature once rcgen / aws-lc and the profiles are stable; new CA per organization; schema migration on the `key_algorithm` assertion; ML-DSA in the accepted TLS signature set | axiam | none | L, gated on the ecosystem |
| CA-12 | Smaller: TOTP algorithm stored per enrolment; PGP v6 keys with SEIPDv2 / AEAD; LDAP TLS 1.3 option | axiam | none | S each |

## 7. Status 2027-01-01: two signature algorithms, the 2027 switch-over, ML-DSA

**What 1.10.0 does (TA-26, #1109, M-7, P-11).** The JWT row of section 3 is at level 2 on the server:
the key ring holds Ed25519 and P-384 keys, two of them can sign at once, and a client can register which
one signs its ID tokens. `EdDSA` is still the default. ES384 is also accepted for client assertions, DPoP
proofs and signed CIBA requests. CA-07 is done on the server side without its ML-DSA part; the contract
(1.77) and the SDKs follow.

**Dates.** From NIST's announcement of 2026-12-30
([news](https://csrc.nist.gov/News/2026/accelerating-cryptographic-algorithm-transition)) and its
[timelines](https://csrc.nist.gov/projects/crypto-transitions/timelines), both read 2027-01-01. They
supersede the statuses in SP 800-131A and IR 8547.

| Algorithm | New signatures and key establishment | Verifying |
|---|---|---|
| Curves below 384 bits: P-256, Ed25519 | deprecated now, disallowed after 2027-12-31 | stays allowed ("legacy use") |
| RSA, P-384, P-521 | acceptable through 2028, deprecated after 2028-12-31, planned to be generally disallowed after 2032-12-31 | stays allowed |

A disallowed algorithm may remain one part of a dual signature whose other part is approved, and a
disallowed curve one input of a hybrid key establishment with ML-KEM. `X25519MLKEM768` is therefore not
affected.

**The 2027 switch-over.** What has to happen before the default can change, in this order:

1. 1.10.0: the server can sign and verify both. New X.509 leaves default to P-384 and OpenPGP keys to
   RSA-4096. Ed25519 stays selectable, with a warning.
2. Contract 1.77 and the eleven SDKs verify ES384, take the algorithm from the key, and skip key types
   they do not know. Until an application has such an SDK, its deployment stays on EdDSA.
3. A later 2027 release makes P-384 the key that new installations generate (`just` recipes, seeder,
   quick starts). An upgrade never changes a configured key.
4. Before 2027-12-31, each operator bound by the calendar follows "Signing with ES384" in
   `docs/deployment/README.md`. AXIAM keeps verifying EdDSA afterwards, and does not refuse to sign with
   it: a deployment outside NIST's scope may keep it.

Not solved by this: ES256 where a third party fixes it (Sign in with Apple), passkeys, whose algorithms
the authenticators choose, and the P-256 and Ed25519 keys that clients registered for their own JWTs.

**ML-DSA (FIPS 204; RFC 9964 for JOSE and COSE).** Not for AXIAM's own tokens yet:

- **Size.** An ML-DSA-44 signature has 2,420 bytes, 3,227 characters in base64url; ML-DSA-65 has 3,309
  bytes, 4,412 characters. Ed25519 needs 86 characters and ES384 128. Browsers limit a cookie to about
  4,096 bytes, name and attributes included, and the console's session cookie carries the access token.
  ML-DSA-65 exceeds the limit by the signature alone, ML-DSA-44 leaves about 800 bytes for header and
  claims, which a token with roles or scopes exceeds. Header limits of proxies (often 8 KB for all
  headers) are the next wall for bearer tokens.
- **What it needs first.** The browser session must not carry the token in the cookie: an opaque session
  cookie that the server resolves. ID tokens in a query or a form (`id_token_hint`) meet the same limits.
- **Where it can start.** Tokens that travel in a body: security event tokens, logout tokens, audit
  batches. The key ring, the per-client algorithm and the rule "the key decides" are ready for a third
  kind of key, whose JWK type (`AKP`) every verifier that follows contract 1.77 skips if it does not know
  it.
- **Time.** P-384 remains usable until the end of 2032 by the table above, so this is not urgent for
  15-minute tokens: a signature forged after they expired is worth nothing.

## 8. What is not covered

- Each SDK's internal cryptography beyond the `EdDSA` pin and the TLS settings of contract §6.2 / §6.3.
- The frontend (it holds no long-term keys; it relies on the browser's TLS and WebAuthn).
- Side-channel behaviour of the libraries.
