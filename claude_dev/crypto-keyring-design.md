# Crypto-agility design: CA-03, CA-04, CA-05, CA-07 (server half)

Status: design of 2026-12-28 for [`next-round-plan-2026-12-28.md`](next-round-plan-2026-12-28.md). The decisions taken on section 5
are recorded there and win over the recommendations here.


Basis: `main` at `3785ee0` (1.8.0), contract 1.75. Read-only: nothing was built or run. Line numbers are from HEAD; re-grep before editing. Items marked **[unverified]** are inferences.

## 0. Summary

| Item | Verdict | Contract | DB migration | Tasks |
|---|---|---|---|---|
| CA-03 | Do it. One keyring type in `axiam-auth`, algorithm-aware from day one | none (if purpose tokens stay kid-less, D1) | none | 4 |
| CA-04 | Do it. One envelope in `axiam-core`; 1.8.0 cannot read the new form, so how it is switched on is the main decision (D4) | none | none needed | 6 |
| CA-05 | Do it last. Registry, ratchet gate, CBOM. No behaviour change | none | none | 2 |
| CA-07 server | **Recommend: postpone with a recorded decision.** If wanted: opt-in ES256 for ID tokens only | additive if built | one additive optional field | 0 or 3 |

Order: CA-03, CA-04, (CA-07), CA-05. CA-03 and CA-04 both touch `axiam-core/src/secrets.rs`, `axiam-auth/src/config.rs`, `axiam-server/src/{main,boot}.rs` and the vault seed scripts. **Run them one after the other, not in parallel.**

Layering (`scripts/check-crate-layering.py`): a crate may depend only on a strictly lower layer. axiam-auth and axiam-pki are both layer 1, axiam-db is 2, so pki cannot use auth's crypto. The one shared envelope must be in **axiam-core** (layer 0). axiam-core already has sha2, base64, zeroize; add `aes-gcm` and `hmac` behind a feature `at-rest`, in the style of its `tls` feature.

---

## 1. CA-03: JWT signing keyring (#1104)

### 1.1 Current state

**Load**
- Secret names `JWT_PRIVATE_KEY_PEM`, `JWT_PUBLIC_KEY_PEM` in `crates/axiam-core/src/secrets.rs` (`ALL_SECRETS`; a name missing from that list is never preloaded from Vault).
- `crates/axiam-server/src/main.rs:333-336` overlay, `:403-410` non-empty assert, `:417` `config.auth.resolve_keys().expect(..)`.
- `crates/axiam-auth/src/config.rs`: PEM fields `:54/:56`, cached `jwt_encoding_key/jwt_decoding_key` `:431/:436`, `resolve_keys` `:753`.
- Read once at start, no hot reload. **Nothing checks that the two halves match.**

**Sign**

| Place | Token | kid |
|---|---|---|
| `axiam-auth/src/token.rs` `sign_claims` ~`:738`, `sign_with_header` `:762` (EdDSA hard-coded) | access tokens (`:1241`, every grant, UMA RPT, exchange, service accounts); `issue_id_token` `:2010` | yes |
| `token.rs` `sign_logout_token` `:823` | logout token, 120 s (`axiam-oauth2/src/logout.rs:40`) | yes |
| `token.rs` `sign_purpose_token` `:796` | WebAuthn state (`webauthn.rs:743`), MFA challenge (`service.rs:3298`), MFA setup (`service.rs:3357`); 300 s | **none, on purpose** |
| `axiam-oauth2/src/ssf.rs:700-746` `sign_set` | SET, no `exp` | yes. **Bypasses the shared signer**: own Header + EncodingKey |

- `issue_id_token` callers: `axiam-oauth2/src/token.rs:2895`, `:3736`, `token_ciba.rs:345`, `provider_id_token.rs:680`.
- kid = `ed25519_jwk_kid` (`token.rs:843`): first 16 hex of SHA-256(raw 32-byte public key).

**Verify. No server-side verifier looks at `kid` today.**
- `decode_access_token` `token.rs:2112`, `decode_access_token_any_audience` `:2183`. Callers:
  - gRPC: `middleware/auth.rs:44`, `tenant_admission.rs:166`, `strict_revocation.rs:209`, `services/token.rs:179/:242`.
  - REST: `extractors/auth.rs:1123`, `handlers/auth.rs:466`, `handlers/oauth2.rs:5151` (SCIM reaches it through the extractor).
  - `axiam-audit/src/middleware.rs:1180`; `axiam-oauth2/src/token_exchange.rs:1120/:1184`; introspection and revocation in `axiam-oauth2/src/token.rs:3847/:3911`.
- Purpose verifiers, each building its own DecodingKey + Validation: `webauthn.rs:784, :848, :878, :923`; `service.rs:3302, :3367`.
- ID-token hints, `exp` not checked: `decode_id_token_hint_claims` `token.rs:91`; `logout.rs:138` (called from `handlers/oauth2.rs:475`, `:7030`); `ciba.rs` `verify_id_token_hint` ~`:690`.

**Publish**
- `axiam-oauth2/src/oidc.rs`: `Jwk` struct (all members required), `build_jwks(pem)` `:720`, discovery `["EdDSA"]` `:547`, pinning test `:1612`.
- `jwks_cache.rs`: one slot, keyed by PEM hash; max-age 300 s by default (`AXIAM__OAUTH2__JWKS_CACHE_MAX_AGE_SECS`).
- Handler `handlers/oauth2.rs` `jwks` ~`:4128`. Its doc comment ends up in `sdks/openapi.json`; do not reword it casually.
- One deployment-wide key. Tenant issuer paths (`/t/{tenant}`) serve the same key.

**Other holders of the key**
- `axiam-server/src/boot.rs:1663` (public PEM into `CibaService`); `:1675` and `axiam-api-rest/src/state/mod.rs:847` (`CibaHintCap::derived_from(private PEM)`, `ciba.rs:980`). After a switch these hint counters restart, and differ between replicas during the roll. The code documents the cap as lenient: accept it.

**Not users:** reactors and AMQP (HMAC), SAML IdP (own credentials), Apple client secret (`axiam-federation/src/apple.rs:141`, ES256 .p8), federation verification (upstream keys), webhooks, frontend.

**Deployment files naming the keys**
- `k8s/server/key-material-secret.yml:73-74`; `docker/docker-compose.{prod,minimal,e2e}.yml`; `benchmarks/targets/axiam/docker-compose.yml`; `benchmarks/justfile`; `benchmarks/resting-footprint/measure.sh`; `justfile`.
- `scripts/{vault-seed.sh,vault_seed_payload.py,vault_status_report.py,test_vault_seed_*.py,test_vault_status.py}`.
- `infra/axiam-tech-vm/host/axiam-tech-up` (`first_run_material`), `host/axiam-tech-data:213`; `conformance/scripts/serve-axiam.sh`; `.github/workflows/{ci,examples-smoke}.yml`.
- `docs/deployment/{README.md,vault.md}` (§6 table: rotation means "one wave of re-authentication"); `website/src/docs/{configuration,operate}.ts`.
- No Helm chart exists.
- Trap: **`vault_seed_payload.py` rewrites the whole secret**, so a field it does not know is lost. New fields must be carried over like `auth_pepper_previous`, and added to `OPTIONAL` in `vault_status_report.py`.

**SDK side (CONTRACT §12.4 rule 2):** kid lookup, one re-fetch per 30-60 s cooldown, TTL up to 300 s, stale-if-error up to 300 s more. All 11 SDKs already work with a multi-key JWKS.

### 1.2 Design

New file `crates/axiam-auth/src/keyring.rs`:

```rust
pub enum JwtKeyState { Pending, Active, Retired }
pub struct JwtKey { kid: String, alg: Algorithm, state: JwtKeyState,
                    decoding: DecodingKey, encoding: Option<EncodingKey>, // Active only
                    public: JwtPublicKey /* enum, today Ed25519([u8;32]) */ }
pub struct JwtKeyring { keys: Vec<JwtKey>, retired_until: Option<DateTime<Utc>> }
impl JwtKeyring {
  fn active(&self) -> &JwtKey;
  fn verify_candidates(&self, kid: Option<&str>, now) -> impl Iterator<Item=&JwtKey>;
  fn published(&self, now) -> impl Iterator<Item=&JwtKey>;   // active, pending, retired
  fn hint_candidates(&self, kid: Option<&str>) -> ..;        // since 1.10 (TA-34): the same keys as verification_candidates
}
```

- `AuthConfig` gets `jwt_keyring: Option<Arc<JwtKeyring>>` in place of the two cached keys, built by `resolve_keys`.
- **Keep the two PEM fields**: 179 Rust files name them. Tests that never call `resolve_keys` need an on-demand build, as today. Struct literals to touch: `token.rs` ~`:2521`, `extractors/auth.rs` ~`:2133-2165`.

**Configuration** (all optional; absent or empty = exactly 1.8.0 behaviour):

| Env | Secret name | Meaning |
|---|---|---|
| `AXIAM__AUTH__JWT_NEXT_PUBLIC_KEYS_PEM` | `jwt_next_public_keys_pem` | pending: published and accepted, never signs. Public half only, one or more PEM blocks |
| `AXIAM__AUTH__JWT_PREVIOUS_PUBLIC_KEYS_PEM` | `jwt_previous_public_keys_pem` | retired: published and accepted. Public only, so the old private key can be destroyed at once |
| `AXIAM__AUTH__JWT_PREVIOUS_KEYS_UNTIL` | plain config, RFC 3339 | after this moment retired keys are neither accepted nor published, checked at runtime. Unset: until removed, with a WARN at each start |

**Derivation and algorithm.** kid derivation is unchanged, so the active key's kid stays the same across the upgrade. The algorithm always comes from the key, never from the token header.

**Since 1.10.0 (TA-26, #1109)** the ring holds keys of two algorithms. A key is Ed25519 (`EdDSA`) or P-384 (`ES384`) by its SPKI, and everything else follows from the key. `kid` = first 8 bytes of SHA-256 over the raw public key: 32 bytes for Ed25519, the 97-byte uncompressed point for P-384. A new state `second` (`AXIAM__AUTH__JWT_SECOND_PRIVATE_KEY_PEM`, `AXIAM__AUTH__JWT_SECOND_PUBLIC_KEY_PEM`) is a second signing key of the other algorithm, used only for the ID and logout tokens of clients that registered `id_token_signed_response_alg`. The table below that says "non-Ed25519" means "neither Ed25519 nor P-384" since then. Order of a change: [Signing with ES384](../docs/deployment/README.md#signing-with-es384).

**Verification rules**
- kid present: it must match a usable key; unknown is rejected with no fallback.
- kid absent on a purpose token: try each usable key (1 to 3).
- kid absent on an access token: also try each. This keeps today's acceptance; every AXIAM access token already carries a kid, so tightening is a separate choice.
- Never retry another key after a kid match fails.

**Start-up failures**

| Condition | Behaviour |
|---|---|
| Malformed or non-Ed25519 PEM in any variable | refuse to start, name the variable, never print the content |
| Private PEM placed in a public variable | refuse to start |
| Active private and public halves do not match (sign/verify self-test) | refuse to start. New: 1.8.0 starts and then rejects its own tokens |
| Active key also listed in next/previous | drop the duplicate, WARN |
| Two different keys with the same kid | refuse to start |
| `UNTIL` malformed | refuse to start |
| `UNTIL` in the past | start, key unused, WARN |

**Rollover with several replicas (runbook)**
1. Generate K2. Set `next = K2.pub` everywhere and roll. When the roll is finished, wait for the JWKS caches: at least max-age 300 s + SDK 600 s. Recommend 24 h for third-party relying parties.
2. In **one** secret write: active pair = K2, `previous = K1.pub`, `next` cleared. Roll. During the roll, old replicas sign K1 and accept K2 (pending), new ones sign K2 and accept K1 (retired), so every token works everywhere.
3. Wait `access_token_lifetime_secs` + 60 s leeway + margin. ID tokens use the same lifetime; purpose tokens live 300 s, logout tokens 120 s. Then remove `previous` or let `UNTIL` pass.

- **Key compromise:** do step 2 without `previous`. All old tokens die at once.
- **Undelivered SETs** have no `exp`: a SET signed by K1 and delivered after K1 is removed cannot be verified by the receiver. The margin must cover the SSF delivery retry window **[unverified: whether SETs are signed at enqueue or at delivery]**.

**Rollback to 1.8.0:** no stored data changes. The active pair works unchanged; 1.8.0 ignores the new variables. After step 2 it rejects K1 tokens (one re-login wave).

**Refactors in the same work**
- One `token::verify_purpose_token(typ, aud, token, keyring)` replaces the six hand-built purpose verifiers.
- `ssf::sign_set` uses the shared signer.
- `decode_id_token_hint`, `verify_id_token_hint`, `CibaService::new`, `build_jwks` and `JwksCache::get` take the keyring.
- The JWKS cache key becomes a fingerprint of the *published* kids, and max-age is capped to the time left until `UNTIL`.
- Hints end at `UNTIL` like every other token (TA-34, 1.10.0; before, they ignored it). An unverifiable hint is treated as absent at end_session, and as naming somebody else at authorize.

### 1.3 Tests

- Unchanged single-key deployment: byte-identical JWKS and kid (golden).
- Each start-up failure row above.
- Unknown kid is rejected even when the signature would verify under the active key.
- A kid of K1 with a K2 signature is rejected.
- Retired key accepted before `UNTIL`, rejected and unpublished after it (injected clock), and the JWKS cache does not serve it past the boundary.
- Pending key: published, accepted, never signs.
- Mixed fleet: two `AuthConfig`s (before and after step 2) cross-verify access, ID, purpose and logout tokens and SETs. Same against a config holding only the old pair and no `next`, which must fail: this proves step 1 is needed.
- Kid-less purpose token from 1.8.0 verifies under a retired key. Purpose token is refused as an access token under every key of the ring.
- Expired ID-token hint signed by a retired key still works at end_session.
- Source test: no `EncodingKey::from_ed_pem` outside the keyring in non-test code (CA-05 later takes this over).

### 1.4 Tasks

| # | Content | Files | Size |
|---|---|---|---|
| 3a | Keyring type, config, secret names, start checks | `axiam-auth/src/{keyring,config,lib}.rs`, `axiam-core/src/secrets.rs`, `axiam-server/src/main.rs` | M |
| 3b | All signing and verification through it; purpose verifier; `sign_set` | `axiam-auth/src/{token,webauthn,service}.rs`, `axiam-oauth2/src/ssf.rs` | L |
| 3c | JWKS, cache, hints, CIBA, boot and state wiring | `axiam-oauth2/src/{oidc,jwks_cache,logout,ciba}.rs`, `axiam-api-rest/src/handlers/oauth2.rs`, `state/mod.rs`, `boot.rs` | M |
| 3d | Vault scripts and tests, k8s, compose, VM scripts, runbook, `vault.md` §6, website, key-coverage gate | listed above | M |

---

## 2. CA-04: at-rest envelope, keyring, rekey (#1105)

### 2.1 Current state

**Three implementations, all AES-256-GCM with a random 12-byte nonce and no AAD**
1. `axiam-auth/src/crypto.rs`: `aes256gcm_encrypt/decrypt` `:45/:62` = STANDARD base64 of nonce‖ct‖tag ("bundled"); `encrypt_separate/decrypt_separate` `:97/:116` = two base64 strings ("split"). Wrappers: `totp.rs:15/:22`, `axiam-federation/src/secrets.rs`.
2. `axiam-db/src/repository/email_config.rs:34/:44` (split).
3. `axiam-pki/src/crypto.rs:166/:182` (raw bytes nonce‖ct).

The `*_key_version` columns are always 1 and ignored on read.

**Every encrypted column** (key env = `AXIAM__AUTH__<name>`)

| table.field | Key | Form | Notes for the implementer |
|---|---|---|---|
| `user.mfa_secret`, `.mfa_pending_secret` | MFA_ENCRYPTION_KEY | bundled | `service.rs:1719-1745`, `:1485`, `:1801`. `promote_pending_mfa_secret` (`db/user.rs` ~`:2324`) **copies the ciphertext between the two columns** with a CAS, so both need the same AAD label |
| `webauthn_credential.passkey_json` | MFA | bundled | `webauthn.rs:311`, `:1136`. **Rewritten at every passkey sign-in** (`:636-650`, `advance_sign_count`). Reads at `:242, :401, :521, :973` drop undecryptable rows silently |
| `opaque_server_setup.sealed_setup`, `.sealed_decoy_key` | OPAQUE_SETUP_KEY | bundled | `opaque.rs:445-458, :822, :838, :852`. Record id is `tenant:suite` |
| `webhook.secret`, `.previous_secret` | PKI_ENCRYPTION_KEY | bundled | `api-rest/src/webhook.rs:217-254`, `handlers/webhooks.rs:140, :346`. DB copies `previous_secret = secret`, CAS on `secret = $expected_secret`: same label for both |
| `federation_config.client_secret_ciphertext/_nonce` | FEDERATION | split | `handlers/federation.rs:1290, :1642`. Written by `set_encrypted_secret` **after** create, so the id is known. Also holds the Apple .p8. Read `federation/oidc.rs:699`, `api-rest/handlers/oauth2.rs:293` |
| `email_config.smtp_password_*`, `.api_key_*` | EMAIL | split | key (scope, scope_id); deterministic record id; preserve-on-omit copies within the scope |
| `directory_config.bind_secret_ciphertext/_nonce` | DIRECTORY | split | both `TYPE string`, **not option** (`schema.rs:4518-4519`) |
| `scim_target.cred_ciphertext/cred_nonce` | PKI | split | `scim_target.rs:201, :550` |
| `ssf_stream.auth_header_ciphertext/_nonce` | PKI | split | `ssf_stream.rs:156, :520` |
| `ciba_request.ping_ciphertext/ping_nonce` | PKI | split | `ciba_request.rs:272, :648`; lives minutes |
| `export_job.encrypted_blob/blob_nonce` | EMAIL | split | `server/src/cleanup.rs:4891`, read `handlers/gdpr.rs:470`; 24 h, single use |
| `ca_certificate.encrypted_private_key` | PKI | bytes | `pki/src/ca_key_store.rs:65/:79`; also written by the custody move (`db/ca_certificate.rs` `update_key_custody`) |
| `saml_idp_credential.encrypted_private_key` | PKI | bytes | `pki/src/saml_signing.rs:196-250`, **through the same CA key store** with (org_id, credential id) |
| `pgp_key.encrypted_private_key` | PKI | bytes | `pgp.rs:98, :163`; row id minted in the repo, fingerprint known before |

**In transit, not stored:** WebAuthn state inside the JWT (MFA key, `webauthn.rs:724/:818`), OPAQUE session seal (`opaque.rs:866-`, own `SEALED_VERSION`, 120 s). Keep their formats, but they must also try the previous key.

### 2.2 Envelope

`crates/axiam-core/src/at_rest.rs`, the only implementation:

```
axe1:<kid>:<alg>:<base64 STANDARD of nonce12 || ciphertext || tag16>
kid = lower hex of the first 8 bytes of HMAC-SHA256(key, "axiam/at-rest/kid/v1")
alg = A256GCM
```

**Telling legacy apart**
- *Text columns:* `:` is not a base64 character, so no legacy value can start with `axe1:`.
- *Split columns:* the whole envelope goes in the ciphertext column; nonce = NONE (`""` for `directory_config`). Detection looks at the ciphertext only.
- *Bytes columns:* the same ASCII text as bytes. A legacy random nonce could start with `axe1:` with probability 2^-40; the full strict grammar (hex kid, known alg, base64 to the end) makes that negligible.
- **Once the prefix and grammar match, never fall back to legacy.** An `axe` value of an unknown version or alg is an explicit error.

**AAD** (byte-exact; publish as test vectors):

```
LP(x) = u32 big-endian byte length || x
AAD = LP("axiam/at-rest/v1") LP(kid) LP(alg) LP(table) LP(field_label) LP(binding_1) .. LP(binding_n)
```

UUIDs as lower-case hyphenated text.

| table | label | bindings |
|---|---|---|
| user | `mfa_secret` (both columns) | tenant_id, user_id |
| webauthn_credential | `passkey` | tenant_id, user_id, credential_id |
| opaque_server_setup | `setup` / `decoy_key` | tenant_id, suite |
| webhook | `secret` (both columns) | tenant_id, webhook_id (the caller must mint the id: add an optional `id` to `CreateWebhook`) |
| federation_config | `client_secret` | tenant_id, config_id |
| email_config | `smtp_password` / `api_key` | scope, scope_id |
| directory_config, scim_target, ssf_stream, ciba_request, export_job | column stem | tenant_id, record id |
| ca_certificate, saml_idp_credential | `private_key` | organization_id, id |
| pgp_key | `private_key` | tenant_id, fingerprint |

`CaKeyStore::store/load` gains a purpose (CA or SAML) so that the table name is right.

**Are the binding ids known before sealing?** Checked against the code while 4a to 4c were built (2026-12-29):

| table | answer |
|---|---|
| ciba_request, export_job, email_config | Yes. `email_config`: the scope is the id |
| scim_target, ssf_stream | Yes, after a reorder: `create` seals first and mints `new_id()` a few lines later in the same function. An update has both ids |
| directory_config | Yes: `create` mints the id in the repository. Reads select by tenant (one row each), so the record id must be read with the row |
| webhook | **No**: the handler seals, the repository mints. `CreateWebhook` needs an optional `id`, as planned |
| federation_config | **No longer** (2.1 is outdated): since #1117 the handler seals *before* `create`. `CreateFederationConfig` needs an optional `id` too. The boot backfill `migrate_plaintext_federation_secrets` also seals |

`saml_idp_credential` holds only a tenant id, and its binding is the organization: `rekey` has to look up the tenant's organization.

**API**

```rust
pub struct AtRestKeyring { current: AtRestKey, previous: Vec<AtRestKey>, write: WriteForm }
pub enum WriteForm { Legacy, Envelope, EnvelopeOnly }
fn seal_text / open_text; seal_split / open_split; seal_bytes / open_bytes   // all take &Aad
fn is_current(&self, stored) -> bool
```

As built: `AtRestFormat` (not `WriteForm`), `Location` (not `Aad`; one constructor per field, defined only there), one `open` for all three shapes, `state` and `is_current`, and `seal_in_transit`/`open_in_transit` for the two transit formats. `with_format(Compat18)` is the way back to the legacy form. The ring holds ciphers, not raw keys.

Repositories keep `new(db, key)` and gain `with_keyring(..)`; about 77 test files build them from a raw key. Zeroize keys and plaintext. Errors carry the kid and the location, never a value.

**Reading**
- Envelope: pick the key by kid; unknown kid gives the error "key <kid> is not configured".
- Legacy: try current, then previous. GCM's tag decides.

### 2.3 Configuration

- New `ALL_KEYS` names, 64 hex: `mfa_encryption_key_previous`, `federation_…`, `email_…`, `directory_…`, `pki_…`, `opaque_setup_key_previous`. Optional: `opaque_session_key_previous`. Env = `AXIAM__AUTH__<UPPER>`. Empty counts as absent, as `previous_pepper` does (`axiam-auth/src/secrets.rs:566`).
- `AXIAM__AUTH__AT_REST_FORMAT` = `compat_1_8` | `envelope` | `envelope_only`. All three **read** the new form; `envelope_only` also refuses legacy values.
- Start: malformed key refuses to start; previous without current refuses; previous equal to current is ignored with a WARN; unknown format value refuses.
- **AAD only gives full protection in `envelope_only`.** Until then, somebody with write access to the database can still put a legacy blob of row A into row B.

### 2.4 Rollback and mixed fleets

1.8.0 cannot read any `axe1:` value. Effect per column:
- TOTP sign-in errors for that user. OPAQUE sign-in fails for that tenant.
- Webhooks, SCIM, SSF, federation, mail and directory fail for that row. A CA, SAML or PGP key cannot be used.
- **Passkeys are the worst case.** Every passkey sign-in on a new replica rewrites the row, and an old replica then silently hides that passkey. In a rolling upgrade this starts within minutes.

This is why the new form should not be written while 1.8.0 replicas run (D4). For going back later: `rekey --to-legacy`.

### 2.5 Rekey

`axiam-server rekey [--dry-run | --status | --to-legacy] [--table T]`, in `axiam-server/src/cli.rs` next to `setup-token --remint`. That parser is deliberately not clap; an incomplete `rekey` command must give `Usage`, never `Serve`. Exit codes: 0 finished, 1 error or rows that cannot be done, 2 refused, 3 rows left that kept changing.

- Uses the same config and secret loading as serve, extracted from `main.rs`. The forward run refuses `compat_1_8`, `--to-legacy` requires it, `--status` and `--dry-run` run in any format.
- Per table: page by record id (for example 200), select rows whose value is not `axe1:<current kid>:…`, open, seal, then
  `UPDATE … SET field = $new WHERE id = $id AND field = $old`
  under `retry_on_write_conflict`. Multi-field rows update all their fields in one statement. For CAs add `key_custody = 'database'`.
- **Concurrency:** a lost CAS means a normal writer was first; the row is read again, up to three passes per table. In the other direction, `promote_pending_mfa_secret`, webhook rotation and a mail save that keeps its secret also CAS on the ciphertext, so a rekey between their read and write makes them try again. An MFA confirmation has spent its code by then, so it promotes the changed pending value if that opens to the secret the code was checked against, and no other.
- **Crash-safe and idempotent:** no state is kept; progress is recomputed from the prefix, and two runs at once are safe. No progress table is needed.
- Undecryptable rows are reported (table and id only) and never changed.
- Skip `export_job` and `ciba_request`: they expire. Before removing a previous EMAIL key wait 24 h.
- **Record caches:** checked: the user cache blanks `mfa_secret`, and no other cache holds a sealed value, so there is no TTL to wait for.
- `--status` counts current, other-key and legacy values per table. "Drained" means only current ones are left.

**As built:** `legacy` counts the 1.8 form under the *current* key only; `other` is either form under another key, and what no key opens. `--status` opens every value and exits 1 when one does not open, else 0 whatever the forms. Each value that opens is rewritten, also beside one that does not; the failure names the column. A row whose update the database refuses is a failure too, reported with the field and never with the engine's text, which quotes values; only a lost connection or session stops the run. Migration v147 fills the required columns that made the engine refuse rows of early releases. Under `envelope_only` a legacy value is a failure, for a run and a dry run: rewritten it would be bound to its row and accepted, whoever put it there. The way out for genuine leftovers is `envelope`, `rekey`, `envelope_only`. For the same reason `envelope_only` refuses a plain-text federation secret, and the start-up backfill does not seal it. The command connects without `DEFINE USER`, which would invalidate the tokens of the running servers, and renews its token by the lifetime the user's definition gives.

**Key rotation runbook:** (1) add the *new* key as `_previous` on all replicas and roll; (2) swap both in one write and roll; (3) run `rekey`; (4) `--status` shows drained; (5) wait for the cache TTL and 24 h for exports; (6) unset `_previous`. Backups made before still need the old key: say so.

Nonces: random 96-bit nonces are safe up to about 2^32 encryptions per key, even with a write per passkey sign-in.

### 2.6 Tests

- Fixed vectors for kid, AAD and envelope. Legacy fixtures of all three forms captured from 1.8.0 code still open.
- **AAD swap:** move a value between two users, two tenants, two tables with the same key, and from `smtp_password` to `api_key`: all must fail. Also swap `kid` or `alg` in the header: fail.
- `mfa_pending_secret` to `mfa_secret` promotion, and webhook `secret` to `previous_secret`: still readable.
- Unknown kid, unknown version, truncated envelope: clear error, no legacy fallback.
- Legacy blob under the previous key opens. With no previous key, keep the existing assertion at `webauthn.rs:2030` that rotating the MFA key invalidates ceremonies.
- `compat_1_8` output is readable by a frozen copy of the 1.8.0 decrypt functions; `envelope_only` refuses legacy.
- Undecryptable passkey now logs a warning (without data) instead of vanishing.
- Rekey: kill between batches and re-run; run twice at once; race against `advance_sign_count`, MFA promotion, webhook rotation, CA custody move; corrupt row is left and the exit code is non-zero; `--dry-run` writes nothing; `--to-legacy` round trip.
- Exhaustiveness: a list in code of every encrypted column, checked against schema fields matching `*_ciphertext`, `sealed_*`, `encrypted_*`. A new column then cannot be missed by rekey.

### 2.7 Tasks

| # | Content | Files | Size |
|---|---|---|---|
| 4a | Envelope, keyring, AAD, vectors, secret names, config | `axiam-core/src/{at_rest,secrets}.rs`, `Cargo.toml`, `axiam-auth/src/{config,secrets}.rs`, `server/src/main.rs` | M |
| 4b | MFA, passkeys, OPAQUE and the two transit formats | `axiam-auth/src/{crypto,totp,service,webauthn,opaque}.rs` | L |
| 4c | PKI: CA, SAML, PGP | `axiam-pki/src/{crypto,ca_key_store,saml_signing,pgp,ca}.rs` | M |
| 4d | DB split columns, federation, webhook, export; delete the duplicate implementations | `axiam-db/src/repository/{email_config,directory_config,scim_target,ssf_stream,ciba_request,webhook}.rs`, `axiam-federation/src/secrets.rs`, `axiam-api-rest/src/{webhook.rs,handlers/{federation,webhooks,gdpr,oauth2}.rs}`, `server/src/{boot,cleanup}.rs` | L |
| 4e | Rekey command, status, column inventory test | `server/src/{cli,main,rekey}.rs`, new `axiam-db/src/repository/rekey.rs` | L |
| 4f | Vault scripts, k8s, compose, runbooks, website | as in 3d | M |

---

## 3. CA-05: CryptoPolicy, gate, CBOM (#1107)

### 3.1 Current state

- Only central list: `axiam-oauth2/src/jose.rs:47` `PERMITTED_ALGORITHMS` (PS256, ES256, EdDSA).
- Others: `axiam-federation/src/oidc.rs:1257-1265`, `saml_idp/request.rs:99-106`, `axiam-federation/src/token_exchange.rs`, `axiam-core/src/tls.rs`, Argon2 parameters in `axiam-auth/src/password.rs`, OPAQUE suites in `axiam-core/src/models/opaque.rs`.
- Primitive use in `crates/*/src`: SHA-2/SHA-1 in 42 files, `Hmac<` in 7, `Aes256Gcm` in 3 (1 after CA-04), `jsonwebtoken` in 19, `EncodingKey::` in 13 (several only in test modules).
- `.github/workflows/release.yml` job `sbom` (~`:828`) **already** makes CycloneDX **1.5** SBOMs (cargo-cyclonedx 0.5.9 and cyclonedx-npm), uploads them as `sboms` and attests `artifacts/sbom/*.cdx.json`. The CBOM can join that artifact.

### 3.2 Design

`axiam-core/src/crypto_policy.rs`: **data only, no primitives.**

```rust
pub struct CryptoUse { id: &'static str, purpose: &'static str,
    allowed: &'static [Alg], current: Alg, deprecated: &'static [Deprecated],
    key: Option<&'static str> /* secret name */, owner: &'static [&'static str] /* files */ }
pub const REGISTRY: &[CryptoUse] = &[ .. ];
```

- Uses to register: JWT signing; client assertion and DPoP; federation ID tokens; SAML signature in/out (SHA-1 opt-in marked deprecated); at-rest; password hash; client-secret MAC; OPAQUE; webhook HMAC; AMQP HMAC and HKDF; TLS groups and suites; X.509 issuance; PGP; PKCE and thumbprint digests; pairwise id; audit pseudonym.
- **The registry does not become a runtime switch.** Existing constants stay in their crates, and a test in each crate asserts that they equal the registry. Otherwise core would need jsonwebtoken and rustls types.

**Gate** `scripts/check-crypto-primitives.py`, in the style of `check-crate-layering.py` (stdlib, `--self-test`, own CI step):
- Scans non-test Rust source for primitive imports and calls. Every hit must be in a file that the registry names as `owner`. It fails both ways: use outside the list, and a listed file with no use left.
- Comments, strings and `#[cfg(test)]` need care; the self-test needs fixtures for each.
- `ring::` as a plain pattern matches `Ordering::` (as my own count did). Use word boundaries.
- Alternative, clippy `disallowed-types`: type-aware, but needs an `#[allow]` in about 40 files. Not recommended.

**CBOM**
- `axiam-server --dump-crypto-policy` prints the registry as JSON (like `--dump-openapi`). `scripts/gen-cbom.py` joins it with `Cargo.lock` versions and writes `axiam.cbom.cdx.json`.
- CycloneDX **1.6** is needed for `cryptographic-asset`, while the SBOMs stay 1.5. Two spec versions in one artifact is fine; say so in the job comment.
- Deterministic output, no timestamp. Generate in CI and compare in the self-test; do not commit the file.

### 3.3 Tests

Gate self-test (new use, stale entry, test-only use, comment, `Ordering::`); registry invariants (`current` is allowed and not deprecated, ids unique, each key name is in `ALL_KEYS`/`ALL_SECRETS`); constant-equality tests per crate; CBOM validated against a vendored 1.6 schema.

### 3.4 Tasks

| # | Content | Size |
|---|---|---|
| 5a | Registry, equality tests, gate and CI step (`axiam-core`, `scripts/`, `.github/workflows/ci.yml`) | M |
| 5b | Dump command, CBOM generator, release job, `docs/compliance` | S-M |

---

## 4. CA-07 server half (#1109)

### 4.1 Is a second JWT algorithm worth publishing now?

**No, not by default.**

- **OIDC certification.** Basic OP lists RS256, but OIDC Core §15.1 exempts OPs that return ID tokens only from the token endpoint. The suite's RS256 module does not apply to the `static_client` variant used by `conformance/plans/oidcc-basic-static.json`. RS256 would matter for a Dynamic OP profile, which is not a goal. **The maintainer already refused an RSA key in the JWKS on 2026-09-07** (`claude_dev/basic-op-gap-plan.md` §1, §9, §10 Escalation B: EdDSA only; if RSA is ever needed, prefer PS256).
- **FAPI 2.0.** Allows PS256, ES256 and EdDSA; forbids RS256. EdDSA already complies.
- **SDKs.** All 11 refuse any algorithm but EdDSA for access tokens, ID tokens, logout tokens and SETs. CONTRACT 1.75 §12.4 rule 1 requires it, and tells them to ignore what discovery advertises.

| Token signed with | Rust, TS, Python, Java, Kotlin, C#, PHP, Go, Swift, C, C++ (1.8.0) |
|---|---|
| EdDSA | accept |
| ES256 / PS256 / RS256 / ML-DSA-65, any token type | **all 11 reject** |
| JWKS with extra non-EdDSA keys | all 11 ignore the extra keys and keep working |

  Older SDK releases were not checked.
- **Libraries.** AXIAM uses jsonwebtoken **12.0.0** on p256 0.14 / rsa 0.10; version 11.1.0 comes only from SurrealDB. ES256 and PS256 signing are available now. ML-DSA is not **[unverified: inferred from the absence of an ml-dsa crate in `Cargo.lock`]**. So the server half does not advance the post-quantum move today.
- **Real demand:** third-party relying parties whose JWT library lacks Ed25519. For them ES256 is the right choice: small key, allowed by FAPI, widely supported.

**Access tokens should stay EdDSA whatever is decided.** They are verified by AXIAM and by SDK middleware, not by the client that asked for the algorithm; the client setting is an *ID-token* setting in the standard. SETs and purpose tokens stay EdDSA too.

### 4.2 Design if approved: ES256, ID tokens only, off by default

- **Keys:** `jwt_es256_{private_key_pem,public_key_pem}` plus next/previous, through the CA-03 keyring (one ring per algorithm). No key configured: JWKS and discovery are byte-identical to today.
- **JWK struct:** `crv`, `x` optional, add `y`; omit absent members. For ES256 use the RFC 7638 thumbprint as kid. This changes the OpenAPI schema.
- **Discovery:** `id_token_signing_alg_values_supported` = `["EdDSA"]` or `["EdDSA","ES256"]`. Update the test at `oidc.rs:1612` and `docs/compliance/oidc-conformance.md` rows 16, 22, 38.
- **Client field** `id_token_signed_response_alg: Option<String>`, additive (`DEFINE FIELD IF NOT EXISTS … option<string>`). Absent = EdDSA. Pattern to copy: `backchannel_authentication_request_signing_alg` in `handlers/oauth2_clients.rs:375, :997, :1342-1390`, `dcr.rs:201/:544/:743/:858`, `db/oauth2_client.rs`, `core/models/ciba.rs`, frontend, `openapi.json`.
- **Refuse with 400:** `none`, RS256, any unknown value, or ES256 with no key configured. If the key is later removed while clients need it, fail that token request with an operator-readable log line; never fall back silently.
- **DCR behaviour change:** unknown members are ignored today (`dcr.rs:1168` test), so a client sending `RS256` registers fine and receives EdDSA. Refusing it would break such clients. Recommended: accept, store EdDSA and echo `EdDSA` (RFC 7591 allows substitution). The spec's default when omitted is RS256; keep echoing the real value.
- `id_token_hint` verification uses all rings. `at_hash` is SHA-256 for ES256 and needs checking in `issue_id_token`.
- **Logout tokens:** Back-Channel Logout expects the client's ID-token algorithm. Follow the client setting for these (D9).
- Admin UI and docs must warn: "Do not choose ES256 for a client that uses an AXIAM SDK."

**Tests:** default JWKS golden; ES256 client gets an ES256 ID token and an EdDSA access token; every refusal; ES256 token as an access token refused; hint round trip; key removed; two replicas, one without the key; a real SDK at 1.8.0 keeps working with a dual JWKS.

**Tasks:** 7a key ring, JWKS, discovery (M); 7b client field, migration, DCR/CIMD, issuing (L); 7c frontend, contract, OpenAPI, SDK model fan-out (M, plus 11 small SDK changes).

---

## 5. Decisions for the maintainer

| # | Question | Options and user-visible effect | Recommendation |
|---|---|---|---|
| D1 | Should short-lived internal (purpose) tokens name their signing key? The issue says yes; contract 1.67/1.69 states that they carry none, as an extra protection in SDKs | **A** Leave them without; the server tries its 1-3 keys. No visible effect, no contract change. **B** Add a marked name (`int:…`) that is never published; needs a contract text change. **C** Add the normal name; weakens the SDK protection | **A** |
| D2 | How are next and previous JWT keys configured? | **A** Two optional variables with public keys only; the old private key can be destroyed at once. **B** A keyring file or folder; more flexible, new format. **C** Keys in the database, automatic rotation; much bigger, puts signing keys in the DB | **A** |
| D3 | When does a retired key stop working? | **A** When the operator removes it, or at an optional end date. **B** End date mandatory; server refuses to start without it. **C** Always fixed at token lifetime after start; every restart would extend it | **A** |
| D4 | When does the server start writing the new encrypted form, which 1.8.0 cannot read? | **A** Opt-in this release, default in a later one. Upgrade and rollback are safe; protection starts only when the operator switches it on. **B** On by default, with a setting to stay on the old form, as you chose for password hashes. Protected at once; without the setting, passkeys disappear on 1.8 replicas during a rolling upgrade, and a rollback loses access to rewritten secrets. **C** On by default, no setting | **A**. B is consistent with 1.8 and defensible if the upgrade notes are strict |
| D5 | How is re-encryption started? | **A** Command on the server binary (`axiam-server rekey`), run by whoever can deploy. **B** Admin API and button; new public API, needs operator-only rights and progress state. **C** Automatic at start; contradicts your decision that the operator starts it | **A** |
| D6 | Way back to the old form? | **A** Include `rekey --to-legacy`. **B** Restore from backup only | **A**, small extra work |
| D7 | Refuse a start whose JWT private and public keys do not match? | **A** Refuse. Such a server starts today but rejects every login. **B** Warn only | **A** |
| D8 | CA-07: second signature algorithm? | **A** Postpone; record why; the CA-03 keyring is built for several algorithms, so nothing is lost. **B** ES256 for ID tokens, off unless configured, chosen per application. Helps applications without Ed25519; applications using our SDKs must not choose it. **C** RSA (PS256/RS256); reverses your decision of 2026-09-07 | **A**. B only if a real relying party needs it |
| D9 | Only if D8 = B: logout tokens | **A** Same algorithm as the client's ID tokens (standard). **B** Always EdDSA | **A** |
| D10 | CA-05 gate strictness | **A** Fail CI on any use outside the list. **B** Warn only | **A** |

D2, D3, D4, D7 add configuration or start-up behaviour, so they belong in the plan and the upgrade notes.

---

## 6. Where the code contradicts the assessment, issues or docs

1. **#1104 "kid on purpose tokens too"** contradicts CONTRACT (~`:2843`, §34.11(e) ~`:17274`, §34.13 ~`:17440`), `sign_purpose_token`'s doc and the test `a_purpose_token_names_no_key_and_still_verifies`. See D1.
2. **"Opt-in like CA-02's setting":** CA-02's `PASSWORD_HASH_1_7_COMPAT` is opt-**out**. 1.8 writes the new form by default.
3. **Assessment "re-encrypt on read"** is overruled by plan §2.1 (rewrite or operator job only).
4. **The assessment's at-rest list is incomplete:** it misses `mfa_pending_secret`, `webhook.previous_secret`, `saml_idp_credential`, `ciba_request`, `export_job`. Its claim of three AES-GCM copies is right.
5. **`docs/deployment/vault.md` §6 and the `key-material-secret.yml` comment** say `opaque_setup_key` can never be re-encrypted. Only two columns per tenant are sealed with it, and the old key opens them, so rekey is possible. Correct both texts.
6. **`vault.md` secrets table** says the e-mail key protects "stored email addresses". It protects SMTP/API credentials and GDPR export blobs.
7. **Stale dependency comments:** root `Cargo.toml` (~`:130-140`, ~`:210`), `deny.toml` ignore reasons, `axiam-pki/Cargo.toml:35`, `apple.rs` say jsonwebtoken uses p256 0.13 / rsa 0.9. It uses 0.14 / 0.10. The old versions remain through SurrealDB's jsonwebtoken 11.1.0 **and `pgp` 0.22.1**, which AXIAM uses directly, so the ignores must stay but with the right reason.
8. **`basic-op-gap-plan.md`** says dynamic registration does not exist; it does now (`axiam-oauth2/src/dcr.rs`).
9. **Assessment "SDK local verification has no allow-list"** is fixed by contract 1.75. Its `token.rs` line references are stale.
10. **CA-05 "CBOM generated in CI"** can build on the existing SBOM job, which the assessment does not mention.

## 7. Not verified

- (Settled 2026-12-28: SETs are signed when they are handed out, `handlers/ssf.rs:1079`, not at enqueue.)
- Whether record ids are known before sealing in `scim_target`, `ssf_stream`, `ciba_request`, `export_job`.
- ML-DSA support in jsonwebtoken 12 (docs.rs was blocked by the network policy).
- OIDC, FAPI and CycloneDX 1.6 statements come from knowledge plus repo documents, not from the specifications read now.
- SDK releases before 1.8.0 with a multi-key JWKS.
- Size labels are judgement, not measurement.
