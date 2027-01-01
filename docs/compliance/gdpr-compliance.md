# GDPR Compliance — AXIAM IAM

**Standard:** EU General Data Protection Regulation (GDPR) — Art. 15 (Right of
Access), Art. 17 (Right to Erasure), Art. 7 (Conditions for Consent)

**Milestone:** `1.0.0` — first stable release
**Date:** 2026-07-06
**Commit reviewed:** `1446151`
**Last verified:** 2026-07-06

**Scope:** This document describes AXIAM's implementation of data-subject
export (Art. 15), account erasure/pseudonymization (Art. 17), and consent
record-keeping (Art. 7) as of the commit reviewed above. It closes **CMPL-02** by citing
executable evidence (existing, re-run tests) rather than re-implementing
already-proven behavior (D-04). This is a point-in-time, self-assessed
description as of that commit and the *Last verified* date — not a legal opinion
or an external DPA audit.

**Method (D-03 "trust but verify"):** every claim below is backed by (a) a
named source-code location and (b) a named test in
[`crates/axiam-api-rest/tests/gdpr_test.rs`](../../crates/axiam-api-rest/tests/gdpr_test.rs)
that was **re-run** during this verification pass, not merely cited from
memory. Re-run command and result:

```
$ SWAGGER_UI_DOWNLOAD_URL=file:///home/user/.axiam-build-cache/swagger-ui-5.17.14.zip \
    cargo test -p axiam-api-rest --test gdpr_test
running 7 tests
test consent_on_registration ... ok
test create_with_pending_flag_rolls_back_on_duplicate_pending_conflict ... ok
test deletion_cancel ... ok
test create_with_pending_flag_succeeds_atomically ... ok
test deletion_pseudonymization ... ok
test export_includes_real_session_metadata ... ok
test export_completeness ... ok

test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 2.12s
```

All 4 CMPL-02 evidence tests (`export_completeness`,
`export_includes_real_session_metadata`, `deletion_pseudonymization`,
`consent_on_registration`) pass, alongside the 3 sibling export-job tests in
the same file.

**Compliance assertion:** export covers every user-owned data table
(including real session metadata, with an optional PGP re-encryption path);
erasure durably pseudonymizes audit PII (SECHRD-06); consent is recorded and
exportable. No genuine gap was found during this verification pass — no
production code was changed by this plan.

---

## 1. Export Completeness (Art. 15 — Right of Access)

**Evidence:**
[`crates/axiam-server/src/cleanup.rs::aggregate_export_data`](../../crates/axiam-server/src/cleanup.rs)
(assembled inside `sweep_pending_exports` / `process_export_job`) builds a
single sectioned JSON "Art. 15 personal-data inventory" for a user, covering:

| Export section | Source | Notes |
|---|---|---|
| `profile` | `UserRepository::get_by_id` | id, username, email, status, mfa_enabled flag, **`phone_number`, `phone_number_verified`, `address`** (X7 G8 / W7), metadata, timestamps — **excludes** `password_hash` and `mfa_secret` |
| `consents` | `ConsentRepository::list_by_user` | consent type, version, accepted_at, ip_address — see §3 |
| `sessions` | `SessionRepository::list_by_user` | id, created_at, expires_at, ip_address, user_agent — **metadata only**, `token_hash` deliberately excluded (D-03c) |
| `mfa` | derived from `user.mfa_enabled` | boolean flag only — **excludes** `mfa_secret` |
| `federation_identities` | `FederationLinkRepository::get_by_user_id` | federation_config_id, external_subject, created_at |
| `assignments` | `RoleRepository::get_user_role_assignments` | direct + group-inherited role grants, incl. resource scope |
| `group_memberships` | `GroupRepository::get_user_groups` | group id, name, description |
| `audit_entries` | `AuditLogRepository::list` (paginated, 1,000-row pages, looped to completion) | action, outcome, timestamp, resource_id for every entry where the user was the actor; for an organization-level user in every tenant of the organization, because its acts are in the log of the tenant it acted on |
| `webauthn_credentials` | `WebauthnCredentialRepository::list_by_user` | id, credential_id, name, credential_type, timestamps — **excludes** the encrypted `passkey_json` secret material |

**A new column is not exported for free (W7) — and can no longer be added
without being classified (T-261).** `aggregate_export_data` builds the `profile`
section from an explicit field list, so a column added to the `user` table is
absent from every export until it is named there. W7's plan text assumed the
opposite — that `phone_number` and `address` would be "covered by the existing
export path because they are user-row fields" — and they were not.

That used to be a warning addressed to the next author's memory. It is now a
gate. [`axiam_core::personal_data::USER_COLUMNS`](../../crates/axiam-core/src/personal_data.rs)
is a single declaration with one row per `user` column, recording for each
whether erasure clears it, which key the Art. 15 `profile` section shows it
under, and — where either answer is "neither" — why. Three checks hold it to
that:

| Check | Where | What fails |
|---|---|---|
| `user_schema_matches_the_declared_inventory` | [`crates/axiam-db/tests/personal_data_gate.rs`](../../crates/axiam-db/tests/personal_data_gate.rs) | Runs `INFO FOR TABLE user` against a live datastore after migrations and compares the field set with the inventory **in both directions**. A column added to the schema and classified nowhere fails, naming itself; so does a classification for a column that no longer exists. |
| `the_profile_section_shows_exactly_the_declared_export_keys` | [`crates/axiam-server/src/cleanup.rs`](../../crates/axiam-server/src/cleanup.rs) | A column declared exported and missing from the `profile` literal, or a key in the literal that no column declares. |
| `every_unerased_or_unexported_column_says_why` | [`crates/axiam-core/src/personal_data.rs`](../../crates/axiam-core/src/personal_data.rs) | A column classified as neither erased nor exported and carrying no reason — so "nobody classified this" and "classified as neither" stay different states. |

The two erasure statements in §2 no longer carry column lists at all: they
render their shared `SET` fragment from the same inventory
(`shared_erasure_fragment`), so a column declared personal data is erased by
both paths by construction rather than by two authors remembering the same
thing. What each path still spells out is its own path-specific clauses, and
the asymmetries between them are recorded on the columns they belong to.

**Executable proof:**
- `export_completeness` — asserts every named section is present in the
  serialized blob and that no secret field (`password_hash`, `mfa_secret`,
  any `token_hash`) leaks into it.
- `export_includes_real_session_metadata` — asserts the `sessions` array is
  non-empty against a seeded session row; this is the regression test that
  would fail if `sessions_json` ever reverted to a hardcoded empty array.

**Planning-time completeness cross-check (D-04):** every module under
[`crates/axiam-db/src/repository/`](../../crates/axiam-db/src/repository/)
was enumerated and classified as either (a) already covered by a section
above, (b) not user-owned personal data (organization/tenant/role/permission/
resource/webhook/email-template/rate-limit config, which belong to the
tenant or organization, not to an individual data subject), or (c)
short-lived security/token material deliberately excluded by design
(`oauth2_refresh_token`, `oauth2_auth_code`, `password_reset_token`,
`email_verification_token`, `password_history`, `saml_replay`,
`federation_login_state`, `federation_link_step_up`, `federation_link_offer`, `account_deletion`, `export_job`,
`erasure_proof`) — consistent with the same "no live credential/token
material in the export" principle already applied to sessions and WebAuthn
above. "Short-lived" describes the token, not the row, and the row names the
user, the client and (since v109) the device key's thumbprint, so it is not kept
for the life of the tenant: an erasure **deletes** the user's `oauth2_refresh_token`
rows (revoking them first; Art. 17, #753), and the cleanup task's
`oauth2_refresh_token` job **sweeps** every other row once its expiry is more
than seven days past — the window in which a replay of a rotated token is still
detected (T-254). (Corrected 2026-10-22, #753: before 1.1.2 the erasure revoked
the rows and nothing deleted them.) `git log --diff-filter=A -- 'crates/axiam-db/src/repository/*.rs'`
confirmed, **at Phase 25**, that no repository file had been added since other
than `rate_limit.rs` (Phase 24, infra rate-limiting — not personal data). That
sentence is dated: repository files have been added since (`network.rs`,
`ciba_request.rs`, `ssf_*.rs`, `opaque_*.rs`, `directory_*.rs`, `scim_*.rs`,
`erasure_proof.rs` among them), so the D-04 classification below holds as of
Phase 25 and is **not re-derived for them here** (amended 2026-10-23, R112-13,
#806; the erasure and export coverage of the newer tables is described in the
sections that introduced each). **No user-owned table was missing from the
export blob at Phase 25.**

### Export jobs: what blocks a new request, and when a job is deleted

A second export request is refused (`409`) only while a job is **live**: still
queued, or ready with a download link that has not expired. A failed, expired or
downloaded job blocks nothing, so the person can ask again. The cleanup task's
`gdpr_export_retention` job (on `GET /health/jobs`) deletes every job that is
over, with the encrypted export a ready one holds; an expired link then answers
`404`. Erasing or deleting an account deletes all of its export jobs in the same
transaction as the change to the account.

The cleanup task also deletes used and expired password-reset and e-mail
verification tokens (the `password_reset_token` and `email_verification_token`
jobs). One minted since UTC midnight stays until the day is over, because the
daily mail limit counts it; a live token is never touched.

### Encryption at rest and the optional PGP layer

The export blob is encrypted with **AES-256-GCM** before being stored
(`cleanup.rs::process_export_job`, using `axiam_core::at_rest` with the
deployment's `AXIAM__AUTH__EMAIL_ENCRYPTION_KEY`) and only
decrypted transiently inside
[`handlers/gdpr.rs::download_account_export`](../../crates/axiam-api-rest/src/handlers/gdpr.rs)
when the data subject (or an authorized admin) redeems the single-use,
24-hour download token.

AXIAM additionally supports **PGP-encrypted data exports** as an optional
extra layer: a tenant can generate a dedicated `Export`-purpose OpenPGP key
(`PgpKeyPurpose::Export`, zero-knowledge — only the public key is stored
server-side) via the PKI/PGP key management API, then pass the decrypted
export JSON (base64-encoded) to
`POST /api/v1/pgp-keys/{id}/encrypt` (`handlers/pgp_keys.rs::encrypt`) to
receive an ASCII-armored PGP ciphertext (`EncryptedExport`,
`axiam_core::models::pgp_key`) suitable for secure out-of-band delivery.
**Honest scope note:** this PGP step is a general-purpose, permissioned
(`pgp_keys:encrypt`) utility endpoint — it is not automatically chained
inside `sweep_pending_exports`/`download_account_export`. It is the
mechanism by which "optional PGP" is satisfied: available and tested
(`crates/axiam-api-rest/tests/pgp_key_test.rs::pgp_key_encrypt_for_export`),
invoked as a deliberate additional step rather than an always-on default.

---

## 2. Erasure Durability (Art. 17 — Right to Erasure)

**Evidence:** account deletion durably pseudonymizes audit PII per
**SECHRD-06** (Phase 25,
`.planning/phases/25-security-hardening-ii-federation-pki-data-protection-infra/25-04-PLAN.md`):

- `gdpr_pseudonym(pepper, tenant_id, user_id)` derives a stable
  `DELETED_USER_<hash>` pseudonym.
- `UserRepository::anonymize_user` scrubs the user's profile row in place
  (status becomes `Anonymized`, username/email pseudonymized, password hash
  no longer references the original email, and — since W7 — `phone_number`,
  `phone_number_verified_at` and `address` are cleared).
- `AuditLogRepository::pseudonymize_actor` rewrites every audit row where the
  deleted user was the actor, in **every tenant of the user's organization**
  (an organization principal acting in a sibling tenant writes its rows there;
  N15), tombstoned tenants and tenants the purge has already removed included
  (their rows written after the audit export stay until the retention sweep;
  a removed tenant is found through its `tenants.deleted` / `tenants.purged`
  record in the system log), **and the organization's own rows in the system
  log** (`tenant_id` nil, `organization_id` the organization), and in no other
  organization: `actor_id` becomes the **nil UUID**, an
  `actor_pseudonym` metadata field is set to the pseudonym, `email`,
  `username`, `name`, `display_name` and `phone` in the metadata read
  `[redacted]`, a `resource_id` that was the account's becomes the nil UUID,
  and `ip_address` is nulled, together with the request row's second client address,
  `metadata.forwarded_for_claimed` (the caller's leftmost `X-Forwarded-For`
  entry, recorded since 1.1.2 when it differs from `ip_address`; #752, #794),
  and `metadata.client_ip_unverified`, the address a backend named for the user
  on a token exchange that was refused for the account's sake (H-149).
  A `network_role.*` row written by someone else that names the erased user
  as its grantee, a success row (`grantee.id`) or a refused write's
  (`before.user` / `after.user`), has that id set to the nil UUID too (#758,
  #802). So has a `reactor.*` row about a question to a reactor whose sign-in or
  token was the erased user's: its actor is the system, and the account in
  `metadata.account_id` becomes the nil UUID. So has a request to one tenant
  that came with the erased user's token for another tenant of the organization:
  the row has no actor, and `metadata.unrelated_token.subject_id` becomes the nil
  UUID. For a token of another organization no id is recorded.
  Rows that name the erased person in their metadata are cleaned **whoever is
  recorded as the actor** (TA-14), in the same tenants. Where `user_id`,
  `subject_id`, `queried_subject`, `actor_id`, `existing_user_id`,
  `created_by` or `exported_by` is the account, it becomes the nil UUID; an id
  of another person in the same row stays. What another system calls the person
  is removed: `external_subject` and `external_account` from sign-in, link and
  link-offer rows, and `directory_external_id` from the rows about the
  account's directory entry. The address is removed from a native sign-in, a
  link offer or a refused directory sign-in that nobody was signed in for; in a
  row an administrator or another account wrote, `ip_address` is theirs and
  stays. No row is deleted. These are the keys AXIAM's own writers use; what an
  external producer puts into the metadata of a row it reports over AMQP is not
  known to the scrub. The one row that names the erased account by id is the erasure's
  own record, `gdpr.user_pseudonymized`, written after the scrub with the
  anonymized row's id as its actor and only the pseudonym and a certificate
  count in its metadata; the scrub never rewrites it, so a unit that runs late
  cannot strip the record of the account it is about (#784, 1.1.2).
  The `action` of a request row holds the path, and with it the id of the account
  the request was about (`GET /api/v1/users/{id}`). A path segment that is the
  erased account's id, in any spelling, becomes the nil UUID (TA-65), in the same
  tenants and system rows; nothing else of the action changes. A system row that
  records no organization (an unauthenticated request whose organization was not
  resolved) is not reached, and a request made *after* the erasure that names the
  anonymized account is recorded as it was sent.
  The signatures over the audit log (`audit_signature`, TA-25) hold the ids, times
  and digests of rows. The digests leave out every field named above, so a
  signature keeps nothing that identifies the person and still verifies after the
  erasure; `audit_erasure_identifiers_test` compares both.
  Accounts erased by an earlier release are cleaned up once, by the first start
  of 1.10.0 (schema migration v159, under the startup lease; their ids in the
  actions by v167, which reads the log once, page by page, and goes on where a
  cut start stopped).
- Before any of that, every credential of the account ends, through
  `axiam_core::subject_credentials::end_subject_credentials` — the one routine
  the administrator's delete and SCIM `DELETE /Users/{id}` also run (SB-14,
  2026-12-18): sessions and refresh tokens, federation links, passkeys,
  password history, the **OPAQUE registration record** (a password
  equivalent) and **SCIM provisioning tokens** (both survived an erasure
  before SB-14, audit lead N13), group memberships and role assignments, and
  the account's `User` certificates. Every step is fail-closed: the account
  stays due and no proof is written while any of them remains. The
  anonymization's own transaction deletes the OPAQUE record and SCIM tokens
  again, so one written in between does not outlive it, together with
  unconsumed password-reset and email-verification links and whatever a
  sign-in that landed in between left (its session, refresh tokens, SSO
  handoff code, a passkey or federation link). No write of any kind reaches an
  `Anonymized` (or `Deleted`) row afterwards (`409`), and a reset link
  confirmed later is answered as an invalid link and writes nothing.
- An `erasure_proof` row (pseudonym, tenant_id, user_id, erased_at) is
  written durably, backed by a **`UNIQUE` index on `erasure_proof.user_id`**
  for idempotent-retry safety (Phase 25).

**What the erasure keeps, until the downstream confirms (G-6, D-58).** When a
tenant provisions into a downstream SCIM service provider (outbound SCIM,
`axiam-scim`), an erasure is also sent downstream as `DELETE /Users/{id}`. The
**`scim_target_link`** row that records which downstream account belongs to the
erased user — **ids and a digest only, no attribute of the person** — is the one
thing the erasure cascade deliberately does not remove: it is what lets the
`DELETE` be addressed. It is removed by the delivery of that `DELETE` (a `404`
from a downstream that has already lost the account counts as done). If the
downstream refuses (a revoked credential, a `4xx`) or is unreachable beyond the
retry budget, the link stays, marked `deprovisioned` with `erase_pending`, and
the nightly reconciliation retries it until it succeeds; an operator sees the
refusals as `scim_push.delivery_failed` audit rows and in the target's
`dead_lettered_total` / `last_failure_reason`, and can be mailed one by a
notification rule for the `scim_delivery_failed` event. The queue carries only
`{resource_type, axiam_id}` references, so no personal data waits in the broker
or its dead-letter queue. Deleting a *target* removes its links and delivery
state and does **not** deprovision the downstream. Proved end to end by
[`crates/axiam-server/tests/scim_erasure_propagation_test.rs`](../../crates/axiam-server/tests/scim_erasure_propagation_test.rs).

**What the erasure keeps: the account's certificates, revoked (#533, 1.0.1).**
Before `anonymize_user` runs, the purge revokes the account's still-active
`User` certificates (`cleanup.rs::revoke_erased_users_certificates`, step (b4)):
those issued for it — `certificate.user_id`, set at issuance since schema v98 —
and, for a certificate issued without that binding (every certificate from
before 1.0.1), those whose `metadata.user_id` names the account or whose
subject common name equals its username or email, ignoring case. The name
match is bounded (R101W1-01): it reaches only certificates issued since the
account was created, and no name another account of the tenant also holds,
ignoring case — the erasure is the data subject's to start, and without the
bounds an account named after a case variant of another's username, or after
an older certificate's common name, would revoke that certificate by erasing
itself. An unbound certificate of the account outside the bounds stays active
and is an administrator's to revoke by id. It runs first
because that convention reads the names the anonymization overwrites; it is
fail-closed, so a failure leaves the account due and the next sweep retries.
A second revocation, by the `user_id` binding only, runs right after the anonymization (#668, 1.1.1) and catches a certificate issued for the account between (b4) and the anonymization; it is best effort and idempotent, and a failure is logged without undoing the erasure. The recovery of an erasure cut past its point of no return (the next start's sweep, #689) writes the erasure proof unless the account has one, repeats this pass, and only then writes `gdpr.user_pseudonymized` and completes the request; a failure of the proof or of the pass leaves the erasure to the next sweep, so no request is completed without its proof (#737, 1.1.2; until then the recovery wrote neither).
The rows are **revoked, not deleted** — each carries `revoked_at`, so it is on
its issuer's revocation list, and a `vault_pki` issuer's list in Vault gets it
from the `vault_revocation` sweep — under the same security retention the tenant deletion below records
(Art. 6(1)(f), Art. 32 - not Art. 17(3)(b), see below): deleting
a revoked, unexpired certificate's row would make the certificate valid again to
every relying party outside AXIAM. The purge also **clears the rows' free-form
`metadata`** (set to `{}`, as the tenant purge does; R101W1-05, 1.1.0), on every
`User` certificate of the account in any status, by the same match as the
revocation and after it. What such a row still holds about the person, until it
is deleted: the certificate as issued (its subject DN, which may be a name or an
address), the `subject` column (the common name), and `user_id`, which names the
anonymized account by its internal id and is kept on purpose - it is a random id
of a row that `anonymize_user` overwrites in place, so it names nobody once the
purge has run, and it is how a retried purge finds the rows again. **Retention,
not erasure, and for how long:** a cleanup job, `certificate_retention`
(`cleanup.rs::sweep_certificate_retention`, on `/health/jobs`), deletes every
certificate row of a live tenant more than eight days past its `notAfter`,
revoked or not, with its service-account binding, in batches of 500 (at most
twenty a tick, safe on two replicas at once, no audit row touched). The eight
days are the grace the tenant purge uses (`KEPT_REVOCATION`: an issuing CA's list
keeps an expired entry for at most seven days, plus a day for clock skew; #608),
so no revocation list names a row at the moment it goes and the list is the same
without it. **Residual:** until `notAfter` plus eight days the row holds the
certificate as issued and the `subject` column; clearing those would change what
a list entry is matched against. **Legal basis:** the retention is a security
retention - the controller's legitimate interest, and relying parties', in a
revocation that stays published (Art. 6(1)(f)), as part of the security of
processing (Art. 32). Art. 17(3)(b) (a legal obligation, or a task in the public
interest) is not the basis: no provision obliges AXIAM to publish the list, and
the exemption fits a security retention poorly. Recorded in threat T-187. The
`gdpr.user_pseudonymized` audit row carries `certificates_revoked` — `null`, beside
`recovered: true`, on the row the next start writes for an erasure a stop cut between
the anonymization and its record (#689; the deployment guide's "What a stop can
cut"), since the count was that purge's alone. Proved by
[`cleanup_task.rs::the_purge_revokes_the_erased_accounts_certificates_before_it_anonymizes`](../../crates/axiam-server/tests/cleanup_task.rs)
and
[`req14_gdpr_test.rs::a_retried_purge_neither_re_revokes_nor_re_dates_a_certificate`](../../crates/axiam-server/tests/req14_gdpr_test.rs);
the `metadata` clearing by
[`req14_gdpr_test.rs::the_purge_clears_the_metadata_of_the_erased_accounts_certificates`](../../crates/axiam-server/tests/req14_gdpr_test.rs),
the retention sweep by
[`cleanup_task.rs::the_certificate_sweep_deletes_rows_past_the_grace_and_the_crl_does_not_change`](../../crates/axiam-server/tests/cleanup_task.rs)
and
[`cleanup_task.rs::the_certificate_sweep_is_bounded_and_two_replicas_remove_each_row_once`](../../crates/axiam-server/tests/cleanup_task.rs);
the bounds by
[`cleanup_task.rs::erasing_an_account_leaves_an_older_namesakes_certificate_alone`](../../crates/axiam-server/tests/cleanup_task.rs)
and the repository tests in
[`directory_provisioning_repo_test.rs`](../../crates/axiam-db/tests/directory_provisioning_repo_test.rs).

**Executable proof:** `deletion_pseudonymization` — seeds a user with audit
entries, runs the full purge pipeline (pseudonymize → anonymize → pseudonymize
audit → write erasure proof), then asserts: pseudonym format, `Anonymized`
status, pseudonymized username, absence of the original email from
`password_hash`, `actor_id == Uuid::nil()` on every affected audit row,
presence of `actor_pseudonym` metadata, absence of the original user UUID
from the serialized audit entry, and `ip_address == None` post-erasure.

Deletion is initiated via `POST /api/v1/account/delete`
(`handlers/gdpr.rs::request_account_delete`) — Art. 17 erasure request with
immediate account disablement, session revocation, a single-use cancel
link, and a 30-day grace period before the purge pipeline above runs; the
grace period can be aborted via `POST /api/v1/account/delete/cancel`
(`cancel_account_delete`, proven by `deletion_cancel`).

**Requesting erasure is the person's own act.** `POST /api/v1/account/delete`
requires a console sign-in: a token AXIAM minted for an OAuth2 client (code,
refresh, CIBA or device grant) is refused `403`, even though it names the user.
The route is bearer-only and so exempt from the CSRF check, and without the
refusal a relying party holding one of its user's tokens could disable the
account and schedule its purge (security audit 2026-11-14, SA-04 follow-up
S-3b). An administrator erasing somebody else still needs `users:erase`, and
signs in to the console to do it. The cancel link is unaffected: it is
authenticated by its own single-use token.

**No fresh password or second factor is asked for.** Somebody who takes over an open
console session can therefore request the erasure. This is deliberate. A person who cannot give
such a proof any more, for example because the second factor is lost, still has the right to
erasure, and existing clients send none. What limits the harm is the
30-day grace period: nothing is purged before it ends, and the person is mailed a link that cancels the
request without a sign-in (security audit 2026-12-31, N-048).

**Both erasure statements write explicit column lists (W7).** `anonymize_user`
and the administrator's tombstone each name every column they clear, so a column
this list does not name **survives erasure**. That is not a theoretical hazard:
W7 added `phone_number` and `address` under a plan that said they would be
"covered by the existing erasure paths because they are user-row fields", and
without the correction an erased subject would have kept their telephone number
and postal address indefinitely with the account hidden from the UI — which the
tombstone's own documentation calls "retention with the UI hidden, not erasure".
Proved by erasing a subject who has both and reading the row back
([`crates/axiam-db/tests/w7_sensitive_columns_test.rs`](../../crates/axiam-db/tests/w7_sensitive_columns_test.rs)),
on both paths, rather than by inspecting the SQL — a test that grepped the
statement would pass the day somebody adds a third erasure path.

### Administrative deletion (`DELETE /api/v1/users/{id}`)

A second, immediate path: an administrator removing an account from the Users
page. It is **not** an Art. 17 erasure request — nobody exercised a right, there
is no grace period and no cancel link — but it must not leave personal data
behind either, so it erases the same data the purge pipeline does.

`UserRepository::delete` overwrites `username`, `email` and `metadata` with
values derived from the row's own id (an internal identifier, not personal
data), clears every credential column, and sets `status = 'Deleted'`. The
personal-data clauses are rendered from
[`axiam_core::personal_data::USER_COLUMNS`](../../crates/axiam-core/src/personal_data.rs),
the same declaration the Art. 17 pipeline above renders — see §1 for the gate
that keeps a new column from escaping both — and what this path adds to it is
its own: the `Deleted` status, and the reset of `totp_last_used_step`,
`failed_login_attempts` and `email_verified_at`, none of which the Art. 17
pipeline performs. The
handler additionally revokes all sessions and the user's still-active `User`
certificates **before** the row is touched (the certificates by the same rule
as the purge above, #533, and kept revoked on their issuers' lists; one
`user.certificates_revoked` audit row carries the count — proved by
`user_test.rs::deleting_a_user_revokes_their_user_certificates_and_no_one_elses`,
and the name match's bounds by
`user_test.rs::deleting_an_account_leaves_an_older_namesakes_certificate_alone`),
then deletes the user's WebAuthn credentials, federation identity links,
password history, OPAQUE registration record and SCIM provisioning tokens, and
strips their group memberships and role assignments — all through the routine
the Art. 17 pipeline and SCIM `DELETE /scim/v2/Users/{id}` run, before the row
is touched, and fail-closed (SB-14, 2026-12-18: the OPAQUE record used to
survive this path, audit lead N12, and the SCIM delete cleared only sessions,
N14). The tombstone's transaction deletes the OPAQUE record and SCIM tokens
again, with the account's unconsumed password-reset and email-verification
links, sessions, refresh tokens (revoked), SSO handoff codes, passkeys and
federation links, so a sign-in that raced the routine dies with it. No write
reaches a `Deleted` row afterwards — `PUT /users/{id}` with or without a
`status`, `POST /users/{id}/unlock`, SCIM, a cancelled erasure request, an
erasure request filed for it (`POST /account/delete`, which would park it
`Inactive`) — all answer `409 conflict` and change nothing. A reset link mailed
before the delete is answered as an invalid link and writes nothing.

The row itself survives, holding its id and nothing identifying. Audit entries
are append-only and reference their actor by id; dropping the row would leave
every entry the user ever produced pointing at nothing, and an audit trail that
cannot be resolved to a person is not an audit trail.

**Re-registration.** Overwriting the identifiers rather than merely hiding the
row is what frees them from `idx_user_tenant_username` and
`idx_user_tenant_email`. Those uniqueness constraints are enforced by the
database, so a tombstone still holding an address would refuse any new account
carrying it — whether created by an administrator through `POST /api/v1/users`
or provisioned over SCIM, both of which go through the same repository — and the
duplicate-account error would itself disclose that the deleted account had
existed. Proven by
`a_deleted_user_can_register_again_with_the_same_identifiers`.

**What this path does not do**, and why it is not a substitute for the pipeline
above: it does not pseudonymize the audit log's actor references, and it writes
no `erasure_proof` row. Both leave the account unable to authenticate and
holding no personal data; only the Art. 17 pipeline produces durable evidence of
it. A data subject's erasure request must therefore go through
`POST /api/v1/account/delete`, not through an administrator pressing Delete.

### Tenant deletion (`DELETE /api/v1/organizations/{org_id}/tenants/{tenant_id}`)

Deleting a tenant erases every data subject of it (#523, P23W2-04, threat
T-472). Before 1.0.0 the deletion removed the tenant row and a handful of
configuration tables, and left every account, session, credential, consent and
audit entry of the tenant in the datastore. It is now **tombstone, then purge**
(decision D-4):

- **In the request** the tenant's sessions, OAuth2 refresh tokens, and
  unexpired certificates and signing CAs are revoked (a leaf of a Vault-held CA
  forwarded to Vault) and `tenant.deleted_at` is set; the tenant is gone from
  every read of it, sign-in, token issuance and refresh from the `204` on. The
  tenant's OAuth2 clients authenticate nowhere from then on — client
  authentication reads the tenant, and a tombstoned one answers `invalid_client`
  at every endpoint, including a CIBA request, introspection, revocation and PAR
  (#601, fixed in 1.0.1; before it, a client of a tombstoned tenant was served on
  those endpoints until the purge). The purge removes the client rows.
- **The cleanup job's `tenant_purge` sweep** then deletes every row of every
  tenant-scoped table, in the order the purge pipeline above uses — grants and
  sessions, federation links, credentials, the authorization graph, the
  tenant's audit entries the export holds, GDPR records (consents, deletion
  requests, export jobs, erasure proofs), the accounts, the configuration — and
  the tenant row last. Unlike the per-user pipeline it **deletes** the accounts
  and those audit entries rather than pseudonymizing them: nothing of the tenant
  is left for an entry to resolve to, and the deletion is refused until the
  tenant's audit trail has been exported (T-118), so the controller holds that
  copy under its own retention obligations.
- **Audit entries no export holds stay until the retention window ends**
  (R1W1-04, #602, decision D-5). The export the deletion accepts may be up to
  six hours old, and the tenant keeps producing entries after it — the receipt
  itself, activity before the deletion, the deletion's own revocations and the
  refusals until the purge. The purge deletes only the entries with a timestamp
  at or before the instant the export started (its `exported_through`, which
  the deletion copies into `tenants.deleted` as `audit_exported_through`), and
  a signature only when every entry it signs is gone. Later entries stay under
  the tenant id, read by no API, and the audit retention sweep (§2a,
  `AXIAM__AUDIT_RETENTION_DAYS`, 730 days by default) deletes them when they
  reach the window, as it deletes every entry; nothing is copied to the system
  log. If the purge cannot read an export time (the deletion record is
  missing), it deletes no audit entry at all and leaves the whole trail to the
  retention sweep. This is the same storage-limitation basis as the rest of
  the audit log (Art. 5(1)(e), Art. 17(3)(b)/(e)): the entries are kept for
  the retention window and no longer.
- **One retention, until expiry:** a revoked certificate or signing CA whose
  validity has not ended is kept — the certificate as issued, its issuer, serial
  and dates, with its free-form `metadata` and a CA's sealed key cleared —
  because its issuer's published revocation list is computed from it, and
  deleting it would make the certificate valid again to relying parties outside
  AXIAM (R1W1-01). That is a security retention (Art. 6(1)(f), Art. 32; not
  Art. 17(3)(b), R101W1-05), bounded by the certificate's own `notAfter` plus
  eight days (an issuing CA's list keeps an expired entry for up to seven days,
  plus a day for clock skew; #608); the orphan purge deletes the row then, and in
  a live tenant the `certificate_retention` job does the same.
- The system audit log keeps `tenants.deleted` (who deleted it, the export
  receipt that authorised it, and the time that export covered up to) and gains
  `tenants.purged` when the sweep is done — the tenant-level counterpart of an
  erasure proof, recording the export time used and how many audit entries were
  deleted and how many were kept for the retention sweep.

Completeness is a test, not a list someone maintains:
`schema.rs::every_tenant_scoped_table_is_purged` fails when a table with a
`tenant_id` field (or a tenant `scope_id`) is missing from the purge; the two
certificate tables and the two audit tables are its named exemptions, for the
retentions above. Rows left
by deletions made before 1.0.0 are found and purged by the same sweep at
start-up and daily, except their audit entries, which the retention window
(§2a) governs. Proven by
`deleting_a_populated_tenant_revokes_its_last_session_and_the_purge_empties_every_table`;
for the audit entries, by `tenant_purge_test.rs::a_row_written_after_the_export_survives_the_purge`
and `tenant_test.rs::an_audit_row_written_after_the_export_survives_the_purge`;
and, for the certificate retention,
`crl_test.rs::a_deleted_tenants_certificates_stay_on_the_crl_until_they_expire`.

### Known limit: tenants removed without a deletion record

Pseudonymisation covers every tenant of the person's organization. A tenant the
purge has removed is found through its `tenants.deleted` or `tenants.purged`
record in the system log. **A tenant removed with no such record** (an orphan of
a deletion made before deletion records existed, or rows deleted by hand) **cannot be found**: audit
rows naming the person there are not pseudonymised, and stay until audit
retention removes them.

A crashed organization delete leaves its mark, which refuses new tenants; the
cleanup task's `organization_delete_mark` job clears a mark no running delete has
stamped for an hour.

### Personal data outside the user record

The `user` table's columns are declared in `axiam_core::personal_data::USER_COLUMNS`.
The other places that hold an IP address, a user agent or a copy of a person's
data are declared beside it in `STORES_OUTSIDE_USER_ROW`, and
`personal_data_gate.rs` fails when a table with an `ip_address` or `user_agent`
column is missing from it.

| Store | Data | At erasure or deletion | Until |
|---|---|---|---|
| `session` | IP address, user agent | deleted | 24 hours after it expires, while no refresh token still uses it |
| `session_client` | which clients took part in a session | deleted | its session and refresh tokens are gone |
| `export_job` | the encrypted export | deleted | the job is over (see §1) |
| `audit_log` | IP address | cleared by Art. 17 erasure only | audit retention |
| `consent` | IP address, user agent | cleared, by erasure and by administrative deletion; the record is kept | the tenant is purged |
| `rate_limit_bucket` | client address in the record key | untouched | within the hour |

**An address a backend sends (H-149).** A client that exchanges a token can name
the end user's address in `axiam_client_ip`. AXIAM keeps it as
`client_ip_unverified` in the audit row of an exchange refused for the account's
sake, under the rules of `audit_log` above. It also writes it to the
`oauth2.token_exchange` events of the server log, whose retention the operator
sets, and sends it to the tenant's reactors. It is in no token or session.
Without the parameter nothing is recorded. The controller of the calling service
needs its own legal basis for passing it on.

`consent` rows are the Art. 7(1) record that consent was given. What was agreed,
its version, when, and the account id (by then a pseudonymous tombstone) stay;
the IP address and user agent of that moment are removed, in the same
transaction as the rest of the erasure, so no erasure proof is written when
that fails. For accounts removed before this was so, whether erased under
Art. 17 or deleted by an administrator, the cleanup task's
`erased_consent_client_data` job clears them: it goes over the consent table once
after each start and then once a day, at most 25,000 rows a run, and clears the
rows whose account is a tombstone or no longer exists.

The cleanup task's `session_sweep` job deletes expired sessions and the
participation records that are no longer needed, in bounded batches.

---

## 2a. Audit collection minimisation (Art. 5(1)(c) — data minimisation)

**Evidence:** `axiam_core::audit_minimisation` and
[`SurrealAuditLogRepository::append`](../../crates/axiam-db/src/repository/audit.rs),
behind `AXIAM__AUDIT__MINIMISE` (default `false`). Documented for operators in
[`docs/deployment/README.md`](../deployment/README.md#audit-collection-minimisation-optional-t-110).

The audit log is append-only, so what is written into it cannot be erased, only
aged out. Retention has been bounded since T-119 (default 730 days, the table's
only deletion path). Collection was not configurable at all, which is the
remaining half of Art. 5(1)(c): a deployment whose lawful basis does not support
holding a full client address for two years had nothing to turn off.

With minimisation on, four fields are reduced **before** the append:

| Field | Minimised to | Why this granularity |
|---|---|---|
| `ip_address` | `/24` (IPv4) or `/48` (IPv6) prefix | Keeps the network an action came from and drops the part that identifies a subscriber line or a device |
| `metadata.user_agent` | a coarse family (`Firefox`, `curl`, `other`) | A full user-agent string is a fingerprint; the family is what an investigation reads |
| `metadata.forwarded_for_claimed` | the same prefix as `ip_address` | The request row's claimed address (#752) is a client address too (#794) |
| `metadata.client_ip_unverified` | the same prefix as `ip_address` | The address a backend names for the end user on a token exchange (H-149) |

An address that does not parse is dropped rather than written through: a value
that cannot be parsed cannot be shown to have been minimised.

The three log events that name `client_ip_unverified` beside such a row
(`oauth2.token_exchange`, `oauth2.token_exchange.subject_refused`,
`oauth2.token_exchange.reactor_refused`) shorten it in the same way.

**Three limits, each deliberate and each stated rather than discovered.**

1. **Structured producer metadata is never touched.** The client, profile and
   disposition on a refresh-token replay (T-254), the names of released claims
   (T-241), the provider and external subject on a JIT provision (T-161) are
   accountability evidence other controls depend on. Dropping them would weaken
   three controls to narrow one, and none of them is request metadata. The
   request-audit middleware itself collects `http_status` and `authenticated`,
   plus `forwarded_for_claimed` when the caller's leftmost `X-Forwarded-For`
   entry differs from the recorded address (#752), and nothing else, pinned
   exactly, with and without the header, by
   `the_request_audit_middleware_collects_only_the_outcome`. That one key is an
   address, so it is minimised and erased like `ip_address` (#794).
2. **Deployment-wide, not per tenant.** Audit is an accountability control the
   deployment relies on *including against a tenant administrator*. A per-tenant
   switch would let a tenant weaken the evidence used to investigate that
   tenant — the same argument that makes `sensitive_scopes_enabled` disable-only
   for a tenant in §3.1, applied where the tenant is a possible subject rather
   than a possible victim.
3. **Off by default.** Turning it on reduces forensic precision, which is a
   lawful-basis judgement to make deliberately. Both states are logged at
   startup, exactly as retention is.

**Erasure and export keep working, and the reason is worth stating.** The Art.
17 scrub (`pseudonymize_actor`, §2) clears `ip_address`,
`metadata.forwarded_for_claimed` and `metadata.client_ip_unverified` outright, so a truncated value is erased by the
same statement as a whole one. The Art. 15 export's
`audit_entries` section (§1) reads `action`, `outcome`, `timestamp` and
`resource_id` — never the address — so a data subject's inventory is identical
whether or not the deployment minimises.

**Executable proof:**
- `a_minimised_append_writes_the_truncated_values` and
  `an_unminimised_append_is_unchanged` — the two postures at the funnel every
  producer passes through.
- `erasure_still_works_on_a_minimised_row` — Art. 17 over a minimised row.
- `minimisation_leaves_every_field_the_art_15_export_reads` — the four fields
  the export actually reads are identical in both postures, and the one that
  differs is the one it never reads.
- `structured_accountability_metadata_survives_minimisation` and the truncation
  unit tests, including the fail-closed case for an unparseable address.
- `minimisation_on_truncates_the_claimed_forwarded_address` and
  `pseudonymize_actor_removes_the_claimed_forwarded_address` (#794) — the
  request row's claimed address is truncated and erased like `ip_address`.

---

## 3. Consent (Art. 7 — Conditions for Consent)

**Evidence:** a `terms_of_service` consent row is created at registration
(`ConsentRepository`, backed by
[`crates/axiam-db/src/repository/consent.rs`](../../crates/axiam-db/src/repository/consent.rs)
and `axiam_core::models::gdpr`), and the same `consent_repo.list_by_user`
result that produces this row is exactly what `aggregate_export_data`
serializes into the export blob's `consents` section (see §1).

**Executable proof:** `consent_on_registration` — asserts exactly one
`terms_of_service` consent row is created at registration with `version`
and `ip_address` populated.

**Scope boundary (D-06), and what W7 changed.** CMPL-02's acceptance criterion
was "consent recorded and exportable," satisfied by the mechanism above, and
consent-capture UI and withdrawal flows were deferred as capabilities beyond it.
W7 needed both — a scope release cannot rest on a record the subject can neither
see nor revoke — so §3.1 below is that deferral being closed for one category of
consent. `terms_of_service` still has no capture UI and still has no withdrawal
path other than erasure, deliberately: withdrawing it is not a consent operation
but a request to be forgotten, and it has its own endpoint and its own grace
period (§2).

---

### 3.1 OIDC scope-release consent (X7 G8 / wave W7)

**What is being consented to.** The OIDC `address` and `phone` scopes
(Core §5.4) release a postal address and a telephone number to a relying party.
AXIAM holds both for no operational purpose of its own — nothing authenticates
against them, nothing is sent to them, nothing is keyed by them — so the
**purpose limitation** (Art. 5(1)(b)) is stated as: *identity claims released to
relying parties the data subject has consented to, and nothing else.* They are
written by the admin API and by SCIM, read by the UserInfo endpoint, and read
by nothing else in the system.

**Lawful basis: consent, and the four conditions Art. 7 attaches.**

| Art. 7 / Art. 4(11) condition | How it is met | Evidence |
|---|---|---|
| **Freely given** | The consent screen offers "Allow" and "Not now" with equal prominence; declining returns the relying party a normal protocol answer (`access_denied`) rather than a dead end, so refusing costs the subject nothing beyond the feature they refused | `ConsentPage.tsx`; row 109 |
| **Specific** | The record names one relying party and one exact scope set. Consenting for one client says nothing about another, and a client that later widens its request re-prompts rather than inheriting | rows 110, 119 |
| **Informed** | The screen names the relying party and lists the categories of data — a telephone number, a postal address — in the subject's own language, in each of the five shipped locales | `ConsentPage.test.tsx`; row 107 |
| **Unambiguous** | Consent is an affirmative click that writes a record. There is no pre-ticked box, no implied consent from continued use, and no consent inferred from the scope being registered | row 107 |
| **Demonstrable** (Art. 7(1)) | Two places, on purpose: the `consent` row is live state, and `gdpr.oidc_scope_consent_granted` in the append-only audit log is the history | §3.1 audit table below |
| **As easy to withdraw as to give** (Art. 7(3)) | A button beside the relying party on the subject's own Privacy & Data page, one confirmation, no grace period, effective on the relying party's **next** UserInfo request with the token it already holds. For a relying party that registered itself it also ends the access: refresh tokens and open grants at once, an access token already issued when it expires (15 minutes by default) | row 115; `PrivacyPage.test.tsx` |

**Four gates, and each is asked again at the moment of release.** A decision
taken when the access token was minted would outlive the facts it rested on — a
token lives fifteen minutes and the refresh behind it thirty days — so the
release path re-derives all four on every call. That is what makes withdrawal
immediate rather than effective on the next token.

1. **The organization** enabled `sensitive_scopes_enabled`. Off in
   `system_defaults()`, off in the v57 migration's `DEFAULT false`, and off in
   the settings-row decoder's fallback for a row it cannot read. It is the only
   *disable*-only control in the org/tenant settings model: a tenant may refuse
   a release its organization allows and may never authorise one it forbade,
   because the lawful basis for holding the data was established at the
   organization level.
2. **The operator** registered the scope on the client. No client registered
   before W7 carries either scope — they were unregistrable — so no existing
   integration's behaviour moved.
3. **The data subject** consented, and has not withdrawn.
4. **The client is not on the `fapi2` profile.** That lane collects no consent
   record, and "the registration says it is allowed" is not evidence that
   anybody agreed.

**Data minimisation (Art. 5(1)(c)), as structure rather than as care.**

- The `user.address` column is `SCHEMAFULL` with exactly the six OIDC §5.1.1
  members and is deliberately **not** `FLEXIBLE`, so an integration cannot park
  a tax number or a date of birth in it and have it released under `address`.
- Claims are released from **UserInfo only**, never from the ID token: an ID
  token is a long-lived artefact relying parties log and cache, and OIDC
  Core §5.4 puts scope claims at UserInfo for the code flow anyway.
- SCIM's `type` qualifiers (`"work"`, `"home"`) are accepted and **not stored**:
  they are personal data nothing in this system reads.
- Neither value reaches a log line. `User`, `UserRow`, `UserRowWithId`,
  `UserInfoResponse` and the two SCIM output types redact them in `Debug` while
  still printing presence, which is the diagnostic anybody actually needs.

**Audit (Art. 5(2), accountability) — names, never values.**

| Event | When | Carries |
|---|---|---|
| `gdpr.oidc_scope_consent_granted` | the subject consents | relying party, canonical scope set, IP, timestamp |
| `gdpr.oidc_scope_consent_withdrawn` | the subject withdraws | relying party, IP, timestamp |
| `userinfo.sensitive_claims_released` | a release actually happens | relying party, claim **names**, IP, timestamp |

The third row carries claim names and never claim values, and this is not
fastidiousness: the audit log is append-only and is itself exported to subjects
under Art. 15, so a row carrying the telephone number would be a second copy of
the personal data in the one store that cannot be erased. A UserInfo call that
releases nothing writes no row, so the rows that *are* disclosures stay findable.

**Withdrawal deletes the record, and the audit log keeps the history.** The
`consent` table answers "may I release this now", and a table that answered with
tombstones would be one where forgetting to filter them releases data the
subject withdrew. `ConsentRepository::withdraw` is therefore a delete — and it
is confined by the repository itself to the `oidc_scope_release:` namespace, so
no caller can reach a `terms_of_service` row however the call is written. The
invariant registration depends on (a user never exists without proof of consent,
threat T-5-consent-gap) is untouched.

**Endpoints.**

| Endpoint | Art. | Notes |
|---|---|---|
| `GET /api/v1/account/consents` | 15(1)(a) | the subject's own records; marks which are withdrawable |
| `POST /api/v1/account/consents/oidc-scopes` | 7(1) | what the consent screen calls; refuses a client that does not exist, a scope the client has not registered, a scope outside the two, and any request while the capability is off |
| `DELETE /api/v1/account/consents/oidc-scopes/{client_id}` | 7(3) | one call, no grace period; ends the grants of a client that registered itself; `503` when it did not get through, and repeating it completes it |

All three are strictly self-service: there is deliberately no `user_id`
parameter to act for somebody else with, unlike the export and erasure
endpoints, because consent is "an indication of the data subject's wishes" and
an administrator cannot indicate it on their behalf.

The grant and the withdrawal are also the person's **own act**: each requires a
console sign-in, and a token AXIAM minted for an OAuth2 client (code, refresh,
CIBA or device grant) is refused `403`. `/oauth2/authorize` reads these records
to skip the consent screen, so a relying party able to record one with its
user's token could have a code issued for another client in the user's name
(T-447, security audit 2026-11-14 SA-04 follow-up).

**Executable proof:**
[`crates/axiam-api-rest/tests/oauth2_sensitive_scopes_test.rs`](../../crates/axiam-api-rest/tests/oauth2_sensitive_scopes_test.rs)
(25 tests) and
[`crates/axiam-db/tests/w7_sensitive_columns_test.rs`](../../crates/axiam-db/tests/w7_sensitive_columns_test.rs)
(8 tests). Rows 104–129 of
[`docs/compliance/oidc-conformance.md`](oidc-conformance.md) map each behaviour
to the test that shows it.

**Not claimed.** AXIAM ships no telephone-verification ceremony, so
`phone_number_verified` is written by an administrator asserting an out-of-band
check and by nothing else. It is released as `false` — never omitted, never
assumed true — when a number is present and unverified, because OIDC Core §5.1
makes it a statement the OP is answerable for.

---

## 4. Export API Reconciliation (D-05 — Honest Closure)

**Roadmap shorthand vs. shipped design:** `.planning/ROADMAP.md` and
`REQUIREMENTS.md` describe CMPL-02's export criterion using the descriptive
shorthand `GET /api/v1/users/:id/export`. **No such literal, synchronous
endpoint exists**, and this plan does **not** add one (explicitly out of
scope per D-05 and RESEARCH.md Pitfall 1).

**Canonical shipped design — async enqueue + single-use token download:**

1. `POST /api/v1/account/export` (`handlers/gdpr.rs::request_account_export`)
   — enqueues an export job (dedup against `queued`/`ready`/`failed` states).
2. The background cleanup sweep
   (`cleanup.rs::sweep_pending_exports` → `process_export_job`) aggregates
   the Art. 15 inventory (§1), encrypts it with AES-256-GCM, and emails an
   `ExportReady` notification containing a single-use download link.
3. `GET /api/v1/account/export/{token}`
   (`handlers/gdpr.rs::download_account_export`) — validates the token
   (hash lookup, `Ready` status, 24-hour TTL), decrypts the blob, and
   **atomically** consumes the token (`consume_ready_and_delete`,
   TOCTTOU-safe single-use) before returning the plaintext JSON.

Steps 1 and 3 both require a **console sign-in**. A token AXIAM minted for an
OAuth2 client (code, refresh, CIBA or device grant) is refused `403` on each,
and on the download before the token is looked up, so it neither queues an
export nor consumes the person's link. Both routes are bearer-only and so exempt
from the CSRF check; without the refusal a relying party holding one of its
user's tokens could request the user's complete Art. 15 inventory and download
it (security audit 2026-11-14, SA-04 follow-up S-3b). An administrator acting
for somebody else still needs `gdpr:export`.

**Why this satisfies CMPL-02's intent:** the async design was a deliberate
SECHRD-06 choice — it lets export generation run outside the request/response
cycle (correct for the paginated, potentially large audit-entry aggregation
in §1), and it lets the download step be single-use and time-boxed rather
than a standing, replayable GET. The async flow covers every table incl.
real sessions (§1) with an optional PGP re-encryption layer (§1), which is
the substance of the roadmap's `GET /api/v1/users/:id/export` shorthand.
**This document treats the async
`POST /api/v1/account/export` → `GET /api/v1/account/export/{token}` flow as
the canonical, complete implementation of CMPL-02's export requirement.**
No literal synchronous `GET /users/:id/export` route exists in
`handlers/gdpr.rs`, confirming this reconciliation accurately reflects the
shipped surface — it is not a retroactive rationalization of a missing
endpoint.

---

## 5. Provenance

- **Requirement:** CMPL-02 (`.planning/REQUIREMENTS.md` §CMPL-02)
- **Decisions applied:** D-04 (verify + close any real gap + document), D-05
  (async export canonical, roadmap shorthand reconciled), D-06 (consent
  scope = record + export; UI/withdrawal deferred) —
  `.planning/phases/30-compliance-documentation/30-CONTEXT.md`
- **Related certification doc:** [`claude_dev/security-audit.md`](../../claude_dev/security-audit.md)
  §6 cites `sc4-coverage.md`'s GDPR data-lifecycle test row; this document is
  the detailed CMPL-02 backing evidence that `security-audit.md` should link
  to for its own GDPR row (cross-reference, not duplication, per D-01/D-09).
- **Erasure durability upstream artifact:** SECHRD-06, Phase 25
  (`.planning/phases/25-security-hardening-ii-federation-pki-data-protection-infra/25-04-PLAN.md`)
  — cited by path rather than linked, like the two `.planning/` references
  above it: `5d454f1` archived that phase, and `.planning/` is not part of the
  repository, so a link would resolve to nothing in a fresh checkout. The path
  still names the artifact for anyone who has the planning tree.
- **No production code was modified by this verification pass** — all four
  evidence tests already existed and already passed prior to this plan; this
  document is the net-new artifact.
- **Amended 2026-10-23 (release 1.1.2, R112-01, #794).** §2 and §2a named
  `ip_address` as the audit row's only client address and said the request
  middleware collected `http_status` and `authenticated` "and nothing else".
  Since #752 (1.1.2, W2.2) the request row also carries
  `metadata.forwarded_for_claimed`; the erasure scrub now clears it and
  minimisation truncates it, and both sections say so.
- **Milestone:** `1.0.0` — this document will be re-verified (re-run
  tests, re-check the repository cross-check) at the next milestone that
  touches GDPR export/erasure/consent behavior.
