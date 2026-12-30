# AXIAM 1.9.0 upgrade notes

What changes, who is affected, what to do.

## Kubernetes: the Vault StatefulSet starts `vault` directly (#1133)

**What changes.** `k8s/vault/statefulset.yml` sets `command:` in place of `args:`, so the image's
entrypoint no longer runs, and `SKIP_CHOWN` is gone. Data, volumes and configuration are unchanged.

**Who is affected.** Deployments that apply `k8s/vault/` (including the Raspberry Pi overlay).
Docker Compose and the VM recipe are not affected. A pod built from the old manifest with the image
it names did not start; a deployment that works today was changed by hand, and applying the new
manifest overwrites that change.

**What to do.**

1. Have the unseal shares at hand (not needed with auto-unseal). Applying the change replaces the
   pod, and a new Vault process starts sealed.
2. `kubectl apply -k k8s/` (or your overlay).
3. If `vault-0` was crash-looping or sealed (not Ready), delete it:
   `kubectl -n axiam delete pod vault-0`. A StatefulSet does not replace a pod that is not Ready.
4. Unseal (a Vault that never ran needs `vault operator init` first).

## The shipped manifests run SurrealDB 4.1.5

**What changes.** The Compose files and `k8s/surrealdb/statefulset.yml` name
`surrealdb/surrealdb:v4.1.5` in place of `v4.0.0`.

**Who is affected.** Deployments that apply those files. The VM recipe pins 4.1.5 already.

**What to do.** Take the backup, then apply. 4.1.5 opens a 4.0.0 `surrealkv` datastore as it is, with
no flag and no export. Its first start marks the datastore as 4.1.5, and SurrealDB does not support
going back to an older release on the same files: to go back, restore the backup.

## Permission checks about an account that may not act are denied (#1113)

**What changes.** A check whose subject is a user who is `Locked`, `Inactive`, `Deleted` or
`Anonymized`, or a service account that is not `Active`, answers `allowed: false` with `reason_code`
`no_grant`, over REST, gRPC, AMQP and UMA. Until 1.8 it was answered from the roles still assigned. The
temporary lockout after wrong passwords and an unverified address change nothing.

**Who is affected.** A service that asks about subjects other than its caller, for example for a
background job of a user who has since been disabled, or for a service account that was never active.

**What to do.** Look for such jobs before the upgrade. Run them as a service account of their own, or
make the account active again. Nothing has to be migrated: roles stay assigned.

## Deleting a client and rotating a service account's secret end access tokens (#1112)

**What changes.**

- An access token with a `client_id` claim is refused once that OAuth2 client is deleted (`401`, gRPC
  `UNAUTHENTICATED`, introspection `active: false`, token exchange and `claim_token` `invalid_grant`). Until
  1.8 a user's token issued through the client worked until its `exp`.
- A UMA permission token (RPT) carries the `client_id` of the client that redeemed the ticket, in the token
  and in the introspection response, and is reported inactive once that client is deleted. An RPT issued by
  1.8 has no such claim and lives, as before, until its session ends or its `exp`, at most five minutes.
- `POST /api/v1/service-accounts/{sa_id}/rotate-secret` ends every access token the account holds, also one
  obtained with a certificate. Until 1.8 they worked until their `exp`.
- Both take effect at once on the replica that served the call and within
  `AXIAM__DB__RECORD_CACHE_TTL_SECS` (5 s by default) on the others.
- A sign-in of the account in the two seconds after a rotation is answered once they have passed.

**Who is affected.** Automation that rotates a service account's secret and goes on with the old access
token, above all an account that rotates its own secret; whoever deletes a client that is still in use.

**What to do.**

1. After a rotation, sign in with the new secret before the next call. An SDK that signs in again on a `401`
   needs the new secret first.
2. Keep the clocks of the replicas within half a second of each other (NTP). It matters in both directions.
   A replica that is behind answers a sign-in right after a rotation late, or with an error if it is more
   than about a second behind. A replica that is ahead dates its tokens ahead: one more than a second ahead
   of the replica that rotates issues tokens that survive the rotation until their `exp`. A rotation on a
   replica far ahead also refuses the account's sign-ins until that time has come, and a further rotation
   does not move it back.
3. During a rolling upgrade the replicas on 1.8 still admit the ended tokens. Migration v146 adds one
   optional field; secrets rotated before the upgrade have no effect on tokens.

**What it does not end.** A token that another client obtained by a token exchange, before the original
client was deleted, names the other client: it lives until its own `exp`, which is never later than the
`exp` of the token it was exchanged from. To end it sooner, end the user's session or delete the client
that exchanged it. Resource servers that only verify signatures are not affected: they accept a token until
its `exp`.

## A message no queue takes is an error; deleted queues come back (#1124)

**What changes.** AXIAM publishes to its queues with `mandatory`, so a publish to a queue that does not
exist now fails instead of being dropped by the broker. The server declares a deleted queue again, with
the same arguments as at start, and opens up to eight publish channels per publisher.

**Who is affected.** Deployments where something deletes AXIAM's queues at run time (a policy, a script,
an operator). Errors about failed publishes can appear where messages were lost silently until now.
A broker configured with a low `channel_max` must allow the additional channels (at most about 90).

**Also changed.**

- When the broker closes the channel of the authorization, audit or mail consumer, the server stops, as it
  does for any lost consumer, and the orchestrator restarts it. Until now the consumer could stay
  subscribed to nothing without a sign. This includes a broker that stays away for longer than the
  reconnect attempts last. A server that is not restarted automatically needs that now.
- A publish on behalf of a request that the broker does not confirm within 10 seconds fails with "the
  message may still arrive". It is not configurable. The message can be delivered all the same: a mail or a
  webhook can then arrive twice if it is sent again, and `mail_sent: false` in the answer to a link invitation means that nobody
  confirmed the mail, not that it was not sent. Every link in such a mail is valid. A change of roles or
  permissions answers `503` as for any unreachable broker: the change is stored, and repeating it is safe.
  The consumers have no such limit: they wait for the broker, or for the end of the connection. Only an
  authorization answer to a requester's own `reply_to` queue has it, and then counts as given.
- An audit event the broker delivers again after a lost connection is recorded, so an event can be in the
  log twice. Its producer's metadata is equal in both rows.
- A failed delivery whose dead-letter queue is missing and cannot be declared is attempted again until the
  queue is back, at most for `AXIAM__AMQP__INTERNAL_QUEUES__MAX_AGE_SECS`.

**What to do.** Nothing is required. No queue argument changes, so no queue has to be deleted or
recreated. See [A queue deleted while the server runs](../docs/deployment/README.md#a-queue-deleted-while-the-server-runs).

## Refused audit events and authorization requests are kept

**What changes.** The queues `axiam.audit.events` and `axiam.authz.request` have always named a dead-letter
exchange that nobody declared, so the broker dropped what the server refused. The server now declares the
two exchanges (`axiam.audit.events.dlq`, `axiam.authz.request.dlq`, durable, fanout) and binds the queues
of the same names. Failed mail is still dropped, on purpose; the documentation said otherwise.

**Who is affected.** Every deployment with a broker. The two dead-letter queues grow, without a limit,
until somebody empties them, and audit events can name people. A broker account with narrow rights needs
`read` on the two names besides the `configure` and `write` it already needs for the queues.

**What to do.** Watch the length and size of the two queues or set a limit with a broker policy. Look for
`Refused messages will be DROPPED` in the log after the first start: the server starts without the right,
and drops refused messages as before. See
[Messages the server refused](../docs/deployment/README.md#messages-the-server-refused).

## gRPC refuses an enabled `listen` reactor

**What changes.** `CreateReactor` and `UpdateReactor` on gRPC answer `UNAVAILABLE` when the result would be
an enabled reactor of mode `listen`, as REST has answered `503`. Nothing has ever been sent to listeners.

**Who is affected.** A client that registers listeners over gRPC, and deployments that hold such a row. An
update of one that keeps it enabled, of its name for example, is refused too.

**What to do.** Register with `enabled: false`, or use mode `intercept`. A stored row is still read; disable
or delete it.

## Origins on the CORS list get credentialed access

**What changes.** For the `https` origins of `AXIAM__SERVER__CORS_ALLOWED_ORIGINS`, and `http` ones on the
loopback (`localhost`, `*.localhost`, `127.0.0.0/8`, `[::1]`), the server now sends
`Access-Control-Allow-Credentials: true`, allows `X-Tenant-ID` and `X-Axiam-Tenant` and exposes
`X-CSRF-Token` and `Retry-After`. A page on such an origin, on the same site as the API, can use and read its
user's cookie session. Any other `http` origin keeps the answer of 1.8, without credentials: a browser
application served that way cannot use the session and has to move to `https`. Preflight answers are kept
for 5 minutes instead of an hour. `null` in the list is now ignored. `GET /api/v1/auth/me` returns `X-CSRF-Token` to a
cookie session.

The server now checks this list and `AXIAM__AUTH__SSO_SPA_ORIGINS` at start and warns about entries that
cannot work; look for the two setting names in the log after the first start.

**Who is affected.** Deployments that have set the list. It is empty by default, and then nothing changes.

**What to do.** Before upgrading, remove every origin you do not trust as much as AXIAM itself, among them
ones that were listed for calls with a bearer token only, and development origins such as
`http://localhost:…`. See
[Browser applications on another origin](../docs/deployment/README.md#browser-applications-on-another-origin-cors).

## The server refuses JWT key halves that do not match (#1104)

**What changes.** At start the server signs a probe with `AXIAM__AUTH__JWT_PRIVATE_KEY_PEM` and verifies it
with `AXIAM__AUTH__JWT_PUBLIC_KEY_PEM`. When that fails, it does not start and says so.

**Who is affected.** Only a deployment whose two settings come from different key pairs. It starts with 1.8,
but every token it issues is refused, so nobody can use it.

**What to do.** Check the pair before the upgrade; the two commands must print the same:

```bash
openssl pkey -in jwt_private.pem -pubout
cat jwt_public.pem
```

## The JWT signing key can be changed without signing anybody out (#1104)

**What changes.** Three optional settings (`AXIAM__AUTH__JWT_NEXT_PUBLIC_KEYS_PEM`,
`AXIAM__AUTH__JWT_PREVIOUS_PUBLIC_KEYS_PEM`, `AXIAM__AUTH__JWT_PREVIOUS_KEYS_UNTIL`) let the server publish and
accept a new or an old public key beside the one that signs. While they are in use, `/oauth2/jwks` lists more
than one key, and its `max-age` is shorter in the last minutes before the end date. A token that names a key
is verified with that key only. The server does not start when one of the settings holds a private key, an
unreadable key or an invalid date.

**Who is affected.** Nobody, as long as the settings are unset or empty. When you use them: a client that takes
the first or the only key of `/oauth2/jwks` instead of the one the token's `kid` names. It works until the
switch, because the signing key comes first, and fails for tokens of the old key after it.

**What to do.** Nothing for the upgrade. Change the key only when every replica runs 1.9, as "Rotating the JWT
signing key" in the deployment guide describes.

**Going back to 1.8.** It ignores the three settings and knows the active key only. Do it before the switch, or
after it once the old key's tokens have expired. In between, a token of the other key is
refused, and its holder has to refresh it.

**With the repository's scripts.**

- A caller of `vault-seed.sh` that set only one half of the JWT pair must set both or neither.
- After a signing-key rollover, update `docker/.secrets/jwt_ed25519.pem` and `.pub.pem` with the switch; a stale
  pair is refused while the old public key is listed as previous.
- Destroy the Vault KV versions that still hold a retired private key ("Step 3" of the runbook).
- If a signing key ever leaked and was only replaced, sessions and refresh tokens obtained with it may still be
  live: follow "If the private key leaked".
- "this setting was not read from the configured secret provider" in the log names a next or previous public key
  that only the environment sets. It works; move it to the store that holds the pair.

## The UMA document names the right address for the keys

`jwks_uri` in `/.well-known/uma2-configuration` is now `{issuer}/oauth2/jwks`. Until now it was
`{issuer}/.well-known/jwks.json`, which answers `404`. A client that worked around it with the OpenID document
or a fixed address keeps working; a rewrite of the old path in a proxy is no longer needed.

## Stored secrets have a second encrypted form, off by default (#1105)

**What changes.** `AXIAM__AUTH__AT_REST_FORMAT` selects the form in which every encrypted value is written (MFA
secrets, passkeys, OPAQUE server setups, CA, SAML and OpenPGP private keys, webhook, federation, mail, directory,
SCIM and SSF credentials, CIBA ping data, data exports): `compat_1_8` (the default, also for an empty value),
`envelope`, or `envelope_only`, which also refuses stored values in the old form and federation client secrets that
were never encrypted (the start names those in a warning; with the other settings it encrypts them). Every setting reads the new
form, and the first two read both. The server does not start on any other value.

`axiam-server rekey` rewrites what is stored, beside the running servers, into the new form under the current key
or with `--to-legacy` into the 1.8 form; `--status` only counts. It ends with 0 when it is done, 1 after an error or
when rows are left that it cannot do (it names them, without values, and does all others), 2 when the format does not
allow the command, and 3 when rows are left that changed each time it came to them: run it again. `--status` ends with
0 when every value opens, whatever its form.

Under `envelope_only`, `rekey` refuses values in the old form like the servers. If you know that such values are
genuine leftovers, set `envelope`, run `rekey`, and set `envelope_only` again. Under `envelope`, `rekey` accepts
whatever old-form value is stored at that moment.

Migration v147 runs at the first start, whatever the format. In rows from early releases it fills required columns
that they lack (`user.deletion_pending`, `webauthn_credential.attested`, `ca_certificate.mtls_trust_anchor`,
`email_config.reply_to_overridden`, eight columns of `federation_config`) with the value AXIAM has assumed for them.
Until then the database refuses every update of such a row. 1.8 reads the filled columns as before.

Optional previous keys (`AXIAM__AUTH__MFA_ENCRYPTION_KEY_PREVIOUS`, `…PKI_ENCRYPTION_KEY_PREVIOUS`,
`…FEDERATION_ENCRYPTION_KEY_PREVIOUS`, `…EMAIL_ENCRYPTION_KEY_PREVIOUS`, `…DIRECTORY_ENCRYPTION_KEY_PREVIOUS`,
`…OPAQUE_SETUP_KEY_PREVIOUS`, `…OPAQUE_SESSION_KEY_PREVIOUS`; the same names in lower case in Vault) open values
sealed with the other key while a key is being changed. They work with every format. The server does not start
when one is malformed or set without its current key. It ignores one that equals the current key, with a
warning. An empty one counts as unset.

**Who is affected.** Nobody who sets none of these: everything is written as 1.8 writes it, and 1.8 can still
read it.

**What to do.** Nothing for the upgrade. Set `envelope` only when every replica runs 1.9 and you do not expect
to go back: 1.8 cannot read the new form, and a passkey is rewritten at every sign-in with it, after which a 1.8
replica silently hides that passkey. "Encryption at rest" in the deployment guide has the procedures for the
format, for changing a key and for going back to 1.8 (`compat_1_8` on every replica, then `rekey --to-legacy`).
Do not call `axiam-server rekey` with a 1.8 binary: it ignores the argument and starts serving.

**The axiam.tech VM scripts can switch the format.** This concerns whoever runs `infra/axiam-tech-vm`. To stay on
the 1.8 form, do nothing. To switch: `./run.sh upgrade --encrypt-new-format 1.9.0`. Before going back to 1.8
afterwards: `./run.sh upgrade --encrypt-old-format`, then `./run.sh rollback --keep-data <1.8 version>`
(`infra/axiam-tech-vm/UPGRADE.md`, "The new encryption format").

**Look at the log.** A warning "a stored passkey cannot be decrypted and is not offered" means that
`mfa_encryption_key` is not the key that passkey was stored with. 1.8 hid such passkeys silently. Set the old key as
`AXIAM__AUTH__MFA_ENCRYPTION_KEY_PREVIOUS`, or let the user register the passkey again.

## Vault: `scripts/vault-seed.sh` removed fields it did not know (#1104)

**What changes.** A run of the seeder keeps every field of the secret. Until now each run wrote back only the
fields it listed and so removed `directory_encryption_key`, `saml_pairwise_key` and every field of your own.

**Effect.** After such a run, the next server start finds no key:

- `directory_encryption_key`: the LDAP / Active Directory source is unavailable (directory sign-in and sync
  fail, saving a bind secret answers 503). If a new key was set instead, stored bind secrets cannot be decrypted
  and each must be entered again.
- `saml_pairwise_key`: SAML sign-on to service providers using persistent NameIDs is refused (emailAddress ones
  still work). A new key would give every user a new, unknown account at those providers; only the old value
  avoids that.

**Who is affected.** Deployments with `AXIAM__AUTH__SECRET_PROVIDER=vault`, one of the two keys (or a field of
your own) stored in that secret, and the seeder run again after it was stored: `just vault-seed`,
`scripts/vault-seed.sh`, or any repeated `just prod-up`. The axiam.tech VM seeds only on its first run.

**How to check.** Server log at start: "directory encryption key not configured" or "SAML pairwise-identifier key
not configured". In Vault, compare the field names of older versions with the current one
(`docs/deployment/vault.md`, section 5.5).

**How to recover.** Update the scripts first, then copy the field from an older KV v2 version and patch it in
(same section), and restart. KV v2 keeps 10 versions by default and every seeder run adds one, so check before
running it again. Beyond that, restore from a Vault backup.

## An unconfirmed cache broadcast is repeated; what a repeated SCIM group `PUT` means (#1119, #1120)

**What changes.** With `AXIAM__AUTHZ__DECISION_CACHE_BROADCAST_ENABLED=true`, a cache invalidation the broker
does not confirm is kept in memory and repeated until it is confirmed. Changes still answer `503` in that case.
A SCIM group `PUT` now flushes only the members it changed. Sent again after a `503`, it finds nothing left to
change and answers `200` without a broadcast of its own; until 1.8 that `200` said that the other replicas had
been told.

**Who is affected.** Only deployments with that setting on, and there only somebody who reads the `200` of a
repeated group `PUT` as "in force on every replica".

**What to do.** Nothing. To know when the kept broadcasts are out, look for `the pending cache invalidations are
confirmed` in the server log. Without it, the decision-cache TTL (5 s by default) is the bound.

## Account-lock reports list the earlier address changes (#1102)

**What changes.** A report filed from now on carries `address_history`: the changes of the account's
address in the seven days before it, shown in the console and returned by the report routes. Schema
v148 adds the optional field (no data is rewritten).

**Who is affected.** Reviewers, and records of processing: the old addresses that were kept for 30
days in the email-change notices are now also kept on a report for as long as the report exists
(until the account is erased or the tenant deleted).

**What to do.** Nothing. Reports filed before the upgrade have an empty list.

## `account-enabled` for an account locked before a report (#1111)

**What changes.** Receivers that got `account-disabled` for a lock report on an account that was
already `Locked` now get `account-enabled` when it is activated (schema v149 adds the once-only stamp;
no data is rewritten).

**Who is affected.** Tenants with SSF receivers. A report from an earlier release has no stamp: if its
account was activated since, the next activating write (or SCIM write) sends the event then.

**What to do.** Nothing.

## Discovery without an issuer URL no longer lists `private_key_jwt` (#1115)

**What changes.** When the issuer is a URL but not an absolute `http(s)` one, the discovery documents leave out
`private_key_jwt`, the three `…_endpoint_auth_signing_alg_values_supported` members and
`backchannel_authentication_request_signing_alg_values_supported`.

**Who is affected.** Only deployments with `AXIAM__AUTH__OAUTH2_ISSUER_URL` unset and an
`AXIAM__AUTH__JWT_ISSUER` that is a URL of another scheme (`urn:axiam`, `localhost:8090`), where every
assertion and every signed CIBA request was refused already. With an issuer that is no URL at all, such as
the default `axiam`, the discovery documents answer `500`, as before.

**What to do.** To use the method, set the issuer URL.

## The healthcheck speaks TLS 1.3 only (#1127)

**What changes.** `axiam-server healthcheck` refuses an endpoint that offers no TLS 1.3. The server's own
listener is TLS 1.3 already.

**Who is affected.** Only deployments that point `AXIAM_HEALTHCHECK_URL` at an `https` endpoint of their own
(a proxy, for example) that stops at TLS 1.2: the probe reports unhealthy.

**What to do.** Enable TLS 1.3 on that endpoint, or unset `AXIAM_HEALTHCHECK_URL`.

## A deployment operator is listed every organization (#1116)

**What changes.** `GET /api/v1/organizations` returns every organization to a deployment operator's own
sign-in to AXIAM, paged and filtered by `search`. Everyone else gets their own one, now filtered by `search`
too (it was ignored).

**Who is affected.** Scripts run by an operator that take the first item of the list, or expect one item: pick
the organization by `slug` or `id`. Other organizations in the list cannot be opened (`403`, as before).

**What to do.** Check such scripts. Nothing else.

## The consent screen names the application (#1114)

**What changes.** The consent screen shows the registered name of the application and where the sign-in
returns to. A self-registered application (dynamic registration, client metadata URL) chose its name itself,
and the screen says that nobody checked it.

**Who is affected.** Deployments whose users see the consent screen. A browser automation that reads the
screen finds more text on it; the two buttons and their ids are unchanged, but **Allow** is disabled for the
moment it takes to load the name.

**What to do.** Nothing. Tell users to check the address, not the name, if you allow self-registration.

## A vanished directory entry keeps its sign-in links for seven days (#1121)

**What changes.** The links (social and upstream-IdP) of a directory account whose entry is gone are deleted
only once the entry has been missing for `link_deletion_grace_days` (default 7), not at the next full sync
run. The account is deactivated at once, as before. An account deactivated by an earlier release starts its
period at the first full run after the upgrade.

**Who is affected.** Tenants with a directory. Anyone who relied on the links being gone after about a day.

**What to do.** Nothing. For the old timing set `link_deletion_grace_days` to `0` on the directory
configuration (`PATCH`, or the Directory page).

## The signature algorithm of each passkey is recorded (#1106)

**What changes.** A new column `webauthn_credential.algorithm`. Each server start fills the empty ones in the
background, reading the sealed passkeys with the MFA key and the previous one; readiness does not wait.

**Who is affected.** Nobody has to act. A credential that cannot be decrypted stays empty, and each start logs
a warning naming it. A row the database cannot read as a credential is passed over too; the warning gives the
number of such rows. Credentials registered by a 1.8 replica during a rolling upgrade are filled at the next
start of a 1.9 server.

## Mail templates can be replaced (#1110)

**What changes.** New routes and an admin panel for the mail templates of an organization and of a tenant.
Migration v152 lets all twelve kinds be stored.

**Who is affected.** Nobody has to act: without a stored template every mail is as before. Whoever holds
`email_config:write` can now change the text of mails, security notices included.

**What to do.** If you wrote rows into the `email_template` table yourself, review them: they are used as they
are and were never checked. Saving such a text again through the API applies the checks. During a rolling
upgrade a 1.8 replica uses stored templates the same way.

## The permission is checked before the request body

**What changes.** On every route that authenticates its caller, the caller is judged before the body is read.
A caller without the permission now gets `403` where an unreadable body gave `400`, `413` or `415`, and a
caller whose session is over gets `401` there. The body of such a request is not read: over HTTP/1.1 the
server may close the connection after the answer when it has not received all of the body. Creating a network segment
or a reply profile is the exception, because the body names the node the permission is asked on. Who holds
the permission gets the same answers as before.

The body must then arrive within 30 seconds, whatever its size, or the answer is `408 Request Timeout` and the
connection is closed. The limit is not configurable. It can meet a client that starts a request and sends the
body much later, or a large upload over a very slow line. A client that repeats a `408` over a new connection
needs no change. A reverse proxy that buffers request bodies (nginx does by default) sends them at once.

**Who is affected.** Clients and tests that send an invalid body without the permission and expect the body
error, for example to probe the schema of a route.

**What to do.** Nothing for a client that treats `401` and `403` as usual. A monitoring rule that counts
`400` on management routes sees some of them as `403`.

## A logout without a matching `id_token_hint` asks first

**What changes.** `/oauth2/end_session` shows "Do you want to sign out?" when the `id_token_hint` is
missing, invalid or for another session and the browser still holds a live session. Until 1.8 it signed the
browser out without asking. Every accepted request is now answered with a `302` to
`/oauth2/authorize/logout`, which finishes the logout and then goes on to the application.

**Who is affected.** Applications that send people to the logout address without an `id_token_hint`, and
scripts or proxies that expect the redirect to the application, or a page, as the first answer.

**What to do.** Send the ID token as `id_token_hint`. A proxy with a list of allowed paths must also let `GET` and
`POST` on `/oauth2/authorize/logout` through (and on `/t/<tenant>/oauth2/authorize/logout`).

During a rolling upgrade, while 1.8 replicas remain, a logout that reaches one of them on
`/oauth2/authorize/logout` still ends the session without asking.

## A request that had to be pushed is refused at the application

**What changes.** When a client that must use pushed authorization requests (`require_par`) sends an ordinary one, and
its `redirect_uri` is registered, AXIAM returns `error=invalid_request` there. Until 1.8 it showed its own error page.

**What to do.** Nothing, if the application handles an `error` at its redirect address, as OAuth requires.

## The activation link works without a session

**What changes.** `POST /api/v1/auth/verify-email` and `POST /api/v1/auth/resend-verification` need no CSRF token.
Until 1.8 a browser that was not signed in got `403`, so a new user could not confirm the address.

**Who is affected.** Nobody has to act; clients that send the token still work. A link that failed before works
until it expires. During a rolling upgrade it can still fail on a 1.8 replica; opening it again helps.

## The decision cache comes back after a broker restart

**What changes.** With `AXIAM__AUTHZ__DECISION_CACHE_BROADCAST_ENABLED=true`, a replica that lost the broker uses its
decision cache again up to about a minute after the broker is back. Until 1.8 it did so only after a restart of AXIAM.

**Who is affected.** Nobody has to act. A runbook that restarts AXIAM after the broker for this reason no longer
needs to. The log line for a lost consumer now reads "AuthZ cache-invalidation consumer ended" with the reason; an
alert on the old text ("consumer exited") needs the new one. `AuthZ decision cache UNTRUSTED` is unchanged.

## Notification rules for "Account locked" start to send

**What changes.** A rule for `account_locked` sends a mail when failed attempts lock an account, once per lockout.
Until 1.8 it never did; it could send one for a sign-in to a suspended tenant instead, which has ended. Each
lockout also adds one audit row, `login.account_locked_out`.

**Who is affected.** Tenants that have such a rule, perhaps for a long time: its recipients now get mail. An
account that is locked by an administrator, or after a reported address change, still sends none.

**What to do.** Check the recipients and the window of these rules before the upgrade. During a rolling upgrade a
lockout on a 1.8 replica is not reported.

## Known limit: broker work can stop after a network partition

If the connection to RabbitMQ breaks silently at the wrong moment, the broker library can deadlock: queued
authorization requests, audit events, mails and webhooks of that replica stop. This is so in 1.8.0 too, and the fix
is planned for a later release.

**What to do.** If they do not start again after a network failure, restart AXIAM.

## SDKs (contract 1.76)

The changelog of each SDK is the full list. An SDK of 1.8 keeps working with AXIAM 1.9.0. When an application takes
the new SDK:

- **The two exports return their content.** `privacy.download_export` and `tenants.export_audit` returned nothing
  until 1.8, although the personal export's link works only once. Java, Kotlin and C# applications must be
  recompiled; Go and Rust code that uses the old result must be adapted.
- **C and C++: recompile.** Public structures grew; the libraries are `libaxiam.so.6` (was `.5`) and
  `libaxiam_cpp.so.9` (was `.8`).
- **Generated types have new optional members.** Kotlin code must be recompiled. Go literals without field names,
  Rust struct literals without a rest, and PHP calls that pass optional constructor arguments by position need a
  change.
- **Redirects.** A read is followed at most within the address of the base URL, or from `http` on port 80 to `https`
  on port 443 of the same host; some SDKs follow none. Set the base URL to the address that answers.
- **Broker.** A broker URL without a host is refused; it used to mean `localhost`. A consumer's tenant id must be a
  UUID.
- **Swift.** A missing organization or tenant id, and a redirected request for the signing keys, are a network
  error; they were an authentication error.
- **C# and Kotlin.** `UUID` forms of three operations whose parameter is a text are deprecated. A build that treats
  warnings as errors stops there.
- **Texts.** Answers of the middlewares and callbacks, and error texts, no longer repeat what the server, the link or
  the application's own resolver said. Do not match on these texts.
