# AXIAM Admin Guide

**Milestone:** `1.0.0` — first stable release
**Last verified:** 2026-07-06

Task-oriented walkthroughs for the first-run admin bootstrap and the common
day-to-day admin operations: creating organizations/tenants, users, roles,
and permissions, and assigning roles. See also:
[Deployment Guide](../deployment/README.md) (env/secrets),
[PKI Guide](../pki/README.md) (certificates),
[Authenticator policies](authenticator-policies.md) (WebAuthn attestation
policy, MDS3 operations), [Reactors](reactors.md) (external hook actors —
webhook vs. listener Reactor, failure-policy implications),
[Account-lock reports](account-lock-reports.md) (the notice an email-address
change sends to the previous address, the lock its link applies, and the
reviewer's unlock under `users:review_lock_reports`),
[Email delivery](email-delivery.md) (org/tenant inheritance, the delivery
self-test, per-provider sender-domain requirements, mail templates),
[Federation providers](federation-providers.md) (the redirect / callback URL
to register at each identity provider, and the answer for an email that
already belongs to a local account),
[Linking a sign-in provider](federation-account-linking.md) (a person
links a provider to their existing account from Profile; an administrator's
seven-day, single-use invitation; reviewing links in the audit log),
[The browser login hop](browser-login-hop.md) (`browser_sso`: letting a
third-party relying party's redirect reach a sign-in page, the
`SameSite=Lax` OP cookie and what it costs, the 60-second PAR window),
[Public clients and loopback redirects](public-clients.md)
(`token_endpoint_auth_method: "none"`: when to register a client that holds no
secret, what such a registration is refused, the RFC 8252 §7.3 ephemeral-port
rule and why `localhost` and `127.0.0.1` are not interchangeable),
[Resource indicators](../api/resource-indicators.md)
(`allowed_resources`: the target services a client may mint tokens for, the
`resource` parameter on each grant, why a refresh cannot re-address a token,
and why such a token is refused by AXIAM's own endpoints),
[Dynamic client registration](dynamic-client-registration.md)
(`dynamic_registration`: letting an MCP client create itself over RFC 7591,
the three modes, the D3 audience interlock (which bounds the audiences such a
client may name, not its reach into AXIAM's own APIs),
the forced consent screen, and the ceiling, rate limit and sweeper that bound
it),
[Client ID metadata documents](client-id-metadata-documents.md)
(`cimd`: accepting a `client_id` that is a URL and fetching the registration
it names, the two interlocks that must be answered before it can be enabled,
the URL and document rules, the desktop and server-side profiles, and every
bound on an outbound fetch a stranger chooses the target of),
[Standard-lane OIDC parameters](oidc-authn-parameters.md)
(`authn_request_params`: making `prompt`, `max_age`, `acr_values` and
`id_token_hint` mean what they say, the two ACR values, why `max_age=0`
is handled as `prompt=login`; `axiam_idp_hint` and `default_idp`: starting a
sign-in at one identity provider),
[Tenant suspension](tenant-suspension.md) (what `Suspended` stops, what it
keeps, why the organization's own tenant cannot be suspended, and what lifting
it does not bring back),
[Internal AMQP queue signing](internal-queue-signing.md) (the signed envelope
on the mail and outbound queues, the upgrade drain, and the audit rows a
refused message leaves),
[API docs](../api/README.md).

All endpoints below require a bearer JWT (`Authorization: Bearer <token>`,
obtained via `POST /api/v1/auth/login`) except the bootstrap endpoint itself.
AXIAM's RBAC engine is **default-deny with deny-override**: a caller needs an
explicit permission grant (directly or via role/group) to perform any action,
and an explicit `effect: "deny"` grant refuses regardless of what else allows
it — at any depth of the resource hierarchy, and at equal specificity. See
[Deny grants](#deny-grants-effect-deny) below.

## First-run admin bootstrap

On a fresh deployment with zero admins, `POST /api/v1/admin/bootstrap` creates
the first super-admin user and seeds the default permission set and roles. The
endpoint is fail-closed (SECHRD-04): it is **always** refused unless the request
carries the valid, unconsumed one-time setup token — no admin can ever be
created without it, and no environment variable replaces it.

**The one-time setup token (always required).** On first boot (only when no
admin has ever been bootstrapped) `axiam-server` mints a single-use setup token
and logs it once at `info` level, as a `setup_token` field on this line:

```
AXIAM first-run bootstrap setup token minted. Use this token ONCE to
complete first-admin bootstrap (POST /api/v1/admin/bootstrap, `setup_token`
field) ...
```

Capture that token from the server logs and pass it in the bootstrap
request's `setup_token` field. It is consumed atomically on first successful
use — a replay of the same token is rejected. Only its hash is stored.

How to retrieve it:

- **Docker Compose:** `docker compose logs axiam-server` (or
  `docker logs <container>`). The repository's `scripts/first-boot-token.sh
  [container]` extracts it and is what `scripts/e2e-bootstrap.sh` uses.
- **Kubernetes:** `kubectl -n axiam logs deploy/axiam-server | scripts/first-boot-token.sh -`
  (add `--previous` if the pod has restarted).

**First-boot logs are secret until bootstrap completes.** Anyone who can read
that log line can create the first super-admin, so restrict log access
accordingly, and do not ship first-boot logs to a shared aggregator before
bootstrap has run. Once the token is consumed it is worthless.

**Optional additional restriction — `AXIAM_BOOTSTRAP_ADMIN_EMAIL`.** If this
environment variable is set (and non-empty) on the `axiam-server` process, the
bootstrap request's `email` field must **also** match it exactly, or the request
is rejected with `403`. It narrows who may bootstrap; it is **not** a
credential and never substitutes for the setup token — an address is not
secret. It is a deploy-time env var and is not part of the
[deployment guide's required-secrets table](../deployment/README.md#required-secrets--environment).

If the token is missing, invalid, unknown or already consumed, or the email
restriction is set and does not match, bootstrap is refused with `403`. The
token is checked first, and every one of these refusals carries the same
reason text, so a caller without the token can learn neither whether the email
restriction is set nor whether a guessed address is the configured one.

**Upgrading from a release before the 2026-11 security-audit fixes (SA-01).**
Those releases accepted a matching `AXIAM_BOOTSTRAP_ADMIN_EMAIL` as a
substitute for the token. A script, pipeline or runbook that bootstrapped by
email alone now gets `403` and must read the token from the first-boot log and
send it as `setup_token`. Setting the variable is no longer enough, and a
deployment that is already bootstrapped is unaffected. See also the
[upgrade notes](../deployment/README.md#sa-01--bootstrap-needs-the-setup-token-on-every-path).

### I lost the setup token

Only the token's SHA-256 hash is stored, so it cannot be printed back, and the
first-boot mint is a no-op once a token row exists — which used to leave one
recovery path: wipe the volume.

There is a subcommand for it:

```
axiam-server setup-token --remint
```

It deletes the stored hash, mints a fresh token and prints **the token and
nothing else to stdout**, so it can be piped and does not land in the container
log a second time. In Kubernetes, run it against the same configuration the
server uses:

```
kubectl -n axiam exec deploy/axiam-server -- axiam-server setup-token --remint
```

**It refuses, with exit code `2`, on any deployment that has been
bootstrapped** — that is, one with at least one `user` row, or one where a
setup token has already been redeemed. That gate is the whole security
argument: a token that could be re-minted after bootstrap would be a
credential reset with no authentication in front of it. Before bootstrap there
is nothing to authenticate and nothing yet to take over, which is exactly the
state an operator who lost the first-boot token is in. A refused call changes
nothing — the existing token, if any, keeps working. Exit code `0` means a
token was minted and printed; `1` means the command could not tell (bad
configuration, unreachable datastore).

If the deployment *has* been bootstrapped and you have lost the admin
credentials too, this is a password-reset problem, not a bootstrap one: use
`POST /api/v1/auth/reset`, or restore from a backup.

There is deliberately no `--print`: the plaintext is not stored, and storing it
so that it could be printed would be the wrong fix.

**Request:**

```
POST /api/v1/admin/bootstrap
{
  "org_id": "<uuid>",
  "tenant_id": "<uuid>",
  "email": "admin@example.com",
  "username": "admin",
  "password": "<strong password>",
  "setup_token": "<the one-time token from the first-boot log; always required>"
}
```

The organization and tenant referenced by `org_id`/`tenant_id` must already
exist (see **Creating an organization and tenant** below — bootstrapping a
brand-new deployment therefore means creating the org/tenant first via a
super-admin-privileged path appropriate to your environment, then bootstrapping
the tenant's first admin against them).

On success (`201`), no token is issued — log in via `POST
/api/v1/auth/login` with the new admin's credentials to obtain a session.
A later bootstrap call is refused `403` by the gate, because the first one
consumed the setup token; `409 Conflict` is answered only to the loser of two
requests racing with the same still-unconsumed token. Either way at most one
super-admin can ever be created via this endpoint, even under concurrent
first-run requests. To find out whether a deployment is bootstrapped, sign in
as the admin (as `scripts/e2e-bootstrap.sh` and `benchmarks/runner/seed.sh` do).

## Creating an organization and tenant

Organizations are top-level entities; tenants nest under an organization and
provide full data isolation (users, roles, permissions, resources are all
tenant-scoped).

To create an organization (restricted to a
[deployment operator](../deployment/README.md#deployment-operators): the account
created at bootstrap, or one listed in `AXIAM__DEPLOYMENT_OPERATORS`; an
organization's `super-admin` role alone is not enough), signed in to AXIAM
itself; a token issued to an application is refused:

```
POST /api/v1/organizations
{ "name": "Acme Corp", "slug": "acme", "metadata": {} }
```

To create a tenant under that organization:

```
POST /api/v1/organizations/{org_id}/tenants
{ "name": "Production", "slug": "prod", "metadata": {} }
```

A tenant's `metadata` is free-form JSON for your own use, with one reserved
key: `orphan_purge` is refused (`422`, `reserved_metadata_key`) on create and
update. It once marked the claim row of an orphan purge; the server now
recognises that row by what no API writes (the nil organization id and an
`orphan-purge-<id>` slug), so a tenant's metadata can never change how its data
is purged.

Creating a tenant automatically seeds its default permission registry so RBAC
works immediately — you do not need to manually create the baseline
permission set before assigning roles in a new tenant.

## Deleting a tenant: export its audit trail first

Everything inside a tenant is tenant-scoped, and `audit_log` is no exception —
the rows recording what happened inside a tenant carry its id and go when it
goes. The server therefore refuses to delete a tenant whose audit trail has not
just been exported (threat T-118):

```
POST /api/v1/organizations/{org_id}/tenants/{tenant_id}/audit-export
```

The response is `application/x-ndjson`: one audit entry per line, newest first,
then a final **manifest** line —

```json
{"axiam_export":"tenant_audit","tenant_id":"…","exported_by":"…",
 "exported_through":"2026-08-28T12:00:00Z","record_count":41,
 "digest":"sha256:…","receipt_id":"…","receipt_valid_for_hours":6}
```

`digest` is a SHA-256 over the entry lines before it, so re-hashing an archived
file proves it is the export the receipt describes. Redirect the body to a file
and put that file wherever your retention obligations say it goes:

```sh
curl -fsS -X POST -H "Authorization: Bearer $TOKEN" \
    "$AXIAM/api/v1/organizations/$ORG/tenants/$TENANT/audit-export" \
    -o "audit-$TENANT.ndjson"
```

Then, **within six hours**:

```
DELETE /api/v1/organizations/{org_id}/tenants/{tenant_id}
```

Outside that window — or with no export at all — the delete answers `409` and
changes nothing. So does a receipt whose `exported_through` is later than the
receipt itself, which no export writes (an export starts before its receipt);
export again. Only the server writes receipts: the AMQP audit ingestion refuses
every `tenants.*` and `gdpr.*` action (#637). There is no override parameter and the window is not
configurable: an export taken last quarter is not evidence that anyone thought
about *this* deletion.

The organization's own scope tenant is not deleted this way: it holds every
organization principal, so the route answers `409` for it, export or not. It
ends with the organization, through `DELETE /api/v1/organizations/{org_id}`
once no other tenant is live; from the moment that delete starts until it
finishes or fails, no tenant can be created in the organization (`409`), and
a revoked or deleted mTLS trust anchor (an organization CA or a tenant signing
CA) leaves the serving replica's listener at once, as revoking any anchor CA
does, and the other replicas' as soon as they are told over AMQP, or at their
next periodic read ([mTLS trust anchors](../pki/README.md#every-replica-follows)).

Two permissions are involved: `tenants:export_audit` for the export and
`tenants:delete` for the deletion. A role that has the second and not the first
cannot delete a tenant at all, so grant both together.

What this does and does not give you: it proves a named principal asked the
server for the whole trail minutes before the deletion, and it records that
twice — once as the receipt inside the tenant, and once as a
`tenants.deleted` entry in the **system** audit log (`GET
/api/v1/audit-logs/system`), which survives the tenant and names the receipt
that authorised it. It cannot prove you kept the file. Streaming the export to
`/dev/null` is possible and is exactly as deliberate an act as it looks.

#### Who reads the system audit log

The system audit log is the deployment-wide partition of entries that belong
to no tenant: requests the server could not attribute to one (a SCIM
provisioning call, a request with a refused or expired token, unauthenticated
OAuth2 and SAML traffic), and the `tenants.deleted` / `tenants.purged` records
of deleted tenants. Since SA-02 (security audit 2026-11-14, N1) it is read
**per organization**:

- `GET /api/v1/audit-logs/system` requires `audit_logs:list_system` **and** a
  caller whose own record lives in the organization's scope tenant and whose
  roles are not restricted to particular tenants of it (see
  [organization scope](organization-scope.md#restricting-an-organization-user-to-some-tenants)).
  A tenant administrator, and an organization account whose role assignments
  name a `tenant_scope`, are refused `403` whatever their roles hold; the admin
  console does not draw the System tab for either.
- It returns only the entries whose recorded `organization_id` is the
  caller's organization. The server records it on a new entry only when it can
  resolve it with certainty: the deleted tenant's organization for
  `tenants.deleted` and `tenants.purged`; the provisioning token's tenant for a
  SCIM call; an organization (`/api/v1/organizations/{org_id}/…`) or tenant
  (`/saml/v2/{tenant_id}/…`, `/t/{tenant_id}/…`) the request's path names and
  that exists. An entry whose organization cannot be resolved — a request that
  names none (`/oauth2/token?tenant_id=…`, `/api/v1/users` without a token), one
  naming an organization or tenant that does not exist, an orphaned tenant's
  purge — records none and is returned to **nobody** through this endpoint.
- The organization of a request entry is looked up **after** the response has
  been sent, by the audit writer, never while the client waits (review SR4-3):
  how long a response takes says nothing about whether the organization or
  tenant its path names exists. An entry the writer could not take at all (its
  queue full, so the entry went straight to the dead-letter file) is recorded
  before that lookup and carries no organization; replayed, it is returned to
  nobody.
- The lookup is bounded: at most 128 datastore reads run at once, and the
  writer waits at most 5 seconds for each answer. An entry served while all 128
  are in flight (one already in the writer's memory still records its
  organization), or whose lookup did not answer within 5 seconds, records no
  organization and is returned to nobody. Under load, then, an entry missing
  from this endpoint does not prove that no such request arrived.
- Entries written **before** this change record no organization, so they are
  no longer returned by this endpoint. They are not modified or deleted (the
  audit log is append-only; nothing is backfilled) and stay in the datastore
  until the retention sweep removes them.

The admin UI does this for you: confirming **Delete Tenant** downloads the
trail to your browser and then deletes.

### What the deletion does, and when the data is gone

A tenant deletion is **tombstone, then purge** (#523; GDPR Art. 17):

1. **In the request**, before the `204`: the tenant's sessions are revoked
   (and published to the revocation feed when it is on) and its OAuth2 refresh
   tokens are revoked, and so are its certificates and its signing CAs, which
   go on their issuers' revocation lists (a `vault_pki` leaf is forwarded to
   Vault); then the tenant is marked deleted. From that moment it
   is gone from every read — `GET`, the organization's tenant list, sign-in,
   token issuance, refresh — so its users' last sessions cannot refresh and
   their access tokens fail the per-request session check. Its directory, SAML,
   SSF, CIBA and SCIM configuration is removed in the same transaction, so no
   background job works for it any more. The response is still `204`.
2. **On the cleanup interval** (`cleanup_interval_secs`, 5 minutes by
   default), the `tenant_purge` sweep removes every row of every
   tenant-scoped table — users and their credentials, sessions and grants,
   OAuth2 clients, federation and e-mail configuration, webhooks, expired
   certificates and CA material, roles, groups, permissions, resources,
   consents, and the tenant's own audit entries the export above holds — in the
   order the GDPR user erasure uses, and removes the tenant record last. Audit
   entries written **after** the export's `exported_through` — the receipt,
   anything between the export and the delete, the deletion's own
   revocations, refusals until the purge — are in no export, so they are
   kept under the tenant id until the audit retention window
   (`AXIAM__AUDIT_RETENTION_DAYS`) removes them, like any other entry (#602).
   A revoked certificate or CA is **kept** (its `metadata` and a CA's sealed key
   cleared) until eight days after it expires, because its issuer's revocation
   list is read from it: removing it would make it valid again to every relying
   party outside AXIAM, and the list keeps an expired entry for up to its
   `nextUpdate` interval (at most seven days) plus a day of margin for clock
   skew. The same sweep removes it then (in a live tenant the `certificate_retention`
   job, listed on `GET /health/jobs`, deletes certificate rows by the same rule).
   It then writes a
   `tenants.purged` entry to the system audit log, beside `tenants.deleted`
   (which records the export's `exported_through` as `audit_exported_through`),
   with the number of audit entries deleted and kept; neither entry is ever
   purged. The sweep is listed on `GET /health/jobs`: alert on
   it there, as on the GDPR erasure sweep.

Until the purge has run, the deleted tenant's **slug stays taken**: creating a
tenant with the same slug answers `409`. Wait one cleanup interval and retry.

The tenant's access tokens stop working with the deletion, a service account's
and an OAuth2 client's included: REST and gRPC both read the tenant on every
request and refuse a token whose tenant is no longer stored, whatever
`AXIAM__GRPC__STRICT_REVOCATION` says. The purge removes the accounts
themselves. A service that verifies tokens offline, without asking AXIAM, still
accepts one until it expires (15 minutes by default).

**Upgrading from a version before #523.** Earlier versions removed only the
tenant record and left the rest. On its first run after the upgrade, and once
a day after that, the sweep also finds rows whose tenant no longer exists and
purges them — except their audit entries, which no export receipt covers and
which the audit retention window (`AXIAM__AUDIT_RETENTION_DAYS`) governs. Each
such tenant gets a `tenants.purged` system entry with `metadata.orphan: true`.

## Creating users

To create a user in your tenant (requires the `users:create` permission):

```
POST /api/v1/users
{ "username": "jdoe", "email": "jdoe@example.com", "password": "<strong password>", "metadata": {} }
```

Passwords must satisfy a minimum complexity policy (at least 8 characters)
enforced at creation time; the tenant's full password policy (HIBP breach
check, history) is enforced separately at login. Creating a user also
atomically records a `terms_of_service` consent row (GDPR Art. 7 proof of
consent) — user creation fails closed if the consent record cannot be
written, so a user can never exist without a consent record.

## Defining roles and permissions

Roles are named collections of permissions; permissions represent an action
(optionally scoped to specific resources via scopes). To create a role:

```
POST /api/v1/roles
{ "name": "billing-admin", "description": "Manage billing settings", "is_global": false }
```

To create a permission:

```
POST /api/v1/permissions
{ "action": "billing:manage", "description": "Manage billing configuration" }
```

To grant a permission to a role (optionally narrowed to specific scopes via
`scope_ids`):

```
POST /api/v1/roles/{role_id}/permissions
{ "permission_id": "<uuid>", "scope_ids": [] }
```

An empty `scope_ids` is a **wildcard**: the grant covers the whole resource,
every scope on it, and every scope of every descendant.

### Scopes inherit down the resource hierarchy

A scope belongs to exactly one resource, so a scope on a parent and a scope on
its child are always different records — even when they share a name, and the
auto-seeded name embeds the resource id precisely so they usually do not.

A grant naming a scope constrains **the resource that scope lives on**, and is
inherited whole below it:

* On the scope's own resource, only that scope is granted. A grant on
  `billing` does not reach `payroll` beside it.
* On any **descendant** resource, the grant applies to every scope there. There
  is no per-scope constraint below the level the scope was written at, because
  there is nothing to match it against — the descendant's scopes are different
  records.
* A scope name asked for at a resource that does not define it resolves against
  that resource's ancestors, nearest first. Only a name found nowhere in the
  lineage is refused.
* A scope on an **unrelated** resource grants nothing here. Inheritance follows
  the hierarchy; it is not "any scope I do not recognise imposes no limit".

Denies inherit by exactly the same rule, which is what makes a scoped deny on a
parent an effective way to carve a subtree out of a broad grant.

> **Upgrade note.** Up to and including `1.0.0-beta08`, a grant naming a scope
> matched only that exact scope record, so it reached no descendant resource at
> all — a scoped grant on a parent granted nothing below it, and a check naming
> a scope the resource inherited was refused with "scope not found on resource".
> Grants written under that behaviour become effective further down the tree on
> upgrade. Review any grant with a non-empty `scope_ids` whose role is assigned
> at or above a branch point.

There are two independent ways for a grant to reach every resource, and it is
worth being precise about which one you are using:

* **The assignment names no resource.** It is tenant-wide — every resource in
  the tenant, at every depth. This is what you get by assigning a role to a
  user or group without picking a resource.
* **The role carries `is_global`.** It applies everywhere *however* it is
  assigned, including when the assignment does name a resource.

An assignment that **does** name a resource reaches that resource and cascades
to its descendants in the hierarchy, unless a deny overrides it — or unless the
assignment was made with `inherit: false`, which stops it at that resource (see
[Stopping an assignment at its resource](#stopping-an-assignment-at-its-resource-inherit-false)).

> **Upgrade note.** Up to and including `1.0.0-beta08`, an assignment naming no
> resource granted nothing at all unless the role also carried `is_global` — the
> write succeeded and the grant was inert. Assignments in that state become live
> tenant-wide grants on upgrade. Review them before upgrading:
> `GET /api/v1/roles/{role_id}/users` and `GET /api/v1/roles/{role_id}/groups`
> report each assignment's `resource_id`, and a `null` there is one of them.

### Deny grants (`effect: "deny"`)

A grant carries an `effect`, which is `"allow"` when omitted. Every grant
written before this existed, and every request that sends no `effect`, means
allow — so nothing changed for existing configurations.

```
POST /api/v1/roles/{role_id}/permissions
{ "permission_id": "<uuid>", "scope_ids": [], "effect": "deny" }
```

**A deny beats every allow.** Not "the most specific rule wins", not "the
nearest ancestor wins" — a matching deny refuses at any depth of the resource
hierarchy and at equal specificity. The precedence table and the reasoning for
choosing deny-override over most-specific-wins are in
[`claude_dev/deny-override-design.md`](../../claude_dev/deny-override-design.md).

Two consequences worth planning around before you write one:

- **A deny cannot be out-granted.** Adding an allow at a deeper resource, a
  more specific scope, or a higher-privileged role will *not* restore access.
  The only way back is to remove the deny. This is the property that makes a
  deny useful for "this contractor may never touch payroll, whatever else they
  are given" — and the same property makes an over-broad deny quietly
  unfixable from the direction most admins will try first.
- **The refusal is distinguishable.** A denied caller gets
  `reason_code: "denied_by_rule"` rather than `"no_grant"`. Both are a 403, but
  they mean opposite things to the person on the other end — *an admin already
  decided* versus *ask an admin for access* — so a UI that collapses them sends
  people to raise tickets that will be refused.

## Assigning roles

To assign a role directly to a user (optionally scoped to a specific
resource via `resource_id`; omit for a tenant-wide/global assignment):

```
POST /api/v1/roles/{role_id}/users
{ "user_id": "<uuid>", "resource_id": null }
```

To assign a role to a group instead — every member of the group inherits the
role:

```
POST /api/v1/roles/{role_id}/groups
{ "group_id": "<uuid>", "resource_id": null }
```

Groups themselves are created via `POST /api/v1/groups` and populated via
`POST /api/v1/groups/{group_id}/members`. Assigning a role to a group is the
recommended pattern for managing access for a team rather than granting
roles to individual users one at a time.

### Stopping an assignment at its resource (`inherit: false`)

A resource-scoped assignment reaches its resource and every descendant. Send
`inherit: false` to make it reach **that resource only** — "here and no
further" — on any of the three assign routes:

```
POST /api/v1/roles/{role_id}/users
{ "user_id": "<uuid>", "resource_id": "<building>", "inherit": false }
```

The flag belongs to the assignment, not to the role's grants, so it stops
allows and denies alike. With `/fleet` → `/fleet/decommissioned` →
`/fleet/decommissioned/unit-7`:

| Assignments | `/fleet` | `unit-7` |
|---|---|---|
| allow on `/fleet`, `inherit: false` | allowed | `no_grant` — the allow stops at `/fleet` |
| deny on `/fleet`, `inherit: false`; allow on `/fleet`, inheritable | `denied_by_rule` | allowed — the deny stops at `/fleet` |
| allow on `unit-7`, `inherit: false` | `no_grant` | allowed — the node itself is always in scope |

Precedence is unchanged: whatever assignments reach a resource are evaluated
under deny-override exactly as before, so a non-inheritable allow below an
inheritable deny is still denied. What changes is only which assignments reach
it.

- **Omitted, or `true`, is today's behaviour.** Every assignment written before
  the field existed reads back as `inherit: true`, and every client that does
  not send it keeps getting a cascading assignment.
- **Two requests are refused with 400**, because the flag would be stored and
  then ignored: `inherit: false` with no `resource_id` (a tenant-wide
  assignment has no resource to stop at), and `inherit: false` for a role with
  `is_global: true` (a global role applies everywhere by definition). Making a
  role global *after* assigning it non-inheritably widens that assignment to
  everywhere, as it widens every other assignment of the role. The server does
  not refuse that — it is what `is_global` means — but the admin console asks
  first: saving a role as global while it has non-inheritable assignments
  opens a confirmation that names them and says they will apply everywhere.
- **The flag is part of the assignment.** A subject holds a given role at most
  once, so there is no update: to change it, unassign
  (`DELETE .../users/{user_id}?resource_id=<uuid>`) and assign again. Both
  calls flush the subject's cached decisions. Note which way the change moves
  access: `false` on an allow narrows it, but `false` on a **deny** widens it,
  because the descendants the deny used to reach are no longer denied.
- **The listings show it.** Every assignment listing —
  `GET /api/v1/roles/{role_id}/users|groups|service-accounts`,
  `GET /api/v1/users/{user_id}/roles`, `GET /api/v1/groups/{group_id}/roles`,
  `GET /api/v1/service-accounts/{id}/roles` — carries `inherit` beside
  `resource_id`.
- **In the admin console.** Every assign dialog — *Assign User*, *Assign
  Group* and *Assign Service Account* on a role, and *Assign Role* on a user or
  a group — offers **Also applies to the resource's descendants**, checked by
  default, once a resource is chosen for a role that is not global; it is not
  shown anywhere the server would refuse `inherit: false`. A non-inheritable
  assignment is badged **This resource only** in the role's and the group's
  listings. **Stop here** / **Include descendants** beside a resource-scoped
  row changes the flag after a confirmation that names the effect: it is the
  same unassign and assign, and between the two the subject does not hold the
  role. If the second call is refused the console assigns the old one again
  and says so; if even that fails, it says the subject no longer holds the
  role rather than leaving it to be discovered.

### An account that may not act is refused

A check about a user who is `Locked`, `Inactive`, `Deleted` or `Anonymized`, or
about a service account that is not `Active`, is denied whatever roles the
account holds (since 1.9.0). This holds for REST, gRPC and AMQP checks, for UMA
tickets, and whoever asks: the caller's own token need not be the subject's. The
answer is an ordinary refusal with `reason_code` `no_grant`. The roles stay
assigned, so an account made active again has them back.

Two states are **not** a refusal: a user who has not verified the address yet
(`PendingVerification`), and the temporary lockout after wrong passwords, which
stops a sign-in and nothing else. A stranger who types a wrong password often
enough must not be able to take a person's access away.

### Service accounts hold roles too

A service account is a principal like any other: the authorization engine
applies RBAC to a machine identity exactly as it does to a person, and takes no
"is this a machine" flag to branch on. The permissions carried by a
client-credentials access token are the ones assigned here.

```
POST   /api/v1/roles/{role_id}/service-accounts
{ "service_account_id": "<uuid>", "resource_id": null }

DELETE /api/v1/roles/{role_id}/service-accounts/{service_account_id}[?resource_id=<uuid>]
GET    /api/v1/roles/{role_id}/service-accounts
GET    /api/v1/service-accounts/{service_account_id}/roles
```

An unassign removes one assignment: the one on the resource it names, or the
tenant-wide one when it names none. If the subject does not hold the role there,
the answer is `404` and nothing was removed. Through 1.7 it was `204`, so a script
that forgot `resource_id` took access for removed that was still there. The same
holds for `/users/{id}` and `/groups/{id}`.

Group membership works the same way, and is the right shape for a fleet: put
every device's service account in one group, assign the role to the group, and
the fleet is granted and revoked as one thing rather than one edge per device.

```
POST   /api/v1/groups/{group_id}/service-accounts
{ "service_account_id": "<uuid>" }

DELETE /api/v1/groups/{group_id}/service-accounts/{service_account_id}
GET    /api/v1/groups/{group_id}/service-accounts
GET    /api/v1/service-accounts/{service_account_id}/groups
```

Both are gated by the same permissions as their user equivalents —
`roles:assign` / `roles:unassign` / `roles:get` and `groups:add_member` /
`groups:remove_member` / `groups:list_members`. Which table a principal's record
lives in is not a different administrative act, and a separate permission would
let a deployment hand out `roles:assign` believing machine grants were gated
apart from it.

`GET /api/v1/service-accounts/{id}/roles` returns direct **and**
group-inherited assignments, each with the resource scope of the grant, which is
what the revoke call needs: omitting `resource_id` removes the *global*
assignment specifically, not every assignment of that role.

In the admin UI: **Roles → (a role) → Assignments → Service accounts**, and
**Groups → (a group) → Service Accounts**.

## Lifetime, sign-in, notification and certificate settings

The organization sets these and a tenant may override them, only tightening. The
`AXIAM__AUTH__*` values of the deployment are the ceiling: a setting shortens
them, never lengthens them.

An organization that has saved no settings gets the deployment's values for the
lifetimes and the grace period, and the settings API and the console show them.
Saved settings are all stored at once: the first-run bootstrap writes them, and
so does saving the settings form. From then on the organization keeps what is
stored, so a deployment value raised later does not reach it until somebody
saves the new value. A lowered one applies at once.

Earlier releases stored the built-in lifetimes at the first-run bootstrap. Once,
at the upgrade to 1.10.0, an organization whose settings were never saved again
and still hold exactly 900 s, 30 days, 300 s and 24 h takes the deployment's
values where they are higher; a lower deployment value bounds them anyway. The
OPAQUE choice and every other setting stay as they are. A value somebody chose
in the only save, equal to all four built-in ones, cannot be told apart and is
raised too.

| Setting | Effect | Ceiling |
|---|---|---|
| `access_token_lifetime_secs` | Lifetime of new access tokens (every sign-in and grant) | `AXIAM__AUTH__ACCESS_TOKEN_LIFETIME_SECS` (default 900) |
| `refresh_token_lifetime_secs` | Lifetime of new refresh tokens, sessions and their cookies | `AXIAM__AUTH__REFRESH_TOKEN_LIFETIME_SECS` (default 2592000) |
| `mfa_challenge_lifetime_secs` | MFA challenges, MFA setup tokens and WebAuthn ceremonies | `AXIAM__AUTH__MFA_CHALLENGE_LIFETIME_SECS` (default 300) |
| `email_verification_required` | `false`: password sign-in no longer refuses an unverified account | none |
| `email_verification_grace_period_hours` | How long an unverified account may sign in with a password (`0`: no grace) | `AXIAM__AUTH__EMAIL_VERIFICATION_GRACE_PERIOD_HOURS` (default 24) |
| `admin_notifications_enabled` | `false`: no notification-rule mail for the tenant | none |
| `default_cert_validity_days` | Validity of a leaf certificate or SAML IdP credential requested without `validity_days` | the cap |
| `max_cert_validity_days` | Longest validity of a leaf certificate or SAML IdP credential | the tenant's `max_certificate_validity_days` metadata key (365 when unset, at most 825); 730 for a SAML IdP credential |

A lifetime below 60 seconds is raised to 60, and `0` means the deployment's
value. Tokens already issued keep their lifetime. A replica sees a changed
setting within `AXIAM__DB__RECORD_CACHE_TTL_SECS` (default 5 seconds). If a
tenant's settings cannot be read, the last values read apply, else the
deployment's; certificate issuance is refused instead.

## Which acts raise a notification

For a REST request the route the server matched decides the event, not the path
as the client spelled it.

- **`login_failure`** is a refused credential: password, OPAQUE `login/finish`,
  TOTP, passkey or security key, client certificate (`/auth/device`), a federated
  return or handoff, the native provider ID token grant, and gRPC
  `ValidateCredentials`. A first step (a password that still owes MFA, an OPAQUE
  or WebAuthn `start`) is none, and a request refused before the server knows its
  tenant reaches no rule. A failed `client_credentials` request concerns a
  client, not a person, and raises none.
- With OPAQUE a wrong password usually fails in the client, which then sends no
  `login/finish`: there is no failure to report. The attempt still counts toward
  the lockout, so **`account_locked`** fires.
- **`role_assigned`** and **`role_unassigned`** cover role grants to users, groups
  and service accounts and every change of group membership, over REST and SCIM.
  Deleting a group or role raises neither.
- **`user_created`**, **`user_updated`** and **`user_deleted`** cover the REST and
  SCIM user writes; a SCIM deactivation (`active: false`) is `user_updated`, as
  over REST.
- **`mfa_enrollment_changed`** covers a TOTP enrolment, a passkey or security key
  registered, a factor removed and an MFA reset. It also covers the two acts that
  take the factors of a person away with something else: the "this wasn't me" link
  after an address change, and linking an account to the directory, which deletes
  its passkeys. Both raise it only if there was a factor to remove, and the unlock
  after such a report raises it only if it still finds a factor.
- **`audit_signing_failed`** is not an act: the server tells of it when the
  [audit log](../deployment/README.md#signed-audit-log) has not been signed for
  30 minutes, and once a day while that lasts.
- Writes that do not pass through REST or SCIM (directory synchronization,
  federation group mapping) raise no event.
- **Known gaps.** Three changes of accounts raise no event. Read the audit log for
  them, or the directory and the identity provider they come from:
  - an account created at the first federated or directory sign-in (no `user_created`);
  - an account created or disabled by directory synchronization;
  - the final deletion at the end of an erasure (no `user_deleted`).
- A row the audit store refused is still offered to the rules (it goes to the
  dead-letter file), so a mail can name an event the audit log does not hold.

## Being told that an account is locked

When failed attempts lock an account, AXIAM writes one row to the audit trail:
action `login.account_locked_out`, outcome `Denied`, the account as actor and
resource, and `metadata.locked_until`. A notification rule for **Account locked**
(`account_locked`) mails its recipients for that row. Attempts on an account that
is locked already add nothing; a lock that ran out and is set again is a new one.
The person signing in is still answered as for a wrong password.

- With OPAQUE, an attempt is counted before AXIAM knows whether the password was
  right, and a right one takes the lock back. Such a lockout is recorded about two
  minutes later, once it stands.
- An account locked by hand (status `Locked`) or after a
  [reported address change](account-lock-reports.md) is not a lockout; the rule does
  not mail for it.
- The mails are limited by the rule's window, as for every event: further lockouts
  of the tenant within it are counted in the next mail.

## Password disabled after 100 failed attempts

Failed password attempts are also counted across lockouts. The hundredth in a row
disables the password: it is answered as a wrong one, over REST, OPAQUE and gRPC,
until a new password is written (a password reset by mail, or a SCIM password
write) or an administrator with `users:admin` unlocks the account
(`POST /api/v1/users/{user_id}/unlock`). Each of these, and a sign-in with the
password, starts the count again. Unlock only for a person you have identified:
the old password then works again, and so does guessing it.
Passkeys and sign-in through a provider are not affected. AXIAM writes `login.password_disabled` to the audit log, which
**Account locked** rules mail, and mails the owner's verified address. Directory
accounts are not counted: their lockout is the directory's.

**If it happens to your only administrator**, and there is no passkey, no linked
provider and no working mail, the operator lifts it in the database. Look up the
account, then clear the count and the temporary lock:

```sql
SELECT id, tenant_id, username FROM user WHERE username = '<name>';
UPDATE type::record('user', '<id>')
    SET password_failures = 0, failed_login_attempts = 0, locked_until = NONE;
```

[Rows that rekey cannot rewrite](../deployment/README.md#rows-that-rekey-cannot-rewrite), step 3, shows how to run a
statement. Then register a passkey for that account, or set up mail and verify its
address, so that the next time needs no database access.

## Lockout while OPAQUE is optional

Under `opaque_mode: optional`, **one mistyped password counts as two failed
attempts** for a user who has an OPAQUE record. The browser first runs the
OPAQUE exchange, which counts as one attempt until the right password takes it
back. When that fails it tries password sign-in, because a user without a record
gets the same answer, and the server counts the wrong password there as well. A
right password costs nothing. A user without a record is charged once per typo,
and so is everyone under `required` or `disabled`, where there is only one way
to sign in.

This is deliberate. OPAQUE hides the password from the server, so the server
cannot tell the same typo sent twice from two different guesses. Counting both
as one would give an attacker a second guess for every attempt.

So with `max_failed_login_attempts` at 5, a user with a record is locked out by
the third typo in a row, not by the fifth. If that is too strict while the
tenant runs under `optional`:

- raise `max_failed_login_attempts`, up to double the number of typos you want
  to allow. A tenant can only tighten what its organization sets, so raise it on
  the organization first. Someone who guesses over password sign-in alone gets
  the higher number as well;
- move to `required` once every user has a record, and set the threshold back.

### After a change of `opaque_ksf`

`login/start` answers every account and every unknown name alike, with one
exception. A record made before the tenant changed `opaque_ksf` keeps naming the
parameters it was made with, because its owner cannot sign in without them, while
all other answers name the current ones. Until that user sets a password again,
the answer shows that the account exists. After such a change, ask users to set
their password again.

## Changing a webhook's secret

`PUT /api/v1/webhooks/{id}` with a new `secret` signs with it from the next
delivery on. The secret it replaces keeps signing **beside** it for a grace
window, so that the receiver can be changed afterwards without losing a
delivery:

```bash
curl -X PUT "https://id.example.com/api/v1/webhooks/$WEBHOOK_ID" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"secret": "'"$NEW_SECRET"'", "secret_grace_secs": 86400}'
```

- `secret_grace_secs` is 0 to 604800 (seven days); a day when left out. Without
  `secret` it is a `400`.
- `previous_secret_expires_at` in the answer, and in every read of the webhook,
  says until when the replaced secret signs; `null` when none does.
- One replaced secret is kept. A second change inside the window drops the
  oldest one.
- Repeating the request with the secret that is already set changes nothing, the
  window included, unless it says `"secret_grace_secs": 0`.
- **Use `"secret_grace_secs": 0` when the old secret has leaked and the receiver
  holding it is no longer trusted.** A receiver that already moved to the new
  secret is not affected by the window: it ignores what the old one signed.
- **To end an open window early**, send the current secret again with
  `"secret_grace_secs": 0`. The old secret stops signing with the next delivery,
  and the current one stays.

The audit row of a request that changed the secret carries `secret_rotated: true`
and `grace_secs`; that of one that ended a window early, `previous_secret_ended:
true`.
Replaced secrets are stored encrypted, as the current one is, and deleted by the
`webhook_previous_secret` sweep (`GET /health/jobs`) after the window.

Header format and verification:
[webhooks on the documentation site](https://ilpanich.github.io/axiam/#/docs/webhooks).

## Rows ingested over AMQP are marked

Audit events reach the log two ways: the server writes its own rows, and
external services publish signed events to `axiam.audit.events`. An event for a
suspended or deleted tenant (or one whose tenant cannot be read) is not
appended: it is dead-lettered to `axiam.audit.events.dlq`, where it stays until
an operator [removes it](../deployment/README.md#messages-the-server-refused).
The consumer
stamps every row it persists from the second path with
`metadata.ingested_via = "amqp"`. It writes the stamp after the producer's
metadata is merged, so a producer cannot supply, change or clear it; metadata
that is not a JSON object is kept under `producer_metadata` beside the stamp.
The server's own rows never carry the key. The stamp starts with release 1.1.2:
rows ingested over AMQP before the upgrade carry none, so an unstamped row is
server-written only if it was written after the upgrade. (`metadata.source` is a different,
older key that some server writers use for other meanings, such as `directory`
or `scim`; do not filter on it for provenance.)

The console shows an `AMQP` badge on such a row, and the tenant audit export
carries the field with the rest of the metadata.

What this means for the forgery residual: a producer holds the tenant's signing
subkey, and every action outside the server's reserved namespaces (`tenants.*`,
`gdpr.*`) is the producer's to write. Before the stamp, a reviewer could not tell
a producer's `network_segment.created` from the server's own. With it they can:
a row written after the upgrade without `ingested_via` was written by the
server, a row with it was *reported* over AMQP. A row without the stamp that
predates the upgrade says nothing either way: ingestion did not mark it. The stamp records how the row arrived; it does not vouch
for its content, and a stamped row is not thereby wrong.

## Audit actions of the network write gate

A write that touches the reserved `network:` permissions is decided by the
network write gate, and both outcomes are audited under the actions below. A
refusal is a `denied` row written by the gate (`network_role.assign_refused`,
`network_role.unassign_refused`, `network_role.grant_refused`,
`network_role.write_refused`, `certificate_binding.refused`, …). A write the
gate cleared and that landed is a `success` row, written once, after the write:

| Action | Written when | Members of the row |
|---|---|---|
| `network_role.assigned` | a role carrying a `network:` permission is assigned to a user or service account (a group cannot hold such a role: the assignment is refused, so no row names a group) | role id and name, grantee (kind, id), node (the node the gate decided at: `/network`'s id for a tenant-wide assignment and for every assignment of a global role), `inherit`, the role's `network:` permissions (action, effect, scopes) |
| `network_role.unassigned` | such a role is unassigned — by an administrator, or by the erasure of the grantee's account, which writes one row per network role it removes (system actor; a *network role* is one carrying at least one `network:` grant, allow or deny; the row adds `reason: "account_erasure"`, and the grantee id is cleared when the account is anonymized, like every `network_role.assigned` row naming it) | role id and name, grantee, node, the role's `network:` permissions |
| `network_role.granted` | a `network:` permission is granted to a role | role id and name, the permission (action, id, effect, scopes) |
| `network_role.revoked` | a `network:` permission is revoked from a role | role id and name, the permission (action, id, the effect that was removed) |
| `network_role.deleted` | a role carrying a `network:` permission (allow or deny) is deleted | role id and name, the role's `network:` permissions (action, effect, scopes) as the gate read them |
| `network_role.permission_revoked_by_reconcile` | the boot-time reconcile takes a `network:` permission back from a seeded `super-admin` or `admin` role that the seeding rule withholds it from (system actor, not a writer) | `resource_id` is the role's id; role name, the permission (action, id), the reason |
| `certificate_binding.bound` | a certificate is bound to a service account | certificate id, service account id and `nodes` (the nodes at which the gate required `network:grant`) — never the certificate itself |

The row's `actor_id` is the writer. A write that touches no `network:`
permission (a role with no `network:` grant that is deleted included), and a role update, leaves none of these rows (the request
row of the route still records them). If the row cannot be appended, the error
is logged and the write stands.

The row describes the role and its `network:` permissions as the gate read
them when it decided, not as they are after the write, so a role renamed,
regranted or deleted in between is still named as it was cleared. The write
and its row run together, and a client that disconnects once the write has
landed does not stop the row (1.1.2, #726), nor the write's decision-cache
flush, which runs with them (#775). An orderly stop (`SIGTERM`) that comes
while they run waits for them within its budget (#776). The route's generic
request row is not covered by that and can still be lost with the connection.

## Authorization decision cache (optional, D7)

AXIAM can cache effective-permission decisions per tenant to cut the 3–4
SurrealDB round-trips each authorization check would otherwise make. It is
**on by default since v1.4** (it was off before) and controlled entirely by
configuration — it changes performance, never the decision an endpoint
returns, within the bounded revocation window described below.

| Env var | Default | Meaning |
| --- | --- | --- |
| `AXIAM__AUTHZ__DECISION_CACHE_ENABLED` | `true` | Master switch. When `false`, the authorization path is byte-for-byte identical to a build without the cache. |
| `AXIAM__AUTHZ__DECISION_CACHE_TTL_SECS` | `5` | Time-to-live for a cached decision, in seconds. Also the **bound on worst-case revocation latency** if an invalidation event is ever missed (see below). Keep it short. |
| `AXIAM__AUTHZ__DECISION_CACHE_MAX_ENTRIES` | `10000` | Maximum cached decisions retained **per tenant** before FIFO eviction (memory bound: an action or scope is at most 256 bytes, so a full tenant stays in the low megabytes). Expired entries are released once a minute. |
| `AXIAM__AUTHZ__DECISION_CACHE_BROADCAST_ENABLED` | `false` | Fan invalidations out to **every replica** over RabbitMQ (§4.2). Requires the master switch above. See [below](#cross-replica-invalidation-optional-42). |
| `AXIAM__AUTHZ__DECISION_CACHE_BROADCAST_SKEW_SECS` | `30` | How far the clocks of the replicas may differ. An invalidation outside it is applied too, with a warning in the log; a heartbeat outside it does not count. Only used when the broadcast channel is on. |

The cache key is `(tenant, subject, resource, action, scope)` and it stores the
**full** decision — an allow, or a deny *with its exact reason* — so a cache
hit is indistinguishable from a fresh evaluation.

### Why it is safe: immediate invalidation on revocation

AXIAM's RBAC is **default-deny with deny-override**. The two staleness
directions are asymmetric:

- A **stale deny** is harmless — it only forces a redundant re-check; the
  subject is briefly under-privileged, never over-privileged.
- A **stale allow** is the dangerous case — a subject keeping access they no
  longer have. Two mutations produce it: revoking something that allowed, and
  **adding a grant whose effect is `deny`**. The second only became possible
  when deny-override shipped, and it is an *addition* — so "additions widen,
  and widening is safe to leave stale" is no longer a valid shortcut. Every
  grant mutation flushes the tenant regardless of its effect.

So the cache is not left to expire on its own for security. Every mutation that
can narrow access **invalidates the affected cache entries immediately**, wired
directly into the mutation handlers:

| Mutation | Invalidation |
| --- | --- |
| Unassign role from user; remove user from group; delete user or service account | Targeted — that one subject |
| Change the status of a user or service account: over REST or SCIM, by the directory sync, an account-lock report, an unlock, an erasure request or its cancellation | Targeted — that one subject |
| Assign role to user; add user to group (widening) | Targeted — that one subject |
| SCIM `PUT` of a group | Targeted — the members it added or removed; per-tenant when they are more than 64, or when the last `PUT` of the group failed with a datastore error |
| Unassign role from group; revoke grant from role; delete/update role or permission; assign role to group or grant to role; create/update/delete resource; rename/delete scope; delete group; delete network segment; update/delete UMA resource set; SCIM `PATCH` removing all members of a group | Per-tenant flush (affected-subject set not known without a query) |

A per-tenant flush is the conservative fallback for coarse mutations; it can
never leave a stale allow. **The security guarantee is: on the replica that
handled the mutation, no revocation leaves a stale allow** — the cache entry is
dropped in the same request that performs the revocation, before the response
returns. Whether that guarantee extends to the *other* replicas depends on the
broadcast switch; read the next two sections before enabling this in a scaled
deployment.

### Without the broadcast channel, the cache is process-local

With `AXIAM__AUTHZ__DECISION_CACHE_BROADCAST_ENABLED=false` (the default) the
cache lives in the server process and there is **no cross-replica
invalidation** (no AMQP fan-out, no shared store, no webhook). So:

| Deployment | Revocation latency for the decision cache |
| --- | --- |
| **Single replica** | **Immediate** — the invalidation hook drops the entry in the revoking request. The TTL is only the backstop for a missed hook. |
| **Two or more replicas** | **Up to `AXIAM__AUTHZ__DECISION_CACHE_TTL_SECS` (default 5 s).** The revocation is handled by one replica and invalidates only that replica's cache; the others keep serving their cached decision until it expires. |

Three consequences worth stating plainly:

- It applies to **every** read path — REST `/api/v1/authz/check`, gRPC
  `CheckAccess`, AMQP async authz, *and* the internal `RequirePermission` guard
  on the admin endpoints — because one cache instance is shared by all engines
  in the process. Revoking an **administrator's** own privileges is subject to
  the same window on the other replicas.
- The window is **silent and unobservable**: a hit is byte-identical to a miss
  and the audit log records the decision, not its provenance. After an incident
  you cannot tell from the logs whether a given allow came from cache.
- Therefore: enable the broadcast channel below, enable the cache on a single
  replica, or accept a ≤ TTL revocation window.

### Cross-replica invalidation (optional, §4.2)

Setting `AXIAM__AUTHZ__DECISION_CACHE_BROADCAST_ENABLED=true` (on top of
`DECISION_CACHE_ENABLED=true`) closes that window. Every invalidation from the
table above is *also* published, HMAC-signed, to the **fanout** exchange
`axiam.authz.cache.invalidate`; each replica binds its own exclusive
auto-delete queue and applies what it receives. Revocation then reaches all
replicas in broker-latency time. The table's granularity is unchanged — a
broadcast carries exactly "flush this tenant" or "flush this subject in this
tenant", nothing finer.

It needs no new infrastructure: RabbitMQ is already required, and the messages
are signed with a server-only key derived from the same mandatory
`AXIAM__AMQP__SIGNING_KEY` that the authz and audit consumers use (HKDF-SHA256,
`key_version >= 2`, per-message nonce, `issued_at`). The subkey a tenant's
producers hold does not sign them. All replicas must share `AXIAM__AMQP__SIGNING_KEY`.

**Two operational behaviours to know before enabling it:**

1. **A mutation whose broadcast the broker does not confirm returns 503.** The
   database write is durable, but the other replicas were not told, so the
   revocation has not fully taken effect and the API says so rather than
   reporting success. The response body contains *"could not be broadcast to
   other replicas"*. Every such mutation is idempotent in the narrowing
   direction — **retry it**. AXIAM also keeps the broadcast and repeats it on its
   own, waiting at most 10 seconds in between, until the broker confirms it; this includes the
   changes nobody sees a 503 for, such as a directory sync or an erasure. When
   very many are waiting, those of a tenant are replaced by one flush of the whole
   tenant. The waiting ones are held in memory: if the process ends first, the TTL
   bounds the other replicas, and the server logs how many were lost.
2. **A replica whose invalidation consumer is disconnected stops using its
   cache.** It falls back to full database evaluation — correct, just slower —
   rather than serving allows it can no longer invalidate. This also covers the
   startup window: a replica does not serve a single cached decision until its
   consumer has subscribed.

Neither mode is silent — see *Observing what the cache is doing* below.

**What this does not change:** the TTL is still the backstop; the audit log
still records the decision, not its provenance; and no message can switch a
replica's cache off — trust follows the consumer's connection state only. A
broadcast that cannot be verified may have been a revocation, so it empties the
cache: at once for the first, then at most once a second. A signed broadcast that
is stale is applied; a replayed one is ignored.

### Observing what the cache is doing

With the cache enabled the server logs a
`AuthZ decision cache stats (D7)` line every 60 s
(`AXIAM__AUTHZ__DECISION_CACHE_STATS_SECS=0` disables it, any other positive
value changes the period) carrying `entries`, `tenants`, `queue_slots`, `hits`,
`misses`, `hit_rate_pct`, `trusted` and `bypassed`. Use `entries` to check
whether the working set is actually hitting `DECISION_CACHE_MAX_ENTRIES` (i.e.
whether FIFO eviction is running and depressing the hit rate) and
`hit_rate_pct` to decide whether the cache is earning its staleness window at
all — a low hit rate means a large key space and no benefit.

**With cross-replica invalidation enabled, `trusted` and `bypassed` are the
alert conditions:**

| Signal | Meaning | Action |
| --- | --- | --- |
| `trusted=false`, or `bypassed` rising | This replica cannot hear invalidations and is evaluating every check against the database. Correct, but at uncached latency. | Check broker connectivity from that pod. It recovers on its own, up to about a minute after the broker is back. |
| `AuthZ decision cache UNTRUSTED …` at **ERROR** | The moment it lost the invalidation stream. | As above. |
| `AuthZ decision cache TRUSTED again …` at INFO | Recovered; the cache restarts from empty. | None. |
| `AuthZ cache invalidation NOT VERIFIED …` at **ERROR**, at most once a minute | Broadcasts arrive that this replica cannot verify. It empties its cache at most once a second meanwhile; nothing revoked is served for longer. | `reason=TenantKey`: finish the upgrade from 1.9.0; if none runs any more, find the producer that sends them. Otherwise compare `AXIAM__AMQP__SIGNING_KEY` between the replicas, then check who may publish to the exchange. |
| `AuthZ cache-invalidation messages are outside the freshness window …` at WARN, at most once a minute | The clocks of the replicas differ. Invalidations are applied all the same. | Fix the time synchronisation. |
| 503 with *"could not be broadcast to other replicas"* on a mutation | The broker, not the database, refused. The write landed; the fan-out did not. | Retry the mutation until it no longer answers 503. A retried removal broadcasts again before it answers, so a 404 (or, for an addition, a 409 that the row exists) means the fan-out is confirmed. A repeated SCIM group `PUT` finds nothing left to change and answers 200 without a broadcast of its own; the server is repeating the first one. |
| `a cache invalidation was not confirmed by the broker; it is kept …` at WARN | The first broadcast that failed after a time without failures. The server repeats it. | Check the broker. |
| `the pending cache invalidations are confirmed` at INFO | Every kept broadcast went out. | None. |
| `cache invalidations the broker never confirmed end with this process` at ERROR | The server stopped with that many (`lost`) still waiting. | None after the TTL: the other replicas' entries have expired by then. |

### Bounded-staleness backstop

The TTL is a second line of defence, not the primary one. Even if an
invalidation were somehow missed (a bug, an out-of-band write straight to the
database), a stale allow can persist for **at most
`AXIAM__AUTHZ__DECISION_CACHE_TTL_SECS`** before it is force-evicted and
re-evaluated. The short default (5 s) keeps that worst case small. Operators who
want a tighter bound can lower the TTL; those who never mutate roles out-of-band
can safely raise it.

## Phase 23 console pages

The Phase 23 surfaces are administered from the console's **Identity** group of
the sidebar, each acting on the caller's own tenant. This guide does not repeat
them: the website's pages are the task-oriented guides, and the deployment
guide holds what an operator sets.

| Console page | Path | Seen with | Guide | Deployment guide |
|---|---|---|---|---|
| **Directory** | `/directory` | `directory:read` | [LDAP and Active Directory](https://ilpanich.github.io/axiam/#/docs/directory) | [What a tenant's directory needs](../deployment/README.md#what-a-tenants-directory-needs-ldap--active-directory) |
| **SAML Service Providers** | `/saml` | `saml_sp:read` | [AXIAM as a SAML identity provider](https://ilpanich.github.io/axiam/#/docs/saml-idp) | `AXIAM__AUTH__SAML_PAIRWISE_KEY` in [Required secrets & environment](../deployment/README.md#required-secrets--environment) |
| **SSF Streams** | `/ssf` | `ssf_streams:read` | [Shared Signals (SSF) transmitter](https://ilpanich.github.io/axiam/#/docs/ssf) | [Two ways to name a tenant](../deployment/README.md#two-ways-to-name-a-tenant) |
| **SCIM Targets** | `/scim-targets` | `scim_targets:read` | [Outbound SCIM provisioning](https://ilpanich.github.io/axiam/#/docs/scim-outbound) | — |
| **Approve a sign-in** (CIBA) | `/ciba/approve` | a signed-in session, no permission: the user decides a request addressed to them, reached from the link in the notification mail, or from the pending-request list under the user menu's badge (an account with no vouched address is sent no mail) | [CIBA (backchannel authentication)](https://ilpanich.github.io/axiam/#/docs/ciba) | — |

One thing the console does not do yet, said on the website page it belongs to:

- **The OAuth2 client form does not carry the CIBA fields.** A CIBA client is
  registered over the admin API, or by RFC 7591/7592 with an initial access
  token.

The SAML identity provider and the SSF transmitter are switched in the console:
`saml_idp_enabled` and `ssf_enabled` are controls on the organization's
**Settings** tab (where a surface is turned on) and on the tenant's **Settings**
page and **Security Overrides** (where a tenant turns it off for itself; one the
organization disabled reads "Disabled by the organization" and cannot be turned
on). A deployment of more than one tenant must serve per-tenant issuers for SSF
to run ([Two ways to name a tenant](../deployment/README.md#two-ways-to-name-a-tenant)).

The routes behind each page are listed in [API docs](../api/README.md).
