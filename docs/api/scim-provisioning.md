# SCIM 2.0 provisioning

AXIAM exposes a SCIM 2.0 (RFC 7643/7644) endpoint under `/scim/v2` so an
identity provider — Okta, Microsoft Entra ID, or any other SCIM-compliant
IdP — can create, update, and deactivate AXIAM users and groups directly,
instead of an admin doing it by hand in the AXIAM UI.

This page covers the endpoints, the supported subset (filtering and PATCH),
how authentication and tenant scoping work, and walkthroughs for wiring up
Okta and Entra. The crate implementing all of this is `axiam-scim`.

## What's implemented

| Area | Support |
|---|---|
| `Users` | Full CRUD + PATCH |
| `Groups` | Full CRUD + PATCH (including membership) |
| Filtering | `userName eq "..."` (Users), `externalId eq "..."` (Users + Groups), paging (`startIndex`, `count`) |
| PATCH ops | `add`/`replace`/`remove` on the standard attribute paths Okta/Entra send — see [PATCH support](#patch-support) below |
| Discovery | `GET /Schemas`, `GET /ServiceProviderConfig`, `GET /ResourceTypes` |
| Bulk operations | **Not supported** — `POST /Bulk` returns `501` with a SCIM error body |
| Complex filters | **Not supported** — anything but `<attr> eq "<value>"` returns `400 invalidFilter` |
| ETag / conditional requests | **Not implemented** (`ServiceProviderConfig` advertises `etag.supported: false`) — see the note in `crates/axiam-scim/src/users.rs` module docs |

This mirrors `improvement-after-run5-benchmark.md` §B4's scope exactly —
enterprise IdP-driven provisioning is "mostly CRUD," and the parts that
aren't (bulk, complex filters) are the two the spec explicitly carved out.

## Endpoints

```
GET    /scim/v2/ServiceProviderConfig
GET    /scim/v2/ResourceTypes
GET    /scim/v2/ResourceTypes/{name}
GET    /scim/v2/Schemas
GET    /scim/v2/Schemas/{id}

GET    /scim/v2/Users?filter=...&startIndex=1&count=50
POST   /scim/v2/Users
GET    /scim/v2/Users/{id}
PUT    /scim/v2/Users/{id}
PATCH  /scim/v2/Users/{id}
DELETE /scim/v2/Users/{id}

GET    /scim/v2/Groups?filter=...&startIndex=1&count=50
POST   /scim/v2/Groups
GET    /scim/v2/Groups/{id}
PUT    /scim/v2/Groups/{id}
PATCH  /scim/v2/Groups/{id}
DELETE /scim/v2/Groups/{id}

POST   /scim/v2/Bulk   -> 501, {"schemas":["urn:ietf:params:scim:api:messages:2.0:Error"], ...}
```

## Field mapping

AXIAM's `User`/`Group` models predate SCIM and don't carry every SCIM
attribute as its own column. Rather than adding parallel storage, the SCIM
crate maps onto the **existing** `UserRepository`/`GroupRepository` and
stores the handful of SCIM-only fields (`externalId`, `name.givenName`,
`name.familyName`, `name.formatted`) inside the generic `metadata` JSON
column both models already have, under a `"scim"` sub-key that never
collides with metadata some other feature writes.

A SCIM write changes only these keys (`PUT` replaces the `"scim"` object, `PATCH`
the keys it names); the rest of `metadata` stays.

### What SCIM matches on is not the account holder's to set

A provisioning client finds a person by `userName` or `externalId`.

- `userName` is compared without letter case (RFC 7643 §4.1.1), in the filter and
  for uniqueness. A `userName` that another account holds, as its username or its
  e-mail address, is answered `409` `uniqueness`, and so is an e-mail address
  that is another account's `userName`. Only a value the write changes is
  checked. Accounts that already differ
  only in case keep working: the exact spelling finds its own account, any other
  finds both.
- On the own account, `PUT /api/v1/users/{id}` ignores `metadata.scim`,
  `metadata.oidc`, `metadata.federation_config_id`, `metadata.external_subject`,
  `metadata.external_subject_claim` and `metadata.provisioned_by`.
- Nobody changes the own `username` once the tenant has an enabled directory, a
  SCIM token that is neither revoked nor expired, or an account that SCIM or a
  directory wrote. A client that signs in with OAuth2 only is therefore seen from
  its first provisioned account on; issue a SCIM token before that if the rule
  has to hold earlier.

| SCIM attribute | AXIAM field |
|---|---|
| `User.userName` | `User.username` |
| `User.emails` (primary) | `User.email` |
| `User.active` | `User.status == Active` (any other status — `Inactive`, `Locked`, `PendingVerification`, `Anonymized` — reads back as `active: false`) |
| `User.externalId`, `User.name.*` | `User.metadata.scim.{externalId,givenName,familyName,formatted}` |
| `User.password` (write-only, optional) | Hashed with the same Argon2id path (`axiam_auth::password::hash_password`) `create_with_consent` uses. If a SCIM create omits it, AXIAM generates a random one — SCIM-provisioned accounts are expected to authenticate via SSO/federation, not this password. |
| `Group.displayName` | `Group.name` |
| `Group.externalId` | `Group.metadata.scim.externalId` |
| `Group.members` | The existing `member_of` graph edge (`add_member`/`remove_member`/`get_members`) |

A `POST /scim/v2/Users` also writes the same GDPR Art. 7 proof-of-consent
row a native `POST /api/v1/users` does (`create_with_consent`) — a
SCIM-provisioned user is never missing that record either.

## PATCH support

`PATCH` is restricted to `add`/`replace`/`remove` on this fixed set of
paths — the op subset Okta and Entra actually send, not a general
RFC 7644 §3.5.2 implementation:

**Users:** `active`, `userName`, `externalId`, `name.givenName`,
`name.familyName`, `name.formatted`, `emails`, `password`. `userName`,
`emails`, and `password` cannot be `remove`d (they back required AXIAM
columns); `active`'s `remove` reverts to its RFC-default `true`. Entra's
path-less multi-attribute shape
(`{"op":"replace","value":{"active":false}}`) is also accepted.

**Groups:** `displayName`, `externalId`, `members`. `displayName` cannot be
`remove`d. `members` supports `add`/`replace`/`remove` with a
`[{"value":"<user-id>"}, ...]` value, a value-less `remove` (clears every
member), **and** the Okta/Entra single-member-removal shape
`members[value eq "<user-id>"]`, `remove`, no value — the one filtered
PATCH path this implementation special-cases, because both vendors rely on
it for deprovisioning a user out of a group.

Anything outside these paths — a complex `emails[type eq "work"].value`
path, an unrecognized op — returns `400` with `scimType: invalidPath` or
`invalidValue`.

### Request limits

Every `/scim/v2` route refuses a JSON body larger than **256 KiB** with `413`
in the SCIM error envelope (no `scimType`: RFC 7644 §3.12 defines none for
`413`). That is four times the bound of the `/api/v1` scopes: Okta pushes 1,000
members in one request, which with their display names does not fit in 64 KiB.

| One request may carry | At most | Beyond it |
| --- | --- | --- |
| `Operations` in a `PATCH` of a user or a group | 1,000 | `400`, `scimType: tooMany` |
| members, over the whole request | 1,000 | `400`, `scimType: tooMany` |

A refused request applies nothing. The members of a group `PATCH` are counted
over **all** its operations together: one per `members` value entry, plus one
per value-less `remove` or `replace`. The `members` of a `POST` or `PUT` are
counted the same way. A group may have more members than that: send the others
in further `PATCH` requests, because a `PUT` replaces the whole list and so
cannot describe a larger group.

What one request costs is bounded by the members, not by its size or its number
of operations. Repeated member ids are collapsed before any database work (the
last action on an id wins, and a value-less `remove` or `replace` discards every
earlier member action). The dearest request is one that empties a group and
adds 999 others: one read of the group's member ids, one `DELETE` statement per
500 members it had, and per added member one check and one insert.

`PUT` and "remove all members" remove **every** member that should go, whatever
the size of the group. If that fails half way the answer is an error, and
sending the same request again finishes it.

A `PUT` drops the cached authorization decisions of the members it added or
removed, or of the whole tenant when they are more than 64. One that changes no
membership drops none, so pushing unchanged groups often does not cost the
decision cache. With the cross-replica broadcast on, a `PUT` whose broadcast the
broker does not confirm answers `503`: the change is stored and in force on the
replica that answered, and AXIAM repeats the broadcast itself. Sending the `PUT`
again is safe. It can answer `200` before the other replicas have heard of the
change; until then they may use a cached decision for at most
`AXIAM__AUTHZ__DECISION_CACHE_TTL_SECS`.

### A group shows at most 1,000 members

The `members` array of a group, in every answer that carries one, holds the
first 1,000 members by creation date, without saying that there are more. It does
not affect what a write does.

`filter=externalId eq "…"` on `/Users` and `/Groups` searches the whole tenant, for
exactly that value. AXIAM does not keep `externalId` unique: when two entries hold
the same one, both are returned, and `totalResults` counts both.

## Authentication and tenant scoping

`/scim/v2/*` uses the same bearer-token authentication as every other
AXIAM REST endpoint: `Authorization: Bearer <access token>`, validated by
the identical `AuthenticatedUser` extractor `/api/v1/users` uses. There is
**no separate SCIM token type** — a SCIM caller is just an AXIAM principal
whose token carries the dedicated `scim:provision` permission (declared in
`axiam_api_rest::permissions::PERMISSION_REGISTRY`, seeded per-tenant
exactly like `users:create`).

**Tenant scoping is enforced by construction, not by an extra check**: the
tenant id on every repository call this crate makes comes *only* from the
bearer token's own `tenant_id` claim, never from anything in the SCIM
request path or body. A token minted for tenant A cannot even *name* tenant
B's users or groups in a query — every generated SurrealDB statement
filters on the token's tenant id. See `crates/axiam-scim/src/auth.rs`'s
module docs for the full statement of this property, and
`crates/axiam-scim/tests/contract_test.rs`'s tenant-isolation tests for the
adversarial cases it's checked against (cross-tenant GET/PUT/PATCH/DELETE
and list-by-token, not merely "no token at all").

### What `scim:provision` confers — read this before granting it

> **A holder of `scim:provision` can set any user's password in this tenant,
> including a tenant administrator's, and then log in as them.**

RFC 7643 §4.1.1 defines `password` as a writable `User` attribute, and
`PATCH /scim/v2/Users/{id}` honours it. The native admin API has **no**
equivalent: `PUT /api/v1/users/{id}` never writes a password hash, and the
only native password writes are self-service change and reset. So this one
permission is strictly more powerful than `users:create` + `users:update`
combined, and step 2 of the setup below — "grant it to your provisioning
identity" — is therefore granting tenant-wide account takeover to whatever
external system holds that bearer token.

That is the correct reading of the RFC; what matters is that you know it
before you grant it. Two practical consequences:

- Treat the SCIM bearer token as an **administrator credential**, not as an
  integration credential. Rotate it on the same schedule and store it in the
  same place you store an admin password.
- Most Okta/Entra deployments federate and never push a password. If yours is
  one of them, nothing is lost by the IdP never exercising this capability —
  but AXIAM does not yet let you take it away, because `password` writes are
  not behind a second permission. If that matters to your threat model, say
  so on the issue tracker; splitting it is a small change.

**Password writes are refused when the tenant's OPAQUE mode is `required`.**
Any write of a password retires the user's OPAQUE record in the same
transaction (the record is a verifier of the *previous* password), and SCIM
cannot supply a replacement: it carries a plaintext `password`, whereas an
OPAQUE record is computed on the client so that the server never sees the
password. Under `opaque_mode = required` the Argon2 login is refused, so the
record SCIM would delete is the user's only usable credential. AXIAM therefore
answers a `POST /Users` that carries `password`, a `PUT /Users/{id}` that
carries `password` (a `PUT` never wrote one, but is told so rather than that it
was), and a `PATCH /Users/{id}` that sets `password` with **`400` and
`scimType: "mutability"`** (RFC 7644 §3.12), and changes nothing. The mode is
the tenant's *effective* mode: the organization baseline unless the tenant
overrides it upward. `optional` and `off` are unchanged, and so is a write that
carries no password (including a `POST` that omits it). In a `required` tenant
the user sets a password through the self-service change or reset flow, which
enrols a fresh record.

**Own-account writes need a first-party sign-in.** A token minted for an OAuth2
client (an access token carrying a `client_id` claim, such as the one a relying
party holds for its user) gets `403` on `PUT`, `PATCH` or `DELETE` of the
caller's own `/scim/v2/Users/{id}`, before anything is read or written; these
are the person's own acts, as on `PUT /api/v1/users/{user_id}`. Provisioning
tokens, and administrators acting on other users, are unaffected.

**A user created without a `password` has none of its own.** It is there for an
external sign-in. Wrong passwords for it are refused but not counted, so nobody
can lock it by guessing. It is counted like any other account once it has a
password, set through SCIM or by a password reset.

**A reactor may refuse or change a new user.** `POST /scim/v2/Users` asks the
tenant's [`user.pre_create` reactors](../admin/reactors.md) before anything is
written. A refusal answers `403` in the SCIM error format and creates nothing. A
reactor may change `userName` and the e-mail address, so read them from the
response instead of assuming what was sent.

**A changed e-mail address must be verified again.** A `PUT` or `PATCH` that
changes a user's address writes it unverified and mails it a verification link,
as `PUT /api/v1/users/{id}` does. The previous address, if it was verified, gets
[a notice with a link that locks the account](../admin/account-lock-reports.md).
Moving a company to a new mail domain therefore sends two mails per person.
Until the link is followed, relying parties are told `email_verified: false` and
no password reset is mailed to the address. Repeating the address the account has
changes nothing. Addresses are compared as they are written, so another letter
case is a change. It is not another person's, though: an address is unique in a
tenant whatever its letter case (`409`, `uniqueness`). A changed address must be
well-formed and without spaces around it (`400`, `invalidValue`). The provider
vouches for the address it writes, so SAML service providers and event receivers
go on being told it; only when the token writes the account it is bound to does
the address wait for its verification there too. The directory sync follows the same rule for the
addresses it writes.

**Only an administrator unlocks an account.** While an account is locked, by an
administrator or by its owner's report, a `PUT` or `PATCH` answers `409` and
writes nothing if it sends `active: true`, sets a password, or would change
`userName` or the e-mail address. Everything else works as usual, and so does
repeating the values the account has. `active: false` ends the account's
sessions and refresh tokens, but the account stays locked, so a later
`active: true` is refused too. A provider whose periodic sync sends
`active: true` for a locked account gets this `409` until the account is
unlocked in AXIAM. (An account that repeated wrong passwords locked for a time
is not concerned: that lock ends by itself.)

**Deprovisioning is immediate.** A SCIM `password` write, an `active: false`
(via `PUT` or `PATCH`), and `DELETE /scim/v2/Users/{id}` each revoke every
live session **and** every OAuth2 refresh token the target holds, in addition
to flushing the authorization decision cache. Before this was fixed
(SEC-098), only the decision cache was flushed, so an account deactivated by
an IdP's offboarding job kept a spendable refresh token.

`DELETE /scim/v2/Users/{id}` ends **every** credential of the account before
the row is tombstoned, through the same routine as the administrator's
`DELETE /api/v1/users/{id}` (SB-14): besides sessions and refresh tokens, its
federation links, passkeys, password history, OPAQUE record and SCIM
provisioning tokens are deleted, its group memberships and role assignments
are removed, and its `User` certificates are revoked and so listed on their
issuers' revocation lists (one `user.certificates_revoked` audit row with the
count, cause `scim_deleted`). A failure in any step answers an error and
leaves the account as it was, for the provider's retry. A deleted account
cannot be reactivated afterwards: the user repository refuses any status write
on a `Deleted` or `Anonymized` row.

### Rate limiting

The whole `/scim/v2` scope sits behind **one** rate-limit bucket,
`AXIAM__RATE_LIMIT__SCIM_PER_MIN` (shipped default **600/min per IP**) —
Users, Groups and the discovery endpoints, reads and writes alike. Past the
limit, requests get the standard AXIAM `429` with `Retry-After: 60`; a
well-behaved SCIM client retries.

600/min is the REST twin of `AXIAM__GRPC__GRPC_ADMIN_PER_SEC` (10/s), the
other fully-privileged machine-driven administrative surface: creating a
SCIM user generates and Argon2id-hashes an initial password, and a
`password` PATCH re-hashes one, so this ceiling is a CPU guard rather than a
throughput number. No `AXIAM__RATE_LIMIT__PROFILE` preset moves it
(SEC-079: a service-mesh capacity decision must not silently widen an
administrative surface).

For scale: at a typical IdP page size of 200, a full import of a
100 000-user directory is roughly 500 `GET /scim/v2/Users` calls, well
inside one minute's budget. Pin the env var if a very large tenant's
reconciliation sweep needs more. See
[`../deployment/rate-limit-sizing.md`](../deployment/rate-limit-sizing.md).

### Provisioning tokens — the credential to actually use

`/scim/v2/*` accepts a **provisioning token**: a long-lived, revocable bearer
handle designed for exactly this workflow — paste once into an IdP, forget.
Manage them under **SCIM Provisioning** in the admin UI, or through
`/api/v1/scim-tokens` (`scim_tokens:create` / `:list` / `:revoke`).

A provisioning token:

- is accepted on `/scim/v2/*` and **nowhere else** — not `/api/v1/*`, not
  `/oauth2/*`. That containment is why a year-long credential is defensible in
  a system whose other access tokens live 15 minutes;
- **carries no permissions of its own.** It authenticates *as* a tenant user,
  and that user's `scim:provision` grant decides everything. Unassign the role
  or deactivate the user and every token bound to them stops working — you do
  not have to revoke them separately;
- is stored only as a SHA-256 hash. The value is shown once, at creation;
- carries the fixed prefix `axiam_scim_`, so a secret scanner or a `grep` can
  find it if it is ever pasted somewhere it should not be;
- expires. There is no never-expires option — the ceiling is
  `AXIAM__SCIM_TOKEN_MAX_LIFETIME_DAYS` (default 365).
- is sent as `Authorization: Bearer axiam_scim_…` (the scheme in any case),
  and **alone**: a request that also carries the `axiam_access` session
  cookie is refused `401` as ambiguous, since the request row would name the
  cookie's user while the token's principal was served. An IdP sends no
  cookies. A refused token is recorded `authenticated: false` in the request
  audit row (#801).

This replaces the refresh-job workaround described below for new deployments.
The access-token route still works and is documented because an existing
integration may be using it.

See `claude_dev/scim-provisioning-token-design.md` for the design reasoning.

### The bearer principal is a user, not a service account

A service account can hold roles, `scim:provision` included, but it cannot call
`/scim/v2`: it signs in with a machine token (audience `axiam:m2m`), and SCIM
accepts only a user's token or a provisioning token. So the principal is a
**dedicated tenant user**, and the credential to give the identity provider is a
provisioning token bound to it (above).

### Setup (either IdP)

1. Create a dedicated, non-interactive tenant user for provisioning, e.g.
   `POST /api/v1/users` with `username: "scim-provisioner"`.
2. Create a role that holds **only** `scim:provision` — least privilege,
   not the `admin` role (which also gets `scim:provision`, since the
   default-role seeder grants admin every permission except
   `admin:bootstrap`, but carries everything else too):
   `POST /api/v1/roles`, then `POST /api/v1/roles/{role_id}/permissions`
   with `scim:provision`.
3. Assign the role to the user: `POST /api/v1/roles/{role_id}/users`.
4. Obtain a bearer token: `POST /api/v1/auth/login` with that user's
   credentials, returning a 15-minute access token and a refresh token.
   Configure your IdP's SCIM app with that access token as the bearer
   credential (Okta: "HTTP Header" auth mode; Entra: the static/long-lived
   token field).
5. **Rotation**: because the token is short-lived, run a small scheduled
   job (cron / Kubernetes `CronJob`) that calls `POST /api/v1/auth/refresh`
   and pushes the new access token into the IdP via its own management API
   before the old one expires. A
   [provisioning token](#provisioning-tokens--the-credential-to-actually-use)
   spares you steps 4 and 5.

## Okta walkthrough

1. In the Okta Admin Console, create (or edit) an app integration with
   **SCIM provisioning**.
2. **SCIM connector base URL**: `https://<your-axiam-host>/scim/v2`
3. **Unique identifier field for users**: `userName`
4. **Supported provisioning actions**: check "Push New Users", "Push
   Profile Updates", "Push Groups" (all standard CRUD + PATCH, all
   supported).
5. **Authentication mode**: HTTP Header. Paste the bearer token from setup
   step 4 above.
6. Okta's own test ("Test API Credentials") drives exactly the request
   shapes this crate's Okta contract fixtures
   (`crates/axiam-scim/tests/fixtures/okta/`) are built from: a `userName
   eq "..."` filtered `GET /Users`, a `POST /Users` create, and — on
   deactivation — a `PATCH /Users/{id}` with `{"op":"replace","path":
   "active","value":false}`.
7. Group push sends `POST /Groups` with a `displayName` and (if members
   are already assigned) a `members` array, and later
   `PATCH /Groups/{id}` with `members[value eq "<uuid>"]`, `remove` when a
   single user leaves the Okta group.

## Entra ID (Azure AD) walkthrough

1. In the Entra admin center, go to **Enterprise applications** → your app
   → **Provisioning** → set mode to **Automatic**.
2. **Tenant URL**: `https://<your-axiam-host>/scim/v2`
3. **Secret Token**: the bearer token from setup step 4 above.
4. Click **Test Connection** — Entra probes `GET /Users?startIndex=1&count=1`
   as a validity check.
5. Under **Mappings**, the default Entra → SCIM attribute mappings for
   `userPrincipalName` → `userName`, `mail`/`otherMails` → `emails`,
   `givenName`/`surname` → `name.givenName`/`name.familyName`, and
   `accountEnabled` → `active` all match this crate's supported subset.
   Group mappings default `displayName` → `displayName` and `members` → the
   membership diff.
6. Entra deactivates a user with the path-less shape
   `{"op":"replace","value":{"active":false}}` (no `path`) rather than
   Okta's `path:"active"` form — both are handled (see
   [PATCH support](#patch-support) above), and the Entra contract fixtures
   in `crates/axiam-scim/tests/fixtures/entra/` are built from exactly this
   shape.

## Fixtures are hand-constructed, not captured

Neither Okta nor Entra traffic was actually recorded to build the contract
tests — this sandbox has no network access to either vendor. The fixtures
under `crates/axiam-scim/tests/fixtures/{okta,entra}/` are hand-constructed
from each vendor's own published SCIM implementation notes (Okta's SCIM
protocol reference, Microsoft's Entra provisioning reference) and RFC
7644's own examples. This is stated in each fixture file's header comment
and in the test file that consumes them — treat these as "the request
shapes these vendors are documented to send," not as a captured-traffic
compatibility guarantee.

## See also

- [`../README.md`](../README.md) — top-level documentation index
- [`../../claude_dev/remediation-plan-2026-08-15.md`](../../claude_dev/remediation-plan-2026-08-15.md) — task R3.1
- [`../../claude_dev/improvement-after-run5-benchmark.md`](../../claude_dev/improvement-after-run5-benchmark.md) §B4 — the verbatim scope this page implements
