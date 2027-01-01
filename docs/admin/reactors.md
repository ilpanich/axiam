# Reactors

A **Reactor** is an external process that subscribes to a small set of
authorization-adjacent hook events on the AMQP bus and answers back —
allow, deny, or a narrowly field-allow-listed mutation — inside a timeout
the server declared. It is AXIAM's answer to Zitadel Actions and Keycloak
SPIs, and the difference is the whole design: those load third-party code
*into* the authorization server; a Reactor stays outside, reachable only
through a signed reply schema the server validates before it believes a
word of it.

This page is a concept guide for operators deciding *whether* and *how* to
use a Reactor, and how it differs from a webhook. It does not restate the
wire protocol — that is normative in
[`sdks/CONTRACT.md` §22](../../sdks/CONTRACT.md), and if anything here and
that chapter ever disagree, §22 is authoritative. Registration is managed
through `/api/v1/reactors` (REST) or `ReactorAdminService` (gRPC), both
described in §22.9; the admin console's Reactors page is the same surface
with a form on top.

## Webhook vs. listener Reactor

> **Listeners are not delivered yet.** The server sends no event to a
> `mode: "listen"` registration. Creating or updating one is refused unless it
> is stored with `enabled: false`: REST answers `503`, gRPC `UNAVAILABLE`. This section and the idempotency note below
> describe what a listener is meant to be. Until it ships, observe domain events
> with a webhook, or register an interceptor that always answers `allow`, with
> `failure_policy: "fail_open"` and a short `timeout_ms`.

AXIAM already has webhooks (fire-and-forget HTTP callbacks on domain
events like `user.created`). A `mode: "listen"` Reactor looks similar at a
glance — both are "the server tells an external system something
happened" — but they solve different problems and make different
promises. Don't reach for one where the other fits better.

| | Webhook | Listener Reactor (`mode: "listen"`) |
|---|---|---|
| **Transport** | Outbound HTTPS POST to a URL you configure | AMQP consume from a durable, server-declared queue |
| **Authenticity** | HMAC-SHA256 signature over the body (`X-Axiam-Signature`) | §8 v2 HMAC over the whole message, replay-protected (nonce + freshness window) |
| **Delivery guarantee** | At-least-once, with retry/backoff and a DLQ after `max_attempts` | At-least-once (standard AMQP redelivery on a broker hiccup) — **your consumer must be idempotent**; nothing here promises exactly-once |
| **Event catalog** | Domain events: `user.created`, `role.assigned`, etc. — a fixed, growing list | Any event in the reactor registry, **including non-interceptable ones** (§22.5) — a listener can observe everything, because it can influence nothing |
| **Can it affect the operation?** | Never. The server has already committed the change by the time a webhook fires. | Never, by construction — the server does not wait for a listener's reply and does not read one if it sends one anyway |
| **Latency budget** | None enforced — retries happen on your schedule | None either, for the same reason: nothing is blocking on it |
| **Typical use** | Sync a CRM, trigger a Slack notification, fan out to a SIEM | Cheap, best-effort observation of a hook event without the cost or risk of being on the critical path |

The one case a listener Reactor will be worth choosing over a webhook: you want
to observe an event the webhook catalog doesn't cover (say,
`login.post_auth` traffic shape, for a fraud-analytics pipeline) without
adding an HTTP endpoint per environment. Otherwise, if the event you care
about already has a webhook, use the webhook — its retry/DLQ story is more
mature and its transport (HTTPS) needs no AMQP client.

## Interceptor Reactors — the part a webhook cannot do at all

`mode: "intercept"` is the feature webhooks have no equivalent of: the
server **waits** for the reactor's reply (up to `timeout_ms`, capped at
5 000 ms server-side, §22.8) and applies it — `allow`, `deny` with a
reason, or (on a mutable event) a merged `patch` restricted to that
event's allow-list. Seven events are interceptable (§22.5; the two `network.*` events arrived with the network-segment routes):

| Event | Can it veto? | Can it mutate? | Default failure policy |
|---|---|---|---|
| `token.pre_issue` | yes | `ext.` claim namespace only | `fail_open` |
| `login.post_auth` | yes (or demand step-up MFA) | no | `fail_closed` |
| `user.pre_create` | yes | `username`, `email`, `metadata.` | `fail_closed` |
| `user.pre_update` | yes | `username`, `email`, `metadata.` | `fail_closed` |
| `grant.pre_assign` | yes | no | `fail_closed` |
| `network.pre_profile_write` | yes | no | `fail_closed` |
| `network.pre_segment_write` | yes | no | `fail_closed` |

On `user.pre_update` a `metadata.` patch is merged into the stored `metadata`,
as the request itself is: keys that neither of them names stay.

**Where `token.pre_issue` and `login.post_auth` fire.** `token.pre_issue` runs
whenever AXIAM mints an access token:

- on **every OAuth2 grant that mints one**: authorization code, refresh token,
  client credentials, device code, CIBA, token exchange (both the same-domain
  and the external-IdP path), the UMA ticket grant's RPT, and the native
  provider-ID-token grant. A veto is `invalid_grant`;
- on the tokens issued outside OAuth2 (H-152): every console sign-in,
  `POST /api/v1/auth/refresh`, and the certificate sign-in
  `POST /api/v1/auth/device`. A veto is `401`.

`login.post_auth` runs on every sign-in door: password, directory, SAML, OIDC
and OAuth2 callback, usernameless passkey, the native provider-ID-token grant,
the **external token exchange** (since SB-18), whose partner token is the
credential, and the certificate sign-in of a device (H-152). See CONTRACT §22.5.

**The tokens issued outside OAuth2.** Their `token.pre_issue` payload has
`client_id: "axiam:first-party"`, an empty `scopes`, and a member `door` that no
OAuth2 grant sends:

| `door` | When | Also asks `login.post_auth` |
|---|---|---|
| `first_party_login` | a console sign-in is complete, second factor included | yes, earlier: when the first factor is proven |
| `first_party_refresh` | a console session renews its access token | no |
| `device_certificate` | a device signs in with its client certificate | yes, just before |

- **A refresh is not a sign-in.** It never asks `login.post_auth`. A reactor
  that must end running sessions subscribes to `token.pre_issue`.
- **A refused sign-in leaves no session. A refused refresh does not use up the
  refresh token**, so the session goes on when the reactor allows again; until
  then no access token is renewed. Of two refreshes with the same token at the
  same moment (two tabs of a browser), one asks. The other waits for it, at most
  six seconds, and is then refused as a refresh with a used token is; by then
  the browser has the new cookies, so trying again succeeds. If the first one was
  refused, so is the other, without another question. If it was given up, the
  other asks. At most four requests wait for one token; more are refused at once.
  A person with six or more console tabs open, whose access tokens run out
  together while the reactor is slow, can therefore find a tab at the sign-in
  page. The session is not lost: the other tabs go on, and opening the console
  again in that tab continues it.
- **A veto of a refresh binds only with `fail_closed`.** The refused token stays
  valid, so its holder can ask again, and with `fail_open` a moment without an
  answer (the reactor is down, or the tenant's places below are taken) lets the
  refresh through. A reactor that must be able to end running sessions is
  registered with `fail_closed`.
- **For a device**, `login.post_auth` carries `sub_kind: "service_account"`,
  `door: "device_certificate"`, the service account's id as `user_id` and its
  name as `username`. `require_mfa` refuses it, because a device has no second
  factor. The refusal is in the audit log as `auth.device.refused`, with the
  reason `reactor_denied`.
- **`ext.` claims on a console token are limited to 2048 bytes in total**, as
  JSON, because that token travels in a cookie. A larger patch is dropped as a
  whole, with an error in the server log, and the token is issued without it. A
  device token has no such limit. A refresh does not copy the claims of the
  earlier token: the reactor sends them each time.
- **The wait counts.** AXIAM reads the account and the tenant again after a
  reactor answered, and for a device its certificate, so an account locked, a
  tenant suspended or a certificate revoked in the meantime gets no token.
- **The holder of a refresh token can tell that a reactor was asked**: the
  answer is the one an unknown token gets, but it takes as long as the reactor
  does. That says nothing new to somebody who holds a live token.

> **Upgrade note.** A reactor already registered on `token.pre_issue` now sees
> first-party sign-ins and every refresh, and one registered on
> `login.post_auth` sees devices. A reactor that allows only known values of
> `client_id` must allow `axiam:first-party`; one that answers `require_mfa` for
> everybody must answer `allow` for `sub_kind: "service_account"`. With
> `fail_closed`, a reactor that is down now also stops devices and refreshes.
> Plan its capacity for one question per user and access-token lifetime.
>
> Plan the audit log too: every refresh that a reactor enriched, vetoed or left
> unanswered writes one row (`reactor.mutated`, `reactor.denied`,
> `reactor.dispatch_failed`). With the 15-minute default that is about four rows
> per hour for each open console. A reactor that answers `allow` writes none. The
> rows of a question about an account carry its id as `account_id`.

What is **not** hooked today, so a reactor must not be relied on there:

- The first administrator the bootstrap creates does not fire `user.pre_create`.
  Directory sync creates no account.

**Accounts SCIM creates.** `POST /scim/v2/Users` asks `user.pre_create` exactly
as `POST /api/v1/users` does: after the permission and the format checks, before
anything is written, once, with the same payload and the same mutations. The
attributes SCIM keeps (`externalId`, `name`) are in the payload's
`metadata.scim`. A veto, a `fail_closed` timeout or a `require_mfa` answer is a
SCIM error of status `403`, and no account is created. SCIM updates still do not
fire `user.pre_update`. An identity provider reports the refused user as a failed
provisioning and normally tries again at its next cycle.

**First sign-ins that create the account.** `user.pre_create` runs on
`POST /api/v1/users` and on every sign-in that creates the account just in time:
SAML, OIDC, OAuth2 (Apple's form return included), the native provider-ID-token
grant, the external token exchange and a directory sign-in. There both events
are asked, `user.pre_create` first and `login.post_auth` second, **before
anything is written**. A veto, a `fail_closed` timeout, or an answer the path
cannot apply refuses the sign-in as every reactor-refused sign-in is, and leaves
no account, link or group membership. Each event is asked once, except that a
federated sign-in asks `user.pre_create` again, with another `username`, when
the name turns out to be taken only when the account is written; so an
interceptor that opens a ticket per question must recognise the account by its
address. A later sign-in to the account asks only `login.post_auth`. Points to
plan for:

- A `user.pre_create` interceptor registered for the admin API now also sees
  these accounts, and a `fail_closed` one that is down stops first sign-ins.
  Accounts that exist keep signing in.
- The payload is the one `POST /users` sends. `metadata` is what the sign-in
  would store: for the federated paths it carries `provisioned_by`
  (`saml_federation` or `oidc_federation`) and `federation_config_id`.
- A mutation is applied as for `POST /users`: a changed address that another
  account holds refuses the sign-in, never links it to that account. On a **directory**
  sign-in only `metadata.` may change; a changed `username` or `email` refuses
  the sign-in, because the directory owns both.
- `require_mfa` on `user.pre_create` is a refusal. On `login.post_auth` the
  directory sign-in honours it (the user enrols a factor); the federated paths,
  which have no step-up, refuse it.
- `login.post_auth` carries the `user_id` and `username` the account is then
  created under. So a `user_id` that is not yet a user means a first sign-in,
  and a refused one is asked about again under another id: key a deny list on
  `username`, or on the client's address, not on that id.

On both token-exchange paths the event's `ip_address` (and `user_agent`) is
the **exchanging backend's** — the client that called `/oauth2/token` — not the
end user's: an exchange is a server-to-server call, and AXIAM never sees the
user's address on it. The payload MAY also carry `client_ip_unverified`: an
address the calling backend named and nobody checked (H-149; in `token.pre_issue`
on both paths and in `login.post_auth` on the external one). A reactor may log it
or refuse because of it. It must not allow something because of it.

### What `grant.pre_assign` asks about

The event is asked before each of the changes below is written, and the
payload's `grantee_kind` says which one it is. A refusal answers `403` and
nothing of the request is written.

| `grantee_kind` | The change | Further fields |
|---|---|---|
| `user`, `service_account`, `group` | A role is assigned to one of these | `user_id`, `service_account_id` or `group_id`; `role_id`, `resource_id`, `tenant_scope`, `inherit` |
| `role` | A permission is granted to, or denied for, a role (`POST /roles/{id}/permissions`) | `role_id`, `permission_id`, `scope_ids`, `effect` (`allow` or `deny`) |
| `group_members` | Somebody joins a group that holds a role | `group_id`, `role_ids` (what the group holds), `member_kind` (`user` or `service_account`), `member_ids` (the new members only), `door` (`rest`, `scim` or `directory`) |
| `role_scope` | `is_global` of a role changes: to `true`, or to `false` if the role denies something | `role_id`, `is_global` (the new value) |
| `deny_removal` | A deny goes away | `removed`, `permission_ids` (what was denied) and, by `removed`: `grant` (revoked from the role) and `role` (deleted): `role_id`; `assignment` (the role is taken from a holder): `role_id`, `holder_kind`, `holder_id`, `resource_id`; `permission` (deleted): `role_ids`; `scope` (deleted, on its own, with its resource, or by a UMA resource server that leaves it out of its resource set): `role_ids`, `resource_id`, `scope_ids` (only those a role denies something for) |
| `permission_action` | The `action` of a permission changes (`PUT /permissions/{id}`) | `permission_id`, `old_action`, `new_action` |
| `resource_parent` | A resource gets another parent (`PUT /resources/{id}`) | `resource_id`, `old_parent_id`, `new_parent_id` (`null`: no parent) |
| `scope_name` | A scope is renamed (`PUT /resources/{id}/scopes/{scope_id}`) | `scope_id`, `resource_id`, `old_name`, `new_name` |

Every payload also has `tenant_id`, `actor_id` and `actor_type` (`user` or
`service_account`). In the directory mapping nobody asked for the change:
`actor_id` is `null` and `actor_type` is `directory`. A UMA resource server is
an OAuth2 client: `actor_id` is `null`, `actor_type` is `oauth2_client` and
`client_id` names it.

The rows below the first came with 1.10.0. **A reactor written before that must
read `grantee_kind`** and refuse a value it does not know. Otherwise it may
approve a change that it did not understand.

- **One question per request.** A SCIM `PUT` or `PATCH` that adds 50 people to a
  group sends one question with 50 `member_ids`. What was approved is what is
  written: if the group, the role or the old value named in the question changes
  while the reactor decides, the request answers `409` and can be sent again.
- **The directory mapping** asks one question per user and group, at sign-in and
  in a sync run. A refusal, or a `fail_closed` reactor that does not answer, leaves
  out that membership and not the sign-in. It is recorded as
  `directory.groups_refused`. The same membership is asked about again after 15
  minutes at the earliest; the wait doubles with each refusal, up to 6 hours
  (counted per server process). The questions of one sign-in may take about 5
  seconds together, those of one tenant about 5 minutes in any 15. What is left
  over waits for the next sign-in or sync run.
- **A UMA resource server** (`PUT` and `DELETE /uma2/rreg/resource_set/{id}`) is
  answered as an administrator is: a refusal, or a `fail_closed` reactor that does
  not answer, is a `403`, and its resource set stays as it was, the name included.
  It can send the update again with the denied scope in it.
- **A group that carries a deny.** If a membership is refused, the user also goes
  without the group's denies. Give a deny that must always hold to the user, or
  to a group that holds no other role, and approve that one in the reactor.

**Not asked:**

- removing somebody from a group and deleting a group, also where the group
  carries a deny: offboarding must not wait for an approver;
- taking away a role or a permission that denies nothing, and deleting a scope or
  a resource for whose scopes no role denies anything;
- a new description of a permission or scope, and a new name, type or metadata
  of a resource: no access check reads them;
- a SCIM group that is created with members: a new group holds no role;
- what the server does itself: the first administrator, the seeded roles, and
  the erasure of a deleted account.

**What is deliberately absent:** `authz.check`, `authz.check_batch`, and
`token.introspect`. These run at 1 000–12 000 req/s in the benchmark
matrix; a reactor round trip is milliseconds. Hooking them would not
produce a slower check — it would produce a different product. If you need
external input on a per-request authorization decision, write a **deny
grant** in the RBAC engine; it evaluates at hot-path cost, and no reactor
registration can reach that decision path at all (§22.7).

### Failure-policy implications — read this before registering anything security-relevant

Every interceptor registration carries a `failure_policy`, and it decides
what happens when the reactor does not produce a usable reply — a timeout,
a crash, a dropped connection, a rejected reply (bad signature, stale
timestamp, a patch field outside the allow-list). §22.8 puts all of those
in one closed set: **every member resolves the same way.**

- **`fail_open`** — proceed as if the reactor had replied `allow`. Correct
  *only* for a hook that adds something optional, where absence degrades a
  feature rather than a security decision. `token.pre_issue`'s default:
  losing an `ext.` claim enrichment because the reactor is down is a
  product annoyance, not an authorization hole.
- **`fail_closed`** — deny the underlying operation, with an audited
  reason naming the failure. The safe default for every veto-capable
  security hook: `login.post_auth`, `user.pre_create`, `user.pre_update`,
  `grant.pre_assign`, `network.pre_profile_write`, `network.pre_segment_write`.
  An unreachable fraud check has not passed.

Two operational consequences worth planning around, not just knowing:

1. **A `fail_closed` registration is a single point of failure you just
   introduced.** If you register a `login.post_auth` interceptor with
   `fail_closed` (the default — and changing it to `fail_open` on a login
   veto is almost never what you want, see §22.8's composition rule
   below), your reactor process going down starts denying every login in
   that tenant. Run it with the same availability discipline you'd give
   any other component the login path depends on (and, on `token.pre_issue`,
   every running console session, at its next refresh): health checks,
   auto-restart, and — because AMQP redelivers rather than silently
   dropping — a consumer that doesn't wedge on a poison message.
2. **Mixing a `fail_open` hook and a `fail_closed` hook in one
   registration inherits the stricter policy.** A registration subscribed
   to both `token.pre_issue` (open) and `login.post_auth` (closed) can
   veto a login, so it takes `fail_closed` overall — regardless of which
   order you listed the events in, and regardless of what
   `failure_policy` you explicitly set on the enrichment-only half of that
   pair. You cannot make a login-affecting hook fail open by pairing it
   with an enrichment event.

The per-tenant in-flight cap (64 concurrent interceptions by default,
§22.8) fails immediately rather than queueing when breached — an
overloaded `fail_closed` reactor denies under load rather than making
every other request wait behind it. That is deliberate: a concurrency
bound that queued would have turned into an unbounded latency bound on the
login path.

**One account cannot take all of these places.** At most four questions about
the console sign-ins of one account are open at the same time, and at most four
about its refreshes, with at most one about each refresh token. The two are
counted apart, so neither can keep the other out. A request above that is
refused, as a vetoed one is, **whatever the reactor's `failure_policy`: these
limits refuse under `fail_open` too**, because no reactor is asked. Its refresh
token stays valid, and no `reactor.*` row is written; the server log has one
line a minute for such an account. A person reaches the limit only with more
than four sign-ins, or more than four sessions renewing, within the seconds your
reactor needs to answer. The limit holds for each server process on its own, as
the cap above does: with three replicas an account can have twelve questions of
each kind.

Not counted, and bounded by rate limits of their own: certificate sign-ins, the
OAuth2 grants, and the first sign-in of a person through a directory or a
provider, whose `login.post_auth` is asked before there is an account to count.

### The listener idempotency note

Listeners are not delivered yet; see the note at the top of this page.

Stated once above, worth restating on its own: **a listener MUST be
written idempotently.** AMQP redelivers a message when a consumer
disconnects mid-processing without acking — this is normal broker
behavior, not a bug, and it happens to well-behaved consumers during a
deploy or a network blip. A listener that double-counts, double-charges,
or double-fires an external side effect on redelivery was built assuming
an exactly-once guarantee the transport never promised. Interceptors have
the same exposure in principle, but in practice a redelivered *intercept*
event simply produces a second (usually identical) veto/allow decision for
the same underlying operation — a listener's side effects, being
fire-and-forget, are the case where this actually bites.

## Registering a Reactor

Through the admin console's **Reactors** page, or directly:

```
POST /api/v1/reactors
{
  "name": "fraud-check",
  "description": "Scores logins against the fraud service",
  "events": ["login.post_auth"],
  "mode": "intercept",
  "timeout_ms": 800,
  "failure_policy": "fail_closed"
}
```

`timeout_ms` and `failure_policy` are both optional — omitting them takes
the registry default for the events you named (§22.9's table above). The
full field-by-field reference, the merged-validation rule on `PUT`, and
the gRPC equivalent (`ReactorAdminService`) are in
[`sdks/CONTRACT.md` §22.9](../../sdks/CONTRACT.md).

The console's Reactors table shows `last_seen_at` (when the reactor last
consumed from its queue — `null` means it has never connected, shown
distinctly from "connected once, silent since") alongside a rolling 24-hour
health summary: recent timeouts and recent vetoes, read from the audit
trail every dispatch failure and every denial writes. A `fail_open`
timeout is invisible in the outcome by design (the operation proceeded)
but is never invisible here — that pairing is what tells you apart "no
reactor is configured for this event" from "a reactor is configured and
not answering."

## Writing the reactor process itself

Out of scope for this page — that is
[`sdks/CONTRACT.md` §22.10](../../sdks/CONTRACT.md)'s `reactor_serve`
helper, shipped in the eight managed-runtime SDKs and, since contract 1.28,
in the Swift, C and C++ SDKs over a transport the integrator supplies
(§22.11 defers the AMQP client there, not the protocol). The one rule worth
repeating here because it is the one an operator, not just an SDK author,
needs to hold a vendor to: **an unsigned reply is not a reply.** Both
directions of the exchange are signed with the same §8 v2 primitives
AXIAM's own AMQP consumers use, and a reactor implementation — hand-rolled
or SDK-provided — that skips verifying the event or signing the reply is
not a weaker integration, it is a hole in the authorization server it is
attached to.

See also: [Admin Guide](README.md).
