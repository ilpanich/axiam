# Dynamic client registration (RFC 7591, RFC 7592)

AXIAM can let a client **register itself** at `POST /oauth2/register`, without
an administrator creating it first. This is what MCP Inspector, Claude Code and
VS Code expect from an authorization server: they are handed a URL, they
discover the registration endpoint, and they create their own `client_id`.

It is **off by default, on every tenant**. A deployment that changes nothing
registers no client it did not create, and `POST /oauth2/register` answers
`403` on every tenant — the path exists and the feature does not, so nothing a
scanner can reach tells it which tenants have turned it on.

Turning it on is three decisions, and one of them is a security control rather
than a convenience. Read [The D3 warning](#the-d3-warning-audiences) before
enabling `anonymous`.

---

## The three modes

`dynamic_registration` takes one of three values.

| Mode | Who may register | Use it when |
| --- | --- | --- |
| `disabled` (default) | Nobody. `403` for every request. | Always, unless you have decided otherwise. |
| `initial_access_token` | A caller presenting a single-use token an administrator minted. | You want self-registration but not from strangers — a controlled rollout, a demonstration, a customer you are onboarding. |
| `anonymous` | Anybody who can reach the endpoint. | You are fronting MCP servers for end users whose desktop clients register themselves. |

RFC 7591 §1.2 calls the second and third the *protected* and *open* profiles.
The difference is whether an administrator has already decided that a
particular registration should happen.

**The reason to prefer `initial_access_token` that matters most:** its
`dcr_max_clients` allowance cannot be spent by somebody with no credential.
In `anonymous` mode the ceiling is a storage bound *and* an availability
budget, and one stranger can spend all of it — twenty registrations at five
requests a minute is about four minutes' work, after which a legitimate
client's registration is refused. Every attempt is rate-limited and audited,
so the flood is noisy and attributable, and AXIAM reclaims the slots within
the hour ([the sweeper](#the-sweeper)) rather than within the month. But a
mode where the caller has to hold a handle an administrator minted has no
such exposure at all, and if quota exhaustion is a risk you are carrying,
switching modes removes it rather than bounding it.

---

## Every policy field

All six live on the tenant's OIDC policy, resolved through the ordinary
organization-baseline-plus-tenant-override chain (see
[`docs/admin/organization-scope.md`](organization-scope.md)).

| Field | Default | What it does |
| --- | --- | --- |
| `dynamic_registration` | `disabled` | The mode, above. |
| `dcr_allowed_scopes` | `[]` | The scopes a self-registered client may ask for. A `scope` outside this list is `invalid_client_metadata`. An empty list means a self-registered client gets no scopes at all. |
| `dcr_allowed_redirect_hosts` | `[]` | Hosts a self-registered `redirect_uri` may point at, as globs. The loopback hosts are **always** allowed — see [Redirect hosts](#redirect-hosts). |
| `external_client_allowed_resources` | `[]` | **D3.** The audiences a self-registered client may address (RFC 8707 `resource`). See the warning below. |
| `dcr_max_clients` | `20` | How many self-registered clients this tenant may hold. The 21st registration is `403`. |
| `dcr_unused_client_ttl_days` | `30` | How long a self-registered client survives without being *used*. `0` disables the sweep for this tenant. A registration that was never authorized at all, in `anonymous` mode, is on a much shorter clock — see [the sweeper](#the-sweeper). |

Three of them are **ordered** against the organization baseline, so a tenant
may be stricter than its organization and never more permissive:
`dynamic_registration` (a tenant may move `anonymous` → `initial_access_token`
→ `disabled`, never the other way), `dcr_max_clients` (a tenant's value must be
no larger) and `dcr_unused_client_ttl_days` (a tenant's window must be no
longer — and `0`, "never sweep", counts as the longest value of all).

The three **lists** are not ordered and are not validated against the
baseline. They name per-tenant resources — *this* tenant's MCP servers, *this*
tenant's callback hosts — and there is no sense in which one such list is
stricter than another. A tenant override replaces the organization's list
whole; it does not add to it.

### The D3 warning: audiences

> **A self-registered client cannot choose its own audiences.** It inherits
> `external_client_allowed_resources` verbatim, and there is no request member
> that changes that.

Without this control, a stranger who registered a client could name any
`resource` they liked and obtain a token addressed at any service the deployment
fronts.

**It does not keep such a client away from AXIAM itself.** The list bounds what
a client may *name*. A client that sends no `resource`, whatever the list holds,
gets an `axiam:user` token, and AXIAM's own APIs accept it with the rights of
the user who consented; the requested scopes do not narrow them. Only the
routes that require a console sign-in (approvals, consent, the person's own
credentials and data requests) refuse it. The controls on that are the consent
screen, which says so, the registration mode and the user's own permissions.

An **empty** list is not a safe default for `anonymous` mode either. It does
not mean "this client can get nothing": it means the client can obtain only
today's `axiam:user` tokens, which are the tokens **AXIAM's own APIs accept**.
So AXIAM refuses to store a policy that combines `anonymous` with an empty
list:

```
400 Bad Request
Invalid org settings: dynamic_registration: anonymous registration cannot be
enabled while external_client_allowed_resources is empty (D3). A client
registered by an unrelated party inherits that list as its allowed_resources,
and an empty list leaves it able to obtain only the axiam:user tokens AXIAM's
own APIs accept. Name the MCP servers this tenant fronts first
```

Name the MCP servers first. `initial_access_token` mode is deliberately not
interlocked — there an administrator has already vetted the registration by
handing out the credential.

### Sensitive scopes are refused

`dcr_allowed_scopes` may not contain `address` or `phone`. Those two release
personal data under a per-client consent record
([`docs/admin/oidc-authn-parameters.md`](oidc-authn-parameters.md) and the
`sensitive_scopes_enabled` switch), and a self-registered client already
carries a forced consent record of its own — see
[Consent is forced](#consent-is-forced). A client that needs them is a client
an administrator should create through `POST /api/v1/oauth2-clients`.

---

## Enabling it

From the admin console: Organizations → an organization → Settings →
*Dynamic client registration*. That is the baseline, and it is the only surface
that can raise the mode — the ladder is tighten-only, so a tenant may move down
it and never up, and an organization left on `disabled` keeps every tenant
there. Tightening does not widen what earlier registrants can obtain: a client
registered while the mode was `anonymous` stays bound to what an anonymous
registration could hold (see [An update is a registration
again](#the-client-configuration-endpoint-rfc-7592)). A tenant states its own mode from Settings → *Dynamic Client
Registration*, or an organization administrator states one on its behalf from
Organizations → a tenant → *Override dynamic client registration*.

Or through the API:

```bash
curl -X PUT "https://id.example.com/api/v1/organizations/$ORG_ID/settings" \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
        "…": "every existing field, unchanged",
        "dynamic_registration": "anonymous",
        "dcr_allowed_scopes": ["openid", "profile", "email"],
        "dcr_allowed_redirect_hosts": [],
        "external_client_allowed_resources": ["https://mcp.example.com/mcp"],
        "dcr_max_clients": 20,
        "dcr_unused_client_ttl_days": 30
      }'
```

A tenant can then tighten, but not loosen:

```bash
curl -X PUT "https://id.example.com/api/v1/tenants/$TENANT_ID/settings" \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"dynamic_registration": "initial_access_token", "dcr_max_clients": 5}'
```

Once a tenant is not `disabled`, its discovery document gains one member:

```bash
curl "https://id.example.com/.well-known/oauth-authorization-server?tenant_id=$TENANT_ID"
```

```jsonc
{
  "issuer": "https://id.example.com",
  "registration_endpoint": "https://id.example.com/oauth2/register?tenant_id=…",
  // …everything else, unchanged
}
```

A tenant on `disabled` — and any caller that names no tenant — receives a
document with no `registration_endpoint` at all. The member is omitted rather
than sent empty, because RFC 8414 defines no default for it and a present value
is one a conforming client will try.

---

## Registering a client

### Anonymous mode

```bash
curl -X POST "https://id.example.com/oauth2/register?tenant_id=$TENANT_ID" \
  -H "Content-Type: application/json" \
  -d '{
        "client_name": "MCP Inspector",
        "redirect_uris": ["http://127.0.0.1:6274/oauth/callback"],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
        "scope": "openid profile"
      }'
```

```jsonc
201 Created
{
  "client_id": "…",
  "client_id_issued_at": 1789200000,
  "client_name": "MCP Inspector",
  "redirect_uris": ["http://127.0.0.1:6274/oauth/callback"],
  "grant_types": ["authorization_code", "refresh_token"],
  "response_types": ["code"],
  "token_endpoint_auth_method": "none",
  "scope": "openid profile",
  "registration_client_uri": "https://id.example.com/oauth2/register/oa_…?tenant_id=…",
  "registration_access_token": "…"
}
```

`registration_client_uri` and `registration_access_token` are RFC 7592's: where
and how the client later reads, updates and deletes its own registration — see
[The client configuration endpoint](#the-client-configuration-endpoint-rfc-7592).
The token is shown **once**, like a secret, and the client must store it.

No `client_secret`, and no `client_secret_expires_at`: a `none` registration
mints no secret at all, so the members are **absent** rather than empty. A
confidential registration (`client_secret_basic`, `client_secret_post`,
`private_key_jwt` with a key) carries both, with
`"client_secret_expires_at": 0` — AXIAM does not expire client secrets.

### Initial-access-token mode

An administrator mints a token:

```bash
curl -X POST "https://id.example.com/api/v1/oauth2-clients/registration-tokens" \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name": "mcp-inspector-demo", "expires_in_hours": 24}'
```

```jsonc
201 Created
{
  "token": { "id": "…", "name": "mcp-inspector-demo", "expires_at": "…" },
  "initial_access_token": "axiam_dcr_…"
}
```

The handle is shown **once**. It is single-use — the registration that succeeds
spends it — and it expires after at most a week (168 hours; 24 by default). It
carries no identity: what the registration may ask for is the tenant's policy
at the moment it is spent, never the minting administrator's own authority.

The registering client presents it as an ordinary bearer:

```bash
curl -X POST "https://id.example.com/oauth2/register?tenant_id=$TENANT_ID" \
  -H "Authorization: Bearer axiam_dcr_…" \
  -H "Content-Type: application/json" \
  -d '{"client_name": "MCP Inspector", "redirect_uris": ["http://127.0.0.1:6274/oauth/callback"], "token_endpoint_auth_method": "none"}'
```

Outstanding and spent tokens are listed — metadata only, never a handle — at
`GET /api/v1/oauth2-clients/registration-tokens`.

A token that has not been used can be ended, for example when its handle reached
the wrong hands:

```bash
curl -X DELETE "https://id.example.com/api/v1/oauth2-clients/registration-tokens/$TOKEN_ID" \
  -H "Authorization: Bearer $ADMIN_TOKEN"
```

It takes the `oauth2_clients:delete` permission and the token's `id` from the
list, not the handle.

| Answer | When |
| --- | --- |
| `204` | It is revoked now, was revoked before, or had expired unused. |
| `409` | It has already been used. If a client was registered with it, delete that client: revoking the token would not remove it. |
| `404` | The tenant has no such token. |

A registration that presents a revoked token is refused as with any unusable
one. The list shows `revoked_at` until the next cleanup run, which removes
revoked tokens together with expired ones; after that the same request answers
`404`. The act stays in the audit log as `oauth2.registration_token_revoked`,
with the token's id, name and `created_by`.

The mint endpoint refuses while the tenant is not in `initial_access_token`
mode, rather than issuing a credential that would authorise nothing.

---

## The client configuration endpoint (RFC 7592)

A self-registered client can read, replace and delete **its own** registration
at the `registration_client_uri` it was given, by presenting the
`registration_access_token` it was given:

| Request | Does | Answers |
| --- | --- | --- |
| `GET {registration_client_uri}` | read the registration as stored | `200` — never the token, never a secret |
| `PUT {registration_client_uri}` | replace it (full replacement) and **rotate the token** | `200` with the new `registration_access_token`, once |
| `DELETE {registration_client_uri}` | deregister the client | `204` |

```bash
curl "$REGISTRATION_CLIENT_URI" -H "Authorization: Bearer $REGISTRATION_ACCESS_TOKEN"
```

The URI is `{issuer}/oauth2/register/{client_id}` under the issuer the
registration used: `https://id.example.com/t/{tenant_id}/oauth2/register/…` on
a [per-tenant path issuer](../deployment/README.md), and
`https://id.example.com/oauth2/register/…?tenant_id=…` at the root. A client
uses it as given. Nothing about it is advertised in discovery: RFC 8414 defines
no member for it, because the URI is per client and arrives in the registration
response.

**What authenticates.** Only the registration access token, and only in the
`Authorization: Bearer` header. A user's access token, a service account's, the
client secret and another client's registration token are all refused, and so
is a token in the query string (`400 invalid_request` — a token in a URL has
already been written to an access log). The token is 256 random bits; AXIAM
stores its SHA-256 on the client row, compared in the same lookup as the tenant
and the `client_id`, so it works for that client in that tenant and nowhere
else.

**Who has one.** Only clients registered through `POST /oauth2/register` after
this feature shipped. An administrator's client, a
[client ID metadata document](client-id-metadata-documents.md) client and an
older self-registered client have none — manage those through
`/api/v1/oauth2-clients` as before.

**Refusals.** An unknown client, a wrong token, another tenant's client and a
client that has no token are the same `401 invalid_token`, with
`WWW-Authenticate: Bearer error="invalid_token"` (RFC 7592 §2.1: the server
does not reveal whether a client exists). There is no `404`.

**An update is a registration again.** A `PUT` body is the client's complete
metadata (RFC 7592 §2.2): a member it omits is a member it deletes, so start
from what `GET` returned. It must carry its own `client_id` and must **not**
carry `registration_access_token`, `registration_client_uri`,
`client_secret_expires_at` or `client_id_issued_at` (`400 invalid_request`). It
is then validated by exactly the rules of [What a registration may and may not
say](#what-a-registration-may-and-may-not-say), against the tenant's policy **as
it is now** — so a `PUT` cannot keep a scope the tenant has since withdrawn,
widen its grants, leave the redirect-host list, or name an audience; the
audiences are reset to the tenant's current `external_client_allowed_resources`.
**An update is also bounded by how the client was registered** (SB-04). The
CIBA grant is allowed only on a registration an administrator authorised by
minting an initial access token, so a `PUT` may add
`urn:openid:params:grant-type:ciba` only to a client that spent one. The server
records that fact on the client when `POST /oauth2/register` spends the token
(it is never part of an RFC 7591/7592 response and no request can set it).
Without it, a client registered while the tenant was in `anonymous` mode could
keep its management token after the operator tightened the tenant to
`initial_access_token` and then give itself the grant; that `PUT` is now
`400 invalid_client_metadata`. A client that already holds the grant keeps it
across updates. Clients registered before this check read as "no initial access
token on record", whichever way they registered: they cannot newly add CIBA by
`PUT`, and an administrator can still grant it through the admin API.
Two further limits: `token_endpoint_auth_method` cannot change (register a new
client instead), and a `client_secret` in the body must match the issued one —
a client never chooses its own. Members a registration cannot set — the FAPI
profile, `authn_request_params`, `browser_sso`, `managed_by` — are not touched
by an update, whatever the body says. While the tenant's `dynamic_registration`
is `disabled`, `PUT` is refused `403`; `GET` and `DELETE` keep working, so a
client can always see and remove itself.

**A narrower registration narrows the grants already made** (#520). When a
`PUT` — or an administrator's update — removes a scope, every refresh token the
client already holds is narrowed at its next use: the refresh grant keeps only
the scopes the registration still names, mints the access token (and the ID
token, while `openid` remains) with those, and rotates to a refresh token that
holds only those. Adding the scope back to the registration later does not
restore it to an existing grant; the end user authorizes again.

**A scope the tenant withdraws is gone at the client's next request** (#613).
`dcr_allowed_scopes` is a ceiling on every self-registered and Client ID
Metadata Document client's scopes wherever they are read, not only when the
client registers: removing a scope from the list makes an authorization request
naming it `invalid_scope`, and drops it from the next refresh (and from the
refresh token that refresh rotates to), from a `client_credentials` or CIBA
token and from a token exchange — without the client sending a `PUT` and
without the client row being rewritten, so `GET` still reports what was
registered. An access token minted before the change keeps the scope until it
expires. Putting the scope back on the list offers it again to new
authorizations; a refresh token already narrowed stays narrowed. Clients an
administrator created are not affected by the list.

**The administrator API is bounded the same way** (#636, #680). `PUT
/api/v1/oauth2-clients/{id}` on a client whose `managed_by` is `dcr` or `cimd`
answers `422` when the request would *add* a scope outside `dcr_allowed_scopes`
(`scope_exceeds_ceiling`) or a grant the registration endpoint would itself
refuse (`grant_exceeds_registration_policy`): `client_credentials`, the device
grant, token exchange, and CIBA unless the tenant's `dynamic_registration` is
`initial_access_token` (never for a `cimd` client). The check calls the same
function `POST /oauth2/register` uses, and the row is left unchanged. A scope or
grant the row already holds is not counted, so an edit that sends the whole
record back still saves. A client an administrator created (`managed_by: admin`)
is not bounded; to give an application such a grant, register it through the
admin API.

Two more members are bounded by the same rule (#746). An `allowed_resources`
entry outside the tenant's `external_client_allowed_resources` answers `422
resource_exceeds_registration_policy`, and a `redirect_uris` entry its
registration would refuse answers `422 redirect_exceeds_registration_policy`.
Which rule applies follows the row's `managed_by` (#768):

- a `dcr` row: the host must be in `dcr_allowed_redirect_hosts` (the loopback
  hosts are always inside);
- a `cimd` row: the URI must pass the tenant's CIMD policy, the same function
  that validates a client's metadata document. That is `https`, or `http` on a
  loopback host; no fragment; a host in `cimd.trusted_redirect_domains`
  (loopback always allowed); and, while `cimd.restrict_same_domain` is on (the
  default), the host of the client's own `client_id` URL. `dcr_allowed_redirect_hosts`
  plays no part for a `cimd` row. See
  [Client ID Metadata Documents](client-id-metadata-documents.md).

Both name the offending entries in the message and leave the row unchanged.
As for scopes and grants, a resource or redirect URI the row already holds is
not counted, so a policy that has narrowed since registration does not strand
an otherwise editable client; an administrator-managed client is not bounded.
A `cimd` row's `redirect_uris` are in any case replaced from the document on
its next fetch, so an edit lasts at most one cache period
(`cimd.max_cache_secs`).

**Rotation.** A successful `PUT` returns a new token and the old one stops
working in the same database statement. Of two concurrent updates with one
token, one succeeds and the other gets `401`. A refused update rotates nothing.
A client that loses the `PUT` response has lost its token; it cannot recover
it, and an administrator deletes the client through the admin API.

**Deletion.** `DELETE` removes the client, revokes its refresh tokens, deletes
its outstanding authorization codes and pushed requests, and frees its place
under `dcr_max_clients`. AXIAM refuses the access tokens issued through it, to
the client and to users, within about five seconds; a resource server that only
verifies signatures accepts them until they expire (15 minutes by default). All of
this is the same when an administrator deletes a client. The end user's own sessions
are not touched, and the consent records users gave the client stay theirs to
withdraw. The token dies with the client; a second `DELETE` is `401`.

**Limits and audit.** The three routes share one per-IP rate limit at the
registration preset, `AXIAM__RATE_LIMIT__DCR_PER_MIN` (5/minute), in a bucket
separate from `POST /oauth2/register`'s. Every request, served or refused, is
audited as `oauth2.client_configuration_read`, `…_updated`, `…_deleted` or
`…_refused`, with the operation and the error code; the `client_id` is
recorded only when it has the shape AXIAM mints, and the token is never
recorded in any form.

---

## What a registration may and may not say

| Member | Answer |
| --- | --- |
| `redirect_uris` | Required. `https`, or `http` on a loopback host. No fragment. Host must pass `dcr_allowed_redirect_hosts`. |
| `grant_types` | `authorization_code` and optionally `refresh_token`. Must include `authorization_code`. Defaults to `["authorization_code"]`. |
| `response_types` | `["code"]`, which is the RFC 7591 default and the only value AXIAM implements. |
| `token_endpoint_auth_method` | `none`, `client_secret_basic`, `client_secret_post`, `private_key_jwt`. Defaults to `client_secret_basic` (RFC 7591 §2's default, not AXIAM's). |
| `jwks` / `jwks_uri` | At most one, and required for `private_key_jwt`. A `jwks_uri` must be absolute `https`. |
| `scope` | Space-delimited, within `dcr_allowed_scopes`. Omitted means no scopes. |
| `client_name` | Optional. Shown on the consent screen, marked as unchecked, so give it one. |
| `id_token_signed_response_alg` | Optional: an algorithm that discovery lists in `id_token_signing_alg_values_supported` (`EdDSA`, `ES384`). Any other value (`ES384` without a key that signs it, `RS256`, `none`, ...) is ignored, in a registration and in an update: the request succeeds and the response leaves the member out. Left out or ignored, the client gets the deployment's default. Until 1.10.0 the member was always ignored. |
| `software_statement` | **Refused** with `invalid_software_statement`. |
| everything else | Ignored, per RFC 7591 §2. `client_uri`, `logo_uri`, `contacts`, `tos_uri`, `policy_uri` and the localised `client_name#xx` forms all arrive from real clients and are dropped. |

Four things the request does not decide at all. They are not validated, they
are **overwritten**, and the response echoes what was stored:

- `allowed_resources` — the tenant's `external_client_allowed_resources` (D3);
- `profile` — always `standard`; a self-registered client can never carry the
  FAPI 2.0 profile ([`docs/admin/fapi2-profile.md`](fapi2-profile.md));
- `managed_by` — always `dcr`;
- the consent requirement — always on.

`software_statement` is refused rather than ignored because it is a *signed*
assertion about the client: a server that dropped it would be treating an
unverified request as though it had been verified, which is the one failure the
member exists to prevent.

### Redirect hosts

`dcr_allowed_redirect_hosts` takes two forms and nothing else:

| Pattern | Matches |
| --- | --- |
| `mcp.example.com` | exactly that host |
| `*.example.com` | `mcp.example.com`, `a.b.example.com` — **not** `example.com`, and **not** `evil-example.com` |
| `*` | any host |

A pattern with `*` anywhere else (`mcp*.example.com`, `*.*.com`) matches
nothing. Refusing to guess is deliberate: a host allow-list in front of a
redirect is a security check, and a general-purpose glob in front of a security
check is where a matching bug becomes an open redirect.

`127.0.0.1` and `localhost` are always allowed, whatever the list says —
including when it is empty, which is the default. Every desktop MCP client
receives its callback on the loopback interface under RFC 8252 §7.3, so a
tenant whose glob excluded them would have enabled registration for nobody.
Allowing them adds no reach: a loopback URI is reachable only from the machine
the user is sitting at. The [public-clients](public-clients.md) page has the
port rule.

`http://[::1]/…` registers too, and the three loopback hosts are
interchangeable nowhere else: each matches only itself at request time.

### Error codes

Per RFC 7591 §3.2.2, with the status AXIAM answers:

| Code | Status | When |
| --- | --- | --- |
| `invalid_request` | `403` | Registration is `disabled`; the initial access token was missing, malformed, expired, spent or another tenant's; the tenant is at `dcr_max_clients`. |
| `invalid_redirect_uri` | `400` | A `redirect_uris` entry is unusable or outside the host glob. |
| `invalid_client_metadata` | `400` | Anything else the server will not register. |
| `invalid_software_statement` | `400` | `software_statement` was present. |

The three `403`s are deliberately indistinguishable from each other in the
response: a caller holding nothing must not be able to learn which mode a
tenant is in, or whether a handle it guessed names a real token.

---

## Consent is forced

A client an administrator did not create is an unrelated party, so **the first
authorization per end user goes through the consent screen**, whatever scopes
the client asked for. Nobody at your deployment decided this application should
exist; the only person who can decide whether it may act as somebody is that
somebody.

The page shows the application's name, its `client_id` and the address the
sign-in returns to, says that the application registered itself, that no
administrator has verified it and that nobody has checked the name, and
lists every scope the request asks for: `openid`, `profile`, `email` and `roles`
in words, any other by its name. **Allow** records the whole set; **Not now**
records nothing, and the application receives `access_denied`.

The page also says that allowing the application lets it use this sign-in
service in the person's name, with the permissions they have there, and that
the listed scopes do not limit that (see
[The D3 warning](#the-d3-warning-audiences)).

**What the name and address are.** The page asks the server
(`GET /api/v1/account/consents/oidc-client`, the signed-in user's own console
session, own tenant only). The name is the one the client registered, without
control or text-direction characters and at most 100 characters. The address is
the origin of the **registered** redirect URI that the request names; for a
pushed request, and when it matches none, every registered origin is listed. A
`redirect_uri` beside a `request_uri` is not looked at: the sign-in returns to
the pushed one. Nothing from the page's own URL is shown as either. **Allow** is
disabled until the server has answered. If the lookup fails, the page shows the
`client_id` alone and says so.

A name is the application's own claim: anyone can register one called like a
product your users trust. The address the sign-in returns to is what to check.

The grant is recorded through the existing OIDC-scope consent records, so the
end user withdraws it as they withdraw any other, in the console under
*Privacy & Data* or through the API:

```bash
curl -X DELETE "https://id.example.com/api/v1/account/consents/oidc-scopes/$CLIENT_ID" \
  -H "Authorization: Bearer $USER_TOKEN"
```

`$USER_TOKEN` is the user's own console sign-in. A token AXIAM minted for an
OAuth2 client can neither grant nor withdraw this consent (`403`).

**A withdrawal ends the application's access** (since 1.10.0). It revokes the
refresh tokens the application holds from this user and deletes the
authorization codes, device grants and CIBA requests it has not redeemed yet; each
then answers `invalid_grant`. An access token already issued is not recalled: it
works until it expires (15 minutes by default). Other users and other
applications are not affected. A `503` means that the withdrawal did not get
through; repeating the request completes it.

An authorization code and a refresh token of such a client also need a consent
on record whenever they are used. The device and CIBA grants, which only an
administrator can give such a client, write no consent record and do not ask for
one: there the user approves each request. They end with a withdrawal all the same.

For a client an administrator created, a withdrawal stops the release of the
address and telephone number and ends no grant.

The record covers the **scope set** the user was shown, so a client that later
asks for more re-prompts rather than inheriting. A client that has been
declined — the user reached the consent screen and came back without granting —
receives `access_denied`; a `prompt=none` request that would need the screen
receives `consent_required`.

---

## Abuse controls

Everything an unrelated party can reach without a credential is bounded:

| Control | Default | Configure with |
| --- | --- | --- |
| Per-IP rate limit | 5 requests/minute | `AXIAM__RATE_LIMIT__DCR_PER_MIN` |
| Clients per tenant | 20 | `dcr_max_clients` |
| Unused-client sweep | 30 days | `dcr_unused_client_ttl_days` |
| Never-authorized sweep (`anonymous` only) | 1 hour | not configurable — see [the sweeper](#the-sweeper) |
| Audit | every attempt | — |
| [Client configuration](#the-client-configuration-endpoint-rfc-7592) rate limit | 5 requests/minute, own bucket | `AXIAM__RATE_LIMIT__DCR_PER_MIN` |

**Both numbers govern client ID metadata documents too**, counted separately
and against the same value: a tenant running both mechanisms gets
`dcr_max_clients` self-registered clients *and* `dcr_max_clients` shadow rows,
so neither can exhaust the other's allowance, and each is swept on
`dcr_unused_client_ttl_days` under its own clock. They keep their `dcr_` names
because dynamic registration defined them, which is the same convention
`dcr_allowed_scopes` follows. See
[client ID metadata documents](client-id-metadata-documents.md#cleaning-up).

Five per minute is the smallest limit in AXIAM, and the reasoning is the
sharpest: this is the only endpoint that writes on behalf of a caller holding
no credential, and each accepted request allocates a row. The honest traffic it
has to accommodate is one person registering one MCP client once.

Every registration attempt, successful or not, is an audit event —
`oauth2.client_registered` or `oauth2.client_registration_refused`. The
metadata carries the `client_id` AXIAM minted and the refusal code, and
deliberately carries no client-supplied string: a refused registration's
`client_name` and `redirect_uris` are attacker-controlled, and an audit viewer
is a place where strings are read by people.

### The sweeper

A background sweep, registered with the job runner behind
[`GET /health/jobs`](../deployment/README.md), deletes `managed_by: dcr`
clients that have not been authorized within their tenant's
`dcr_unused_client_ttl_days`. A sibling sweep does the same for
`managed_by: cimd` rows on its own counter, and a third drops expired initial
access tokens. Before it removes a client, the sweep revokes the client's
refresh tokens and deletes its outstanding authorization codes and pushed
requests, as an administrator's `DELETE` does (#517): a `cimd` row comes back
on its client's next request, and nothing granted to the old row may come back
with it. A client whose grants cannot be revoked is kept for the next sweep.

```bash
curl https://id.example.com/health/jobs | jq '.jobs.dcr_unused_clients'
curl https://id.example.com/health/jobs | jq '.jobs.cimd_unused_clients'
```

What it will not touch:

- **`admin` clients.** An administrator's client is never swept, however long
  it sits unused. Somebody decided it should exist.
- **A tenant whose TTL is `0`.** That is the explicit opt-out for a deployment
  that prunes out of band.
- **A tenant whose settings cannot be read.** The fail-closed direction for a
  sweep that deletes is to delete nothing.

The clock it reads is `last_authorized_at` — stamped when the client is issued
an authorization code — falling back to `created_at` for a client that has
never been authorized.

### The second clock: never authorized, in `anonymous` mode

A registration that has **never** been authorized, in a tenant whose effective
mode is `anonymous`, is measured against **one hour** from `created_at`
instead of against `dcr_unused_client_ttl_days`.

The thirty-day default is sized for a client somebody uses monthly. A client
registered and never authorized is not that client: every MCP client this
exists to serve — Inspector, Claude Code, VS Code — authorizes within seconds
of registering, because registration is the first step of the same flow. One
TTL was serving two situations with nothing in common, and that is what made
`dcr_max_clients` an availability budget a stranger could hold for a month.
An hour-old registration nobody has authorized is either abandoned or hostile,
and AXIAM can tell it apart from a quiet-but-real client with no extra
bookkeeping, because the row carries no `last_authorized_at`.

Three things it deliberately does not do.

- **It does not apply in `initial_access_token` mode.** There the row exists
  because an administrator minted a handle and somebody redeemed it; there is
  no unauthenticated exposure to bound, and an operator who hands somebody a
  registration token on Friday should not find the registration gone on
  Monday. Nor in `disabled` mode, where such rows are leftovers from a mode
  the tenant has since turned off.
- **It does not read a client that completed a flow.** Authorize once and the
  client is on the thirty-day window like any other, whatever mode the tenant
  is in.
- **It is not switched off by `dcr_unused_client_ttl_days: 0`.** That value is
  a decision about how long a client somebody *uses* is kept, and a
  registration nobody has ever authorized is not that client. An operator who
  prunes out of band still gets the hour on the one sweep that deletes rows
  strangers created.

The hour is a constant rather than a tenant setting, which is the one place
this file describes a sweep window an operator cannot change. The reasoning,
and what changing it would cost, is on
`axiam_core::models::settings::DCR_UNAUTHORIZED_CLIENT_TTL_SECS`.

A swept client's users see their MCP client ask to register again, which it
does automatically. If that is disruptive, raise the TTL — and note that a
client reaching the second clock has not completed an authorization, so there
are no users to disrupt.

---

## MCP Inspector, translated from Keycloak's guide

Keycloak's MCP guide configures its realm for MCP Inspector with client
registration open, a redirect URI on `http://localhost:6274`, and an audience
mapper for the MCP server. The AXIAM settings that mean the same thing:

| Keycloak | AXIAM |
| --- | --- |
| Client registration policy: anonymous | `dynamic_registration: "anonymous"` |
| Allowed scopes on registered clients | `dcr_allowed_scopes: ["openid", "profile"]` |
| Redirect URI `http://localhost:6274/*` | nothing — loopback is always allowed; the client registers its own URI and AXIAM accepts any port on it |
| Audience mapper adding the MCP server to `aud` | `external_client_allowed_resources: ["https://mcp.example.com/mcp"]`, and the client sends `resource=` — [RFC 8707 proper](../api/resource-indicators.md), not a mapper |
| — | `dcr_max_clients`, `dcr_unused_client_ttl_days`: no Keycloak equivalent |

The last two rows are where AXIAM differs on purpose. Keycloak's audience
mapper is a workaround for not implementing RFC 8707; AXIAM mints the audience
from the `resource` parameter the client actually sends, so a token is
addressed at one MCP server rather than at whatever the mapper was configured
to add. And Keycloak's open registration has no ceiling and no sweep.

---

## See also

- [Public clients and loopback redirects](public-clients.md) — the `none` auth
  method and the RFC 8252 §7.3 port rule these clients rely on.
- [Resource indicators](../api/resource-indicators.md) — what
  `external_client_allowed_resources` feeds, and what `aud` a registered client
  can obtain.
- [The FAPI 2.0 profile](fapi2-profile.md) — why a self-registered client can
  never carry it.
- [`sdks/CONTRACT.md` §28.12](../../sdks/CONTRACT.md) — the SDK operations for
  the client configuration endpoint, and why the token is `Sensitive`.
