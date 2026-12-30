# The browser login hop (`browser_sso`)

**Wave W3 of [`claude_dev/basic-op-gap-plan.md`](../../claude_dev/basic-op-gap-plan.md)
§4.0.** Sits beside [FAPI 2.0 profile and mTLS](fapi2-profile.md): both are
per-client switches on the same registration, and both default to what an AXIAM
client already was.

---

## What problem this solves

Before this, `/oauth2/authorize` could serve only relying parties that already
held an AXIAM access token — in practice, first-party applications on AXIAM's
own origin.

The reason is the `axiam_access` cookie. It is `SameSite=Strict`, which is
right for an API cookie and fatal for an authorization endpoint: a browser does
not send a Strict cookie on a **cross-site top-level navigation**, and that is
exactly what an OpenID Connect redirect from a relying party is. A user who had
signed in five seconds earlier arrived at `/oauth2/authorize` anonymous, and an
anonymous request was answered with a `401` JSON body. There was no sign-in
page to be sent to.

`browser_sso` adds one.

---

## Turning it on

One field on the client registration. It defaults to `false`, which is what
every client registered before this wave is.

```jsonc
POST /api/v1/oauth2-clients
{
  "name": "third-party-rp",
  "redirect_uris": ["https://rp.example/callback"],
  "grant_types": ["authorization_code", "refresh_token"],
  "scopes": ["openid", "profile"],

  "browser_sso": true          // <- the switch
}
```

With it on, an authorization request that carries no access token is answered
in one of three ways:

| The browser | The answer |
|---|---|
| carries a valid `axiam_op_session` cookie for this tenant | authorized as that user; the ordinary code redirect follows |
| carries none | `302` to `/login?return_to=…`, and back here afterwards (`&fresh=1` added on the `honour` lane when the request in force says `prompt=login` or `max_age=0` — see below) |
| carries one that names no live session | `302` to `/login?return_to=…&reauth=1`; the dead cookie is cleared |

With it off — the default — the answer is the `401` it has always been, and the
`axiam_op_session` cookie is **not read at all**. That is the property to hold
on to when reasoning about a deployment: turning nothing on changes nothing.

### It is permitted on a `fapi2` client

Unlike every other lane switch, `browser_sso` is *not* refused on the FAPI 2.0
profile. It relaxes nothing: it decides how a request with **no principal** is
answered, and every gate — PAR, exact `redirect_uri`, PKCE, the profile bundle
— runs on the return leg exactly as it runs on a request that never hopped.

### It honours no authentication-request parameter by itself

`browser_sso` decides *whether a browser can sign in here*. Whether the
authorization request's OpenID Connect parameters mean anything is a **separate
switch**, `authn_request_params` — see
[Standard-lane OpenID Connect parameters](oidc-authn-parameters.md). A client
with `browser_sso: true` and `authn_request_params: ignore`, which is what
every client registered before W4 has, gets the hop and nothing else:
`prompt`, `max_age`, `acr_values`, `claims` and `id_token_hint` are ignored as
they always were, and `login_hint`, `display` and `ui_locales` reach no
`/login` URL — the redirect is `/login?return_to=…` and nothing more.

What the hop does is make the parameters *reachable*: there is finally a
browser session for them to be about. Two later waves read them, both behind
`authn_request_params: honour` and neither behind this switch:

| Wave | Adds to the `/login` URL |
|---|---|
| W4 | `&reauth=1` and `&acr=…` — reauthenticate, and which factor to demand |
| W5 | `&login_hint=…`, `&display=…`, `&ui_locale=…` — pre-fill, layout, language |
| G-B | `&idp=<uuid>` — the provider to start with; **not** behind `authn_request_params` (see below) |
| #835 | `&fresh=1` — first hop only: the request in force (the pushed copy under PAR, the query string otherwise) says `prompt` containing `login` or `max_age=0`, so the sign-in page must not start a provider by itself (see below) |

Everything in that table is built by one function
(`axiam_oauth2::login_hop::build_login_redirect_for`), which is why the
`return_to` validation, the loop guard and the same-origin requirement below
apply identically to all of it. See
[`docs/compliance/oidc-conformance.md`](../compliance/oidc-conformance.md)
rows 23–25.

### The `idp` parameter

`&idp=<uuid>` is the one addition to the `/login` URL that does **not** wait for
`authn_request_params: honour`. It is the id of the federation provider the
sign-in page should start with — resolved on the server from the request's
`axiam_idp_hint` or from the client's `default_idp` — and it is appended on every
lane, to the first hop and to the re-authentication hop alike. It is a validated
UUID of a provider the tenant's public list already shows, never the relying
party's string, and when nothing resolves the URL is byte-identical to one
built without the feature, apart from the hint's own echo inside `return_to`
(the request's query string, carried verbatim as always). It is never put on a
`/consent` redirect. The sign-in page acts on it only after the person has
entered their workspace, and never by itself on a re-authentication hop. The
resolution rules, `default_idp` and the page's auto-redirect behaviour are in
[Choosing the provider](oidc-authn-parameters.md#choosing-the-provider-axiam_idp_hint-and-default_idp).

### The `fresh` parameter

`&fresh=1` (#835, D-N28) marks a **first** hop — no OP session — whose request
demands a fresh authentication: `prompt` names `login`, or `max_age=0`. The
server decides it with the parse the `honour` lane decides with, from the
request in force: the pushed request beside a `request_uri` (the sign-in page
cannot see that one at all), the query string otherwise. The page reads it as
"never start a provider by itself"; it is never read out of `return_to`. It is
appended last, only on the `honour` lane, never on an interaction hop (which
already says `reauth=1`) and never on a `/consent` redirect. It changes nothing
that is issued: the return leg is judged on the session the sign-in created,
exactly as without it. Unlike `reauth`, it does not end a session or count
against the re-authentication loop guard, because a first hop has no session.
The sign-in page also writes it itself, in place of a `reauth=1` or step-up
`acr` it strips from the address bar, so that a reload of an interaction hop
stays quiet too (#836). The server never reads it.
The full list of what marks a re-authentication is in
[What the sign-in page does with `idp`](oidc-authn-parameters.md#what-the-sign-in-page-does-with-idp).

---

## The `tenant_id` parameter

Every session, client and authorization code in AXIAM is tenant-scoped, and
until this wave the tenant came exclusively from the caller's own access token.
An anonymous browser has none, so an anonymous authorization request must name
its tenant:

```
GET /oauth2/authorize?response_type=code&client_id=oa_…&redirect_uri=…
                     &scope=openid&state=…&tenant_id=<uuid>
```

It is the same parameter `/oauth2/end_session`, `/oauth2/token` and the
tenant-scoped discovery document already take. Two properties worth knowing:

- It is **ignored** whenever a principal was resolved from an access token. The
  token's tenant is the tenant it acts in, and a query parameter does not move
  that.
- Omitting it on an anonymous request gives today's `401`, `browser_sso` or
  not. That is why adding the parameter cannot have changed anything for a
  client registered today: none of them has ever sent it.

The published `authorization_endpoint` in the discovery document does not carry
it. A relying party on the hop appends it.

### On a per-tenant issuer path, the path is the tenant

A deployment with `AXIAM__AUTH__TENANT_ISSUER_PATHS` set also serves the
authorization endpoint at `/t/{tenant_id}/oauth2/authorize` (T21.6), and that
endpoint's discovery document publishes it with no `tenant_id` parameter. A
relying party that discovered a tenant issuer sends no `tenant_id`. If it does
send one, the request is refused `invalid_request`, because two tenant selectors
on one request is the shape a confused-deputy bug takes. The hop on that path
sends the browser back to that same path, with exactly the query the relying
party sent, so the authorization response names the tenant issuer the client
discovered (RFC 9207). Browser sign-on there needs the cookie copy described
below.

---

## The `axiam_op_session` cookie

A **second** cookie, set on every browser sign-in beside the three that already
exist. The first three are unchanged — that is the reason there is a second one.

```
Set-Cookie: axiam_op_session=<256 random bits>;
            HttpOnly; Secure; SameSite=Lax; Path=/oauth2/authorize;
            Max-Age=<session lifetime>
```

Only its SHA-256 is stored (`session.browser_token_hash`), the way a refresh
token is. Every attribute is doing a job:

- **`SameSite=Lax`** — sent on top-level GET navigations and nothing else. That
  is precisely the relying party's redirect, and precisely *not* an `<iframe>`,
  an `<img>` or a cross-site `fetch`.
- **`Path=/oauth2/authorize`** — a browser that sends this cookie cross-site can
  obtain exactly one thing: an authorization code, for a registered client, at
  a `redirect_uri` that matched exactly, bound to the relying party's own PKCE
  and `state`. It reaches no API endpoint.
- **`HttpOnly`** — not readable from script.
- **`Secure`** — **always**, and unlike the other three it does *not* follow
  `AXIAM__AUTH__COOKIE_SECURE` (D-18). It is the only `SameSite=Lax` cookie
  AXIAM sets, i.e. the only one a browser sends on a *cross-site* top-level
  navigation, and the endpoint it is scoped to must be TLS-protected anyway
  (RFC 6749 §3.1). Loopback development is unaffected — browsers store `Secure`
  cookies set from `http://localhost` and `http://127.0.0.1`. What it refuses
  is a browser login hop over plaintext to a non-loopback host: there,
  `browser_sso` clients will see the `login_required` described below, and the
  fix is TLS, not a flag.
- **`Max-Age`** — the session's lifetime (`refresh_token_lifetime_secs`), not
  the access token's: the value names the session row.

### A second copy for a per-tenant issuer

`Path=/oauth2/authorize` is not a prefix of `/t/{tenant_id}/oauth2/authorize`,
so the browser never sends that cookie to a per-tenant authorization endpoint.
Until D-11 the hop there always ended in `login_required`. On a deployment
serving per-tenant issuers, every sign-in therefore sets the cookie **twice**:

```
Set-Cookie: axiam_op_session=<value>; HttpOnly; Secure; SameSite=Lax;
            Path=/oauth2/authorize; Max-Age=<session lifetime>
Set-Cookie: axiam_op_session=<same value>; HttpOnly; Secure; SameSite=Lax;
            Path=/t/<the session's tenant>/oauth2/authorize; Max-Age=<same>
```

- **Only the session's own tenant.** A browser signed in to tenant A holds no
  cookie scoped to tenant B. A copy presented at another tenant's path is looked
  up in that tenant and names nothing: the browser is asked to sign in, and is
  never issued a code there.
- **Same name, same value.** Browsers keep cookies with one name and different
  paths side by side, and these paths never overlap, so a request carries at
  most one copy and both copies name the same session row. Revoking the session
  ends both.
- **The same rules on both paths.** The `browser_sso` gate, the account re-read
  and the honour lane apply on both paths. A password step that still owes a
  factor sets no copy.
- With the setting off, only the bare cookie is set, exactly as before.

Every sign-in sets both copies: password, OPAQUE, MFA verify, forced enrolment,
both passkey ceremonies and the federated sign-in. The tenant copy's path spells
the tenant as the lower-case, hyphenated UUID that discovery publishes. A
relying party that spells the segment another way (upper case, no hyphens)
reaches an endpoint the browser sends no cookie to, and the hop ends in
`login_required`.

### The limitation this buys, stated plainly

**Cross-site hidden-iframe silent renew does not work, and fails closed.** The
pattern of loading `/oauth2/authorize?prompt=none` in an invisible frame to
refresh a session without a page navigation depends on the OP's session cookie
being sent inside a frame — which is the same thing that lets any site on the
internet frame the endpoint and observe whether a visitor has a session here.

AXIAM takes the other side. Relying parties renew with a **top-level**
`prompt=none` navigation, or with a refresh token.

Setting the cookie to `SameSite=None` would buy the iframe pattern back and
sell the probe with it. It is a deliberate decision (plan §9), not an
oversight, and it should not be changed without replacing the property it
protects.

### Same-origin SPA is a requirement, not a preference

The sign-in page is redirected to as a **path** (`/login?return_to=…`), and
`return_to` is a path on the API's origin. Both are deliberate: the cookie is
scoped to `/oauth2/authorize` on that origin, so a browser signing in somewhere
else would come back without it. This is the topology `docker/nginx.conf` and
the deployment guides describe, and the one the admin UI is built for
(`baseURL: "/"`).

A deployment serving the admin UI from a different host than the API cannot
complete the hop. `AXIAM__AUTH__SSO_SPA_ORIGINS` (comma-separated), which governs where a
federation SSO handoff code may be sent, does not change that — the cookie is
the binding constraint, not the redirect check.

---

## The PAR window bounds the hop

A pushed authorization request's `request_uri` lives **60 seconds** (RFC 9126
§2.2). A user who is not signed in and takes longer than that to type a password
comes back to a handle that no longer exists.

That is not worked around, because RFC 9126 §2.2 intends it. It is reported so
the relying party can act:

```json
{
  "error": "invalid_request_uri",
  "error_description": "the pushed authorization request expired while signing in
                        or giving consent (a request_uri lives 60 seconds, and
                        ten minutes for a user who was signed in already); push
                        it again and restart the authorization request"
}
```

The relying party pushes again and restarts. Two operational consequences:

- A `require_par` client whose users routinely take longer than a minute to
  sign in will see this. Either the relying party retries on
  `invalid_request_uri` (the correct fix), or that client does not use PAR.
- An **already signed-in** user has ten minutes instead. When the request still
  needs them (a fresh sign-in, a second factor, or consent), its `request_uri` is
  spent by the time the browser leaves. AXIAM then stores the same parameters
  under a new `request_uri` and puts that one into the `return_to`. It is bound
  to the tenant, the client and that browser (by an `axiam_login_hop_…` cookie,
  see below), works once, and expires 599 seconds after the client's push, below
  the 600 seconds FAPI 2.0 allows. The `request_uri` the client pushed stays
  spent. If AXIAM cannot store it, the relying party gets `server_error` and the
  user sees no sign-in page. For the consent page, the `return_to` also carries
  the pushed `scope`, if one was pushed; a `scope` in the client's query is
  dropped, because it does not count beside a `request_uri`. A `redirect_uri` the client's query named is replaced in
  the `return_to` by the pushed one.

### A handle that is already dead never reaches the sign-in page

The window above is about a handle that dies *during* the hop. The other case is
a handle that was dead *before* it — already spent by a completed authorization,
expired, or issued to a different client — and until this release the difference
was not visible to anybody: the authorization endpoint could not read a
`request_uri` before sending an anonymous browser to `/login`, because the handle
is single-use and is spent later, in the handler, once there is somebody to spend
it for. So the person signed in, and the request was refused on the way back.

The endpoint now **reads** the handle before building that redirect — a read, not
a redemption: the single-use decision stays where it was, and a handle that is
merely *unfinished* is still sent to the sign-in page, which is what lets the
same `request_uri` be presented twice before the first authorization completes.
Only a handle that is already unusable is refused, and the refusal goes:

- to the relying party, as `error=invalid_request_uri` on the client's
  registered `redirect_uri` with the request's own `state`, when the
  authorization request named one (RFC 6749 §4.1.2.1); or
- to the person, as the authorization endpoint's own error page, when it did
  not — a refusal is still not a licence to send a browser somewhere the client
  never registered.

A `request_uri` issued to a **different** client keeps its own answer,
`invalid_request`: that is a client spending someone else's handle, not a handle
that is gone, and an audit trail that cannot tell the two apart is worth less.

---

## The loop guard

`authorize → /login → authorize` would be a loop if the second `authorize`
could produce a third — a browser refusing cookies, a user signing into a
different tenant, a session expiring between the legs.

It cannot. Every login redirect the server builds carries `axiam_login_hop`
inside its `return_to`, and an authorization request that **arrives** carrying
that marker is never redirected again, whatever its value. If it still has no principal it is
answered:

```json
{
  "error": "login_required",
  "error_description": "the sign-in did not establish a session for this tenant
                        at this origin; sign in again from the relying party,
                        and check that the browser accepts the axiam_op_session
                        cookie"
}
```

So a chain is at most two authorization requests and one sign-in page.

**Seeing this in production means something is wrong**, and the message names
the two candidates: the browser is refusing the cookie (a third-party-cookie
blocker with an over-broad rule, a `Secure` cookie on a plaintext origin), or
the user signed into a tenant other than the `tenant_id` the request named.
It is logged at `warn` with the tenant and client id.

### The marker is not proof of a sign-in

Anybody holding the browser can add the marker to a URL. On the `honour` lane,
a request that asks for an interaction (`prompt=login`, `prompt=consent`,
`prompt=select_account` or `max_age=0`) is therefore recorded on the server when
the browser leaves for the sign-in page, for ten minutes. For such a request the
marker's value is an opaque handle of that record instead of `1`, and the
response sets a cookie, `axiam_login_hop_` and sixteen hex digits (`HttpOnly`,
`Secure`, `SameSite=Lax`, scoped to the authorization endpoint).

The request gets a code when it comes back only if the record is still live, was
written for the same tenant, client and browser, has not been used, the request
is the one it was written for, with every parameter unchanged, and the session
authenticated **after** it was written. For `prompt=consent` and
`prompt=select_account` from a browser that held no session, any sign-in counts,
also one through a provider that authenticated the user earlier. Anything else is
answered `login_required` at the relying party. Two tabs have a record each. A
browser keeps at most ten of these cookies; an eleventh removes the oldest, and
the sign-in that one belonged to is answered `login_required`.

What a user can run into: `login_required` after a sign-in page was left open for
more than ten minutes, after the cookie was blocked or deleted, and,
once, for a sign-in that was under way while the server was upgraded to this
version. Starting again from the relying party is the way out of the first and
the last.

Clocks matter here. A re-authentication at a federated provider whose clock is up
to 60 seconds behind is dated at the moment AXIAM sent the user there, so it
counts; a provider further behind is refused as before. AXIAM's own nodes are
compared without any tolerance: if the node that signs the user in is behind the
node that recorded the request by more than the sign-in took, the answer is
`login_required`. Run NTP on every node.

---

## What logging out does

Both `POST /api/v1/auth/logout` and RP-initiated `GET /oauth2/end_session`, on
the bare path or a tenant path, clear **every** copy of `axiam_op_session`
alongside the other three cookies once the session row it named is gone. A user who signs out through one relying party is not silently recognised
by the next.

An `end_session` request with an `id_token_hint` naming the session (`sid`) ends
that session directly. The endpoint cannot see the cookie, which is scoped to the
authorization endpoint, so every request then goes on by `302` to the `/logout`
sub-path of the authorization endpoint it came through, either
`/oauth2/authorize/logout` or `/t/{tenant_id}/oauth2/authorize/logout`, which the
cookie does reach. If the cookie still names a live session there (the hint was
missing, invalid or for another session), AXIAM asks "Do you want to sign out?" and
ends that session only when the person confirms. The browser then continues to the
allow-listed `post_logout_redirect_uri` (exact match, the relying party's `state`
echoed), or to AXIAM's own signed-out page. Releases up to 1.8.0 did not ask.
Back-channel logout is sent only for a session a signed hint named. See
[`docs/api/logout.md`](../api/logout.md#when-the-person-is-asked).

Suspending an account ends its OP session too, without a logout. Locking or
deactivating a user revokes no session by itself; instead, every time the cookie
is turned back into a principal the account is re-read: a locked, inactive,
deleted or anonymised account authorizes nothing. A browser whose account was
locked after it signed in is sent back to the sign-in page with `reauth=1`, the
cookie is cleared, and the sign-in page is where the account's state is
explained. An account still pending email verification is **not** refused,
whatever the grace period: the grace period governs password sign-in, and every
federated account stays pending for life, so refusing it would end browser
sign-on for every federated user a day after their first login. The OAuth2
`authorization_code` and `refresh_token` grants apply the same rule.

Refresh-token rotation is the opposite case and is handled the other way: the
cookie in the browser is not reissued by a refresh, so the digest is **copied**
to the rotated session row. A signed-in user is never quietly signed out of the
authorization endpoint alone.

---

## Auditing what is on

```bash
curl -sS -H "Authorization: Bearer $TOKEN" \
  https://iam.example.com/api/v1/oauth2-clients | \
  jq '[.items[] | select(.browser_sso) | {client_id, name, profile, require_par}]'
```

Any client not in that list is on the pre-W3 behaviour exactly.

---

## What the hop is *for*

W3 built the hop and honoured nothing: a `browser_sso` client that sent
`prompt=none` got exactly the answer every other client got, because no
authentication-request parameter was read. Wave W4 is what reads them, behind a
second per-client switch — see
[Standard-lane OIDC parameters](oidc-authn-parameters.md). The hop is the
mechanism a `prompt=login`, an unmet `max_age` and an authentication step-up
all ride: one `return_to`, one loop guard, one sign-in page.

After a re-authentication at a provider, `auth_time` can be up to 60 seconds
later than the instant the provider stated, and `max_age` is judged by that
later value: AXIAM allows 60 seconds between the two clocks and dates such a
sign-in no earlier than its start, because one dated earlier would never satisfy
the request that asked for it. See
[Standard-lane OIDC parameters](oidc-authn-parameters.md).
