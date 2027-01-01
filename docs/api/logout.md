# Logout — RP-Initiated and Back-Channel

AXIAM implements [OIDC RP-Initiated Logout 1.0][rp] and
[OIDC Back-Channel Logout 1.0][bc]. Together they answer a question a plain
OIDC deployment cannot: *when a session ends, who else needs to know?*

[rp]: https://openid.net/specs/openid-connect-rpinitiated-1_0.html
[bc]: https://openid.net/specs/openid-connect-backchannel-1_0.html

A federation deployment is AXIAM plus N relying parties, and each half closes a
hole the other leaves:

- Without RP-initiated logout, a user who logs out of an RP stays logged in at
  AXIAM, so the next "Login with AXIAM" silently signs them back in. From the
  user's point of view they did not log out.
- Without back-channel logout, a user who logs out **of AXIAM** stays logged in
  at every RP indefinitely, because nothing tells them. This is the one that
  matters in an incident: revoking a compromised account otherwise leaves N
  live sessions behind.

## Sessions, not users

Both operate on a **session**. A user with a phone and a laptop who logs out on
the laptop expects the phone to stay signed in, and RP-Initiated Logout 1.0 §2
agrees.

That is why AXIAM's ID tokens carry `sid` and why every logout token names it.
An ID token identifying only the user would force both halves to be
all-or-nothing.

`sid` is stable across refresh: a token minted by the refresh grant carries the
same `sid` as the one issued at login, so an RP that stored it can still match
a logout token to its own session.

## What a logout ends (D-N39)

Every single-session logout — `POST /api/v1/auth/logout`, RP-initiated logout
(below, including its cookie hop) and SAML single logout — ends the session
**and revokes every OAuth2 refresh token issued under it**, for every client
and grant bound to it: authorization-code grants and native sign-ins
([`native-sign-in.md`](native-sign-in.md)) alike. Before 1.2.0 the session row
went and its refresh tokens stayed live, still minting access tokens that named
the dead `sid`. Nothing wider is touched: the user's other sessions and devices
keep theirs.

**A grant that is not redeemed yet ends with the session (since 1.10.0).** An
authorization code or a CIBA approval given in the session is refused with
`invalid_grant` afterwards, also when the logout runs while it is being redeemed.
The same holds for every other way a session ends: an MFA reset, a revocation by
an administrator, a suspension of the tenant. A console refresh does not end the
session (see the lineage below). A device grant is approved without a session of
its own, so a logout leaves it; an MFA reset and every other revocation of all of
the user's sessions voids it.

A refresh token revoked at logout is an ordinary stale credential when it is
presented again — `invalid_grant`, with no further revocation and no
`oauth2.refresh_token_replayed` row. It is not a refresh-token replay.

**A failed write fails the logout.** The refresh tokens are revoked first and
the session is deleted only once that has succeeded; then the refresh tokens are
revoked a second time, for a grant that was redeemed in between. If either write fails the
answer is not "signed out": `POST /auth/logout` answers `500`;
`/oauth2/end_session` and its cookie hop answer a `500` page ("We could not
finish signing you out") and **do not redirect** to the relying party; SAML
single logout shows its `revocation_failed` page. The server logs which write
failed (`failed_writes`: `refresh_tokens_revoke` or `session_invalidate`).
A failure of either of the first two leaves the session live, and
repeating the logout with the credential that started it completes it — the
same bearer token, the same `id_token_hint`, or (on the cookie hop) the
OP-session cookie, which that `500` page does not clear for this reason.

**A session that has refreshed: the lineage (#844, D-N43).** A refresh token
names the session id that was current when its grant was authorized, and a
console (browser) session that refreshes at `POST /api/v1/auth/refresh` is
replaced by a row under a new id — with 15-minute access tokens, nearly every
session that outlives one access token. Until #844 that was a limit of the rule
above (F4-R12-08): the logout of the new row did not reach the grants authorized
before the refresh, and an RP-initiated logout with such a grant's
`id_token_hint` revoked that grant but left the console (SSO) session alive.

Since schema v115 every session carries a **lineage**: a key minted when the
sign-in creates its first session (its id) and copied by every console refresh.
Refresh-token rows and the session's participant records (the clients a
back-channel logout notifies) record it when they are written. A single-session
logout ends the **lineage**, not only the row it was handed:

- `POST /auth/logout` and the cookie-hop logout revoke the refresh tokens of
  every grant of the sign-in, including those authorized before the console's
  last refresh.
- RP-initiated logout with an `id_token_hint` minted before a refresh — whose
  `sid` names a session id that no longer exists — resolves that id to its
  lineage (from the grant or participant record that captured it) and ends the
  console session that is live now, so the next `/oauth2/authorize` asks the
  user to sign in.
- Back-channel logout notifies every client that joined the sign-in, each with
  the `sid` its own ID token carried.

The replay of an authorization code ends the lineage in the same way since 1.10.0.

Nothing outside the sign-in is reached: a lineage is learnt only from rows the
server wrote for that user, and the user's other sign-ins (other browsers,
other devices) are other lineages. The `sid` claim is unchanged — it still names
the session the grant was issued under.

What the lineage cannot recover is history from before it existed: a console
session that refreshed **before** the upgrade to v115 has already lost the id its
older grants name, and those grants end as they did in 1.2.0 (expiry,
`/oauth2/revoke`, or a user-wide revocation). A native sign-in was never
affected: its session id does not rotate.

## RP-initiated logout

```
GET  /oauth2/end_session?tenant_id=<uuid>
POST /oauth2/end_session?tenant_id=<uuid>
```

| Parameter | Required | Meaning |
|---|---|---|
| `id_token_hint` | SHOULD | A previously-issued ID token. The only *authenticated* statement of which session and client this is about. |
| `post_logout_redirect_uri` | no | Where to send the browser afterwards. Honoured only on the client's allow-list. |
| `state` | no | Echoed verbatim on a redirect that actually happens. Never interpreted. |
| `client_id` | no | Fallback identification when no hint is supplied. |

Both methods are accepted because §2 permits either and browsers reach the
endpoint by navigation.

### The endpoint is unauthenticated, deliberately

A user whose session has already expired must still be able to complete a
logout; demanding a live session in order to end a session is a contradiction.
What identifies the target is the *signature* on `id_token_hint`, not an
ambient credential.

**Expiry on the hint is not checked.** A logging-out user's ID token has
routinely expired already — logout commonly happens long after a 15-minute
token was minted — so rejecting expired hints would make the hint useless
exactly when it is needed. The signature *is* checked, because that is what
makes the hint a statement rather than a suggestion.

Since D-N39 that has a second consequence: a hint ends the session's refresh
tokens as well as the session, so **an old ID token — however long expired —
revokes that grant's refresh tokens** when presented here. An RP should treat
its ID tokens as the logout capability they are; in particular, the `GET` form
puts the hint in a URL, which browser history and intermediary logs may keep.

**An unverifiable hint ends nothing.** There is no fallback to "end every
session for the subject named in an unverified parameter": that would be a
denial-of-service primitive handed to anyone who knows a user id. An
unverifiable or malformed hint is treated as absent, not as an error — the user
asked to log out.

**A hint and a `client_id` that disagree are refused** (`400 invalid_request`)
rather than resolved in favour of either. Preferring the signed one silently
ignores what the caller asked; preferring the parameter lets an unauthenticated
value override a signature.

### The redirect allow-list

`post_logout_redirect_uri` is honoured only on **exact string match** against
the identified client's `post_logout_redirect_uris` — no prefix matching, no
wildcards, no scheme or host normalisation. The endpoint is reachable without
authentication by design, so a loose match here is an open redirect on an
unauthenticated endpoint.

`post_logout_redirect_uris` is a **separate list** from `redirect_uris`. They
allow-list different things — one receives an authorization code, the other
receives a browser after a session ended — and deployments routinely want the
second to be a marketing page that must never be a code destination.

A non-matching URI **still logs the user out** and renders AXIAM's own page.
Refusing to log someone out because their RP sent a bad parameter is the wrong
failure. That page carries no RP-supplied content — not the `state`, not the
rejected URI — because echoing either would put an attacker-controlled string
in a page served from AXIAM's own origin.

The page does say that the `post_logout_redirect_uri` is not registered.

### When the person is asked

RP-Initiated Logout 1.0 §2: the OP **must** ask whether to log out when no
`id_token_hint` was supplied, or when the one supplied does not belong to the
current session. AXIAM asks in exactly those cases and in no other:

| The request | What happens |
|---|---|
| A valid hint for this browser's session | Signed out at once, no question |
| No hint, or one that does not verify | If this browser holds a live session: "Do you want to sign out?" |
| A valid hint for **another** session | The session it names ends; if this browser still holds its own live session, the question is asked about that one |
| Any of these, with no live session in the browser | The signed-out page, or the registered redirect: there is nothing to ask about |

A relying party that wants an uninterrupted logout sends the `id_token_hint`.

**Where the question is asked.** Every accepted `end_session` request is
answered with a `302` to `/oauth2/authorize/logout`, under the same tenant path.
The OP-session cookie is scoped to the authorization endpoint, so that is the
one place that can tell whether the browser still holds a session. The page
changes nothing until it is answered.

**The answer** is a `POST` to the same URL carrying a `confirmation` value
derived from the OP-session cookie. Another site can neither read nor compute
it, so it cannot answer for the person; a wrong value ends nothing and asks
again. A confirmed logout ends the browser's session and its refresh tokens. It
sends **no** back-channel logout: this page knows the browser, not that the
person wants to leave the other applications.

Until 1.8 AXIAM ended the browser's session without asking.

## Back-channel logout

When a session ends, every client that **participated** in it and registered a
`backchannel_logout_uri` receives:

```
POST <backchannel_logout_uri>
Content-Type: application/x-www-form-urlencoded

logout_token=<jwt>
```

### The logout token

Signed like an ID token for the same client: with the algorithm the client
registered as `id_token_signed_response_alg`, or else the deployment's default
(`EdDSA` unless the operator chose `ES384`). Take the algorithm from the key in
the key set, not from the token's header:

```json
{
  "iss": "https://id.example.com",
  "aud": "<client_id>",
  "iat": 1785700000,
  "exp": 1785700120,
  "jti": "<uuid>",
  "sid": "<session id>",
  "sub": "<user id>",
  "events": { "http://schemas.openid.net/event/backchannel-logout": {} }
}
```

Four properties an RP must check, each because skipping it has a name:

1. **`events` contains exactly that key**, with an object value. It is what
   distinguishes a logout token from an ID token.
2. **No `nonce`.** Its presence is the documented signature of an ID token
   being replayed as a logout token. AXIAM's issuer takes no `nonce` parameter
   at all, so it cannot emit one by accident.
3. **`sid` is always present.** `sub` alone would tell an RP to end every
   session it holds for that user, which is not what happened.
4. **120-second lifetime.** A logout token is delivered immediately or not at
   all; a long-lived one is a replayable session-termination command.

`jti` is the dedup key. Delivery is at-least-once, so a valid token can arrive
twice — that is a retry, not an attack.

### When it is sent

Wherever a session ends before its time (since 1.10.0; until then only for
`/oauth2/end_session` with a signed hint and for SAML logout):

- a logout: `/oauth2/end_session` with a signed hint, `POST /api/v1/auth/logout`, SAML logout;
- a user disabled, locked or deleted through the admin API, SCIM or a directory sync;
- a password reset, an MFA reset, a password change (the user's other sessions);
- an account-lock report, an erasure request;
- a tenant suspended or deleted, an organization deleted;
- an authorization code presented twice, which ends the session it was issued in;
- a console refresh refused because the account or its tenant may not act any more.

It is **not** sent when

- the person signs out on AXIAM's own page without a signed hint (above);
- a refresh token that was already used is presented again. This ends the
  session, but whoever holds an old token can cause it;
- a session simply expires.

One session gives each relying party one logout token per `sid` it holds, also
when AXIAM sweeps the sessions twice, as it does for a suspension.

### Who gets told

Only clients that participated in the session. Participation is recorded when
an authorization code is issued, which is the moment a client actually joins,
and when the native sign-in grant creates a session for its client (D-N39), so
a native app that registered a `backchannel_logout_uri` is told as well. A
client that got its tokens through CIBA or the device grant is **not** recorded
and not told: nobody signed in to it in a browser session. Its refresh tokens are
revoked where the session's are.

The token's `iss` is the issuer the client signed in under. A record from before
1.10.0 does not say; the tenant's issuer is used for it, which is
`{root}/t/{tenant_id}` with `AXIAM__AUTH__TENANT_ISSUER_PATHS` on.

This is tracked in a `session_client` table rather than a column on the
session, because one AXIAM session serves many RPs — that is what SSO is. A
single `client_id` on the session would record only whichever RP authorized
last, and the fan-out would silently skip every other RP the user was signed
into: precisely the failure the feature exists to prevent.

Broadcasting to every registered client instead would tell clients that were
never part of the session that one just ended, which leaks its existence.

### Delivery

Best-effort, and it **never blocks the logout**. The session is gone from AXIAM
the moment the request returns, whether or not any RP acknowledged; making
logout synchronous on N external HTTP calls would make it a hostage to the
least reliable RP.

The fan-out starts **after** the session is gone. If the logout then fails on a
later write and answers `500`, the relying parties may have been told already;
the repeat tells only those that were not.

Each client has a queue of its own, with up to 4 deliveries at a time, so a slow
relying party delays nobody else. Suspending a large tenant can fill it: at most
10,000 logouts wait for one client, and none longer than 10 minutes. What is
over that is dropped with a warning in the log. The token is signed when it is
sent, so its 120 seconds do not run in the queue. The queue is in memory: a
restart loses what waits in it.

Each client is POSTed its own token (`aud` names one client, so tokens are not
interchangeable), with up to 3 attempts, 500 ms then 2 s backoff, 5 s per
attempt. That covers a restart or a blip. It deliberately does not cover a
sustained outage: such an RP keeps its own session until it expires, and
queueing indefinitely would mean holding a session-termination command for an
unbounded time.

Delivery is one request per attempt, made through the same SSRF guard as
webhook deliveries (`guarded_fetch_no_redirect`): the host name is resolved
fresh, every address must be globally routable, the validated address is pinned
into the connection, and `https` is required. **A redirect is never followed**:
a `3xx` answer counts as a failed attempt, so the logout token cannot be sent to
a host the client did not register. A URI that resolves to a loopback, private,
link-local or cloud-metadata address is refused at send time.

There is **no HMAC signature header**. The signed JWT is the authentication;
adding a second, cheaper check would invite an RP to verify that one instead.
This is the one deliberate difference from AXIAM's webhook deliveries, which
*are* HMAC-signed (see CONTRACT.md §13).

### What may be registered

`backchannel_logout_uri` is held to the outbound-endpoint rules every
credential-bearing destination in AXIAM follows (the CIBA ping endpoint, SSF
push endpoints, webhooks). The admin API (`POST` and `PUT
/api/v1/oauth2-clients`) answers `400` unless it is:

- an absolute `https` URL with a host — `http` is refused, **including
  `http://localhost`**, which a redirect URI may use but which delivery could
  never reach;
- without credentials (`user:pass@`) and without a fragment;
- not an IP literal that is loopback, private, link-local, unique-local or the
  cloud metadata address (`169.254.169.254`, `[fd00:ec2::254]`, and their
  IPv4-mapped spellings);
- not `localhost`, `*.localhost`, `*.local` or `*.internal`.

An empty string on update clears the URI. Dynamic Client Registration
(RFC 7591) and Client ID Metadata Documents do not read this member at all, so a
self-registered client never has one.

A name that *resolves* to a non-public address passes registration and is
refused when the token is sent. A client registered under 1.0.0 may hold a value
this rule would now refuse: **existing rows are not rewritten** (there is no
backfill), and the delivery guard keeps them from reaching a private address; an
edit that does not touch the field leaves the stored value as it is. To keep
notifying an RP on your own network, name its host in
`AXIAM__PKI__SSRF_ALLOWED_HOSTS` (an exact host match, first hop only, never a
metadata address) and register its `https` URL.

### The URI is resolved from AXIAM's network position

`backchannel_logout_uri` is the only URL in either half of logout that **AXIAM
dials itself**. `redirect_uris` and `post_logout_redirect_uris` are dialled by
the user's browser; this one is dialled by the server, from wherever the server
runs.

That distinction matters whenever those are different places — AXIAM in a
container or a pod, the RP outside it, or the reverse. A name that resolves,
from AXIAM, to a private or loopback address is refused at send time (see "What
may be registered"); a public name that the RP's own network resolves
differently reaches whatever AXIAM's resolver says it is. The registration
succeeds and the logout succeeds; only the notification is lost.

There is **no error surfaced to anyone** when this happens, by design: delivery
is best-effort and never blocks the logout. The only evidence is in AXIAM's own
log, one line per attempt:

```
WARN back-channel logout delivery failed  client_id=… error=… attempt=1
WARN back-channel logout rejected by RP   client_id=… status=…  attempt=1
```

The first is "we could not reach it"; the second is "we reached it and it said
no". If an RP reports that it is never told about logouts, that pair of lines is
the first thing to look at — and if *neither* appears, the fan-out never
selected the client, which `back-channel logouts queued` (DEBUG) shows per
client.

## Discovery

```json
{
  "end_session_endpoint": "https://id.example.com/oauth2/end_session",
  "backchannel_logout_supported": true,
  "backchannel_logout_session_supported": true
}
```

`backchannel_logout_session_supported: true` is the claim that AXIAM puts `sid`
in its logout tokens — which it does, unconditionally. An RP reads it to know
it can end one session rather than every session it holds for the subject.

## Client registration

| Field | Default | Meaning |
|---|---|---|
| `post_logout_redirect_uris` | `[]` | Allow-list for `post_logout_redirect_uri`. Empty means no redirect is permitted. |
| `backchannel_logout_uri` | unset | Where logout tokens go. Unset means the client does not participate and is skipped, not retried. |

Both are settable through `POST`/`PATCH /api/v1/oauth2-clients`. Pass an empty
string for `backchannel_logout_uri` on update to clear it — the edit an
operator makes when an RP is decommissioned.

## Rate limiting

`AXIAM__RATE_LIMIT__END_SESSION_PER_MIN` (default 30, per IP). The endpoint is
unauthenticated and it *terminates* state, so the thing being limited is
forced-logout abuse rather than throughput. The real defence against mass
logout is upstream of the limit: an unverifiable `id_token_hint` ends nothing.

## SDK support

`CONTRACT.md` §12.7 specifies the RP side: `logout_url` builds the redirect,
`verify_logout_token` validates what the OP pushed. Pass `logout_url` the ID
token of the session being ended: without a valid hint for the browser's current
session AXIAM [asks the person](#when-the-person-is-asked) (1.9.0), who may stay
signed in.

## Errors

| Condition | Answer |
|---|---|
| `id_token_hint` and `client_id` name different clients | `400 invalid_request` |
| `id_token_hint` unverifiable or malformed | treated as absent: the person is asked if this browser holds a live session ([above](#when-the-person-is-asked)) |
| `post_logout_redirect_uri` not allow-listed | logged out; `200` with AXIAM's page, which says so; no redirect |
| allow-listed URI present and valid | `302` to it, with `state` appended when supplied |
| any accepted request | first a `302` to `/oauth2/authorize/logout`, which asks where it must and then answers as above |
| the session's refresh-token revocation or session delete fails | `500` page, no redirect; the session is still live and the same request repeated completes the logout ([above](#what-a-logout-ends-d-n39)) |
