# Device Authorization Grant (RFC 8628)

For clients that cannot show a browser or accept typed input: a television, a
set-top box, a CLI on a headless machine, an IoT sensor being commissioned.
The device shows a short code; the user types it on a phone or laptop; the
device polls until they approve.

AXIAM implements the non-interactive path of RFC 8628 in full.

## The flow

```
  device                          AXIAM                        user's phone
    |                               |                                |
    |-- POST /oauth2/device_authorization ->                         |
    |<- device_code, user_code, verification_uri --                  |
    |                               |                                |
  shows "go to id.example.com/device and enter WXYZ-1234"            |
    |                               |<--- GET /api/v1/device/verify -|
    |                               |---- client + scopes ---------->|
    |                               |<--- POST /api/v1/device/decide-|
    |-- POST /oauth2/token (device_code) ->                          |
    |<- authorization_pending ------|   (repeatedly, at `interval`)   |
    |-- POST /oauth2/token (device_code) ->                          |
    |<- access_token + refresh_token                                 |
```

## 1. Start — `POST /oauth2/device_authorization`

```http
POST /oauth2/device_authorization?tenant_id=<uuid>
Content-Type: application/x-www-form-urlencoded

client_id=oa_...&scope=openid
```

```json
{
  "device_code": "…",
  "user_code": "WXYZ-1234",
  "verification_uri": "https://id.example.com/device",
  "verification_uri_complete": "https://id.example.com/device?user_code=WXYZ-1234",
  "expires_in": 600,
  "interval": 5
}
```

**The client authenticates by its registered method** (RFC 8628 §3.1, which
applies RFC 6749 §3.2.1 here; #635). A device is usually a **public** client —
a television cannot keep a secret — registered with
`token_endpoint_auth_method: none`: it sends `client_id` and nothing else, and
is refused if it sends a credential. A **confidential** client that holds the
grant authenticates here exactly as at the token endpoint — `client_secret`
for `client_secret_post`, the `Authorization: Basic` header for
`client_secret_basic`, `client_assertion` for `private_key_jwt`, its
certificate for the mTLS methods — and a failure is `401 invalid_client`.
Either way `client_id` must name a client of a live tenant that holds the
grant — without that, any string could mint pending grants and exhaust the
user-code space, which is a denial of service against every legitimate device
at once.

`verification_uri_complete` is the pre-filled variant; render it as a QR code
and the user scans instead of typing eight characters.

## 2. Poll — `POST /oauth2/token`

```http
POST /oauth2/token?tenant_id=<uuid>
Content-Type: application/x-www-form-urlencoded

grant_type=urn:ietf:params:oauth:grant-type:device_code&device_code=…&client_id=oa_...
```

**The poll names its client and authenticates it** (RFC 8628 §3.4; #635).
`client_id` is required (from the body, or from the Basic header or client
assertion of a client authenticating that way), and a confidential client adds
its credential as for any other grant. The client is checked **before the
device code is looked at**: an unknown client or a failed credential is
`401 invalid_client`, as is a client that no longer holds the grant — so an
approved grant is refused once the grant type is removed from its client — and
a `client_id` that is not the grant's is answered `invalid_grant`, exactly as an
unknown code. None of these spends the code or records a poll against it, so for a
confidential client a leaked device code is worth nothing without the client's
credential. A public client's device code remains the grant's only secret
(RFC 8628 §5.2, §5.6): anyone can name its `client_id`, so keep the code on the
device and out of logs; a DPoP-bound public client's tokens are bound to the
key of whoever redeems it. A client
registered for sender-constrained tokens gets one here too: a DPoP proof binds
the token (`cnf.jkt`, `token_type: DPoP`), a client certificate binds it
(`cnf.x5t#S256`), and a poll without the proof or certificate the registration
requires is refused rather than answered with a bearer token. A `fapi2` client
meets its profile's token-request rules as at every other grant.

**Most of these requests return an error, and that is normal.** RFC 8628 §3.5:

| Server answer | HTTP | What the device should do |
|---|---|---|
| `authorization_pending` | 400 | Keep polling at `interval`. |
| `slow_down` | 400 | **Raise its interval by 5s**, then keep polling. |
| tokens | 200 | Stop. |
| `access_denied` | 400 | **Stop.** The user refused. |
| `expired_token` | 400 | Restart the flow with a new code. |
| `invalid_grant` | 400 | Stop. Unknown or already-redeemed code. |

Two of those deserve emphasis:

- **`access_denied` is distinct from `authorization_pending` on purpose.** A
  device that has been refused stops immediately rather than polling out the
  full ten minutes.
- **`slow_down` is self-correcting, not punitive.** The interval is raised and
  polling continues; a device that ignores the interval is progressively
  slowed rather than cut off. Interval enforcement happens *before* the
  grant's state is examined, so a device cannot outrun the signal by being in
  a lucky state.

The device code is the credential — a 256-bit CSPRNG value, stored only as a
SHA-256 hash. An approved grant mints tokens **exactly once**: redemption is a
single atomic statement, so two concurrent polls cannot both collect a token
set from one human approval.

### A device code used twice

A redeemed device code that its client presents again gets the answers above
(`invalid_grant`, or `slow_down` or `expired_token` if those apply) and, since
1.10.0, one `oauth2.device_code_replayed` row in the tenant's audit log, however
often it is repeated. Nothing is revoked, because the row has two possible
causes, which its `cause` names: a device that never received the answer with
its tokens polls once more (the harmless and usual one), or somebody else holds a
copy of the code. `actor_id` is the user who approved, and `previous_poll_at` the
time of the redeeming poll. Look closer if the user's device works: then the
device did get its tokens and the repetition came from elsewhere. Or if the device
does not work although the code was redeemed: then somebody else may have them.
Revoke the user's sessions, which ends the device's grant too. The
row never holds the code. A code that comes again after the expired grant was
swept is unknown and not recorded.

## 3. Approve — the `/device` page

Two endpoints back the page, both under `/api/v1`:

| Endpoint | Purpose |
|---|---|
| `GET /api/v1/device/verify?user_code=…` | What is this code asking for? Returns `client_id`, `scopes` and, when the device asked for one, `resource`; the page shows it. |
| `POST /api/v1/device/decide` | `{"user_code": "…", "approved": true\|false}` |

They are **authenticated and CSRF-protected**, which is why they live under
`/api/v1` rather than `/oauth2`:

- Approval records the approver as the subject the token is minted for, so the
  caller must be a known human.
- A user code is short and typed, so another origin can plausibly know one.
  Double-submit CSRF is what stops an attacker's page silently POSTing an
  approval on a victim's session — the device-code phishing shape RFC 8628
  §5.4 warns about, seen from the other side.
- **Only a console sign-in may call them.** An access token AXIAM minted for
  an OAuth2 client — through the code, refresh, CIBA or device grant — names
  the user too, but it is answered `403` on both endpoints, before its session
  is checked and before the code is looked up (a device token issued for another
  `resource` is refused `401` by the audience check first):

  ```json
  {"error": "authorization_denied", "message": "Authorization denied: a console sign-in is required; this token was minted for an OAuth2 client"}
  ```

  The refusal reads the token's `client_id` claim, and since 1.1.1 the device
  grant's own token carries one too (see [§4](#4-what-the-device-receives)); it
  used to be answered `401` here only because it names no session.

  Without this rule a relying party holding one of its user's tokens could
  start a device authorization for a device client it controls — so it knows
  the user code — and approve it in the user's name, without the user ever
  seeing the page (T-447, #549; CSRF does not apply to a bearer token). It is
  the rule the CIBA approval routes apply. The page therefore runs on the
  console's own sign-in; an integrator who called these endpoints with a token
  from its own OAuth2 client must send the user to the page instead.

Codes are normalized before lookup: `WXYZ-1234`, `wxyz 1234` and `WXYZ1234`
are the same code.

An approval counts only while the session it is given in is live. If the session
ends meanwhile (an MFA reset, a revocation of all of the user's sessions), `decide`
answers `401`, as for any request without a session, and the grant stays undecided
or is deleted with the user's other grants.

**Unknown, expired and already-decided codes all answer identically**
(`found: false` / `ok: false`). Distinguishing them would turn the page into
an oracle for which codes are live, and the code space is small by
construction — 8 characters from a 20-letter alphabet, because a human has to
read them off a screen.

## 4. What the device receives

The access token is a user token (`sub` is the approving user, `aud` is
`axiam:user` or the `resource` the device named) and, since 1.1.1, it names
the client it was granted to in RFC 9068 §2.2's `client_id` claim, as the
CIBA grant's does (#681). It carries **no `sid`**: the approval happened in
another browser, and the device has no AXIAM session for the claim to name.

What that means at AXIAM's own routes:

- Every route that checks the caller's session — `/api/v1/*` and UserInfo —
  answers it `401`, as it always has. It is a token for the resource servers
  the device was granted, not a console sign-in.
- The two approval endpoints above answer it `403 authorization_denied`, for
  what it is (a client's token), before the session is checked (a device token
  issued for another `resource` is refused `401` by the audience check first).
- Introspection and revocation do not read the claim: introspection answers
  as it did (its response does not echo an access token's `client_id`), and
  revocation acts on the refresh token, which its client revokes as before.

The poll mints an access token, so the tenant's `token.pre_issue`
[reactor](../admin/reactors.md) runs before anything is written (SB-18;
CONTRACT §22.5): a veto answers the poll `400 invalid_grant` with no access
token and no refresh token, and — as with every refusal after the approval is
spent — the grant stays redeemed, so the device starts a new flow. A reactor's
patch adds `ext.` claims to the access token.

The poll also returns a refresh token, which a client holding the
`refresh_token` grant redeems with `grant_type=refresh_token` and its
authentication. For a **public**
client registered for DPoP-bound tokens it is, since 1.1.1, bound to the key
the poll's DPoP proof named (RFC 9449 §5, #681). Each refresh must carry a
proof by that key: another key, or a refresh token bound to none (one issued
before 1.1.1, or while the client was confidential), is `400 invalid_grant`,
and the device runs the flow again. A confidential client's refresh tokens
are unchanged. See
[Refresh tokens of a DPoP-bound public client](../admin/public-clients.md#refresh-tokens-of-a-dpop-bound-public-client).

A refresh token works once. If a device's refresh token is used a second time,
all refresh tokens of that device are revoked and it runs the flow again
([One token sent twice](../deployment/README.md#refresh-token-replay-revokes-the-session-g-c-818)).
Send one refresh at a time and store the new token before you use it.

## Rate limits

Three buckets, none of them sized from benchmark capacity:

| Endpoint | Default | Env var |
|---|---|---|
| `/oauth2/device_authorization` | 12/min per IP | `AXIAM__RATE_LIMIT__DEVICE_AUTHORIZATION_PER_MIN` |
| `/api/v1/device/verify`, `/api/v1/device/decide` | 10/min per IP | `AXIAM__RATE_LIMIT__DEVICE_VERIFY_PER_MIN` |
| `/oauth2/token` (polling) | shares the token bucket | `AXIAM__RATE_LIMIT__TOKEN_PER_MIN` |

`device_authorization` gets its own bucket because it is unauthenticated *and*
every accepted request allocates state; sharing the token bucket would let
ordinary traffic pay for — or mask — an attempt to exhaust the user-code
space. Both are keyed per-IP, never per-client: RFC 8628 clients are public,
so `client_id` is caller-supplied and worthless as a bucket key.

`device_verify_per_min` is the brute-force bound on user codes, and the server
**refuses to start** if it is raised past the point where guessing becomes
feasible. `RateLimitConfig::validate` asserts the OWASP condition
(`charset^len / (rate × lifetime) > 10⁶`) rather than trusting a comment — an
operator who turns a typed 8-character code into a guessable one finds out at
startup, not in an incident review.

## Discovery

Advertised unconditionally at `/.well-known/openid-configuration`:

```json
{
  "device_authorization_endpoint": "https://id.example.com/oauth2/device_authorization",
  "grant_types_supported": ["…", "urn:ietf:params:oauth:grant-type:device_code"]
}
```

A device that can read discovery is exactly the client that cannot be told the
URL out of band.

## Registering a device client

```http
POST /api/v1/oauth2-clients
{
  "name": "living-room-tv",
  "redirect_uris": [],
  "grant_types": ["urn:ietf:params:oauth:grant-type:device_code"],
  "scopes": ["openid"],
  "token_endpoint_auth_method": "none"
}
```

No redirect URI is needed — the device never handles one. Omit
`token_endpoint_auth_method` and the client is confidential
(`client_secret_post`, the default): it must then send its `client_secret` at
both endpoints.

When the server starts and finds confidential clients that hold the device
grant, it logs one `WARN` with their number and the number of tenants they
belong to (`N confidential OAuth2 client(s) in M tenant(s) hold the device-code
grant …`; counts only, no client id or name). Each of them answers
`401 invalid_client` at `/oauth2/device_authorization` and at the poll unless
its device sends the credential. Since 1.1.1 an administrator can make such a
client public in place — `PUT /api/v1/oauth2-clients/{id}` with
`"token_endpoint_auth_method": "none"`, admitted only when its grants are the
device grant and `refresh_token` alone — which clears its secret in the same
write and writes one `oauth2.client_converted_to_public` audit row; its
devices keep their `client_id`. Every other change between public and
confidential is still refused. See
[Converting a confidential device client to public](../admin/public-clients.md#converting-a-confidential-device-client-to-public).

## Not implemented

Interactive claims-gathering and the `verification_uri` *page itself* (the
HTML) are outside this API surface; the endpoints above are what a frontend
or a custom page calls. The frontend page ships with the C4 admin-UI work.
