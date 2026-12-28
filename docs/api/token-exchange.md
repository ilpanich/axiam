# OAuth2 Token Exchange (RFC 8693)

A service in a mesh receives a request carrying a user's access token. To call
a second service on that user's behalf it should present a token that is
*narrower* than the one it holds — fewer scopes, a specific audience, and a
record of who acted for whom.

Token exchange is how it gets one. The alternatives are forwarding the user's
token verbatim (over-privileged, and the second service cannot tell the caller
from the user) or using the service's own credentials (right privileges, no
user context).

**The one rule everything below serves: an exchange may only ever narrow.**
There is no parameter, no configuration and no client grant that makes the
issued token permit something the subject token did not already permit. Each
section is that rule restated for one dimension.

The design rationale — including the alternatives rejected and the threat each
check answers — is in
[`claude_dev/token-exchange-design.md`](../../claude_dev/token-exchange-design.md).

Token exchange is not how a user signs in to an app. It narrows a token a
service already holds; it does not establish a session, and it refuses ID
tokens. **This is not how you sign a user in:** a native app that wants to sign
a user in with a provider's ID token uses the native sign-in grant, described
in [`native-sign-in.md`](native-sign-in.md).

## Request

```http
POST /oauth2/token?tenant_id=<uuid>
Content-Type: application/x-www-form-urlencoded

grant_type=urn:ietf:params:oauth:grant-type:token-exchange
&subject_token=<jwt>
&subject_token_type=urn:ietf:params:oauth:token-type:access_token
&actor_token=<jwt>                    # optional — presence selects delegation
&actor_token_type=urn:ietf:params:oauth:token-type:access_token
&scope=read:orders write:orders       # optional — defaults to the subject's scopes
&audience=https://orders.internal     # optional
&resource=https://orders.internal/v1  # optional
&axiam_client_ip=203.0.113.9          # optional — for the record only
&client_id=oa_...&client_secret=...
```

| Parameter | Required | Notes |
|---|---|---|
| `grant_type` | yes | `urn:ietf:params:oauth:grant-type:token-exchange` |
| `subject_token` | yes | The token being exchanged. v1 accepts **AXIAM-issued access tokens only** |
| `subject_token_type` | yes | `urn:ietf:params:oauth:token-type:access_token` |
| `actor_token` | no | Present ⇒ delegation. Absent ⇒ impersonation. Must have been issued to the exchanging client (see [The actor](#the-actor)) |
| `actor_token_type` | with `actor_token` | Same value as above |
| `scope` | no | Space-delimited. Defaults to the subject token's own scopes |
| `audience` | no | Must be registered to the exchanging client |
| `resource` | no | RFC 8707. Must agree with `audience` when both are given |
| `requested_token_type` | no | Defaults to `access_token`; naming anything else is refused rather than silently substituted |
| `axiam_client_ip` | no | The end user's address as your service saw it. See [The end user's address](#the-end-users-address) |

**The exchanging client authenticates.** Unlike the device grant, this is a
confidential service, not a television — and the exchange is exactly the
operation that should be attributable. Client authentication uses the same
`client_id`/`client_secret` path as every other confidential grant, and an
unknown client is indistinguishable from a wrong secret.

The client must also be registered for the grant
(`grant_types` includes `urn:ietf:params:oauth:grant-type:token-exchange`);
otherwise `unauthorized_client`.

### The end user's address

An exchange is a call between servers, so the address AXIAM sees is your
service's. If your service knows the end user's, it can state it in
`axiam_client_ip`: one IPv4 or IPv6 address, with no port, brackets, zone or
list. An IPv4-mapped IPv6 address is recorded as IPv4, and private addresses are
accepted.

**It is a statement, not evidence.** AXIAM records it as `client_ip_unverified`,
beside your service's own address and never instead of it: in the audit events of
the exchange, in the audit row of a refused account, and in the
[reactor](../admin/reactors.md) events. No authorization, rate-limit, lockout or
network-segment decision uses it, and it is in no token, session or
introspection answer. An empty, malformed or repeated value is
`invalid_request`, after your client has authenticated. Other grants ignore the
parameter. It works the same for a
[federated token exchange](federated-token-exchange.md).

Take the address from a source your service trusts, not from a header its own
callers can set. It is personal data of the end user; see
[the GDPR record](../compliance/gdpr-compliance.md).

## Delegation vs impersonation

RFC 8693 distinguishes them by whether an `actor_token` is present. They carry
very different risk.

**Delegation** — *"service S is acting for user U, and the token says so."*
The issued token keeps `sub` = the user and gains an `act` claim naming the
actor:

```json
{ "sub": "user-uuid", "act": { "sub": "oa_orders_service" } }
```

A downstream service can see both parties and log both. Re-exchanging nests
the claim (`act.act`); the chain is **capped at depth 3** — beyond that nobody
reads it, and an uncapped chain is an unbounded field inside a signed token.
Exceeding the cap is `invalid_request`.

**Impersonation** — *"service S is now U, and nothing in the token records
which service acted."* The issued token carries no `act`. Since #819 it does
name the client that ran the exchange in `client_id` and carries
`axiam_exchanged: true` (see [Issued token](#issued-token)), so a resource
server can tell that it came from an exchange, but not whether that exchange
was a delegation or an impersonation. Useful for support tooling and admin "view as", and the single most
dangerous operation in this document, because the audit record is the only
remaining evidence it happened.

So:

- **Impersonation is off by default.** A client gets it only by holding the
  explicit grant
  `urn:axiam:params:oauth:grant-type:may-impersonate` in its registration.
- A client without that grant asking for impersonation receives
  `unauthorized_client` — never a silently-downgraded delegation.
- **Every impersonation is audited** with client, subject, granted scopes and
  audience, *before* the token is returned.

Because the impersonation gate runs before the scope, audience and lifetime
checks, a request that omits `actor_token` by accident is refused there and
never reaches them. If you mean delegation, send the actor token.

### The actor

`act.sub` is copied from the actor token, and `act` is what attribution, audit
and actor-keyed policy at a resource server read. So the actor token must be
one **issued to the exchanging client** (#518, since 1.0.0); a valid
same-tenant token issued to anybody else is refused with `invalid_request`
(`actor_token was not issued to the exchanging client`), which is RFC 8693
§2.2.2's error for an actor token unacceptable by policy. Without the rule, a
client holding someone else's access token — an MCP server receives such
tokens by design — could name that party as the actor of its own delegation.

AXIAM's access tokens carry no `azp`; the client a token was issued to is read
from:

| Actor token | Issued to | `act.sub` |
|---|---|---|
| The exchanging client's own `client_credentials` token (the usual choice) | its `sub`, which is the `client_id` (audience `axiam:m2m`) | the `client_id` |
| A user token from the exchanging client's own code, refresh, CIBA, device or native sign-in grant | its `client_id` claim (RFC 9068 §2.2) | the user's id |
| A console sign-in, a service account's token | no client — refused | — |
| A token minted by an exchange (B3 delegation, B3 impersonation or X4), even one whose `client_id` is the exchanging client | never counted as issued to anyone — refused | — |
| Any of the above for another client | that client — refused | — |

A native sign-in token ([native-sign-in.md](native-sign-in.md)) is an ordinary
user token of the client that redeemed the provider ID token. Because the
native trust is per tenant, not per client (D-N18, T-489), a client that
redeemed a token issued to *another* listed app holds a user token it can also
present as its own actor: the same residual, with one more consequence.

**An exchanged token is never accepted as an `actor_token`.** Since #819 it
carries the exchanging client's `client_id`, but that client only had to
*hold* the subject token, which may have been issued to anybody. If exchanged
tokens were accepted, the #518 rule could be bypassed in two requests. First,
exchange a foreign token as the subject. Then present the result, which now
names your client, as the actor, and the foreign token's `sub` would land in
`act`. The `axiam_exchanged` marker that every exchanged token carries is
what the check reads. Exchanged tokens issued before #819 carry no
`client_id` and were refused already.

RFC 8693 §4.4's `may_act` claim, which would let a subject token name other
parties that may act for it, is not read; it is planned for `1.0.x`.

## Scope narrowing

```
granted = requested ∩ subject_scopes ∩ client_allowed_scopes
```

with `requested` defaulting to `subject_scopes` when `scope` is absent.

Two behaviours worth stating explicitly:

1. **A requested scope the subject token does not hold is refused, not
   dropped** (`invalid_scope`). Silent narrowing yields a token that works for
   some calls and not others, and the caller finds out at the second service
   instead of at the exchange.
2. **The client's own registered scopes bound the result even when the subject
   token is broader.** A compromised low-privilege service holding an admin's
   token cannot mint an admin token; the intersection with the *client's*
   registration is what prevents it.

An empty intersection fails the exchange. A token with no scopes is not a
narrowing, it is a mistake best diagnosed here.

## Audience

`audience` and `resource` both narrow the issued token's `aud`. An
unconstrained `aud` would let a service mint tokens addressed at systems it has
no relationship with. When both are supplied they must agree.

**The allow-list is the client's `allowed_resources`.** A target is accepted
if it appears in that list, or is one of AXIAM's own audiences below — and, for
one deprecation release, if it appears in the client's `redirect_uris`.

`allowed_resources` is the same registration field the
[resource indicators](resource-indicators.md) page describes, and it means
exactly one thing: the target services this client may mint tokens for. Entries
are absolute URIs without a fragment, stored and compared in their RFC 3986
§6.2.2 normalised form.

```bash
curl -X PATCH "https://id.example.com/api/v1/oauth2-clients/$CLIENT_UUID" \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"allowed_resources": ["https://orders.internal/v1"]}'
```

### The deprecated redirect-URI branch (SEC-089)

Until this release the allow-list *was* `client.redirect_uris`: there was no
audience field, so adding a redirect URI also authorised it as a token
audience. That coupling is now deprecated.

It still works, for one release, so that no deployment's working exchange
breaks on the day it upgrades. Every exchange that matches only on that branch
logs a warning naming the client and the target:

```text
WARN DEPRECATED (SEC-089 / T21.3): this token exchange named an audience that is
     registered only as a redirect_uri. Redirect URIs will stop authorising token
     audiences in the next release - add the target to this client's
     allowed_resources now.  client_id=oa_… target=https://orders.internal
```

> **Operators:** that warning is your migration list. For every client holding
> the exchange grant, copy the redirect URIs it actually uses as audiences into
> `allowed_resources`. Doing so changes nothing today — the rule is the union —
> and is what keeps the exchange working when the branch is removed. Until then
> the old caution still applies: a redirect URI is normally reviewed as *"where
> may this client send a user's browser"*, and on an exchange-capable client it
> is still also answering *"for whom may this client mint tokens"*.

AXIAM's own audiences (`axiam:user`, `axiam:m2m`) are always addressable.
When neither parameter is supplied the issued token keeps the subject token's
audience.

## Lifetime

```
exp = now + min(subject_token_remaining, configured_max_exchange_lifetime)
```

**The exchanged token never outlives its subject token.** Without this cap an
exchange launders lifetime: hold a token for its last 30 seconds, exchange it,
hold the result for a further 15 minutes.

A token exchanged from a **user's** token carries the session of that token
(`sid`), so AXIAM refuses it and introspection reports it inactive once the
session ends. A token of a service account or a client names no session. A
resource server that verifies only the signature accepts any of them until
`exp`, which is why the cap matters.

The exchanged token names the client that ran the exchange, so it ends when
**that** client is deleted. Deleting the
client the subject token was issued through ends the subject token, and it can no
longer be exchanged; a token another client exchanged from it before lives until
its own `exp`.

### What is checked at exchange time

Beyond signature, issuer, audience and expiry, a **user's** subject or actor token
must name a session that is still live, and the account must be allowed to act: a
locked, inactive or deleted account is refused, and so is one under a running
failed-login lockout (`locked_until`). A service account or client is admitted as
the other machine routes admit it. Every refusal is `invalid_grant`.

An exchange refused for its account's status is recorded in the audit trail as a
refused sign-in is: one `login.refused_account_status` row that names the account,
the status (`locked` for a lockout) and the path (`token_exchange_subject`,
`token_exchange_actor`, or `token_exchange_external` for an external issuer's
token). The client is not told.

A token already issued by an exchange is not revoked by any of this; the lifetime
cap above bounds it. The exchanged token dies no later than its subject would
have, and the scope intersection refuses anything the subject or the client does
not already hold.

## Response

```json
{
  "access_token": "…",
  "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
  "token_type": "Bearer",
  "expires_in": 900,
  "scope": "read:orders"
}
```

`issued_token_type` is mandatory (RFC 8693 §2.2.1), not decoration: a client
that requested one type and received another must be able to tell.

**No refresh token is issued.** A refresh token would let the holder outlive
the subject token indefinitely — the lifetime cap above, defeated. Re-run the
exchange instead.

### Issued token

The issued access token is an ordinary AXIAM JWT access token and validates
through the same path as any other. These claims are specific to an exchange:

| Claim | Value |
|---|---|
| `sub`, `sub_kind` | The subject token's subject, unchanged. For X4, the linked AXIAM user. |
| `client_id` | The **exchanging** client (RFC 9068 §2.2, since #819), never the subject token's client. Introspection (`POST /oauth2/introspect` and gRPC `IntrospectToken`) reports it as `client_id`. |
| `axiam_exchanged` | `true` on every token minted by an exchange (B3 delegation, B3 impersonation, X4) and absent on every other token (#819). It is what stops an exchanged token from being used as an [actor](#the-actor). It is not echoed by introspection. |
| `act` | Delegation only: the actor, nested for a re-exchange. |
| `ext_exchange` | X4 only: `{ "iss": "<partner issuer>" }`. |
| `cnf` | The exchanging client's own binding, when it registered one (SEC-096). |
| `aud`, `scope`, `exp` | As described under [Audience](#audience), [Scope narrowing](#scope-narrowing) and [Lifetime](#lifetime). |

## Errors

All errors use the standard OAuth2 error response shape.

| Condition | Error |
|---|---|
| `subject_token` missing | `invalid_request` |
| `subject_token` unparseable, invalid signature, or expired | `invalid_grant` |
| `subject_token_type` unsupported | `invalid_request` |
| `requested_token_type` names anything but `access_token` | `invalid_request` |
| Subject token issued for another tenant | `invalid_grant` |
| Subject token not issued by this AXIAM (v1) | `invalid_request` |
| Requested scope not held by the subject | `invalid_scope` |
| Scope intersection empty | `invalid_scope` |
| `audience`/`resource` not registered to the client | `invalid_target` |
| `audience` and `resource` disagree | `invalid_request` |
| Impersonation without the `may_impersonate` grant | `unauthorized_client` |
| Client not registered for the exchange grant | `unauthorized_client` |
| Client authentication fails / unknown client | `invalid_client` |
| `act` chain already at depth 3 | `invalid_request` |
| A `token.pre_issue` reactor refused the exchange | `invalid_grant` |
| `actor_token_type` missing or not `access_token` | `invalid_request` |
| `actor_token` unparseable, invalid signature, expired, or for another tenant | `invalid_grant` |
| `actor_token` not issued to the exchanging client | `invalid_request` |
| `axiam_client_ip` empty, repeated or not one IP address | `invalid_request` |

An exchange mints an access token, so the tenant's `token.pre_issue`
[reactor](../admin/reactors.md) runs before it is signed (SB-18; CONTRACT §22.5):
a veto is `invalid_grant` (`token issuance was refused by policy`, the reactor's
reason is never echoed), and a patch adds `ext.` claims. The external-IdP path
additionally fires `login.post_auth`; see
[Federated token exchange](federated-token-exchange.md#reactors).

A cross-tenant subject token is `invalid_grant` rather than a distinct error on
purpose: a caller learning that a token is valid *somewhere else* is a
tenant-enumeration signal.

## Rate limiting

Its own bucket, `AXIAM__RATE_LIMIT__TOKEN_EXCHANGE_PER_MIN` (default 120).
An exchange costs more than an ordinary token request — it verifies an inbound
JWT, consults the client registration and writes an audit record — and it is
the endpoint an attacker holding one stolen token would hammer looking for a
widening path.

## Audit

Every exchange, successful or not, records the exchanging client, the subject,
the actor (if any), whether it was delegation or impersonation, the requested
and granted scopes, the audience, and the outcome. If the client sent
[`axiam_client_ip`](#the-end-users-address), it is there as
`client_ip_unverified`.

This is not optional telemetry. For impersonation it is the *only* record that
the acting party was not the subject, because the token deliberately does not
say so.

## Discovery

The grant is advertised in `grant_types_supported` at
`/.well-known/openid-configuration`.

## Not in v1

- **External subject tokens.** Accepting a token from another IdP means
  accepting whatever that IdP asserts about the subject; the trust
  configuration that makes it safe is its own feature (X4). v1 hard-wires the
  issuer check to "us".
- **`refresh_token`, `id_token` and SAML assertions** as requested or subject
  token types.
- **`may_act`** (RFC 8693 §4.4). The actor must be the exchanging client's
  own (see [The actor](#the-actor)); a subject token naming other permitted
  actors is planned for `1.0.x`.

## See also

- [`device-flow.md`](device-flow.md) — the other new OAuth2 grant
- [`examples/b3-mesh-delegation-grpc`](../../examples/b3-mesh-delegation-grpc/README.md) — worked gRPC mesh-delegation example
- [`claude_dev/token-exchange-design.md`](../../claude_dev/token-exchange-design.md) — design rationale and threat model
- [`README.md`](README.md) — API documentation index
