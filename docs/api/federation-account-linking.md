# Linking a provider identity to the signed-in account (API)

Four flows link a provider identity to an account that already exists. All of
them act on the **caller's own** account (an administrator's invitation only
starts the first flow for someone else). Contract: `sdks/CONTRACT.md` §38
(contracts 1.74 and 1.75). Operator view: [`docs/admin/federation-account-linking.md`](../admin/federation-account-linking.md).

The `/users/me/federation-links` routes need a console sign-in (an access token
minted for an OAuth2 client is refused) in the caller's own principal tenant.

## 1. Browser link

```http
GET  /api/v1/users/me/federation-links
POST /api/v1/users/me/federation-links/start
POST /api/v1/users/me/federation-links/complete
POST /api/v1/users/me/federation-links/step-up/start
POST /api/v1/users/me/federation-links/step-up/complete
DELETE /api/v1/users/me/federation-links/{link_id}
```

`GET` returns `{ "links": [...], "providers": [...] }`: the caller's links and
the providers they could link (`linkable_in_browser`,
`linkable_with_native_token`). `step_up` says how the account confirms a change
to its links: `password`, `provider` (a new sign-in at a link whose
`can_step_up` is `true`, see [below](#step-up-at-a-linked-provider)) or
`unavailable`. With `unavailable`, `first_password` says how it can get a
password: `reset_mail`, `verify_email_first` or `administrator`. `managed` is
`true` when a [provider manages the account](#managed-accounts).

`start` body:

```json
{
  "federation_config_id": "…",
  "redirect_uri": "https://console.example/auth/sso/callback",
  "current_password": "…",
  "step_up_token": "…",
  "factor_proof": { "totp_code": "…" },
  "invitation_token": "…"
}
```

`current_password` or `step_up_token`, not both. An account that has a second
factor sends `factor_proof` beside it, see
[below](#a-second-factor-as-well).

- `current_password` is checked before anything is stored or any provider is
  contacted: `400` when missing, `401` when wrong. A directory account's is
  verified by a bind to its directory (no exemption). An account provisioned
  by a federated sign-in that never set a password of its own sends a
  `step_up_token` instead, or gets `403` `step_up_required` or
  `step_up_unavailable`; an account with a password that sends the token gets
  `400`. `POST /api/v1/auth/reset` mails it a link only when every
  linked provider is plain OAuth2 and AXIAM has verified the address; see
  [the administrator guide](../admin/federation-account-linking.md#an-account-without-a-password-of-its-own).
- `404` for a provider that is not available to the caller's tenant, `400` for
  the tenant's own disabled provider or one that cannot be linked in a browser
  (SAML; Apple links from an app).
- `redirect_uri` must be on the deployment's SPA origin list, exactly as for
  sign-in.
- `invitation_token` (optional) must be an unspent, unrevoked, unexpired
  invitation for **this** account and this provider, or the start answers
  `400`. It is spent only after the rest of the start has succeeded.
- The authorization URL asks the provider to authenticate the user again
  (`prompt=login`/`max_age=0` as the provider supports; `prompt=select_account`
  for Google and GitHub).
- The response is `{ authorize_url, state, expires_in_secs }` and sets the
  `__Host-axiam_fed_bind` browser-binding cookie. The state row (ten minutes,
  single use) records the caller's user id and tenant; PKCE and a server nonce
  are always used.

`complete` body: `{ "state": "…", "code": "…", "callback_config_id": "…", "iss": "…" }`,
posted from the same browser. `callback_config_id` is the provider id at the end of
the callback URL the browser came back to, and is required unless the provider
still uses the shared URL; `iss` is that parameter of the provider's answer, when
it has one ([why](../admin/federation-providers.md#why-each-provider-has-its-own-url)).
The step-up completion and the older pair below take the same two fields.
It answers `401` for an unknown, spent or expired state, a state started by
another account, a sign-in state, an answer of another provider, a missing binding cookie, or a provider whose
`auth_time` predates the start; `409` when the
provider identity is linked to another account; `200` with
`{ "link": {...}, "already_linked": false }` on success, and
`already_linked: true` (no change) when it was already linked to the caller.
`link.external_account` names the provider account linked (its email, or the
subject masked to the last four characters); show it before saying "linked".

A sign-in completion (`/api/v1/auth/federation/oidc/callback`,
`/oauth2/callback`) refuses a link state, and `complete` refuses a sign-in state.

`DELETE` takes `{ "current_password": "…" }` or `{ "step_up_token": "…" }` (the
same step-up as `start`, with `factor_proof` for an account that has a second
factor) and mails the account holder. A session does not record the provider it
came through, so the removal ends every other session of the account and its
OAuth2 refresh tokens, and keeps the one that asked. An administrator's removal
(`DELETE /api/v1/federation-links/{id}`) ends them all. `500` means that the
link is gone but ending them failed. It answers `404` for a link that is not the caller's and `409` when it
is the account's last way in (no chosen password, no other link, no directory
binding, no passkey); both are checked before the password.

### Step-up at a linked provider

An account without a password of its own confirms a change by signing in again
at a provider it is **already linked to**.

`step-up/start` takes `{ "link_id": "…", "redirect_uri": "…" }` and answers like
`start` (`authorize_url`, `state`, `expires_in_secs`, the binding cookie).
`step-up/complete` takes `{ "state": "…", "code": "…" }` from the same browser
and session and answers `{ "step_up_token": "…", "expires_in_secs": 300 }`. The
token takes the place of `current_password` on **one** `start`, `native` or
`DELETE`, or on one [change of a second factor](#changing-second-factors). It
belongs to the session (a refresh keeps it) and to the link it was
proven with; `401` when it is unknown, spent or expired.

The provider must return the linked identity (`401` otherwise) and an
`auth_time` after the start, with sixty seconds of clock difference forgiven.
There is no fallback: a refusal is `403` with `error: "step_up_unavailable"`, a
`message` for the person, and a `reason_code`:

| `reason_code` | When | Try again? |
|---|---|---|
| `provider_cannot_prove_sign_in` | the link (or, without a token, every link) has `can_step_up: false`; nothing was sent to the provider | no |
| `sign_in_time_missing` | the provider returned no usable time | no |
| `sign_in_too_old` | the provider answered from an earlier sign-in | after signing out there |

Sign in with Apple and SAML providers post their answer to AXIAM. AXIAM
verifies it there and sends the browser on to `redirect_uri` with the same
`state` and a `code` of its own, valid once and for sixty seconds, so a client
completes these like any other. A refusal arrives on that URL as `state` and
`error`: a `reason_code` of the table, `another_identity`, `provider_error`, or
what Apple itself reported.

A SAML provider needs an HTTP-Redirect endpoint in its metadata, because `start`
answers with a URL. Without one the start is refused with
`provider_cannot_prove_sign_in`.

`403` `step_up_required`, without a `reason_code`, means that a linked provider
can confirm the change. The state of a step-up is refused by `complete` and by
every sign-in, and the other way round. During a rolling upgrade, a server of
release 1.7.1 refuses the state of a step-up and of a native start too: start
again.

### A second factor as well

Since release 1.10.0 a session and the password (or the new sign-in at a
provider) are not enough on an account that has an authenticator app, a passkey
or a security key. `start`, `native`, `DELETE`, `offer/complete` and the older
pairs below then need `factor_proof`, one of:

```json
{ "totp_code": "123456" }
{ "state_token": "…", "response": { "id": "…", "type": "public-key", "response": {} } }
```

For a passkey or security key, `POST /api/v1/auth/webauthn/step-up/start`
(console sign-in, no body) answers `{ "challenge": {…}, "state_token": "…" }`;
run `navigator.credentials.get()` with the challenge and send the result as
`response`. It opens no session.

Without the proof the answer is

```json
{
  "error": "step_up_required",
  "reason_code": "second_factor",
  "message": "This account has a second factor. Confirm this change with a code from your authenticator app, or with your passkey or security key. If you no longer have it, an administrator can reset it for you."
}
```

with status `403`. It comes before the password is checked and before a
`step_up_token` is spent, so send the same request again with the proof. A proof
of both kinds, or half of one, is `400`. A wrong, used or expired one is `401`; wrong
codes count towards the lockout as at sign-in. Every proof works once, also the
code that the person signed in with: wait for the next. A `step_up_token` sent
with a wrong proof is spent.

An account without a second factor is asked for nothing more than before.

### Changing second factors

`POST /api/v1/auth/mfa/confirm`, `POST /api/v1/auth/webauthn/register/finish`,
`DELETE /api/v1/users/{own id}/mfa-methods/{method_id}` and
`POST /api/v1/users/{own id}/reset-mfa` take the same fields with the same
answers: `current_password`, or `step_up_token` for an account without a
password, and `factor_proof` when the account has a factor. In `mfa/confirm`,
`totp_code` is the code of the **new** app and `factor_proof` is of a factor the
account already has; a mistyped new code spends neither. Each change mails the
account and ends its other sessions and OAuth2 refresh tokens.

What an account can send as the first proof:

| Account | First proof |
|---|---|
| with a password of its own | `current_password` |
| of a directory | `current_password`, the directory one, checked by the directory |
| without a password, linked to a provider with `can_step_up: true` | `step_up_token` |
| without a password, other providers only (`step_up_unavailable`) | none: set a password with *Forgot password* where the [administrator guide](../admin/federation-account-linking.md#an-account-without-a-password-of-its-own) says that it works, or ask an administrator |
| without a password, [managed](#managed-accounts) by its provider | none: an administrator |

A person who lost the only factor asks an administrator for
`POST /api/v1/users/{user_id}/reset-mfa` (`users:admin`), which needs no proof of
it, and sets up a new one at or after the next sign-in.

### Managed accounts

An account linked to a provider with `manages_accounts` (a member of the
federation config, default `false`) changes none of its links itself. `start`,
`complete`, `native/start`, `native`, `step-up/start`, `step-up/complete`,
`DELETE`, [`offer/complete`](#4-during-a-sign-in) and the two legacy pairs below
then answer `403` with

```json
{ "error": "step_up_unavailable", "reason_code": "managed_by_provider", "message": "…" }
```

whatever proof the request carries; no password is checked and no token is spent.
Only a `start` that carries an `invitation_token` goes further: its proof is
checked first, and spent, and an `invitation_token` that is not valid is then
answered `400`.
A link that was started before the account became managed is refused at
`complete`, where the account is checked again as the link is written. Show the
`message`, and offer no other way to confirm.

The one exception is an administrator's [invitation](#2-administrator-invitation):
`start` with its `invitation_token`, and `complete` of that start, work as for
any account, and so do `step-up/start` and `step-up/complete` while an unused
invitation waits for the caller.

## 2. Administrator invitation

```http
POST /api/v1/users/{user_id}/federation-link-invitations
{ "federation_config_id": "…" }
```

`users:update` in the acting tenant. `201` with
`{ id, user_id, federation_config_id, expires_at, mail_sent }`; the token is
only in the mail. `404` for a user or provider outside the tenant, or a deleted
or anonymized user; `400` for a disabled provider or one that cannot be linked
in a browser; `409` when the user
already has that provider linked; `429` when the user was already sent five
invitations today. Seven days, single use, stored as a SHA-256 hash; a new
invitation revokes the user's earlier unused ones for that provider.

## 3. Native ID-token link

```http
POST /api/v1/users/me/federation-links/native/start
{ "provider": "google" }

{ "state": "…", "nonce": "…", "nonce_sha256": "…", "expires_in_secs": 600 }

POST /api/v1/users/me/federation-links/native
{ "provider": "google", "id_token": "…", "nonce": "…", "state": "…", "current_password": "…" }
```

Start on the server: give `nonce_sha256` to the provider's SDK, ask it for a
**new** sign-in, and send the raw `nonce` and the `state` back with the ID
token. The attempt is single-use, lives ten minutes and belongs to the account,
the session and the provider it was started for. An ID token issued before the
start is refused, and so is a sign-in the provider dates before it (`401`, with
sixty seconds of clock difference forgiven; a provider that states no time can
still be linked). A refused attempt is spent.

`state` is optional for apps written before it existed. Without it the app
generates the `nonce` itself, and neither the age of the sign-in nor the attempt
is checked; new code should send it. Once every app does, an operator can set
`AXIAM__AUTH__REQUIRE_NATIVE_LINK_STATE=true`, and a request without it is
answered `400`.

`step_up_token` in place of `current_password`, and `factor_proof`, as above.

For an app that signs in with Google, Apple or Facebook Limited Login: the ID
token is verified exactly as for [native sign-in](native-sign-in.md) — the
provider's trust must list the app's client IDs, the audience is matched by
`azp` first, `nonce` is the raw value whose SHA-256 hex is the token's `nonce`
claim, a token is accepted once, and it must not be expired. Every refusal of
the token is the same `400` description; the reason is in the audit row only.
The rules of the browser link (step-up first, `409`, idempotency, audit, mail)
apply unchanged.

## 4. During a sign-in

```http
POST /api/v1/auth/federation/link-offer
POST /api/v1/auth/federation/link-offer/decline
POST /api/v1/users/me/federation-links/offer/complete
```

A first sign-in through a provider whose address already has an account is
refused with `409`. At the browser callbacks (`/api/v1/auth/federation/oidc/callback`,
`/oauth2/callback` and `/saml/acs`) the body then carries an offer:

```json
{ "error": "conflict", "message": "…", "link_offer": "…" }
```

SAML providers and Sign in with Apple post to AXIAM from their own site
(`/saml/acs/form`, `/oidc/callback/form`). The browser is then sent (`303`) to the
sign-in's `redirect_uri` with `error=account_exists`, the sign-in's `state` and
`axiam_link_offer`. Check `state` against the pending sign-in before using the
offer, and remove the parameters from the address bar. This URL reaches access
logs, as one with `axiam_handoff` does; the offer in it is of no use without the
browser's `HttpOnly` cookie and a session of the account.

When no offer can be made, the `409` has no `link_offer` and the URL no
`axiam_link_offer`.

A client that does not know `link_offer` shows the message as before. One that
does lets the person sign in to the existing account by the ordinary sign-in
routes, and then completes the offer. Every request must come from the browser
(cookie jar) that made the provider sign-in, with its `__Host-axiam_fed_bind`
cookie.

**`link-offer`** takes `{ "offer": "…" }` and answers what the provider said:

```json
{
  "provider_name": "Okta",
  "provider_kind": "generic_oidc",
  "federation_config_id": "…",
  "external_account": "ada@example.com",
  "external_name": "Ada L.",
  "email": "ada@example.com",
  "org_slug": "acme",
  "tenant_slug": "shop",
  "expires_in_secs": 893
}
```

It needs no sign-in, can be repeated, and says nothing about the existing
account. `external_name` is absent when the provider gave no name;
`external_account` is then the masked subject, because the address is the
existing account's too. `tenant_slug` is absent for the organization's own
scope. Show the person who is about to be linked.

**`link-offer/decline`** takes the same body, removes the offer and answers `204`,
also when it is gone already.

**`offer/complete`** (console sign-in) takes
`{ "offer": "…", "current_password": "…", "step_up_token": "…", "factor_proof": {…} }`,
normally the offer alone, and answers as `complete` of the browser link:
`{ "link": {...}, "already_linked": false }`. The session must be the account's
own and come from a complete sign-in made after the offer: password, OPAQUE,
directory or passkey, with the second factor where one is asked for. A `202` or
`403` `mfa_setup_required` is not a session yet. A refresh does not renew the
sign-in.

| Answer | Meaning | The offer |
|---|---|---|
| `401`, `reason_code` `link_offer_invalid` | unknown, expired, used or declined, another browser, or the provider or the account can no longer be used. One answer for all, on all three routes | is of no use |
| `409`, `reason_code` `signed_in_to_another_account` | the session is not the account's | stays |
| `403` `step_up_required`, `reason_code` `current_password` | the session is older than the offer or comes from a provider: send `current_password` | stays |
| `403` `step_up_required`, no `reason_code` | the same, for an account without a password: [step up](#step-up-at-a-linked-provider) and send `step_up_token` | stays |
| `403` `step_up_required`, `reason_code` `second_factor` | one of these proofs was sent, and the account also has a [second factor](#a-second-factor-as-well): send the proof again with `factor_proof`. A sign-in that took no second factor, on an account that has one by now, is asked for a proof first too | stays |
| `403` `step_up_unavailable` | the same, and no linked provider can prove a new sign-in | stays |
| `403` `step_up_unavailable`, `reason_code` `managed_by_provider` | a [provider manages the account](#managed-accounts) | stays |
| `400`, or `401` without `reason_code` | the proof is of the wrong kind, or wrong. Wrong passwords count towards the lockout | stays |
| `409` without `reason_code` | the provider account is linked to another account | is spent |

The offer is valid for fifteen minutes and once. If the answer of a `complete`
is lost, the list of links tells whether it worked. Native sign-in and token
exchange make no offer.

## The legacy authenticated pair

This pair and the SAML one below take a password only, and `factor_proof` for an
account with a second factor: an account without a password gets the `403` above.

`POST /api/v1/federation/oidc/authorize` and `/callback` (authenticated) used to
provision or link the **provider's** account regardless of who called them. They
now follow the rules above: both take a console sign-in only (a token minted
for an OAuth2 client gets `403`); `authorize` requires `current_password` (new
optional field), a `redirect_uri` on the SPA origin list, and records the
caller on the state. The request's `state` is still accepted but **ignored**:
the server generates the state and returns it as `state` in the response (new
field); pass that value to `callback`. `callback` links to the caller only,
answers `401` for another caller's state and `409` for an identity owned by
another account, and returns `external_account`. `newly_provisioned` is always
`false` and `user_id` is the caller. New clients should use the
`/users/me/federation-links` routes.

## The signed-in SAML pair (`saml` feature)

`config_id` names a provider of the caller's tenant, its own or inherited from
the organization, as at sign-in; any other is a `404`.

`POST /api/v1/federation/saml/authn-request` (console sign-in;
`current_password` required, as for `start`) builds an AuthnRequest with
`ForceAuthn` and records its ID for the caller, single use, ten minutes.
`acs_url` is the server's own SAML ACS URL or, exactly, one of the provider's
`extra_acs_urls`; any other is a `400`, before the password is checked. A
response with a transient `NameID` is a `400` and links nothing.
`POST /api/v1/federation/saml/acs` (console sign-in) accepts only a response
answering such a request of the caller's (`401` otherwise, and a request
presented by another account is spent), verifies it in full against that
request's ID and ACS URL, and links the asserted `NameID` to the caller: `409`
if it is linked to another account. It never provisions; the response shape is
unchanged (`newly_provisioned` always `false`), plus `external_account`.
