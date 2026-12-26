# Linking a provider identity to the signed-in account (API)

Three flows link a provider identity to an account that already exists. All of
them act on the **caller's own** account (an administrator's invitation only
starts the first flow for someone else). Contract: `sdks/CONTRACT.md` §38
(contract 1.74). Operator view: [`docs/admin/federation-account-linking.md`](../admin/federation-account-linking.md).

The `/users/me/federation-links` routes need a console sign-in (an access token
minted for an OAuth2 client is refused) in the caller's own principal tenant.

## 1. Browser link

```http
GET  /api/v1/users/me/federation-links
POST /api/v1/users/me/federation-links/start
POST /api/v1/users/me/federation-links/complete
DELETE /api/v1/users/me/federation-links/{link_id}
```

`GET` returns `{ "links": [...], "providers": [...] }`: the caller's links and
the providers they could link (`linkable_in_browser`,
`linkable_with_native_token`).

`start` body:

```json
{
  "federation_config_id": "…",
  "redirect_uri": "https://console.example/auth/sso/callback",
  "current_password": "…",
  "invitation_token": "…"
}
```

- `current_password` is checked before anything is stored or any provider is
  contacted: `400` when missing, `401` when wrong. A directory account's is
  verified by a bind to its directory (no exemption). An account provisioned
  by a federated sign-in that never set a password of its own gets `403`: it
  must set one first. `POST /api/v1/auth/reset` mails it a link only when every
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

`complete` body: `{ "state": "…", "code": "…" }`, posted from the same browser.
It answers `401` for an unknown, spent or expired state, a state started by
another account, a sign-in state, a missing binding cookie, or a provider whose
`auth_time` predates the start; `409` when the
provider identity is linked to another account; `200` with
`{ "link": {...}, "already_linked": false }` on success, and
`already_linked: true` (no change) when it was already linked to the caller.
`link.external_account` names the provider account linked (its email, or the
subject masked to the last four characters); show it before saying "linked".

A sign-in completion (`/api/v1/auth/federation/oidc/callback`,
`/oauth2/callback`) refuses a link state, and `complete` refuses a sign-in state.

`DELETE` takes `{ "current_password": "…" }` (the same step-up as `start`:
`400` missing, `401` wrong, `403` no password of its own) and mails the account
holder. It answers `404` for a link that is not the caller's and `409` when it
is the account's last way in (no chosen password, no other link, no directory
binding, no passkey); both are checked before the password.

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
POST /api/v1/users/me/federation-links/native
{ "provider": "google", "id_token": "…", "nonce": "…", "current_password": "…" }
```

For an app that signs in with Google, Apple or Facebook Limited Login: the ID
token is verified exactly as for [native sign-in](native-sign-in.md) — the
provider's trust must list the app's client IDs, the audience is matched by
`azp` first, `nonce` is the raw value whose SHA-256 hex is the token's `nonce`
claim, a token is accepted once, and it must not be expired. Every refusal of
the token is the same `400` description; the reason is in the audit row only.
The rules of the browser link (step-up first, `409`, idempotency, audit, mail)
apply unchanged.

## The legacy authenticated pair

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
`POST /api/v1/federation/saml/acs` (console sign-in) accepts only a response
answering such a request of the caller's (`401` otherwise, and a request
presented by another account is spent), verifies it in full against that
request's ID and ACS URL, and links the asserted `NameID` to the caller: `409`
if it is linked to another account. It never provisions; the response shape is
unchanged (`newly_provisioned` always `false`), plus `external_account`.
