# Linking a provider identity to the signed-in account (API)

Three flows link a provider identity to an account that already exists. All of
them act on the **caller's own** account (an administrator's invitation only
starts the first flow for someone else). Contract: `sdks/CONTRACT.md` §38
(pending 1.73). Operator view: [`docs/admin/federation-account-linking.md`](../admin/federation-account-linking.md).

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
  contacted: `400` when missing, `401` when wrong (a directory account without
  a second factor is exempt, as for every enrolment step-up).
- `404` for a provider that is not available to the caller's tenant, `400` for
  the tenant's own disabled provider or one that cannot be linked in a browser
  (SAML; Apple links from an app).
- `redirect_uri` must be on the deployment's SPA origin list, exactly as for
  sign-in.
- `invitation_token` (optional) must be an unspent, unexpired invitation for
  **this** account and this provider, or the start answers `400`.
- The response is `{ authorize_url, state, expires_in_secs }` and sets the
  `__Host-axiam_fed_bind` browser-binding cookie. The state row (ten minutes,
  single use) records the caller's user id and tenant; PKCE and a server nonce
  are always used.

`complete` body: `{ "state": "…", "code": "…" }`, posted from the same browser.
It answers `401` for an unknown, spent or expired state, a state started by
another account, a sign-in state, or a missing binding cookie; `409` when the
provider identity is linked to another account; `200` with
`{ "link": {...}, "already_linked": false }` on success, and
`already_linked: true` (no change) when it was already linked to the caller.

A sign-in completion (`/api/v1/auth/federation/oidc/callback`,
`/oauth2/callback`) refuses a link state, and `complete` refuses a sign-in state.

`DELETE` answers `404` for a link that is not the caller's and `409` when it is
the account's last way in (no chosen password, no other link, no directory
binding, no passkey).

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
already has that provider linked. Seven days, single use, stored as a SHA-256
hash.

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
now follow the rules above: `authorize` requires `current_password` (new
optional field) and records the caller on the state; `callback` links to the
caller only, answers `401` for another caller's state and `409` for an identity
owned by another account. Paths and response shape are unchanged;
`newly_provisioned` is always `false` and `user_id` is the caller. New clients
should use the `/users/me/federation-links` routes.
