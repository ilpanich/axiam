# Linking a sign-in provider to an existing account

A person who already has an AXIAM account can add Google, Microsoft, GitHub, a
generic OIDC or OAuth2 provider — or, from a native app, Apple, Google or
Facebook Limited Login — as another way to sign in to **that** account. Linking
never creates an account and never moves an identity between accounts.

This is the answer to the `409` a first provider sign-in gives when the
provider's verified email already belongs to a local account
([Federation providers](federation-providers.md#an-email-that-already-belongs-to-a-local-account)):
the person signs in with their password and links the provider from their
profile.

## What the person does

**Profile → Linked sign-in providers.** The section lists the providers linked
to the account (name, the email the provider shared, when it was linked) and a
*Link …* button for each provider of the tenant (or inherited from its
organization) that can be linked in a browser: OIDC providers other than Apple,
and OAuth2 providers. SAML providers cannot be linked this way.

1. *Link Okta* asks for the **current password**, because linking adds a way
   into the account. For a directory (LDAP / Active Directory) account it is
   the directory password, checked by a bind to the directory. An account a
   provider created, which never set a password of its own, is told to set one
   first (a password reset) — it cannot link or unlink until it has.
2. The browser goes to the provider and comes back to the same
   `/auth/sso/callback` URL a sign-in uses — nothing new to register at the
   provider.
3. The provider is asked to authenticate the person again (and, for Google and
   GitHub, to show its account chooser), so the account linked is one they
   chose. A provider that answers from an earlier session is refused when it
   says when it authenticated them.
4. The provider identity is linked to the account whose session started the
   link, and to nobody else. The page names the provider account that was
   linked (its email, or a masked identifier), and the account holder receives
   a mail naming it too: "*Okta was linked to your account*".

*Unlink* removes a link, after the same password check as a link, and mails the
account holder. It is refused when the link is the account's **last way in** —
no password the person chose (an account a provider created), no other link, no
directory binding and no passkey. The message tells them to set a password or
add a passkey first. Whether an account "has no password it chose" is recorded
when a provider creates it and cannot be changed by its owner.

## Inviting a user to link (administrators)

**Users → a user → Federated Identities → Invite to link** (`users:update`, the
same permission as editing the user). Pick a provider; the user receives a mail
with a link valid for **seven days** and usable **once**:

    <spa>/link-provider?provider=<provider id>#invitation=<token>

The token is in the URL fragment, so it reaches no server log or `Referer`. The
page keeps it for the browser tab and sends the person to their profile (through
sign-in if needed), where the invited provider is preselected. The invitation is
spent when **the invited account** has started the link with its current
password (a start refused for another reason leaves it usable); it is refused
for any other account, after use, and after expiry. Sending a new invitation
revokes the user's earlier unused ones for that provider, and a user can be
sent at most **five** invitations a day (`429` beyond that).

Administrators never type a provider subject. The dialog offers only enabled,
browser-linkable providers of the tenant the user is not already linked to.
Only a hash of the token is stored.

Refusals: `404` for a user or provider outside the acting tenant (or a deleted /
anonymized user); `400` for a disabled provider or one that cannot be linked in
a browser; `409` when the user already has that provider linked.

## Reviewing links

- The user detail page's *Federated Identities* panel (`federation:list`) shows
  every link; `federation:delete` removes one administratively (no last-way-in
  check — the administrator is responsible for leaving the user a way in; the
  audit row records `by_administrator: true` and
  `last_way_in_rule: "not_applied"`).
- The audit log records each step:

| Action | When |
|---|---|
| `federation.identity_linked` | a link was made (browser, native, the legacy authenticated pair, or the signed-in SAML ACS); `metadata.external_account` names the provider account |
| `federation.identity_link_refused` | a link was refused: identity owned by another account, state of another account, refused native ID token |
| `federation.identity_unlinked` | the person removed a link, or an administrator did (`by_administrator: true`) |
| `federation.link_invitation_sent` | an administrator sent an invitation |
| `federation.link_invitation_accepted` | the invited account started the link with it |

## Mails

Three built-in templates, overridable per tenant like every other mail:
`federation_linked` (subject "*{{provider_name}} was linked to your
{{tenant_name}} account*"; also `{{external_account}}`, the provider account
linked), `federation_unlinked` ("*{{provider_name}} was unlinked from your
{{tenant_name}} account*") and `federation_link_invitation` ("*Link
{{provider_name}} to your {{tenant_name}} account*"). The recipient is always
re-read from the user record.

## Not covered

A directory account that a directory administrator disables keeps its provider
links: a later federated sign-in through a linked provider is not checked
against the directory (AXIAM has no directory lookup outside a bind with the
person's password). Disable the AXIAM account as well, or remove its links.

## What is not offered

Linking by matching a verified email, an administrator entering a provider
subject by hand, and per-provider sign-in policy are deliberately not part of
this feature.

API detail: [`docs/api/federation-account-linking.md`](../api/federation-account-linking.md).
