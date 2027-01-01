# Linking a sign-in provider to an existing account

A person who already has an AXIAM account can add Google, Microsoft, GitHub, a
generic OIDC or OAuth2 provider — or, from a native app, Apple, Google or
Facebook Limited Login — as another way to sign in to **that** account. Linking
never creates an account and never moves an identity between accounts.

This is the answer to the `409` a first provider sign-in gives when the
provider's verified email already belongs to a local account
([Federation providers](federation-providers.md#an-email-that-already-belongs-to-a-local-account)):
the person signs in to that account, and links the provider either on the way,
from the [offer the sign-in makes](#during-a-sign-in), or later from their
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
   provider created, which never set a password of its own, must
   confirm by a [new sign-in at a provider it already has, or set a password
   first](#an-account-without-a-password-of-its-own).
2. The browser goes to the provider and comes back to the same callback URL a
   sign-in at that provider uses — nothing new to register at the provider.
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
directory binding and no passkey. The person
[sets a password](#an-account-without-a-password-of-its-own) first. Whether an account "has no password it chose" is recorded
when a provider creates it and cannot be changed by its owner.

## During a sign-in

When a first sign-in through a provider meets an account that already has the
address, the page offers to link the two. The person signs in to the existing
account as always, with everything the tenant asks for (password, second factor
or its set-up, passkey, directory password), and the provider is linked after
that. SAML providers can be linked this way too.

- The offer lives **fifteen minutes**, works once and only in the browser of the
  provider sign-in. The person can decline it.
- The sign-in must be complete and made **after** the offer. Somebody who was
  signed in already, or who signs in through another linked provider, confirms
  as for a link from the profile.
- A session of another account links nothing.
- The offer ends when the provider is disabled or no longer shared with the
  tenant, or when the account is locked, disabled or has another address by
  then.

The owner gets the same mail as for any link.

## An account without a password of its own

An account a provider created has no password until its owner sets one. Its
owner confirms a link or an unlink by **signing in again at a provider that is
already linked**. AXIAM asks that provider to authenticate the person anew and
accepts the answer only if it names the linked account and says that the sign-in
happened after the question. The confirmation works once, for five minutes, in
the session that asked for it, and it links nothing by itself.

| Linked provider | New sign-in |
|---|---|
| OpenID Connect, Sign in with Apple included | yes, if the provider returns `auth_time`. AXIAM asks for it (`max_age=0`); one that leaves it out, or answers from an earlier sign-in, is refused |
| plain OAuth2 (GitHub, Facebook or another provider set up as `OAuth2`) | no: it never says when the person signed in |
| SAML | yes, if the assertion's `AuthnInstant` is after the question. AXIAM asks with `ForceAuthn="true"`, and needs an HTTP-Redirect endpoint in the provider's metadata: one with HTTP-POST only is refused |

If no linked provider can do this, the account needs a password. Whether its
owner can set one alone depends on the protocol of the linked providers too:

| Linked providers | First password |
|---|---|
| all plain OAuth2 (GitHub, Facebook or another provider set up as `OAuth2`) | the person verifies their address (*Profile → Resend verification email*), then signs out and uses *Forgot password* |
| any OpenID Connect or SAML provider, a disabled one included | not by mail; an administrator helps, see below |

Only a verification mail AXIAM sent counts: what the provider says about the
address does not. The links stay, and signing in through them still works. *Forgot password* follows the
same rule for an account that does have a password. A request it refuses is
answered like any other (`sent: true`), and no mail is sent.

Because the links stay, whoever sets a password is told about them: the mail
[*The password of your … account was changed*](#the-password-changed-mail) names
every linked provider, so a link somebody else made does not go unnoticed.

An organization that relies on GitHub or another plain OAuth2 provider as its
only way in should know that its people can set an AXIAM password too. Removing
somebody at the provider is not enough: disable the AXIAM account as well. To
keep people from setting that password, let the provider
[manage its accounts](#accounts-managed-by-the-companys-provider).

An older account that never got a password, and that nothing marks as such, is
asked for its current password, which nobody can give: one that SCIM created
without a password in an earlier release, for example. Its owner sets one with
*Forgot password*, or an administrator helps as below.

**What an administrator does** for an account the mail excludes:

1. If the account has no address the person can read (a provider that sent
   none leaves one ending in `@federated.local`), set a real one.
2. Remove **all** provider links of the account: *Users → the user → Federated
   Identities* (`federation:delete`). Until step 4 the person cannot sign in,
   so agree on the moment with them.
3. The person verifies the address: `POST /api/v1/auth/resend-verification`
   mails the link.
4. The person uses *Forgot password*, signs in with the new password and links
   the providers again from the profile.

An identity management system can set the password with a SCIM `PATCH` instead,
unless the tenant requires OPAQUE.

## Accounts managed by the company's provider

If your people sign in through your own OpenID Connect, SAML or OAuth2 provider,
you usually expect that removing somebody there ends their access. By itself a
link does not promise that: a person can link a private provider beside yours,
remove yours, and set a password, and then keeps signing in after you removed
them at your provider.

**Turn on `manages_accounts`** on that provider: `PUT
/api/v1/federation-configs/{id}` with `{ "manages_accounts": true }`
(`federation:update`), or when you create it. It is off by default, and each
change is audited (`federation.manages_accounts_changed`). Turn it on for the
company's provider, not for Google or GitHub as a convenience. A provider that
tenants inherit from the organization carries the setting for all of them.

An account is *managed* as long as it is linked to a provider with the setting,
whether that provider is enabled or not.

| | For a managed account |
|---|---|
| adding or removing a provider, from the profile, an app, or an offer during a sign-in | refused; the page asks the person to turn to an administrator. An offer that was refused stays valid until it expires |
| signing in | as before, through every link the account already has |
| a first password by *Forgot password* | refused, for a plain OAuth2 provider too |
| a password the account already has | stays: signing in with it, changing it, and *Forgot password* where [the table above](#an-account-without-a-password-of-its-own) allows it |

A person who is not managed yet can link the company's provider themselves, and
is managed from then on.

**What administrators can do** for a managed account:

- see its links and remove any of them (*Users → the user → Federated
  Identities*). Once no managing provider is linked, the person decides alone
  again;
- [invite the person](#inviting-a-user-to-link-administrators) to link one
  further provider. The invitation is the one exception: with it the person
  completes this one link, and nothing else. It works for providers that can be
  linked in a browser, so not for SAML or Sign in with Apple;
- not add a link on their own: there is no such operation. Only a sign-in at the
  provider proves whose account it is.

**This does not replace disabling the account when somebody leaves.** The
setting keeps people from adding ways in; it removes none. A password, a passkey
or a second provider from before still works after the removal at your provider,
and so does the session the person has open. When you turn the setting on, look
at the accounts that have such a way in, and disable the AXIAM account of
everybody who leaves. Two more limits:

- Deleting the provider's configuration ends the management. To stop sign-ins,
  disable the provider instead.
- During a rolling upgrade, a replica of an earlier release does not know the
  setting. Turn it on once every replica is upgraded.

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

**Who cannot use an invitation.** The person still confirms the start: with
their password, or, without one, with a new sign-in at a provider that is linked
already. A [managed](#accounts-managed-by-the-companys-provider) account that
has no password, and none of whose providers can
[confirm a sign-in](#an-account-without-a-password-of-its-own) (the company's
provider is plain OAuth2, for example), can do neither: the start is refused
with `step_up_unavailable`, and *Forgot password* sends such an account no mail.
The invitation is recorded and mailed all the same, and the answer to you does
not mention it; the invitation stays unused until it expires. So check the
person's linked providers before you invite. What you can do instead:

- give the account a password over SCIM, if your identity management does that
  and the tenant does not require OPAQUE. The links stay; the person confirms
  the invitation with that password;
- or take the way under *What an administrator does* above: remove **all** its
  links, and let the person verify the address, set a password with *Forgot
  password* and sign in. No provider manages the account at that moment, so the
  person can link the further provider without an invitation. They should link
  the company's provider last, because the account is managed from then on; if
  it was linked first, invite them now, and they confirm with the password.

Either way the account then has a password that works beside your provider until
you disable the account. An administrator can neither set a password in the user
administration nor confirm the start for the person.

Refusals: `404` for a user or provider outside the acting tenant (or a deleted /
anonymized user); `400` for a disabled provider or one that cannot be linked in
a browser; `409` when the user already has that provider linked.

**A second factor as well.** A person whose account has an authenticator app, a
passkey or a security key proves that too when they link or unlink a provider and
when they add, replace or remove a factor. Somebody who lost the only factor
cannot: reset it under **Users → a user → Reset MFA** (`users:admin`), after you
made sure who is asking. The account is mailed when a factor is added or removed
and when you reset it.

## Reviewing links

- The user detail page's *Federated Identities* panel (`federation:list`) shows
  every link; `federation:delete` removes one administratively and ends all
  sessions and refresh tokens of the account (no last-way-in check — the
  administrator is responsible for leaving the user a way in; the
  audit row records `by_administrator: true` and
  `last_way_in_rule: "not_applied"`).
- The audit log records each step:

| Action | When |
|---|---|
| `federation.identity_linked` | a link was made (browser, native, an offer at sign-in, the legacy authenticated pair, or the signed-in SAML ACS; `metadata.flow` says which); `metadata.external_account` names the provider account |
| `federation.link_offered` | a first provider sign-in met the account the row names and offered to link it. Nobody is signed in yet, so the actor is the system |
| `federation.link_offer_completed` | its owner signed in and accepted |
| `federation.link_offer_declined` | the person declined |
| `federation.link_offer_refused` | it was not honoured (`reason`: `another_account`, `another_browser`, `expired`, `provider_unavailable`, `account_unavailable`, `address_changed`, `managed_by_provider`, or `step_up` when the session did not prove enough) |
| `federation.identity_link_refused` | a link was refused: identity owned by another account, state of another account, refused native ID token, or an account managed by its provider (`reason`: `managed_by_provider`), whose attempt to remove a link is recorded here too |
| `federation.manages_accounts_changed` | a provider starts or stops managing its accounts, with both values; deleting its configuration is recorded here too, with `reason` `deleted` |
| `federation.identity_unlinked` | the person removed a link, or an administrator did (`by_administrator: true`) |
| `federation.link_step_up_started` | an account without a password started a new sign-in at the linked provider `federation_link_id` |
| `federation.link_step_up_completed` | the provider confirmed it |
| `federation.link_step_up_refused` | it did not (`reason_code`: `provider_cannot_prove_sign_in`, `sign_in_time_missing`, `sign_in_too_old`, `another_identity`, `provider_error` for an answer that does not verify), or another session came back (`another_session`) |
| `federation.link_invitation_sent` | an administrator sent an invitation |
| `federation.link_invitation_accepted` | the invited account started the link with it |

## Mails

Three built-in templates. AXIAM has no way yet to store a tenant's own version of them:
`federation_linked` (subject "*{{provider_name}} was linked to your
{{tenant_name}} account*"; also `{{external_account}}`, the provider account
linked), `federation_unlinked` ("*{{provider_name}} was unlinked from your
{{tenant_name}} account*") and `federation_link_invitation` ("*Link
{{provider_name}} to your {{tenant_name}} account*"). The recipient is always
re-read from the user record.

### The password-changed mail

`password_changed` ("*The password of your {{tenant_name}} account was
changed*") goes to the account after every change of its password. The template
has three placeholders of its own:

| Placeholder | Value |
|---|---|
| `{{changed_at}}` | when, in UTC |
| `{{changed_by}}` | how: "by the account's owner, while signed in", "through a link sent by email, such as a password reset link", or "by an administrator or a connected system" |
| `{{linked_providers}}` | the names of the linked providers, or "none" |

It is sent after a change from the profile, a reset by mail (a first password
included), the lock and the unlock of a [reported account](account-lock-reports.md),
and a SCIM `PATCH` that sets a password. It is not sent when an account is
created, for a directory account, or to an address that is not verified. After a
SCIM `PATCH` that also changes the address, the new address therefore gets only
the verification mail; the
[notice to the previous address](account-lock-reports.md) says that the password
was changed too. If the mail cannot be queued, the password change stands and the failure
is logged. There is no setting to switch it off.

## Apps

An app that links a provider with a native ID token should start on the server
(`/native/start`): AXIAM then chooses the nonce and refuses an ID token, or a
sign-in the provider dates, from before the start. An app that does not is
served as before, without these two checks.

## Not covered

A directory account that a directory administrator disables keeps its provider
links: a later federated sign-in through a linked provider is not checked
against the directory (AXIAM has no directory lookup outside a bind with the
person's password). Disable the AXIAM account as well, or remove its links.

## What is not offered

Linking by a matching email alone, an administrator entering a provider
subject by hand, and per-provider sign-in policy are deliberately not part of
this feature.

API detail: [`docs/api/federation-account-linking.md`](../api/federation-account-linking.md).
