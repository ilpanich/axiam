# Federation providers: what to register at the identity provider

An administrator adding Google, Apple, GitHub, Microsoft, a generic OIDC or
OAuth2 provider, or a SAML IdP has to register a **redirect / callback URL** at
the provider. Each OIDC and OAuth2 provider has one of its own, which ends in the
provider's id. The admin UI shows it as soon as the provider is created, and
always on the edit form.

The values are built **by the server**, never by the browser:
`GET /api/v1/federation-configs/callback-urls?config_id=<id>` (same permission
as creating a provider, `federation:create`; it carries no secret).

| Provider | Register this | Built from |
|---|---|---|
| OIDC / OAuth2: Google, Microsoft, GitHub, Facebook, generic | `<origin>/auth/sso/callback/<id>` (`provider_spa_callback_urls`) | the origin of the effective issuer, plus every origin in `AXIAM__AUTH__SSO_SPA_ORIGINS` |
| Sign in with Apple (`form_post`) | `<issuer>/api/v1/auth/federation/oidc/callback/form/<id>` (`provider_oidc_form_post_url`) | the effective issuer |
| SAML | `<issuer>/api/v1/auth/federation/saml/acs/form` (`saml_acs_url`) | the effective issuer |

When the SPA is served from the same host as the API there is one OIDC URL. When
`AXIAM__AUTH__SSO_SPA_ORIGINS` (origins separated by commas, or a TOML array in
`config/default.toml`) lists additional origins, one URL per origin is returned; register the one for the address your users sign in from (or all of
them). A redirect URI whose origin is neither the issuer's nor listed there is
refused at sign-in start. A provider inherited from the organization has the same
URL for every tenant.

A sign-in page of your own names its callback page without the id in
`redirect_uri`; the server appends the id. The page has to be served under that
path too, and has to pass the id on as `callback_config_id`, and the `iss`
parameter of the address as `iss`, with `state` and `code`.

## Why each provider has its own URL

A provider you federate with can send a person on to another of your providers
with the `state` of its own sign-in. The code that comes back belongs to the
other provider; if AXIAM redeemed it where the `state` says, the first one would
receive it. So before AXIAM redeems a code, it compares the URL the browser came
back to, and the `iss` parameter if the answer has one
([RFC 9207](https://www.rfc-editor.org/rfc/rfc9207)), with the provider the
sign-in was started at. `iss` must equal the issuer of the provider's discovery
document, and is required when that document says
`authorization_response_iss_parameter_supported`. A plain OAuth2 provider has no
issuer on record: its own URL identifies it, and on the shared URL an `iss` must
be on the origin of its authorization endpoint.

An answer that does not match gets `401` (after a form post, the callback page
opens with `error=provider_mismatch`), reaches no provider, leaves the sign-in
open, and writes the audit row `federation.callback_refused`.

## Moving a provider from before 1.10.0 to its own URL

Providers created before 1.10.0 all returned to `<origin>/auth/sso/callback`, or
`…/oidc/callback/form` for Apple, and keep doing so after the upgrade
(`shared_callback_url: true`). There only `iss` can tell two providers apart, and
not every provider sends it. Move each of them:

1. Open the provider in the admin UI and register the redirect URI it shows at
   the provider, next to the old one.
2. Turn **Use the shared redirect URI** off (`shared_callback_url: false`) and
   save.
3. Sign in once. If the provider refuses the redirect URI, turn the switch on
   again and check the registration.
4. Remove the old URI at the provider. While it is registered, a code of this
   provider can still be sent to the shared URL.

A provider created since 1.10.0 cannot use the shared URL: turning the switch on
answers `400`. A change is audited (`federation.shared_callback_url_changed`).

## Changing who a provider's people are

A link joins an AXIAM account to a **subject** at one provider configuration.
Pointing the configuration somewhere else, or reading the subject from another
claim, makes every existing link mean whoever has that subject there. The audit
row `federation.identity_source_changed` records a change of `metadata_url`,
`token_endpoint`, `userinfo_endpoint`, `client_id`, `allowed_issuer_tenants` or
the `external_subject` mapping, with the old and new host of a URL. To move to
another identity provider, create a new configuration instead.

The mapped subject is the key of a link for every door: the browser and native
sign-in, the links people make, and the
[token exchange](../api/federated-token-exchange.md#which-subject-is-looked-up).
The provider's raw `sub` is never looked up beside it. (SAML providers are linked
by the `NameID`, whatever the mapping says.)

## Changing where, or how, a stored secret is used

A provider's stored client secret never follows a change made without it. Moving
`metadata_url`, `token_endpoint` or `userinfo_endpoint` (OIDC and OAuth2), and
setting or clearing Apple's team ID and key ID, answer `400` unless the request
also carries `client_secret`: with both Apple identifiers the stored secret is
the `.p8` signing key, without them it is sent to the provider as it is.

## The SAML identity provider's entity ID

Where one signing key serves several identity provider entities, as with some
hosted IdPs, a valid signature does not say which of them answered. AXIAM
therefore keeps each SAML provider's `idp_entity_id` and requires the `Issuer`
of the signed assertion, and of the response when it has one, to equal it,
character for character.

Left unset, the value is taken from the metadata at the next sign-in. It is not
updated from the metadata after that: a metadata document that names another
entity ID writes `federation.identity_source_changed` (`reason`: `metadata`)
and changes nothing. If your IdP's `Issuer` differs from its metadata, or it has
moved, set `idp_entity_id` yourself; existing links then mean whoever has that
`NameID` there.

A provider created since 1.10.0 refuses another `Issuer`. An older one accepts
it and writes `federation.saml_issuer_mismatch`, at most once an hour per kind
(`reason`: `assertion_issuer`, `response_issuer`, `no_stored_entity_id`), until
you set `enforce_idp_issuer: true`, which cannot be undone.

Every `AudienceRestriction` of an assertion has to name the provider's
`client_id`, and an assertion without any is refused.

## SAML service-provider metadata

`GET /api/v1/federation/saml/metadata?config_id=…&acs_url=…` describes AXIAM for one SAML provider.
It answers for the tenant's own providers, disabled ones included, so AXIAM can be registered at the
identity provider before the provider is switched on. It also answers for a provider inherited from
the organization, under the rule sign-in uses: the provider is enabled, inheritable and not replaced
by a provider of the tenant with the same kind or slug. Every other ID answers `404`.

## An email that already belongs to a local account

A first sign-in through a provider, OIDC, OAuth2 or SAML, creates an AXIAM user
from the provider's verified email (for SAML, the address in the signed
assertion). If a **local account already uses that email**, nothing is
created and nobody is signed in: an address alone never joins two accounts. The
sign-in answers `409` with "This account is not linked to this identity
provider. Sign in with your password and link it from your profile, or ask your
administrator." and, for a browser, an **offer**: the person signs in to the
existing account, and the provider is linked then. SAML providers and Sign in
with Apple post their answer to AXIAM itself; for them the browser returns to
the callback page with `error=account_exists` and the offer. The answer is produced only
after the provider has authenticated the caller and reported the email. It is
the same whatever the state or kind of the account, and tells nothing else
about it.

No offer is made for a made-up address (`@federated.local`), for an address a
`user.pre_create` reactor put in place of the provider's, or for a SAML provider
that sends a `transient` NameID: such a subject is another one at the next
sign-in, so a link to it would never be found. The server logs a warning; let
the provider send a persistent NameID. Native sign-in and token exchange make no
offer.

If only the **username** is taken, by an account with another address, the new
account gets a variant of it: the username, a hyphen and eight random
characters. The existing account is not touched.

How the person links it, and how an administrator can invite them to:
[Linking a sign-in provider to an existing account](federation-account-linking.md).

## A provider that manages its accounts

Set `manages_accounts` on your company's own provider so that the people who sign
in through it cannot add a private provider beside it, or remove it:
[Accounts managed by the company's provider](federation-account-linking.md#accounts-managed-by-the-companys-provider).
If that provider is plain OAuth2, a person without a password cannot use an
administrator's [invitation](federation-account-linking.md#inviting-a-user-to-link-administrators)
to a further one.

## A locked account

An account that is locked, inactive or deleted, or under a running failed-login
lockout, is not signed in through a provider either. The answer is `401`
and does not say why. The audit trail does: `login.refused_account_status` with the
status (`locked` for a lockout) and the path. Such a refused sign-in neither
clears the lock nor resets the failure counter: the lockout ends by itself, or an
administrator unlocks the account.

Only an account with a password of its own can come under a failed-login lockout.
An account that a provider sign-in created, or SCIM without a `password`, has none
until one is set for it: wrong passwords for it are refused with the usual answer
but not counted, so nobody who knows its address can lock it. Failures and locks
that a version up to 1.7.1 counted for such an account are disregarded. A password
that verifies settles it the other way: an account an upgrade took for one without
a password counts wrong passwords again from its first sign-in with its own. For a
linked account that does have a password, a successful sign-in through a provider
resets the failure counter, as a successful password sign-in does.

## The time claims of a provider's ID token

`exp` and `iat` are required. An `nbf`, when the token has one, is honoured: a
token that is not valid yet is refused, with 60 seconds of clock tolerance, in the
browser flow as in the native one. Each of the three is a number from 0 to the
end of the year 9999; fractions of a second are accepted, there and in
`auth_time`.

## The token-exchange "Refuse" setting

*Unknown subjects: Refuse* in the token-exchange trust applies to **token
exchange only**. It has no effect on browser sign-in.
